"""Policy fingerprints: which policy made each decision.

A hash chain proves that audit entries were not edited. It cannot prove that
the rules behind them were the ones someone approved: a quietly loosened rule
still produces a perfect chain. So every call records a fingerprint of the
policy in force, and the audit log stores each distinct policy once, next to
the entries it decided.

The policy is everything that can block, allow or reroute a call: risk rules,
the guard pipeline, per-tool risk floors and costs, the on_block callback,
capabilities, approval, budget, rate limits, quotas, the circuit breaker,
output rules, fallback routes and the mode.

Callables are recorded by name and a SHA-256 of their source code (of their
bytecode when the source is unavailable), so editing a rule's code changes the
fingerprint. So do the globals a callable uses: constants, lists and patterns
it reads (also as ``settings.NAME`` from your own modules), and the helper
functions and classes it calls, which are described the same way. Values a
callable closes over or reads from globals are recorded as digests, never as
text, so a secret used by a rule never reaches the audit database.

Not covered: state a callable reaches through an object it holds (only that
object's type is recorded), attributes of third-party and standard-library
modules, and the instance attributes of a custom guard (its class source is
recorded). Pin approved fingerprints with
``WarderBox(approved_policy_hashes=...)`` to refuse calls under any other.
"""

from __future__ import annotations

import dataclasses
import enum
import functools
import hashlib
import inspect
import json
import marshal
import re
import sys
import types
from typing import Any

POLICY_FORMAT = 1
_MAX_DEPTH = 8


def policy_text(policy: dict[str, Any]) -> str:
    """The canonical JSON form that is hashed and stored."""
    return json.dumps(policy, sort_keys=True, separators=(",", ":"), default=str)


def policy_hash(text: str) -> str:
    return "sha256:" + hashlib.sha256(text.encode("utf-8")).hexdigest()


def _qualname(obj: Any) -> str:
    module = getattr(obj, "__module__", None) or "?"
    name = getattr(obj, "__qualname__", None) or getattr(obj, "__name__", None)
    return f"{module}.{name or type(obj).__qualname__}"


@functools.lru_cache(maxsize=4096)
def _code_digest(code: Any) -> str:
    try:
        source = inspect.getsource(code)
    except (OSError, TypeError):
        source = None
    if source is not None:
        return "source:" + hashlib.sha256(source.encode("utf-8")).hexdigest()
    # No source (REPL, exec): the bytecode still changes when the code does.
    return "code:" + hashlib.sha256(marshal.dumps(code)).hexdigest()


@functools.lru_cache(maxsize=1024)
def _class_digest(cls: type) -> str:
    try:
        source = inspect.getsource(cls)
    except (OSError, TypeError):
        return "unavailable"
    return "source:" + hashlib.sha256(source.encode("utf-8")).hexdigest()


def _digest_value(value: Any, depth: int) -> str:
    """A digest of captured data: a change shows, the value itself does not."""
    if isinstance(value, (list, tuple, dict)):
        # Plain data (a blocklist of thousands of entries): the C encoder is
        # many times faster. Anything it cannot encode takes the full path.
        try:
            text = json.dumps(
                value, sort_keys=True, separators=(",", ":"), allow_nan=True,
                default=_not_plain,
            )
        except (TypeError, ValueError, RecursionError):
            pass
        else:
            return "json:" + hashlib.sha256(text.encode("utf-8")).hexdigest()
    stable = describe_value(value, depth)
    return hashlib.sha256(policy_text({"v": stable}).encode("utf-8")).hexdigest()


def _not_plain(value: Any) -> Any:
    raise TypeError("not plain data")


@functools.lru_cache(maxsize=4096)
def _global_names(code: Any) -> tuple[str, ...]:
    """Names a code object (and code nested in it) may look up globally.
    Attribute names are in there too; looking them up costs nothing, and a
    match only makes the fingerprint more sensitive."""
    names: set[str] = set()
    stack = [code]
    while stack:
        current = stack.pop()
        names.update(current.co_names)
        stack.extend(c for c in current.co_consts if isinstance(c, types.CodeType))
    return tuple(sorted(names))


def _is_library(module: Any) -> bool:
    """WarderBox (covered by its version), the standard library and installed
    packages: not part of the user's policy."""
    name = getattr(module, "__name__", "") or ""
    top = name.split(".")[0]
    if top == "warderbox" or top in sys.stdlib_module_names or top == "builtins":
        return True
    path = getattr(module, "__file__", None) or ""
    return "site-packages" in path or "dist-packages" in path


def _global_value(value: Any, names: tuple[str, ...], depth: int, seen: set) -> Any:
    if isinstance(value, types.ModuleType):
        described: dict[str, Any] = {"module": value.__name__}
        if not _is_library(value):
            # settings.BLOCKED: the module's own values the code names.
            members = vars(value)
            attributes = {
                name: _global_value(members[name], (), depth + 1, seen)
                for name in names
                if name in members and not isinstance(members[name], types.ModuleType)
            }
            if attributes:
                described["attributes"] = attributes
        return described
    if isinstance(value, type):
        described = {"class": _qualname(value)}
        code = _own_code(value)
        if code:
            described["code"] = code
        return described
    if callable(value) and not dataclasses.is_dataclass(value):
        return describe_callable(value, depth + 1, _seen=seen)
    return {"value": _digest_value(value, depth + 1)}


def _globals(fn: Any, code: Any, depth: int, seen: set) -> dict[str, Any]:
    namespace = getattr(fn, "__globals__", None) or {}
    names = _global_names(code)
    return {
        name: _global_value(namespace[name], names, depth, seen)
        for name in names
        if name in namespace and namespace[name] is not fn
    }


def describe_callable(fn: Any, depth: int = 0, *, _seen: set | None = None) -> Any:
    """A stable description of a callable, for the policy fingerprint."""
    if fn is None:
        return None
    if depth > _MAX_DEPTH:
        return {"callable": _qualname(fn)}
    seen = set() if _seen is None else _seen
    spec = getattr(fn, "_warderbox_rule_spec", None)
    if spec is not None:
        return {"config_rule": describe_value(spec, depth + 1)}
    if isinstance(fn, functools.partial):
        return {
            "partial": describe_callable(fn.func, depth + 1, _seen=seen),
            "args": _digest_value(list(fn.args), depth + 1),
            "keywords": _digest_value(dict(fn.keywords), depth + 1),
        }
    if inspect.ismethod(fn):
        return {
            "method": describe_callable(fn.__func__, depth + 1, _seen=seen),
            "of": _qualname(type(fn.__self__)),
        }
    code = getattr(fn, "__code__", None)
    if code is not None:
        described: dict[str, Any] = {"function": _qualname(fn), "code": _code_digest(code)}
        # By identity: equal code in another function may use other globals.
        if id(fn) in seen:  # recursion: already described above
            return described
        seen.add(id(fn))
        if not (getattr(fn, "__module__", None) or "").startswith("warderbox."):
            # WarderBox's own functions are covered by its version.
            used = _globals(fn, code, depth, seen)
            if used:
                described["globals"] = used
        cells = getattr(fn, "__closure__", None) or ()
        if cells:
            values = []
            for cell in cells:
                try:
                    values.append(cell.cell_contents)
                except ValueError:  # an empty cell
                    values.append(None)
            described["closure"] = _digest_value(values, depth + 1)
        defaults = getattr(fn, "__defaults__", None)
        kwdefaults = getattr(fn, "__kwdefaults__", None)
        if defaults or kwdefaults:
            described["defaults"] = _digest_value(
                [list(defaults or ()), dict(kwdefaults or {})], depth + 1
            )
        return described
    if inspect.isbuiltin(fn) or isinstance(fn, type):
        return {"callable": _qualname(fn)}
    # A callable object: its class decides what __call__ does.
    cls = type(fn)
    return {"object": _qualname(cls), "code": _class_digest(cls)}


def describe_value(value: Any, depth: int = 0) -> Any:
    """JSON-safe, stable across runs (no memory addresses)."""
    if value is None or isinstance(value, (bool, int, float, str)):
        return value
    if depth > _MAX_DEPTH:
        return {"type": _qualname(type(value))}
    if isinstance(value, enum.Enum):
        return value.value if isinstance(value.value, (str, int, float)) else value.name
    if isinstance(value, re.Pattern):
        return {"regex": value.pattern, "flags": int(value.flags)}
    if isinstance(value, (bytes, bytearray)):
        return {"bytes": hashlib.sha256(bytes(value)).hexdigest()}
    if isinstance(value, dict):
        return {str(k): describe_value(v, depth + 1) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [describe_value(v, depth + 1) for v in value]
    if isinstance(value, (set, frozenset)):
        items = [describe_value(v, depth + 1) for v in value]
        return sorted(items, key=lambda item: policy_text({"v": item}))
    if dataclasses.is_dataclass(value) and not isinstance(value, type):
        return {
            f.name: describe_value(getattr(value, f.name), depth + 1)
            for f in dataclasses.fields(value)
            if not f.name.startswith("_")
        }
    if callable(value):
        return describe_callable(value, depth + 1)
    return {"type": _qualname(type(value))}


def _own_code(cls: type) -> list[str]:
    """Digests of the classes in ``cls``'s hierarchy that are not WarderBox's
    (whose code the version covers) or Python's."""
    return [
        _class_digest(klass) for klass in cls.__mro__
        if not (klass.__module__ or "").startswith(("warderbox.", "builtins"))
    ]


def _component(obj: Any) -> dict[str, Any] | None:
    """Which class does the work: a subclass can change any decision."""
    if obj is None:
        return None
    cls = type(obj)
    described: dict[str, Any] = {"type": _qualname(cls)}
    code = _own_code(cls)
    if code:
        described["code"] = code
    return described


def _guard(guard: Any) -> dict[str, Any]:
    return {"name": getattr(guard, "name", "?"), **(_component(guard) or {})}


def _section(build, *args: Any) -> Any:
    """One component that cannot be described must not hide the others."""
    try:
        return build(*args)
    except Exception as e:  # recorded, so the gap is visible
        return {"undescribable": type(e).__name__}


def _rules(shield: Any) -> list[dict[str, Any]]:
    return [
        {
            "name": rule.name,
            "risk": describe_value(rule.risk),
            "reason": rule.reason,
            "check": describe_callable(rule.check),
        }
        for rule in list(shield._rules.rules)
    ]


def _budget(shield: Any) -> dict[str, Any]:
    budget = shield._budget
    return {
        "limit": budget._budget,
        "warn_at": budget._warn_at,
        "reservation_ttl": budget._ttl,
        "actual_cost": {
            name: describe_callable(fn)
            for name, fn in dict(shield._tool_actual_costs).items()
        },
    }


def _rate_limits(shield: Any) -> dict[str, Any]:
    limiter = shield._rate_limiter
    return {
        "global_rpm": limiter._global_rpm,
        "global_rph": limiter._global_rph,
        "tools": describe_value(dict(limiter._tool_limits)),
    }


def _capabilities(caps: Any) -> dict[str, Any] | None:
    if caps is None:
        return None
    with caps._lock:
        agents = dict(caps._agents)
    return {"fail_closed": caps._fail_closed, "agents": describe_value(agents)}


def _approval(approval: Any) -> dict[str, Any] | None:
    if approval is None:
        return None
    with approval._lock:
        policies = dict(approval._policies)
    return {
        "default_timeout": approval._default_timeout,
        "auto_approve_low_risk": approval._auto_approve_low,
        "on_request": describe_callable(approval._on_request),
        "policies": describe_value(policies),
    }


def _quotas(quota: Any) -> dict[str, Any] | None:
    if quota is None:
        return None
    with quota._lock:
        scopes = {scope: [u.limit for u in usages] for scope, usages in quota._quotas.items()}
    return describe_value(scopes)


def _circuit_breaker(cb: Any) -> dict[str, Any] | None:
    if cb is None:
        return None
    return {
        "failure_threshold": cb._failure_threshold,
        "reset_timeout": cb._reset_timeout,
        "success_threshold": cb._success_threshold,
    }


def _output_rules(validator: Any) -> list[Any] | None:
    if validator is None:
        return None
    with validator._lock:
        rules = list(validator._rules)
    return describe_value(rules)


def _fallbacks(fallback: Any) -> dict[str, Any] | None:
    if fallback is None:
        return None
    with fallback._lock:
        routes = dict(fallback._routes)
    return describe_value(routes)


def _chaos(chaos: Any) -> dict[str, Any] | None:
    if chaos is None:
        return None
    return {
        "enabled": chaos._enabled,
        "allow_production": chaos._allow_production,
        "faults": describe_value(list(chaos._rules)),
    }


def _idempotency(guard: Any) -> dict[str, Any] | None:
    """Which tools are protected from running twice, and for how long."""
    if guard is None:
        return None
    return {
        "default_ttl": guard._default_ttl,
        "protected": sorted(guard._protected_tools),
        "ttls": dict(sorted(guard._tool_ttls.items())),
        "backend": _qualname(type(guard.backend)),
    }


def _timeouts(timeout: Any) -> Any:
    if timeout is None:
        return None
    return describe_value(timeout.policy)


def _components(shield: Any) -> dict[str, Any]:
    return {
        name: _component(getattr(shield, attr, None))
        for name, attr in (
            ("rule_engine", "_rules"),
            ("budget", "_budget"),
            ("rate_limiter", "_rate_limiter"),
            ("capabilities", "_capabilities"),
            ("approval", "_approval"),
            ("quota", "_quota"),
            ("circuit_breaker", "_circuit_breaker"),
            ("output_validator", "_output_validator"),
            ("fallback", "_fallback"),
            ("idempotency", "_idempotency"),
            ("timeout", "_timeout"),
            ("chaos", "_chaos"),
        )
    }


def describe_policy(shield: Any) -> dict[str, Any]:
    """Everything that decides whether a call runs, as plain data."""
    from warderbox import __version__

    return {
        "format": POLICY_FORMAT,
        # Covers the built-in rules and guards, whose code ships with it.
        "warderbox": __version__,
        "mode": describe_value(shield._mode),
        "rules": _section(_rules, shield),
        "guards": _section(lambda: [_guard(g) for g in list(shield._guards)]),
        "on_block": _section(describe_callable, shield._on_block),
        "tools": _section(describe_value, dict(shield._tool_policies)),
        "budget": _section(_budget, shield),
        "rate_limits": _section(_rate_limits, shield),
        "capabilities": _section(_capabilities, shield._capabilities),
        "approval": _section(_approval, shield._approval),
        "quotas": _section(_quotas, shield._quota),
        "circuit_breaker": _section(_circuit_breaker, shield._circuit_breaker),
        "output_rules": _section(_output_rules, shield._output_validator),
        "fallbacks": _section(_fallbacks, shield._fallback),
        "idempotency": _section(_idempotency, shield._idempotency),
        "timeouts": _section(_timeouts, shield._timeout),
        "chaos": _section(_chaos, shield._chaos),
        # Includes the shield's own class: a subclass can override decisions.
        "shield": _section(_component, shield),
        "components": _section(_components, shield),
    }
