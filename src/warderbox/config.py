"""Configuration and custom rule definitions.

Allows users to define rules via dicts or YAML-like structures.

Usage:
    shield = WarderBox.from_config({
        "budget": 5.00,
        "mode": "production",
        "rules": [
            {
                "name": "no_prod_db",
                "match": {"tool": "run_sql", "args_contain": "production"},
                "risk": "critical",
                "reason": "Production database access not allowed",
            }
        ]
    })
"""

from __future__ import annotations

import re
from typing import Any

from warderbox.action import Action, RiskLevel
from warderbox.rules import Rule, _iter_strings


def _make_checker(match: dict[str, Any]):
    """Build a check function from a match dict."""

    tool_pattern = match.get("tool")
    args_contain = match.get("args_contain")
    args_regex = match.get("args_regex")
    tool_in = match.get("tool_in")

    compiled_regex = re.compile(args_regex, re.IGNORECASE) if args_regex else None

    def check(action: Action) -> bool:
        if tool_pattern and action.tool_name != tool_pattern:
            return False
        if tool_in and action.tool_name not in tool_in:
            return False
        if args_contain:
            found = any(
                args_contain.lower() in s.lower()
                for s in _iter_strings(action.args)
            )
            if not found:
                return False
        if compiled_regex:
            found = any(
                compiled_regex.search(s)
                for s in _iter_strings(action.args)
            )
            if not found:
                return False
        return True

    # The policy fingerprint records what the rule matches, not its closure.
    check._warderbox_rule_spec = {
        "tool": tool_pattern, "tool_in": tool_in,
        "args_contain": args_contain, "args_regex": args_regex,
    }
    return check


def rules_from_config(config_rules: list[dict[str, Any]]) -> list[Rule]:
    """Convert a list of rule dicts into Rule objects."""
    rules = []
    for cfg in config_rules:
        name = cfg.get("name", "custom_rule")
        match = cfg.get("match", {})
        risk_str = cfg.get("risk", "medium")
        reason = cfg.get("reason", f"Custom rule: {name}")

        risk = RiskLevel(risk_str)
        checker = _make_checker(match)

        rules.append(Rule(name=name, check=checker, risk=risk, reason=reason))
    return rules


def parse_config(config: dict[str, Any]) -> dict[str, Any]:
    """Parse a full config dict into shield kwargs + extra rules.

    Returns a dict with keys: budget, mode, auto_snapshot, max_snapshots, extra_rules, db_path.
    """
    return {
        "budget": config.get("budget"),
        "mode": config.get("mode", "production"),
        "auto_snapshot": config.get("auto_snapshot", True),
        "max_snapshots": config.get("max_snapshots", 1000),
        "extra_rules": rules_from_config(config.get("rules", [])),
        # No implicit DB: only persist when the config explicitly asks for it,
        # so loading a policy never writes a file into the current directory.
        "db_path": config.get("db_path"),
    }


# -- Validation --------------------------------------------------------------
#
# Every key a policy may use. Anything else is refused: a misspelled key
# ("budjet", "rule") would otherwise leave that protection out without a word.

_TOP_KEYS = frozenset({
    "budget", "mode", "auto_snapshot", "max_snapshots", "rules", "db_path",
    "global_rpm", "global_rph", "tool_limits", "state", "namespace",
    "audit_key", "audit_key_env", "require_audit_key", "approved_policy_hashes",
    "webhooks", "idempotency",
})
_RULE_KEYS = frozenset({"name", "match", "risk", "reason"})
_MATCH_KEYS = frozenset({"tool", "tool_in", "args_contain", "args_regex"})
_LIMIT_KEYS = frozenset({"rpm", "rph"})
_WEBHOOK_KEYS = frozenset({"url", "events", "headers"})
_STATE_KEYS = frozenset({"backend", "path", "url", "prefix"})
_IDEMPOTENCY_KEYS = frozenset({"enabled", "ttl", "tools"})
_IDEMPOTENCY_TOOL_KEYS = frozenset({"ttl"})
_RISKS = ("low", "medium", "high", "critical")


def _unknown(keys: Any, allowed: frozenset[str], where: str) -> list[str]:
    import difflib

    issues = []
    for key in keys:
        if key in allowed:
            continue
        close = difflib.get_close_matches(str(key), sorted(allowed), n=1)
        hint = f" (did you mean '{close[0]}'?)" if close else ""
        issues.append(f"{where}: unknown key '{key}'{hint}")
    return issues


def _is_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _positive_int(value: Any, where: str) -> list[str]:
    if not _is_int(value) or value < 1:
        return [f"{where} must be a whole number >= 1, got {value!r}"]
    return []


def _nonempty_str(value: Any, where: str) -> list[str]:
    if not isinstance(value, str) or not value:
        return [f"{where} must be a non-empty string"]
    return []


def _validate_match(match: Any, where: str) -> list[str]:
    if not isinstance(match, dict):
        return [f"{where}: must be a mapping"]
    issues = _unknown(match, _MATCH_KEYS, where)
    if not any(k in match for k in _MATCH_KEYS):
        issues.append(
            f"{where}: needs at least one of {sorted(_MATCH_KEYS)} "
            f"(an empty match would apply the rule to every call)"
        )
    if "tool" in match:
        issues += _nonempty_str(match["tool"], f"{where}.tool")
    if "args_contain" in match:
        issues += _nonempty_str(match["args_contain"], f"{where}.args_contain")
    if "tool_in" in match:
        names = match["tool_in"]
        if (
            not isinstance(names, list) or not names
            or not all(isinstance(n, str) and n for n in names)
        ):
            issues.append(f"{where}.tool_in must be a non-empty list of tool names")
    if "args_regex" in match:
        pattern = match["args_regex"]
        found = _nonempty_str(pattern, f"{where}.args_regex")
        if not found:
            try:
                re.compile(pattern)
            except re.error as e:
                found = [f"{where}.args_regex is not a valid pattern: {e}"]
        issues += found
    return issues


def _validate_rules(rules: Any) -> list[str]:
    if not isinstance(rules, list):
        return ["rules must be a list"]
    issues: list[str] = []
    for i, rule in enumerate(rules):
        where = f"rules[{i}]"
        if not isinstance(rule, dict):
            issues.append(f"{where}: must be a mapping")
            continue
        issues += _unknown(rule, _RULE_KEYS, where)
        if "match" not in rule:
            issues.append(f"{where}: missing 'match' field")
        else:
            issues += _validate_match(rule["match"], f"{where}.match")
        risk = rule.get("risk", "medium")
        if risk not in _RISKS:
            issues.append(f"{where}: invalid risk {risk!r} (use: {', '.join(_RISKS)})")
        for key in ("name", "reason"):
            if key in rule:
                issues += _nonempty_str(rule[key], f"{where}.{key}")
    return issues


def _validate_tool_limits(limits: Any) -> list[str]:
    if not isinstance(limits, dict):
        return ["tool_limits must be a mapping of tool name to limits"]
    issues: list[str] = []
    for tool, limit in limits.items():
        where = f"tool_limits.{tool}"
        if not isinstance(limit, dict):
            issues.append(f"{where} must be a mapping with rpm and/or rph")
            continue
        issues += _unknown(limit, _LIMIT_KEYS, where)
        if not any(k in limit for k in _LIMIT_KEYS):
            issues.append(f"{where} needs rpm and/or rph")
        for key in _LIMIT_KEYS & limit.keys():
            issues += _positive_int(limit[key], f"{where}.{key}")
    return issues


def _validate_webhooks(hooks: Any) -> list[str]:
    from warderbox.webhooks import ALL_EVENTS

    if not isinstance(hooks, list):
        return ["webhooks must be a list"]
    issues: list[str] = []
    for i, hook in enumerate(hooks):
        where = f"webhooks[{i}]"
        if not isinstance(hook, dict):
            issues.append(f"{where}: must be a mapping")
            continue
        issues += _unknown(hook, _WEBHOOK_KEYS, where)
        if "url" not in hook:
            issues.append("webhook entry missing 'url'")
        else:
            issues += _nonempty_str(hook["url"], f"{where}.url")
        if "events" in hook:
            events = hook["events"]
            if not isinstance(events, list) or not all(isinstance(e, str) for e in events):
                issues.append(f"{where}.events must be a list of event names")
            else:
                issues += _unknown(events, ALL_EVENTS, f"{where}.events")
        if "headers" in hook:
            headers = hook["headers"]
            if not isinstance(headers, dict) or not all(
                isinstance(k, str) and isinstance(v, str) for k, v in headers.items()
            ):
                issues.append(f"{where}.headers must map names to string values")
    return issues


def _validate_idempotency(section: Any) -> list[str]:
    from warderbox.idempotency import _check_ttl

    if not isinstance(section, dict):
        return ["idempotency must be a mapping"]
    issues = _unknown(section, _IDEMPOTENCY_KEYS, "idempotency")
    enabled = section.get("enabled", True)
    if not isinstance(enabled, bool):
        issues.append("idempotency.enabled must be true or false")

    def ttl_issue(value: Any, where: str) -> list[str]:
        try:
            _check_ttl(value)
        except (TypeError, ValueError) as e:
            return [f"{where}: {e}"]
        return []

    if "ttl" in section:
        issues += ttl_issue(section["ttl"], "idempotency.ttl")
    tools = section.get("tools")
    if tools is None:
        if enabled is True:
            issues.append("idempotency.tools: list the tools to protect")
    elif isinstance(tools, list):
        if not tools or not all(isinstance(t, str) and t for t in tools):
            issues.append("idempotency.tools must be a non-empty list of tool names")
    elif isinstance(tools, dict):
        if not tools:
            issues.append("idempotency.tools must name at least one tool")
        for name, opts in tools.items():
            where = f"idempotency.tools.{name}"
            if opts is None:
                continue
            if not isinstance(opts, dict):
                issues.append(f"{where} must be a mapping (ttl) or empty")
                continue
            issues += _unknown(opts, _IDEMPOTENCY_TOOL_KEYS, where)
            if "ttl" in opts:
                issues += ttl_issue(opts["ttl"], f"{where}.ttl")
    else:
        issues.append("idempotency.tools must be a list of tool names or a mapping")
    return issues


def validate_config(config: dict[str, Any]) -> list[str]:
    """Every problem with a policy, as messages. Empty means it is valid."""
    from warderbox.budget import check_amount

    if not isinstance(config, dict):
        return [f"policy must be a mapping, got {type(config).__name__}"]
    issues = _unknown(config, _TOP_KEYS, "policy")

    if config.get("budget") is not None:
        try:
            check_amount(config["budget"], "budget")
        except (TypeError, ValueError) as e:
            issues.append(str(e))
    if "mode" in config and config["mode"] not in ("production", "test"):
        issues.append(f"mode must be 'production' or 'test', got {config['mode']!r}")
    if "auto_snapshot" in config and not isinstance(config["auto_snapshot"], bool):
        issues.append("auto_snapshot must be true or false")
    if "max_snapshots" in config and (
        not _is_int(config["max_snapshots"]) or config["max_snapshots"] < 0
    ):
        issues.append("max_snapshots must be a whole number >= 0")
    if config.get("db_path") is not None and not isinstance(config["db_path"], str):
        issues.append("db_path must be a string")
    for key in ("global_rpm", "global_rph"):
        if config.get(key) is not None:
            issues += _positive_int(config[key], key)
    if "tool_limits" in config:
        issues += _validate_tool_limits(config["tool_limits"])
    if "rules" in config:
        issues += _validate_rules(config["rules"])
    if "webhooks" in config:
        issues += _validate_webhooks(config["webhooks"])
    if "idempotency" in config:
        issues += _validate_idempotency(config["idempotency"])

    state = config.get("state")
    if state is not None:
        if not isinstance(state, dict):
            issues.append("state must be a mapping")
        else:
            issues += _unknown(state, _STATE_KEYS, "state")
            if state.get("backend") not in ("sqlite", "redis"):
                issues.append(
                    f"state.backend must be 'sqlite' or 'redis', got {state.get('backend')!r}"
                )
            elif state["backend"] == "sqlite" and not state.get("path"):
                issues.append("state.path is required for the sqlite backend")

    if "namespace" in config and not isinstance(config["namespace"], str):
        issues.append("namespace must be a string")
    audit_key = config.get("audit_key")
    if audit_key is not None and not isinstance(audit_key, (str, bytes)):
        issues.append("audit_key must be a string")
    audit_key_env = config.get("audit_key_env")
    if audit_key_env is not None and not isinstance(audit_key_env, str):
        issues.append("audit_key_env must be a string")
    if config.get("require_audit_key") is not None and not isinstance(
        config.get("require_audit_key"), bool
    ):
        issues.append(
            f"require_audit_key must be true or false, got {config['require_audit_key']!r}"
        )
    if config.get("approved_policy_hashes") is not None:
        from warderbox.shield import _approved_hashes

        try:
            _approved_hashes(config["approved_policy_hashes"])
        except (TypeError, ValueError) as e:
            issues.append(str(e))
    return issues


def idempotency_from_config(section: dict[str, Any] | None):
    """The IdempotencyGuard a validated ``idempotency`` section asks for."""
    from warderbox.idempotency import IdempotencyGuard

    if not section or section.get("enabled", True) is False:
        return None
    guard = IdempotencyGuard(default_ttl=section.get("ttl", 3600.0))
    tools = section["tools"]
    if isinstance(tools, list):
        for name in tools:
            guard.add_protected_tool(name)
    else:
        for name, opts in tools.items():
            guard.add_protected_tool(name, ttl=(opts or {}).get("ttl"))
    return guard
