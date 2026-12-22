"""Every audit entry names the policy that decided it, and that policy is kept."""

from __future__ import annotations

import asyncio
import importlib.util
import os
import sqlite3
import subprocess
import sys
import textwrap
import types
from pathlib import Path

import pytest

import warderbox
from warderbox import (
    Action,
    ActionResult,
    CapabilityManager,
    CircuitBreaker,
    FallbackManager,
    WarderBox,
)
from warderbox.action import RiskLevel
from warderbox.async_shield import AsyncWarderBox
from warderbox.chaos import ChaosEngine
from warderbox.fingerprint import policy_hash
from warderbox.logger import ActionLogger
from warderbox.rules import Rule, RuleEngine
from warderbox.timeout import TimeoutExecutor, TimeoutPolicy


@pytest.fixture(autouse=True)
def _no_key_from_the_environment(monkeypatch):
    monkeypatch.delenv("WARDERBOX_AUDIT_KEY", raising=False)


def _shield(tmp_path, **kwargs):
    shield = WarderBox(budget=5.0, db_path=str(tmp_path / "audit.db"), **kwargs)

    @shield.tool(cost=0.01)
    def run_sql(sql: str) -> str:
        return "ok"

    return shield, run_sql


def _events(shield, name):
    seen = []
    shield.notifier.on(name, lambda e, d: seen.append(d))
    return seen


def test_entries_name_the_policy_and_the_log_keeps_it(tmp_path):
    shield, run_sql = _shield(tmp_path)
    allowed = run_sql("SELECT 1")
    blocked = run_sql("DROP TABLE users")
    assert blocked.blocked
    fingerprint = shield.policy_fingerprint()
    assert allowed.policy_hash == blocked.policy_hash == fingerprint

    rows = shield._logger.query()
    assert {row["policy_hash"] for row in rows} == {fingerprint}
    [policy] = shield.audit_policies()
    assert policy["hash"] == fingerprint
    assert policy["entries"] == 2 and policy["first_seq"] == 1
    assert policy["policy"] == shield.policy_snapshot()
    names = [rule["name"] for rule in policy["policy"]["rules"]]
    assert "destructive_sql" in names
    assert shield.verify_audit()


def test_a_changed_rule_shows_in_the_log(tmp_path):
    shield, run_sql = _shield(tmp_path)
    changed = _events(shield, "policy_changed")
    before = run_sql("SELECT 1").policy_hash
    shield._rules.rules = [r for r in shield._rules.rules if r.name != "destructive_sql"]
    after = run_sql("DROP TABLE users")

    assert not after.blocked  # the loosened policy let it through...
    assert after.policy_hash != before  # ...and the entry says under which policy
    assert [(e["from"], e["to"], e["tool"]) for e in changed] == [
        (before, after.policy_hash, "run_sql")
    ]
    policies = shield.audit_policies()
    assert [p["hash"] for p in policies] == [before, after.policy_hash]
    assert "destructive_sql" not in [r["name"] for r in policies[1]["policy"]["rules"]]
    assert shield.verify_audit()


@pytest.mark.parametrize("change", [
    lambda s: s._rules.add_rule(Rule("extra", lambda a: False, RiskLevel.HIGH, "x")),
    lambda s: s._budget.__setattr__("_budget", 50.0),
    lambda s: s.set_capabilities(CapabilityManager()),
    lambda s: s.set_circuit_breaker(CircuitBreaker(failure_threshold=3)),
    lambda s: s.tool(risk=RiskLevel.HIGH)(lambda: None),
    lambda s: s.add_guard(_CustomGuard()),
    lambda s: setattr(s, "_rules", _LenientEngine(rules=list(s._rules.rules))),
    lambda s: s.set_timeout(TimeoutExecutor(TimeoutPolicy(default_seconds=1))),
    lambda s: s.set_chaos(ChaosEngine(allow_production=False)),
])
def test_what_decides_a_call_is_in_the_fingerprint(change):
    shield = WarderBox(budget=5.0)
    before = shield.policy_fingerprint()
    change(shield)
    assert shield.policy_fingerprint() != before


class _LenientEngine(RuleEngine):
    """Same rules, different verdicts: only the class shows the change."""

    def evaluate(self, action):
        return RiskLevel.LOW, []


class _CustomGuard:
    name = "custom"
    applies_to_fallback = True

    def check(self, ctx):
        return None

    reserve = check

    def release(self, ctx):
        pass

    def commit(self, ctx, result):
        pass


def test_granting_a_tool_changes_the_fingerprint():
    shield = WarderBox()
    caps = CapabilityManager()
    caps.grant("bot", allow=["read"])
    shield.set_capabilities(caps)
    before = shield.policy_fingerprint()
    caps.grant("bot", allow=["read", "delete_file"])
    assert shield.policy_fingerprint() != before


def test_config_rules_are_recorded_by_what_they_match():
    def config(pattern):
        return {"rules": [{
            "name": "no_prod", "match": {"args_regex": pattern},
            "risk": "critical", "reason": "prod",
        }]}

    first = WarderBox.from_config(config("prod"))
    same = WarderBox.from_config(config("prod"))
    other = WarderBox.from_config(config("prod|staging"))
    assert first.policy_fingerprint() == same.policy_fingerprint()
    assert first.policy_fingerprint() != other.policy_fingerprint()
    [rule] = [r for r in first.policy_snapshot()["rules"] if r["name"] == "no_prod"]
    assert rule["check"] == {"config_rule": {
        "tool": None, "tool_in": None, "args_contain": None, "args_regex": "prod",
    }}


def _rule_from_file(path: Path, body: str) -> Rule:
    """The same module name each time, as after editing a file and restarting."""
    path.write_text(f"def check(action):\n    return {body}\n")
    spec = importlib.util.spec_from_file_location("my_rules", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return Rule("custom", module.check, RiskLevel.HIGH, "custom")


def _rule_without_source(body: str) -> Rule:
    """Like a rule typed into a REPL: no file to read the source from."""
    module = compile(f"def check(action):\n    return {body}\n", "<typed>", "exec")
    check = types.FunctionType(module.co_consts[0], {})
    return Rule("custom", check, RiskLevel.HIGH, "custom")


def _fingerprint_with(rule: Rule) -> str:
    shield = WarderBox()
    shield._rules.add_rule(rule)
    return shield.policy_fingerprint()


def test_editing_a_rule_file_changes_the_fingerprint(tmp_path):
    def fingerprint(name, body):
        return _fingerprint_with(_rule_from_file(tmp_path / name, body))

    assert fingerprint("a.py", "False") == fingerprint("b.py", "False")
    assert fingerprint("a.py", "False") != fingerprint("c.py", "action.tool_name == 'x'")


def test_editing_a_rule_without_source_changes_the_fingerprint():
    def fingerprint(body):
        return _fingerprint_with(_rule_without_source(body))

    assert fingerprint("False") == fingerprint("False")
    assert fingerprint("False") != fingerprint("action.tool_name == 'x'")


def test_captured_values_change_it_but_are_not_stored():
    def make(secret):
        def check(action):
            return secret in str(action.args)
        return Rule("secret_rule", check, RiskLevel.HIGH, "matched")

    def fingerprint(secret):
        shield = WarderBox()
        shield._rules.add_rule(make(secret))
        return shield, shield.policy_fingerprint()

    shield, first = fingerprint("sk-live-SECRET-1")
    _, second = fingerprint("sk-live-SECRET-2")
    assert first != second
    assert "SECRET" not in str(shield.policy_snapshot())


def test_fingerprint_is_stable_across_processes(tmp_path):
    script = tmp_path / "policy.py"
    script.write_text(textwrap.dedent("""
        from warderbox import CapabilityManager, WarderBox
        shield = WarderBox.from_config({
            "budget": 3.0,
            "rules": [{"name": "r", "match": {"tool_in": ["a", "b"]},
                       "risk": "high", "reason": "x"}],
        })
        caps = CapabilityManager()
        caps.grant("bot", allow=["z", "y", "x"], deny=["q", "p"])
        shield.set_capabilities(caps)

        from warderbox.action import RiskLevel
        from warderbox.rules import Rule
        BLOCKED = {"prod", "staging", "billing"}

        def blocked(action):
            return any(b in str(action.args) for b in BLOCKED)

        shield._rules.add_rule(Rule("blocked", blocked, RiskLevel.HIGH, "x"))

        @shield.tool(cost=0.1)
        def a():
            pass

        print(shield.policy_fingerprint())
    """))
    results = set()
    for seed in ("1", "2", "3"):
        # The code under test, not whatever version is installed.
        src = str(Path(warderbox.__file__).resolve().parents[1])
        env = {**os.environ, "PYTHONHASHSEED": seed, "PYTHONPATH": src}
        out = subprocess.run(
            [sys.executable, str(script)], capture_output=True, text=True,
            env=env, check=True,
        )
        results.add(out.stdout.strip())
    assert len(results) == 1


def _db(tmp_path):
    return sqlite3.connect(str(tmp_path / "audit.db"))


def test_altered_policy_text_fails_verification(tmp_path):
    shield, run_sql = _shield(tmp_path)
    run_sql("SELECT 1")
    with _db(tmp_path) as conn:
        conn.execute("UPDATE audit_policies SET policy = replace(policy, 'CRITICAL', 'low')")
        conn.execute("UPDATE audit_policies SET policy = replace(policy, 'critical', 'low')")
    report = shield._logger.verify_report()
    assert not report["ok"]
    assert "does not match its hash" in report["reason"]


def test_deleted_policy_fails_verification(tmp_path):
    shield, run_sql = _shield(tmp_path)
    run_sql("SELECT 1")
    with _db(tmp_path) as conn:
        conn.execute("DELETE FROM audit_policies")
    report = shield._logger.verify_report()
    assert not report["ok"] and "is missing" in report["reason"]


@pytest.mark.parametrize("key", [None, "audit-secret"])
def test_entry_cannot_be_moved_to_another_policy(tmp_path, key):
    shield, run_sql = _shield(tmp_path, audit_key=key)
    run_sql("SELECT 1")
    shield._rules.rules = []
    run_sql("SELECT 2")
    first, second = (p["hash"] for p in shield.audit_policies())
    with _db(tmp_path) as conn:
        conn.execute("UPDATE actions SET policy_hash = ? WHERE seq = 2", (first,))
    assert not shield.verify_audit()
    with _db(tmp_path) as conn:
        conn.execute("UPDATE actions SET policy_hash = NULL WHERE seq = 2")
    assert not shield.verify_audit()


def test_entries_from_before_policies_still_verify(tmp_path):
    path = tmp_path / "audit.db"
    old = ActionLogger(path)
    old.log(ActionResult(action=Action(tool_name="ping"), output="ok"))
    old.close()
    shield = WarderBox(db_path=str(path))

    @shield.tool
    def ping():
        return "pong"

    assert ping().policy_hash is not None
    rows = sorted(shield._logger.query(), key=lambda r: r["seq"])
    assert rows[0]["policy_hash"] is None and rows[1]["policy_hash"]
    assert shield.verify_audit()


def test_database_from_an_older_version_is_migrated(tmp_path):
    path = tmp_path / "audit.db"
    with sqlite3.connect(str(path)) as conn:
        conn.execute(
            "CREATE TABLE actions (id TEXT PRIMARY KEY, tool_name TEXT NOT NULL, "
            "args TEXT, risk TEXT, cost REAL DEFAULT 0, blocked INTEGER DEFAULT 0, "
            "block_reason TEXT, error TEXT, output TEXT, snapshot_id TEXT, "
            "timestamp REAL NOT NULL)"
        )
    shield, run_sql = _shield(tmp_path)
    assert run_sql("SELECT 1").policy_hash
    assert shield.verify_audit()
    assert len(shield.audit_policies()) == 1


def test_naming_a_policy_the_log_does_not_have_is_refused(tmp_path):
    logger = ActionLogger(tmp_path / "audit.db")
    result = ActionResult(action=Action(tool_name="ping"), policy_hash="sha256:" + "0" * 64)
    with pytest.raises(ValueError, match="was not added"):
        logger.log(result)
    assert logger.verify_integrity()
    assert logger.query() == []


def test_approved_policy_runs(tmp_path):
    approved = WarderBox(budget=5.0).policy_fingerprint()
    shield = WarderBox(budget=5.0, approved_policy_hashes=[approved])
    ran = []

    @shield.tool
    def ping():
        ran.append(1)
        return "pong"

    # Registering ping (cost 0, no risk floor) is part of the policy too.
    assert shield.policy_fingerprint() != approved
    blocked = ping()
    assert blocked.blocked and not ran

    shield2 = WarderBox(budget=5.0)
    shield2.tool(ping.__wrapped__)
    shield3 = WarderBox(budget=5.0, approved_policy_hashes=[shield2.policy_fingerprint()])
    ping3 = shield3.tool(ping.__wrapped__)
    assert ping3().output == "pong" and ran == [1]


def test_unapproved_policy_is_blocked_and_recorded(tmp_path):
    shield, run_sql = _shield(tmp_path)
    approved = shield.policy_fingerprint()
    (tmp_path / "pinned").mkdir()
    pinned, pinned_sql = _shield(tmp_path / "pinned", approved_policy_hashes=[approved])
    denied = _events(pinned, "policy_not_approved")
    assert pinned_sql("SELECT 1").success

    pinned._rules.rules = [r for r in pinned._rules.rules if r.name != "destructive_sql"]
    result = pinned_sql("DROP TABLE users")
    assert result.blocked
    assert result.block_reason == f"Policy {result.policy_hash} is not approved"
    assert denied and denied[0]["tool"] == "run_sql"
    row = pinned._logger.query(blocked_only=True)[0]
    assert row["policy_hash"] == result.policy_hash != approved
    assert pinned.verify_audit()


def test_pin_works_without_an_audit_log():
    shield = WarderBox()

    @shield.tool
    def ping():
        return "pong"

    pinned = WarderBox(approved_policy_hashes=[shield.policy_fingerprint()])
    pinned.tool(ping.__wrapped__)
    assert pinned.tool(ping.__wrapped__)().output == "pong"
    pinned._budget._budget = 1.0
    assert pinned.tool(ping.__wrapped__)().blocked


@pytest.mark.parametrize("bad", [[], "sha256:abc", ["md5:" + "0" * 64], ["sha256:" + "Z" * 64]])
def test_malformed_pins_are_refused(bad):
    with pytest.raises(ValueError, match="approved_policy_hashes"):
        WarderBox(approved_policy_hashes=bad)


def test_pin_from_a_policy_file():
    config = {"budget": 2.0}
    approved = WarderBox.from_config(config).policy_fingerprint()
    shield = WarderBox.from_config({**config, "approved_policy_hashes": [approved]})
    assert shield.policy_fingerprint() == approved  # the pin is not part of the policy
    with pytest.raises(ValueError):
        WarderBox.from_config({**config, "approved_policy_hashes": ["nope"]})


def test_fallback_is_recorded_under_the_same_policy(tmp_path):
    shield = WarderBox(budget=5.0, db_path=str(tmp_path / "audit.db"))
    breaker = CircuitBreaker(failure_threshold=1)
    shield.set_circuit_breaker(breaker)
    manager = FallbackManager()
    manager.register("primary", "secondary", fallback_fn=lambda **kw: "backup")
    shield.set_fallback(manager)

    @shield.tool(cost=0.01)
    def primary(**kw):
        return "primary"

    breaker.record_failure("primary")
    result = primary()
    assert result.fallback_tool == "secondary"
    assert result.policy_hash == shield.policy_fingerprint()
    assert shield.verify_audit()


def test_async_calls_record_the_policy(tmp_path):
    shield = AsyncWarderBox(budget=5.0, db_path=str(tmp_path / "audit.db"))

    @shield.async_tool(cost=0.01)
    async def fetch():
        return "data"

    result = asyncio.run(fetch())
    assert result.policy_hash == shield.policy_fingerprint()
    assert shield.audit_policies()[0]["entries"] == 1
    assert shield.verify_audit()


def test_hash_helper_matches_stored_text(tmp_path):
    shield, run_sql = _shield(tmp_path)
    run_sql("SELECT 1")
    with _db(tmp_path) as conn:
        name, text = conn.execute("SELECT hash, policy FROM audit_policies").fetchone()
    assert policy_hash(text) == name


def _cli(db, *args):
    src = str(Path(warderbox.__file__).resolve().parents[1])
    env = {**os.environ, "PYTHONPATH": src}
    env.pop("WARDERBOX_AUDIT_KEY", None)
    return subprocess.run(
        [sys.executable, "-m", "warderbox", "--db", str(db), *args],
        env=env, capture_output=True, text=True,
    )


def test_cli_lists_and_shows_policies(tmp_path):
    shield, run_sql = _shield(tmp_path)
    run_sql("SELECT 1")
    fingerprint = shield.policy_fingerprint()
    db = tmp_path / "audit.db"

    listed = _cli(db, "policies")
    assert listed.returncode == 0
    assert f"{fingerprint}  first entry #1  1 entries" in listed.stdout

    shown = _cli(db, "policies", "--show", fingerprint[:20])
    assert shown.returncode == 0
    assert '"destructive_sql"' in shown.stdout

    missing = _cli(db, "policies", "--show", "sha256:ffff")
    assert missing.returncode == 1 and "No policy matches" in missing.stderr


def test_compliance_report_lists_policies_in_force(tmp_path):
    from warderbox.compliance import ComplianceReporter

    shield, run_sql = _shield(tmp_path)
    run_sql("SELECT 1")
    run_sql("DROP TABLE users")
    first = shield.policy_fingerprint()
    shield._rules.rules = []
    run_sql("SELECT 2")
    second = shield.policy_fingerprint()

    report = ComplianceReporter(str(tmp_path / "audit.db")).generate_report()
    assert report.policy_versions == [
        {"hash": first, "entries": 2, "blocked": 1},
        {"hash": second, "entries": 1, "blocked": 0},
    ]
    assert any("Policy changed during the period (2 versions)" in a for a in report.anomalies)
    assert "Policies in force:" in report.summary
    assert report.to_dict()["policy_versions"] == report.policy_versions


def test_policy_file_validation_checks_pins(tmp_path):
    from warderbox.policy import validate_policy

    good = tmp_path / "good.json"
    good.write_text('{"approved_policy_hashes": ["sha256:' + "a" * 64 + '"]}')
    bad = tmp_path / "bad.json"
    bad.write_text('{"approved_policy_hashes": ["sha256:short"]}')
    assert validate_policy(str(good)) == []
    [issue] = validate_policy(str(bad))
    assert "is not a policy fingerprint" in issue


def _rules_module(tmp_path, name, source):
    """Load a rules file as module ``my_rules``, as an app would on restart."""
    path = tmp_path / f"{name}.py"
    path.write_text(textwrap.dedent(source))
    spec = importlib.util.spec_from_file_location("my_rules", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


_CONSTANT_RULE = """
    BLOCKED = {blocked!r}

    def no_prod(action):
        return any(b in str(action.args) for b in BLOCKED)
"""


def _with_check(check) -> str:
    return _fingerprint_with(Rule("no_prod", check, RiskLevel.CRITICAL, "prod"))


def test_editing_a_module_constant_changes_the_fingerprint(tmp_path):
    def fingerprint(name, blocked):
        module = _rules_module(tmp_path, name, _CONSTANT_RULE.format(blocked=blocked))
        return _with_check(module.no_prod)

    assert fingerprint("a", ["prod"]) == fingerprint("b", ["prod"])
    assert fingerprint("a", ["prod"]) != fingerprint("c", [])


def test_changing_a_constant_at_runtime_changes_the_fingerprint(tmp_path):
    module = _rules_module(tmp_path, "a", _CONSTANT_RULE.format(blocked=["prod"]))
    shield = WarderBox()
    shield._rules.add_rule(Rule("no_prod", module.no_prod, RiskLevel.CRITICAL, "prod"))
    before = shield.policy_fingerprint()
    module.BLOCKED.clear()
    assert shield.policy_fingerprint() != before
    module.BLOCKED = ["prod"]
    assert shield.policy_fingerprint() == before


def test_settings_read_from_another_module_are_covered(tmp_path):
    settings = types.ModuleType("my_settings")
    settings.BLOCKED = ["prod"]
    module = _rules_module(tmp_path, "a", """
        def no_prod(action):
            return any(b in str(action.args) for b in settings.BLOCKED)
    """)
    module.settings = settings
    before = _with_check(module.no_prod)
    settings.BLOCKED = []
    assert _with_check(module.no_prod) != before


def test_editing_a_helper_the_rule_calls_changes_the_fingerprint(tmp_path):
    def fingerprint(name, helper_body):
        module = _rules_module(tmp_path, name, f"""
            def is_prod(text):
                return {helper_body}

            def no_prod(action):
                return is_prod(str(action.args))
        """)
        return _with_check(module.no_prod)

    assert fingerprint("a", "'prod' in text") == fingerprint("b", "'prod' in text")
    assert fingerprint("a", "'prod' in text") != fingerprint("c", "False")


def test_global_secrets_are_not_stored(tmp_path):
    module = _rules_module(tmp_path, "a", """
        TOKEN = "sk-live-GLOBAL-SECRET"

        def check(action):
            return TOKEN in str(action.args)
    """)
    shield = WarderBox()
    shield._rules.add_rule(Rule("token", module.check, RiskLevel.HIGH, "token"))
    assert "GLOBAL-SECRET" not in policy_text_of(shield)


def policy_text_of(shield) -> str:
    from warderbox.fingerprint import policy_text

    return policy_text(shield.policy_snapshot())


def test_recursive_and_library_globals_are_handled(tmp_path):
    module = _rules_module(tmp_path, "a", """
        import re
        PATTERN = re.compile("prod")

        def walk(value):
            if isinstance(value, dict):
                return any(walk(v) for v in value.values())
            return bool(PATTERN.search(str(value)))

        def check(action):
            return walk(action.args) or bool(re.search("staging", str(action.args)))
    """)
    shield = WarderBox()
    shield._rules.add_rule(Rule("walk", module.check, RiskLevel.HIGH, "prod"))
    [rule] = [r for r in shield.policy_snapshot()["rules"] if r["name"] == "walk"]
    used = rule["check"]["globals"]
    assert set(used) == {"walk", "re"}
    assert used["re"] == {"module": "re"}  # the standard library: name only
    # walk calls itself; it is described once, with what it reads.
    assert set(used["walk"]["globals"]) == {"PATTERN"}
    assert set(used["walk"]["globals"]["PATTERN"]) == {"value"}
    assert shield.policy_fingerprint() == shield.policy_fingerprint()


def test_identical_code_with_different_globals_is_told_apart(tmp_path):
    first = _rules_module(tmp_path, "a", _CONSTANT_RULE.format(blocked=["prod"]))
    second = _rules_module(tmp_path, "b", _CONSTANT_RULE.format(blocked=["x"]))
    shield = WarderBox()
    shield._rules.add_rule(Rule("one", first.no_prod, RiskLevel.HIGH, "one"))
    before = shield.policy_fingerprint()
    shield._rules.rules[-1] = Rule("one", second.no_prod, RiskLevel.HIGH, "one")
    assert shield.policy_fingerprint() != before
