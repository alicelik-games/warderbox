"""A constraint narrows what an agent may do; it must never grant access."""

from __future__ import annotations

from warderbox import CapabilityManager


def test_constraint_alone_opens_only_the_constrained_tool_when_fail_closed():
    caps = CapabilityManager()
    caps.add_constraint("bot", "run_sql", args_deny=["drop"])

    assert caps.check("bot", "run_sql", args={"query": "SELECT 1"})[0] is True
    assert caps.check("bot", "run_sql", args={"query": "DROP TABLE x"})[0] is False
    for tool in ("delete_database", "shell", "send_email"):
        allowed, reason = caps.check("bot", tool)
        assert allowed is False, tool
        assert "not allowed" in reason


def test_each_constraint_opens_only_its_own_tool():
    caps = CapabilityManager()
    caps.add_constraint("bot", "run_sql", args_deny=["drop"])
    caps.add_constraint("bot", "expensive_call", max_cost=1.0)

    assert caps.check("bot", "run_sql", args={"query": "SELECT 1"})[0] is True
    assert caps.check("bot", "expensive_call", cost=0.5)[0] is True
    assert caps.check("bot", "expensive_call", cost=2.0)[0] is False
    assert caps.check("bot", "shell")[0] is False


def test_constraint_after_allow_all_grant_does_not_narrow_or_widen():
    caps = CapabilityManager()
    caps.grant("bot", deny=["shell"])  # explicit: everything except shell
    caps.add_constraint("bot", "run_sql", args_deny=["drop"])

    assert caps.check("bot", "read_file")[0] is True
    assert caps.check("bot", "shell")[0] is False
    assert caps.check("bot", "run_sql", args={"query": "DROP TABLE x"})[0] is False


def test_constraint_then_grant_applies_both():
    caps = CapabilityManager()
    caps.add_constraint("bot", "run_sql", args_deny=["drop"])
    caps.grant("bot", allow=["run_sql"])

    assert caps.check("bot", "run_sql", args={"query": "SELECT 1"})[0] is True
    assert caps.check("bot", "run_sql", args={"query": "DROP TABLE x"})[0] is False
    assert caps.check("bot", "shell")[0] is False


def test_grant_then_constraint_keeps_the_grant():
    caps = CapabilityManager()
    caps.grant("bot", allow=["run_sql"])
    caps.add_constraint("bot", "run_sql", args_deny=["drop"])

    assert caps.check("bot", "run_sql", args={"query": "SELECT 1"})[0] is True
    assert caps.check("bot", "shell")[0] is False


def test_fail_open_manager_keeps_allowing_unconstrained_tools():
    caps = CapabilityManager(fail_closed=False)
    caps.add_constraint("bot", "run_sql", args_deny=["drop"])

    assert caps.check("bot", "read_file")[0] is True
    assert caps.check("bot", "run_sql", args={"query": "DROP TABLE x"})[0] is False


class _Text:
    """Like SQLAlchemy text(): the SQL is in __str__, not in repr()."""

    def __init__(self, sql: str):
        self.sql = sql

    def __str__(self) -> str:
        return self.sql

    def __repr__(self) -> str:
        return "<TextClause object>"


def _caps(**constraint):
    caps = CapabilityManager()
    caps.grant("bot", allow=["run_sql"])
    caps.add_constraint("bot", "run_sql", **constraint)
    return caps


def test_denied_term_inside_an_object_is_found():
    caps = _caps(args_deny=["drop"])
    assert caps.check("bot", "run_sql", args={"stmt": _Text("DROP TABLE users")})[0] is False
    assert caps.check("bot", "run_sql", args={"stmt": _Text("SELECT 1")})[0] is True


def test_denied_term_in_bytes_or_deep_nesting_is_found():
    caps = _caps(args_deny=["drop"])
    assert caps.check("bot", "run_sql", args={"q": b"DROP TABLE users"})[0] is False
    deep: dict = {"sql": "DROP TABLE users"}
    for _ in range(60):
        deep = {"p": deep}
    assert caps.check("bot", "run_sql", args=deep)[0] is False


def test_required_term_inside_an_object_counts():
    caps = _caps(args_require=["tenant_id"])
    assert caps.check("bot", "run_sql", args={"stmt": _Text("SELECT * FROM t WHERE tenant_id = 1")})[0]
    assert caps.check("bot", "run_sql", args={"stmt": _Text("SELECT * FROM t")})[0] is False


def test_nan_cost_does_not_pass_max_cost():
    caps = _caps(max_cost=1.0)
    assert caps.check("bot", "run_sql", cost=float("nan"))[0] is False
    assert caps.check("bot", "run_sql", cost=0.5)[0] is True
