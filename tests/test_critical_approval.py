"""CRITICAL calls stay blocked unless a tool is explicitly opted in with
require_approval(tool, allow_critical=True); then a named person must approve
each one, and anything short of that still blocks it."""

from __future__ import annotations

import asyncio
import json
import sqlite3
import threading

import pytest

from warderbox import (
    ApprovalManager,
    AsyncWarderBox,
    CircuitBreaker,
    FallbackManager,
    WarderBox,
)
from warderbox.action import Action

DELETE_ONE = "DELETE FROM sessions WHERE id = 5"


def _manager(answer=None, approver="dba@company.com", reason="expired session", timeout=2.0):
    """A manager whose notification answers from another thread.
    answer: "approve", "deny" or None (nobody answers)."""
    holder: dict[str, ApprovalManager] = {}
    asked: list[dict] = []

    def on_request(request_id, **info):
        asked.append(info)
        if answer is None:
            return

        def respond():
            manager = holder["manager"]
            if answer == "approve":
                manager.approve(request_id, approver=approver, reason=reason)
            else:
                manager.deny(request_id, approver=approver, reason=reason)

        threading.Timer(0.05, respond).start()

    holder["manager"] = ApprovalManager(default_timeout=timeout, on_approval_request=on_request)
    holder["manager"].asked = asked
    return holder["manager"]


class _Db:
    """Counts how often the tool body really ran."""

    def __init__(self):
        self.ran: list[str] = []

    def run_sql(self, query: str) -> str:
        self.ran.append(query)
        return "1 row"


def _call(shield, db, query=DELETE_ONE, tool="run_sql"):
    return shield.execute(Action(tool, {"query": query}), db.run_sql, kwargs={"query": query})


# -- Default stays strict --


def test_critical_is_blocked_with_plain_tool_approval():
    manager = _manager(answer="approve")
    manager.require_approval("run_sql")
    shield = WarderBox()
    shield.set_approval(manager)
    db = _Db()

    result = _call(shield, db)

    assert result.blocked is True
    assert result.block_reason.startswith("CRITICAL risk blocked")
    assert manager.asked == []  # nobody was even asked
    assert db.ran == []


@pytest.mark.parametrize("level", ["HIGH", "CRITICAL"])
def test_risk_level_approval_never_opens_critical(level):
    manager = _manager(answer="approve")
    manager.require_approval_for_risk(level)
    shield = WarderBox()
    shield.set_approval(manager)
    db = _Db()

    result = _call(shield, db)

    assert result.blocked is True
    assert result.block_reason.startswith("CRITICAL risk blocked")
    assert manager.asked == []
    assert db.ran == []


def test_opt_in_for_one_tool_does_not_open_another():
    manager = _manager(answer="approve")
    manager.require_approval("run_sql", allow_critical=True)
    shield = WarderBox()
    shield.set_approval(manager)
    db = _Db()

    result = _call(shield, db, tool="execute_sql")

    assert result.blocked is True
    assert result.block_reason.startswith("CRITICAL risk blocked")
    assert db.ran == []


def test_opt_in_without_an_approval_manager_on_the_shield_still_blocks():
    manager = _manager(answer="approve")
    manager.require_approval("run_sql", allow_critical=True)
    shield = WarderBox()  # manager never attached
    db = _Db()

    assert _call(shield, db).blocked is True
    assert db.ran == []


def test_allow_critical_cannot_be_combined_with_escalation():
    manager = ApprovalManager()
    with pytest.raises(ValueError, match="escalate_to"):
        manager.require_approval("run_sql", allow_critical=True, escalate_to=lambda **k: True)
    assert manager.allows_critical("run_sql") is False


# -- Opted in: a named person decides --


def test_approved_critical_call_runs_and_is_recorded(tmp_path):
    manager = _manager(answer="approve")
    manager.require_approval("run_sql", allow_critical=True)
    shield = WarderBox(db_path=str(tmp_path / "audit.db"))
    shield.set_approval(manager)
    db = _Db()

    result = _call(shield, db)

    assert result.blocked is False
    assert result.output == "1 row"
    assert db.ran == [DELETE_ONE]
    assert manager.asked[0]["risk_level"] == "critical"
    assert manager.asked[0]["args"] == {"query": DELETE_ONE}
    assert result.approval["decision"] == "approved"
    assert result.approval["approver"] == "dba@company.com"

    conn = sqlite3.connect(tmp_path / "audit.db")
    risk, approval = conn.execute("SELECT risk, approval FROM actions").fetchone()
    conn.close()
    assert risk == "critical"
    assert json.loads(approval)["approver"] == "dba@company.com"
    assert shield.verify_audit() is True


def test_denied_critical_call_does_not_run():
    manager = _manager(answer="deny", approver="dba", reason="wrong table")
    manager.require_approval("run_sql", allow_critical=True)
    shield = WarderBox()
    shield.set_approval(manager)
    db = _Db()

    result = _call(shield, db)

    assert result.blocked is True
    assert "wrong table" in result.block_reason
    assert result.approval["decision"] == "denied"
    assert db.ran == []


@pytest.mark.parametrize("auto_deny", [True, False])
def test_unanswered_critical_call_does_not_run(auto_deny):
    manager = _manager(answer=None, timeout=0.05)
    manager.require_approval("run_sql", allow_critical=True, auto_deny=auto_deny)
    shield = WarderBox()
    shield.set_approval(manager)
    db = _Db()

    result = _call(shield, db)

    assert result.blocked is True
    assert result.approval["decision"] == ("timeout" if auto_deny else "escalated")
    assert db.ran == []


@pytest.mark.parametrize("approver", [None, ""])
def test_critical_approval_without_an_approver_name_does_not_run(approver):
    manager = _manager(answer="approve", approver=approver)
    manager.require_approval("run_sql", allow_critical=True)
    shield = WarderBox()
    shield.set_approval(manager)
    db = _Db()

    result = _call(shield, db)

    assert result.blocked is True
    assert "needs an approver name" in result.block_reason
    assert result.approval["decision"] == "denied"
    assert db.ran == []


def test_each_critical_call_is_asked_separately():
    manager = _manager(answer="approve")
    manager.require_approval("run_sql", allow_critical=True)
    shield = WarderBox()
    shield.set_approval(manager)
    db = _Db()

    _call(shield, db)
    _call(shield, db, query="DROP TABLE sessions")

    assert len(manager.asked) == 2
    assert manager.asked[1]["args"] == {"query": "DROP TABLE sessions"}
    assert len(db.ran) == 2


def test_non_critical_calls_to_an_opted_in_tool_are_unchanged():
    manager = _manager(answer="approve")
    manager.require_approval("run_sql", allow_critical=True)
    shield = WarderBox()
    shield.set_approval(manager)
    db = _Db()

    result = _call(shield, db, query="UPDATE sessions SET seen = 1 WHERE id = 5")

    assert result.blocked is False
    assert len(manager.asked) == 1  # a tool policy still asks once, as before
    assert result.approval["decision"] == "approved"


def test_fallback_to_a_tool_that_is_not_opted_in_stays_blocked():
    manager = _manager(answer="approve")
    manager.require_approval("run_sql", allow_critical=True)
    shield = WarderBox()
    shield.set_approval(manager)
    breaker = CircuitBreaker(failure_threshold=1)
    shield.set_circuit_breaker(breaker)
    replica = _Db()
    fallbacks = FallbackManager()
    fallbacks.register("run_sql", "run_sql_replica", fallback_fn=replica.run_sql)
    shield.set_fallback(fallbacks)
    breaker.record_failure("run_sql")

    result = _call(shield, _Db())

    assert result.blocked is True
    assert "CRITICAL risk blocked (fallback)" in result.block_reason
    assert replica.ran == []


def test_opt_in_changes_the_policy_fingerprint():
    strict = ApprovalManager()
    strict.require_approval("run_sql")
    opened = ApprovalManager()
    opened.require_approval("run_sql", allow_critical=True)

    a, b = WarderBox(), WarderBox()
    a.set_approval(strict)
    b.set_approval(opened)

    assert a.policy_fingerprint() != b.policy_fingerprint()


def test_async_pipeline_applies_the_same_rules():
    manager = _manager(answer="approve")
    manager.require_approval("run_sql", allow_critical=True)
    shield = AsyncWarderBox()
    shield.set_approval(manager)

    @shield.async_tool()
    async def run_sql(query: str) -> str:
        return "1 row"

    @shield.async_tool()
    async def execute_sql(query: str) -> str:
        return "1 row"

    approved = asyncio.run(run_sql(query=DELETE_ONE))
    other = asyncio.run(execute_sql(query=DELETE_ONE))

    assert approved.blocked is False
    assert approved.approval["approver"] == "dba@company.com"
    assert other.blocked is True
    assert other.block_reason.startswith("CRITICAL risk blocked")
