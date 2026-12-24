"""Human-approval decisions are recorded in the audit log and its hash chain,
and a failed approval notification is visible instead of silent."""

from __future__ import annotations

import asyncio
import json
import sqlite3
import threading
import time

import pytest

from warderbox import ApprovalManager, AsyncWarderBox, WarderBox

KEY = "approval-audit-test-key"


def _answering_manager(
    approve: bool, approver: str, reason: str, timeout: float = 2.0
) -> ApprovalManager:
    """A manager whose notification callback answers from another thread,
    the way a Slack button or review UI would."""
    holder: dict[str, ApprovalManager] = {}

    def on_request(request_id, **_):
        def answer():
            manager = holder["manager"]
            if approve:
                manager.approve(request_id, approver=approver, reason=reason)
            else:
                manager.deny(request_id, approver=approver, reason=reason)

        threading.Timer(0.05, answer).start()

    holder["manager"] = ApprovalManager(default_timeout=timeout, on_approval_request=on_request)
    return holder["manager"]


def _shield(tmp_path, manager, **kwargs) -> WarderBox:
    shield = WarderBox(db_path=str(tmp_path / "audit.db"), **kwargs)
    shield.set_approval(manager)
    return shield


def _rows(tmp_path) -> list[dict]:
    conn = sqlite3.connect(tmp_path / "audit.db")
    conn.row_factory = sqlite3.Row
    try:
        return [dict(r) for r in conn.execute("SELECT * FROM actions ORDER BY seq")]
    finally:
        conn.close()


def _sql(tmp_path, statement: str) -> None:
    conn = sqlite3.connect(tmp_path / "audit.db")
    try:
        conn.execute(statement)
        conn.commit()
    finally:
        conn.close()


def _approval_manager(approve: bool, approver="admin@company.com", reason="checked the recipient"):
    manager = _answering_manager(approve, approver, reason)
    manager.require_approval("send_email")
    return manager


def test_approved_call_records_who_approved_and_why(tmp_path):
    shield = _shield(tmp_path, _approval_manager(approve=True))

    @shield.tool()
    def send_email(to: str) -> str:
        return "sent"

    result = send_email(to="client@example.com")

    assert result.blocked is False
    assert result.output == "sent"
    assert result.approval["decision"] == "approved"
    assert result.approval["approver"] == "admin@company.com"
    assert result.approval["reason"] == "checked the recipient"
    assert result.approval["waited"] >= 0

    (row,) = _rows(tmp_path)
    stored = json.loads(row["approval"])
    assert stored["decision"] == "approved"
    assert stored["approver"] == "admin@company.com"
    assert stored["reason"] == "checked the recipient"
    assert shield.verify_audit() is True


def test_denied_call_records_who_denied(tmp_path):
    shield = _shield(tmp_path, _approval_manager(approve=False, approver="ops-lead", reason="wrong client"))

    @shield.tool()
    def send_email(to: str) -> str:
        return "sent"

    result = send_email(to="client@example.com")

    assert result.blocked is True
    assert result.approval["decision"] == "denied"
    assert result.approval["approver"] == "ops-lead"
    assert "wrong client" in result.block_reason
    stored = json.loads(_rows(tmp_path)[0]["approval"])
    assert stored == result.approval
    assert shield.verify_audit() is True


def test_timeout_is_recorded_as_timeout_without_approver(tmp_path):
    manager = ApprovalManager(default_timeout=0.05)
    manager.require_approval("send_email")
    shield = _shield(tmp_path, manager)

    @shield.tool()
    def send_email(to: str) -> str:
        return "sent"

    result = send_email(to="client@example.com")

    assert result.blocked is True
    stored = json.loads(_rows(tmp_path)[0]["approval"])
    assert stored["decision"] == "timeout"
    assert stored["approver"] is None
    assert shield.verify_audit() is True


def test_calls_without_approval_have_no_approval_record(tmp_path):
    shield = _shield(tmp_path, _approval_manager(approve=True))

    @shield.tool()
    def read_file(path: str) -> str:
        return "content"

    result = read_file(path="a.txt")

    assert result.approval is None
    assert _rows(tmp_path)[0]["approval"] is None
    assert shield.verify_audit() is True


@pytest.mark.parametrize("statement", [
    # Rewriting who approved
    """UPDATE actions SET approval = replace(approval, 'admin@company.com', 'someone-else')""",
    # Turning an approval into a denial after the fact
    """UPDATE actions SET approval = replace(approval, '"approved"', '"denied"')""",
    # Erasing that an approval was asked for
    "UPDATE actions SET approval = NULL",
])
@pytest.mark.parametrize("keyed", [False, True])
def test_changing_the_approval_record_breaks_verification(tmp_path, statement, keyed):
    kwargs = {"audit_key": KEY} if keyed else {}
    shield = _shield(tmp_path, _approval_manager(approve=True), **kwargs)

    @shield.tool()
    def send_email(to: str) -> str:
        return "sent"

    send_email(to="client@example.com")
    assert shield.verify_audit() is True

    _sql(tmp_path, statement)

    reopened = WarderBox(db_path=str(tmp_path / "audit.db"), **kwargs)
    assert reopened.verify_audit() is False


def test_adding_an_approval_to_an_unapproved_entry_breaks_verification(tmp_path):
    shield = _shield(tmp_path, _approval_manager(approve=True))

    @shield.tool()
    def read_file(path: str) -> str:
        return "content"

    read_file(path="a.txt")
    forged = json.dumps({"decision": "approved", "approver": "admin", "reason": None, "waited": 1})
    _sql(tmp_path, f"UPDATE actions SET approval = '{forged}'")

    assert WarderBox(db_path=str(tmp_path / "audit.db")).verify_audit() is False


def test_logs_from_before_the_approval_column_still_verify(tmp_path):
    db = str(tmp_path / "audit.db")
    shield = WarderBox(db_path=db)

    @shield.tool()
    def read_file(path: str) -> str:
        return "content"

    read_file(path="a.txt")
    read_file(path="b.txt")
    shield._logger.close()
    # An audit database written by 0.3.9 has no approval column.
    _sql(tmp_path, "ALTER TABLE actions DROP COLUMN approval")

    manager = _approval_manager(approve=True)
    upgraded = _shield(tmp_path, manager)
    assert upgraded.verify_audit() is True

    @upgraded.tool()
    def send_email(to: str) -> str:
        return "sent"

    send_email(to="client@example.com")
    rows = _rows(tmp_path)
    assert [r["approval"] is None for r in rows] == [True, True, False]
    assert upgraded.verify_audit() is True


def test_approval_reason_is_masked_but_approver_is_kept(tmp_path):
    manager = _approval_manager(
        approve=True, approver="admin@company.com",
        reason="ok, customer email is jane.doe@example.org",
    )
    shield = _shield(tmp_path, manager)

    @shield.tool()
    def send_email(to: str) -> str:
        return "sent"

    send_email(to="client@example.com")
    stored = json.loads(_rows(tmp_path)[0]["approval"])

    assert stored["approver"] == "admin@company.com"
    assert "jane.doe@example.org" not in stored["reason"]
    assert shield.verify_audit() is True


def test_history_loaded_from_db_keeps_the_approval(tmp_path):
    shield = _shield(tmp_path, _approval_manager(approve=True))

    @shield.tool()
    def send_email(to: str) -> str:
        return "sent"

    send_email(to="client@example.com")

    fresh = WarderBox()
    assert fresh.load_history_from_db(str(tmp_path / "audit.db")) == 1
    (entry,) = fresh._history
    assert entry.approval["approver"] == "admin@company.com"
    assert entry.approval["decision"] == "approved"


def test_async_pipeline_records_the_approval(tmp_path):
    manager = _approval_manager(approve=True, approver="async-admin")
    shield = AsyncWarderBox(db_path=str(tmp_path / "audit.db"))
    shield.set_approval(manager)

    @shield.async_tool()
    async def send_email(to: str) -> str:
        return "sent"

    result = asyncio.run(send_email(to="client@example.com"))

    assert result.blocked is False
    assert result.approval["approver"] == "async-admin"
    assert json.loads(_rows(tmp_path)[0]["approval"])["approver"] == "async-admin"
    assert shield.verify_audit() is True


# -- Notification failures --


def _broken_notifier(**_):
    raise RuntimeError("slack is down")


def test_failed_notification_is_named_in_the_denial(tmp_path):
    manager = ApprovalManager(default_timeout=0.05, on_approval_request=_broken_notifier)
    manager.require_approval("send_email")
    shield = _shield(tmp_path, manager)

    @shield.tool()
    def send_email(to: str) -> str:
        return "sent"

    result = send_email(to="client@example.com")

    assert result.blocked is True
    assert "approval request could not be sent (RuntimeError: slack is down)" in result.block_reason
    assert "timed out" in result.block_reason
    stored = json.loads(_rows(tmp_path)[0]["approval"])
    assert stored["decision"] == "timeout"
    assert "slack is down" in stored["reason"]
    assert manager.history[-1].notify_error == "RuntimeError: slack is down"


def test_failed_notification_still_waits_for_another_channel(tmp_path):
    manager = ApprovalManager(default_timeout=2.0, on_approval_request=_broken_notifier)
    manager.require_approval("send_email")
    shield = _shield(tmp_path, manager)

    def answer_from_queue():
        deadline = time.time() + 2.0
        while time.time() < deadline:
            pending = manager.pending_requests()
            if pending:
                manager.approve(pending[0], approver="queue-reviewer")
                return
            time.sleep(0.01)

    threading.Thread(target=answer_from_queue).start()

    @shield.tool()
    def send_email(to: str) -> str:
        return "sent"

    result = send_email(to="client@example.com")

    assert result.blocked is False
    assert result.approval["approver"] == "queue-reviewer"
    assert manager.history[-1].notify_error == "RuntimeError: slack is down"


def test_decision_made_by_approve_names_the_tool():
    manager = _answering_manager(True, "admin", "fine")
    manager.require_approval("send_email")

    decision = manager.request_approval("send_email", args={})

    assert decision.approved is True
    assert decision.tool_name == "send_email"
    assert decision.notify_error is None
