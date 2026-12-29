"""A rollback is recorded in the audit log, and announced, like any action."""

from __future__ import annotations

import pytest

from warderbox import WarderBox


def _shield(tmp_path, restore=None):
    shield = WarderBox(db_path=str(tmp_path / "a.db"))
    state = {"value": 0}
    events: list[dict] = []
    shield.notifier.on("action_rolled_back", lambda e, p: events.append(p))

    @shield.tool(
        snapshot_state=lambda: dict(state),
        restore_state=restore or (lambda snap: state.update(snap)),
    )
    def increment() -> int:
        state["value"] += 1
        return state["value"]

    return shield, state, events, increment


def test_rollback_is_audited(tmp_path):
    shield, state, events, increment = _shield(tmp_path)
    first = increment()
    assert first.success and shield.rollback()

    rows = shield._logger.query()
    rollback = next(r for r in rows if r["tool_name"] == "rollback:increment")
    assert first.action.id in rollback["args"]
    assert rollback["error"] is None
    assert events == [{
        "event": "action_rolled_back", "tool": "increment", "action_id": first.action.id,
        "snapshot_id": rollback["snapshot_id"], "ok": True,
    }]
    assert shield.verify_audit()
    assert state["value"] == 0


def test_failed_rollback_is_audited_and_raised(tmp_path):
    def broken(_snap):
        raise RuntimeError("disk gone")

    shield, _state, events, increment = _shield(tmp_path, restore=broken)
    increment()
    with pytest.raises(RuntimeError):
        shield.rollback()
    row = next(r for r in shield._logger.query() if r["tool_name"] == "rollback:increment")
    assert "disk gone" in row["error"]
    assert events[0]["ok"] is False
