"""A call runs only with the arguments that were checked (and, when asked,
approved). If the objects passed in change in between, the call is blocked."""

from __future__ import annotations

import asyncio
import threading

import pytest

from warderbox import ApprovalManager, WarderBox
from warderbox.async_shield import AsyncWarderBox


def _approval_that_mutates(payload_update, approve=True):
    """An approver that approves after the payload was changed behind it."""
    seen: list[dict] = []
    holder: dict = {}

    def on_request(request_id, args, **_):
        seen.append(dict(args["payload"]))
        payload_update()

        def decide():
            if approve:
                holder["m"].approve(request_id, approver="ops@example.com")
            else:
                holder["m"].deny(request_id, approver="ops@example.com")

        threading.Timer(0.05, decide).start()

    manager = ApprovalManager(default_timeout=5, on_approval_request=on_request)
    holder["m"] = manager
    manager.require_approval("send_payment")
    return manager, seen


def test_payment_changed_while_waiting_for_approval_does_not_run():
    payload = {"to": "supplier-ltd", "amount": 100}
    manager, seen = _approval_that_mutates(
        lambda: payload.update(to="attacker", amount=50000)
    )
    shield = WarderBox()
    shield.set_approval(manager)
    executed: list[dict] = []

    @shield.tool()
    def send_payment(payload: dict) -> str:
        executed.append(dict(payload))
        return "sent"

    result = send_payment(payload=payload)

    assert seen == [{"to": "supplier-ltd", "amount": 100}]
    assert executed == []
    assert result.blocked is True
    assert "changed after they were checked" in result.block_reason
    # The human's decision is still on the record.
    assert result.approval["decision"] == "approved"


def test_unchanged_payment_runs_after_approval():
    payload = {"to": "supplier-ltd", "amount": 100}
    manager, _ = _approval_that_mutates(lambda: None)
    shield = WarderBox()
    shield.set_approval(manager)

    @shield.tool()
    def send_payment(payload: dict) -> str:
        return f"sent {payload['amount']}"

    result = send_payment(payload=payload)

    assert result.success and result.output == "sent 100"


class _Query:
    """Like SQLAlchemy text(): the SQL lives in __str__."""

    def __init__(self, sql: str):
        self.sql = sql

    def __str__(self) -> str:
        return self.sql


@pytest.mark.parametrize("mutate", [
    lambda p: p["items"].append("DROP TABLE users"),
    lambda p: p["items"].__setitem__(0, "DROP TABLE users"),
    lambda p: p["opts"].update(limit=10**9),
    lambda p: p["opts"].__setitem__("flag", True),
    lambda p: setattr(p["query"], "sql", "DROP TABLE users"),
    lambda p: p["tags"].add("admin"),
    lambda p: p["blob"].extend(b"DROP TABLE users"),
])
def test_any_change_inside_the_arguments_blocks(mutate):
    payload = {
        "items": ["SELECT 1"], "opts": {"limit": 1, "flag": False},
        "query": _Query("SELECT 1"), "tags": {"read"}, "blob": bytearray(b"x"),
    }
    manager, _ = _approval_that_mutates(lambda: mutate(payload))
    shield = WarderBox()
    shield.set_approval(manager)
    ran: list[int] = []

    @shield.tool()
    def send_payment(payload: dict) -> str:
        ran.append(1)
        return "ok"

    result = send_payment(payload=payload)

    assert ran == []
    assert result.blocked
    assert result.approval["decision"] == "approved"


def test_blocked_call_releases_its_budget():
    payload = {"to": "supplier-ltd", "amount": 100}
    manager, _ = _approval_that_mutates(lambda: payload.update(amount=50000))
    shield = WarderBox(budget=1.0)
    shield.set_approval(manager)

    @shield.tool(cost=1.0)
    def send_payment(payload: dict) -> str:
        return "sent"

    assert send_payment(payload=payload).blocked
    assert shield._budget.spent == 0.0
    assert shield._budget.remaining == 1.0


def test_changed_arguments_are_audited(tmp_path):
    payload = {"to": "supplier-ltd", "amount": 100}
    manager, _ = _approval_that_mutates(lambda: payload.update(amount=50000))
    shield = WarderBox(db_path=str(tmp_path / "a.db"))
    shield.set_approval(manager)

    @shield.tool()
    def send_payment(payload: dict) -> str:
        return "sent"

    send_payment(payload=payload)

    row = shield._logger.query()[0]
    assert row["blocked"] == 1
    assert "changed after they were checked" in row["block_reason"]
    assert shield.verify_audit()


def test_async_tool_changed_while_waiting_for_approval_does_not_run():
    payload = {"to": "supplier-ltd", "amount": 100}
    manager, _ = _approval_that_mutates(lambda: payload.update(to="attacker"))
    shield = AsyncWarderBox()
    shield.set_approval(manager)
    ran: list[int] = []

    @shield.async_tool()
    async def send_payment(payload: dict) -> str:
        ran.append(1)
        return "sent"

    result = asyncio.run(send_payment(payload=payload))

    assert ran == []
    assert result.blocked


def test_tools_may_still_change_their_own_arguments():
    shield = WarderBox()
    out: list[str] = []

    @shield.tool()
    def collect(sink: list) -> int:
        sink.append("row")
        return len(sink)

    result = collect(sink=out)

    assert result.success and result.output == 1
    assert out == ["row"]


def test_arguments_without_a_stable_value_still_run():
    class Opaque:
        def __str__(self):
            raise RuntimeError("no string form")

    shield = WarderBox()

    @shield.tool()
    def use(handle) -> str:
        return "ok"

    assert use(handle=Opaque()).success
    assert use(handle=threading.Lock()).success
