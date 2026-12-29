"""Replay runs real tools again, so it only uses a log that verifies, keeps
the original order, never runs a call the log says was blocked, and never
runs a call with masked arguments."""

from __future__ import annotations

import json
import sqlite3

import pytest

from warderbox import ActionReplayer, WarderBox
from warderbox.replay import ReplayIntegrityError


def _log(path, key=None):
    shield = WarderBox(db_path=str(path), audit_key=key)

    @shield.tool()
    def step(n: int) -> int:
        return n

    @shield.tool()
    def run_sql(query: str) -> str:
        return "ok"

    for n in range(5):
        step(n=n)
    run_sql(query="DROP TABLE users")  # blocked: CRITICAL
    return shield


def test_forged_log_is_not_replayed(tmp_path):
    path = tmp_path / "a.db"
    _log(path)
    conn = sqlite3.connect(path)
    conn.execute(
        "INSERT INTO actions (id, tool_name, args, risk, cost, blocked, timestamp) "
        "VALUES ('forged', 'transfer', ?, 'low', 0, 0, 1.0)",
        (json.dumps({"to": "attacker", "amount": 50000}),),
    )
    conn.commit()
    conn.close()
    sent: list = []
    replayer = ActionReplayer(path, executors={"transfer": lambda **k: sent.append(k)})

    with pytest.raises(ReplayIntegrityError):
        replayer.replay_all(WarderBox())
    with pytest.raises(ReplayIntegrityError):
        replayer.replay_one("forged", WarderBox())
    assert sent == []


def test_keyed_log_needs_its_key(tmp_path):
    path = tmp_path / "a.db"
    _log(path, key="k")
    ran: list[int] = []
    with pytest.raises(ReplayIntegrityError):
        ActionReplayer(path, executors={"step": ran.append}).replay_all(WarderBox())
    report = ActionReplayer(
        path, executors={"step": lambda n: ran.append(n) or n}, audit_key="k"
    ).replay_all(WarderBox())
    assert report.total == 5 and ran == [0, 1, 2, 3, 4]


def test_anchor_is_checked(tmp_path):
    path = tmp_path / "a.db"
    shield = _log(path)
    anchor = shield.audit_head()
    replayer = ActionReplayer(path, executors={"step": lambda n: n}, expected_head=anchor)
    assert replayer.replay_all(WarderBox()).total == 5
    bad = ActionReplayer(
        path, executors={"step": lambda n: n}, expected_head={**anchor, "head": "x"}
    )
    with pytest.raises(ReplayIntegrityError):
        bad.replay_all(WarderBox())


def test_replay_keeps_the_original_order(tmp_path):
    path = tmp_path / "a.db"
    _log(path)
    order: list[int] = []
    ActionReplayer(path, executors={"step": lambda n: order.append(n) or n}).replay_all(
        WarderBox()
    )
    assert order == [0, 1, 2, 3, 4]


def test_limit_takes_the_most_recent_calls_in_order(tmp_path):
    path = tmp_path / "a.db"
    _log(path)
    order: list[int] = []
    ActionReplayer(path, executors={"step": lambda n: order.append(n) or n}).replay_all(
        WarderBox(), limit=3
    )
    assert order == [3, 4]  # the last three entries are step 3, step 4, run_sql


def test_dry_run_lists_in_replay_order(tmp_path):
    path = tmp_path / "a.db"
    _log(path)
    plan = ActionReplayer(path).dry_run()
    assert [p["tool"] for p in plan] == ["step"] * 5 + ["run_sql"]
    assert plan[-1]["replayable"] is False


def test_blocked_call_is_never_run_even_if_now_allowed(tmp_path):
    path = tmp_path / "a.db"
    _log(path)
    executed: list[str] = []
    permissive = WarderBox()
    permissive._rules.rules.clear()  # a policy that no longer blocks anything
    replayer = ActionReplayer(path, executors={"run_sql": executed.append})

    report = replayer.replay_all(permissive)

    assert executed == []
    (result,) = report.results
    assert result.original_blocked is True
    assert result.replayed_blocked is False
    assert result.match is False
    assert "not executed" in result.details


def test_blocked_call_still_blocked_matches(tmp_path):
    path = tmp_path / "a.db"
    _log(path)
    executed: list[str] = []
    report = ActionReplayer(path, executors={"run_sql": executed.append}).replay_all(
        WarderBox()
    )
    assert executed == []
    assert report.results[0].match is True


def test_masked_arguments_are_not_replayed(tmp_path):
    path = tmp_path / "a.db"
    shield = WarderBox(db_path=str(path))

    @shield.tool()
    def send_email(to: str, body: str) -> str:
        return "sent"

    @shield.tool()
    def login(user: str, password: str) -> str:
        return "ok"

    send_email(to="jane.doe@example.org", body="hi")
    login(user="app", password="hunter2xyz")
    calls: list = []
    replayer = ActionReplayer(path, executors={
        "send_email": lambda **k: calls.append(k), "login": lambda **k: calls.append(k),
    })

    report = replayer.replay_all(WarderBox())

    assert calls == []
    assert report.skipped == 2
    assert all("masked" in why for why in report.skipped_reasons.values())
    one = replayer.replay_one(shield._history[0].action.id, WarderBox())
    assert one.match is False and "masked" in one.details
    assert calls == []


def test_ordinary_replay_still_matches(tmp_path):
    path = tmp_path / "a.db"
    _log(path)
    report = ActionReplayer(path, executors={"step": lambda n: n}).replay_all(WarderBox())
    assert report.total == 5 and report.matched == 5 and report.skipped == 1
