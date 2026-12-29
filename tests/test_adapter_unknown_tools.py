"""A tool the model names but the application does not have is refused, and
the refusal is recorded like any blocked call: history, audit log, event."""

from __future__ import annotations

from types import SimpleNamespace

from warderbox import WarderBox
from warderbox.integrations.anthropic_sdk import AnthropicShieldMiddleware
from warderbox.integrations.openai_agents import OpenAIShieldMiddleware


def _shield(tmp_path):
    shield = WarderBox(db_path=str(tmp_path / "a.db"))
    events: list[dict] = []
    shield.notifier.on("action_blocked", lambda e, p: events.append(p))
    return shield, events


def test_anthropic_unknown_tool_is_audited(tmp_path):
    shield, events = _shield(tmp_path)
    mw = AnthropicShieldMiddleware(shield, executors={})

    result = mw.handle_tool_use(
        {"name": "run_sql", "input": {"query": "DROP TABLE users"}, "id": "toolu_1"}
    )

    assert result.blocked
    assert shield.last_result() is result
    row = shield._logger.query()[0]
    assert row["tool_name"] == "run_sql" and row["blocked"] == 1
    assert row["risk"] == "critical"
    assert events and events[0]["tool"] == "run_sql"
    assert shield.verify_audit()
    assert mw.format_tool_result(result)["is_error"] is True


def test_openai_unknown_tool_is_audited(tmp_path):
    shield, events = _shield(tmp_path)
    mw = OpenAIShieldMiddleware(shield, executors={})
    call = SimpleNamespace(function=SimpleNamespace(name="wire_money", arguments='{"amount": 5}'))

    result = mw.handle_tool_call(call)

    assert result.blocked
    row = shield._logger.query()[0]
    assert row["tool_name"] == "wire_money" and row["blocked"] == 1
    assert "Unknown tool" in row["block_reason"]
    assert events
    assert shield.verify_audit()
