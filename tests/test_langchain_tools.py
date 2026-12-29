"""ShieldedTool works with current LangChain: wrapped tools still run, and
as_langchain_tool() gives a real BaseTool whose calls go through the shield."""

from __future__ import annotations

import asyncio

import pytest

from warderbox import WarderBox
from warderbox.integrations.langchain import ShieldedTool, shield_langchain_tools


def test_invoke_accepts_dicts_strings_and_tool_calls():
    shield = WarderBox()
    tool = ShieldedTool(shield=shield, name="echo", func=lambda text: f"got {text}")
    assert tool.invoke({"text": "a"}) == "got a"
    assert tool.invoke("b") == "got b"
    assert tool.invoke({"type": "tool_call", "name": "echo", "args": {"text": "c"}, "id": "1"}) == "got c"
    assert asyncio.run(tool.ainvoke({"text": "d"})) == "got d"
    assert len(shield.history()) == 4


@pytest.fixture
def lc():
    return pytest.importorskip("langchain_core.tools")


def _sql_tool(lc):
    @lc.tool
    def run_sql(query: str) -> str:
        """Run a SQL query."""
        return f"ran {query}"

    return run_sql


def test_wrapped_langchain_tool_runs(lc):
    shield = WarderBox()
    wrapped = shield_langchain_tools(shield, [_sql_tool(lc)])[0]
    assert wrapped.run({"query": "SELECT 1"}) == "ran SELECT 1"
    assert "[ERROR]" not in wrapped.run("SELECT 2")


def test_as_langchain_tool_is_a_real_tool_and_still_guarded(lc):
    shield = WarderBox()
    real = shield_langchain_tools(shield, [_sql_tool(lc)])[0].as_langchain_tool()

    assert isinstance(real, lc.BaseTool)
    assert real.name == "run_sql"
    assert set(real.args) == {"query"}
    assert real.invoke({"query": "SELECT 1"}) == "ran SELECT 1"
    blocked = real.invoke({"query": "DROP TABLE users"})
    assert "ran" not in blocked
    assert shield.last_result().blocked


def test_as_langchain_tool_infers_schema_from_the_function(lc):
    shield = WarderBox()

    def add(a: int, b: int) -> int:
        return a + b

    real = ShieldedTool(shield=shield, name="add", func=add, description="Add").as_langchain_tool()
    assert set(real.args) == {"a", "b"}
    assert real.invoke({"a": 2, "b": 3}) == "5"
    assert shield.last_result().action.args == {"a": 2, "b": 3}


def test_tool_call_message_round_trip(lc):
    shield = WarderBox()
    real = shield_langchain_tools(shield, [_sql_tool(lc)])[0].as_langchain_tool()
    message = real.invoke(
        {"type": "tool_call", "name": "run_sql", "args": {"query": "SELECT 1"}, "id": "call_1"}
    )
    assert message.tool_call_id == "call_1"
    assert message.content == "ran SELECT 1"
