"""LangChain integration.

Wraps LangChain tools so every invocation passes through WarderBox.

Usage:
    from warderbox import WarderBox
    from warderbox.integrations.langchain import ShieldedTool

    shield = WarderBox(budget=5.00)

    # Wrap any LangChain-style tool
    safe_tool = ShieldedTool(
        shield=shield,
        name="run_sql",
        func=my_sql_function,
        description="Execute a SQL query",
        cost=0.05,
    )

    # LangChain agents need real BaseTool objects (langchain-core installed):
    agent = create_agent(model, tools=[safe_tool.as_langchain_tool()])

    # Or wrap tools you already have; their argument schemas are kept:
    safe_tools = [t.as_langchain_tool() for t in shield_langchain_tools(shield, tools)]
"""

from __future__ import annotations

import functools
import inspect
from collections.abc import Callable
from typing import Any

from warderbox.action import Action
from warderbox.integrations._messages import model_safe_error
from warderbox.shield import WarderBox, _canonicalize_args


def _signature(func: Callable) -> inspect.Signature | None:
    try:
        return inspect.signature(func)
    except (ValueError, TypeError):
        return None


class ShieldedTool:
    """A tool wrapper compatible with LangChain's tool interface.

    This class mimics LangChain's BaseTool without importing langchain,
    so warderbox has zero mandatory dependencies.

    When LangChain calls .run() or ._run(), the call goes through
    WarderBox's interceptor.
    """

    def __init__(
        self,
        shield: WarderBox,
        name: str,
        func: Callable,
        description: str = "",
        cost: float = 0.0,
        snapshot_state: Callable[[], Any] | None = None,
        restore_state: Callable[[Any], None] | None = None,
        args_schema: Any = None,
    ) -> None:
        self.shield = shield
        self.name = name
        self.func = func
        self.description = description
        self.cost = cost
        # The input schema LangChain shows the model; inferred from *func*
        # when not given.
        self.args_schema = args_schema

        if snapshot_state and restore_state:
            self.shield._tool_states[name] = {
                "capture": snapshot_state,
                "restore": restore_state,
            }

    def run(self, tool_input: str | dict, **kwargs: Any) -> str:
        """LangChain calls this method.

        A string input is passed positionally (so a tool declared as
        ``def run_sql(sql): ...`` works); a dict input is bound by name.
        """
        if isinstance(tool_input, dict):
            call_args: tuple = ()
            call_kwargs: dict = dict(tool_input)
        else:
            call_args = (tool_input,)
            call_kwargs = {}

        action = Action(
            tool_name=self.name,
            args=_canonicalize_args(_signature(self.func), call_args, call_kwargs),
            cost=self.cost,
        )
        result = self.shield.execute(
            action, self.func, call_args, call_kwargs, self.cost, None
        )

        message = model_safe_error(result, self.shield)
        if message is not None:
            return message
        return str(result.output)

    # LangChain compatibility
    _run = run

    def invoke(self, tool_input: Any, config: Any = None, **kwargs: Any) -> str:
        """The Runnable entry point: a dict, a string, or a LangChain tool
        call ``{"name", "args", "id", "type": "tool_call"}``."""
        if isinstance(tool_input, dict) and tool_input.get("type") == "tool_call":
            tool_input = tool_input.get("args", {})
        return self.run(tool_input)

    async def ainvoke(self, tool_input: Any, config: Any = None, **kwargs: Any) -> str:
        import asyncio

        return await asyncio.to_thread(self.invoke, tool_input)

    def as_langchain_tool(self) -> Any:
        """A real ``langchain_core`` tool whose every call goes through the
        shield: what LangChain and LangGraph agents accept. Needs
        ``pip install warderbox[langchain]``."""
        try:
            from langchain_core.tools import StructuredTool
        except ImportError as e:
            raise ImportError(
                "as_langchain_tool() needs langchain-core: pip install warderbox[langchain]"
            ) from e

        def call(**kwargs: Any) -> str:
            return self.run(kwargs)

        options: dict[str, Any] = {
            "name": self.name,
            "description": self.description or self.name,
        }
        if self.args_schema is not None:
            options["args_schema"] = self.args_schema
        elif _signature(self.func) is not None:
            # Copy the signature so LangChain infers the same schema.
            call = functools.wraps(self.func)(call)
        return StructuredTool.from_function(func=call, **options)

    def __repr__(self) -> str:
        return f"ShieldedTool(name={self.name!r}, cost={self.cost})"


def _invoker(tool: Any) -> Callable[..., Any]:
    def call(*args: Any, **kwargs: Any) -> Any:
        if kwargs:
            return tool.invoke(kwargs)
        return tool.invoke(args[0] if args else {})

    return call


def shield_langchain_tools(
    shield: WarderBox,
    tools: list[Any],
    cost_map: dict[str, float] | None = None,
) -> list[ShieldedTool]:
    """Wrap a list of existing LangChain tools with WarderBox.

    Args:
        shield: The WarderBox instance.
        tools: List of LangChain BaseTool instances.
        cost_map: Optional {tool_name: cost_per_call} mapping.

    Returns:
        List of ShieldedTool wrappers.
    """
    if cost_map is None:
        cost_map = {}

    wrapped = []
    for tool in tools:
        name = getattr(tool, "name", str(tool))
        description = getattr(tool, "description", "")
        if callable(getattr(tool, "invoke", None)):
            # Current LangChain tools: invoke() validates the input and runs
            # callbacks; _run() needs a config and is not meant to be called.
            func = _invoker(tool)
        else:
            func = getattr(tool, "_run", getattr(tool, "run", None))

        if func is None:
            continue

        wrapped.append(
            ShieldedTool(
                shield=shield,
                name=name,
                func=func,
                description=description,
                cost=cost_map.get(name, 0.0),
                args_schema=getattr(tool, "args_schema", None),
            )
        )

    return wrapped
