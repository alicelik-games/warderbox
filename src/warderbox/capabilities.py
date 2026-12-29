"""Capability-based permission system for AI agents.

Fine-grained control over which tools each agent can use, with
allowlist/denylist, argument constraints, and time-based access.

Usage:
    caps = CapabilityManager()

    # Allow only specific tools
    caps.grant("researcher", allow=["search", "read_file"])

    # Deny dangerous tools
    caps.grant("intern_bot", deny=["delete_record", "send_email"])

    # Argument constraints
    caps.add_constraint("coder", "run_sql", args_deny=["DROP", "TRUNCATE"])

    # Time-based access
    caps.grant("deploy_bot", allow=["deploy"],
               schedule={"hours": (9, 17), "days": (0, 4)})

    # Check permissions
    allowed, reason = caps.check("researcher", "delete_file")
"""

from __future__ import annotations

import threading
import time
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any


def _in_range(value: int, start: int, end: int, end_inclusive: bool) -> bool:
    inside_end = value <= end if end_inclusive else value < end
    if start <= end:
        return start <= value and inside_end
    return value >= start or inside_end  # wraps past midnight / Sunday


def _check_schedule_spec(schedule: Any) -> None:
    """Refuse a schedule that would not mean what it seems to."""
    if not isinstance(schedule, dict):
        raise TypeError("schedule must be a dict with 'hours' and/or 'days'")
    unknown = set(schedule) - {"hours", "days"}
    if unknown:
        raise ValueError(f"schedule: unknown key(s) {sorted(unknown)} (use 'hours', 'days')")
    for key, low, high in (("hours", 0, 24), ("days", 0, 6)):
        if key not in schedule:
            continue
        value = schedule[key]
        if (
            not isinstance(value, (tuple, list)) or len(value) != 2
            or not all(isinstance(v, int) and not isinstance(v, bool) for v in value)
            or not all(low <= v <= high for v in value)
        ):
            raise ValueError(
                f"schedule['{key}'] must be two whole numbers from {low} to {high}, "
                f"got {value!r}"
            )
        if key == "hours" and value[0] == value[1]:
            raise ValueError("schedule['hours'] start and end are equal: no hour would be allowed")


def _searchable(args: Any) -> str:
    """The text a term is looked for in, lowercased: the arguments' repr plus
    every string in them at any depth, including what objects such as
    SQLAlchemy text() put in ``str()`` (which is what a database receives)
    and decoded bytes. repr alone shows an object's class, not its SQL."""
    from warderbox.rules import _iter_fields

    parts = [repr(args)]
    parts.extend(text for _path, text in _iter_fields(args))
    return "\n".join(parts).lower()


@dataclass
class ToolConstraint:
    args_deny: list[str] = field(default_factory=list)
    args_require: list[str] = field(default_factory=list)
    max_cost: float | None = None
    max_calls_per_hour: int | None = None
    _call_times: list[float] = field(default_factory=list)


@dataclass
class AgentCapability:
    allow: set[str] | None = None
    deny: set[str] = field(default_factory=set)
    constraints: dict[str, ToolConstraint] = field(default_factory=dict)
    schedule: dict | None = None
    _total_calls: int = 0
    _denied_calls: int = 0
    # The allow list only holds tools named by add_constraint(), not a grant.
    _from_constraints: bool = False


class CapabilityManager:
    """Manages per-agent tool permissions."""

    def __init__(self, fail_closed: bool = True) -> None:
        self._agents: dict[str, AgentCapability] = {}
        self._fail_closed = fail_closed
        self._lock = threading.Lock()

    def grant(
        self,
        agent_name: str,
        allow: list[str] | None = None,
        deny: list[str] | None = None,
        schedule: dict | None = None,
    ) -> None:
        cap = self._agents.get(agent_name, AgentCapability())

        if allow is not None:
            cap.allow = set(allow)
            cap._from_constraints = False
        if deny:
            cap.deny = set(deny)
        if schedule is not None:
            _check_schedule_spec(schedule)
            cap.schedule = schedule

        self._agents[agent_name] = cap

    def revoke(self, agent_name: str, tools: list[str] | None = None) -> None:
        if agent_name not in self._agents:
            return
        cap = self._agents[agent_name]
        if tools is None:
            del self._agents[agent_name]
        else:
            for tool in tools:
                if cap.allow is not None:
                    cap.allow.discard(tool)
                cap.deny.add(tool)

    def add_constraint(
        self,
        agent_name: str,
        tool_name: str,
        args_deny: list[str] | None = None,
        args_require: list[str] | None = None,
        max_cost: float | None = None,
        max_calls_per_hour: int | None = None,
    ) -> None:
        cap = self._agents.get(agent_name)
        if cap is None:
            # Under fail_closed, constraining a tool for an agent that has no
            # grant yet makes that one tool usable within the constraint, and
            # nothing else. grant() later replaces the list as usual.
            cap = AgentCapability(allow=set() if self._fail_closed else None)
            cap._from_constraints = self._fail_closed
            self._agents[agent_name] = cap
        if cap._from_constraints and cap.allow is not None:
            cap.allow.add(tool_name)

        constraint = ToolConstraint(
            args_deny=args_deny or [],
            args_require=args_require or [],
            max_cost=max_cost,
            max_calls_per_hour=max_calls_per_hour,
        )
        self._agents[agent_name].constraints[tool_name] = constraint

    def _check_schedule(self, schedule: dict) -> tuple[bool, str | None]:
        now = datetime.now()
        if "hours" in schedule:
            # Start inclusive, end exclusive: (9, 17) is 09:00 to 16:59, as
            # the message says. (22, 6) runs overnight.
            start_h, end_h = schedule["hours"]
            if not _in_range(now.hour, start_h, end_h, end_inclusive=False):
                return False, f"Tool only available {start_h}:00-{end_h}:00"

        if "days" in schedule:
            # Both ends inclusive, 0 = Monday: (0, 4) is Monday to Friday.
            start_d, end_d = schedule["days"]
            if not _in_range(now.weekday(), start_d, end_d, end_inclusive=True):
                return False, f"Tool only available weekdays {start_d}-{end_d}"

        return True, None

    def _check_constraint(
        self,
        constraint: ToolConstraint,
        tool_name: str,
        args: dict | None = None,
        cost: float = 0.0,
    ) -> tuple[bool, str | None]:
        # "not <=" so that a NaN cost does not slip under the limit.
        if constraint.max_cost is not None and not cost <= constraint.max_cost:
            return False, f"Cost {cost} exceeds max {constraint.max_cost} for '{tool_name}'"

        if constraint.max_calls_per_hour is not None:
            now = time.time()
            constraint._call_times = [
                t for t in constraint._call_times if now - t < 3600
            ]
            if len(constraint._call_times) >= constraint.max_calls_per_hour:
                return False, f"Hourly call limit reached for '{tool_name}'"

        if args:
            args_str = _searchable(args)

            for denied in constraint.args_deny:
                if denied.lower() in args_str:
                    return False, f"Argument contains denied term '{denied}' for '{tool_name}'"

            for required in constraint.args_require:
                if required.lower() not in args_str:
                    return False, f"Missing required term '{required}' for '{tool_name}'"

        return True, None

    def check(
        self,
        agent_name: str,
        tool_name: str,
        args: dict | None = None,
        cost: float = 0.0,
    ) -> tuple[bool, str | None]:
        with self._lock:
            if agent_name not in self._agents:
                if self._fail_closed:
                    return False, (
                        f"Unknown agent '{agent_name}' has no capabilities granted"
                    )
                return True, None

            cap = self._agents[agent_name]
            cap._total_calls += 1

            if tool_name in cap.deny:
                cap._denied_calls += 1
                return False, f"Agent '{agent_name}' denied access to '{tool_name}'"

            if cap.allow is not None and tool_name not in cap.allow:
                cap._denied_calls += 1
                return False, f"Agent '{agent_name}' not allowed to use '{tool_name}'"

            if cap.schedule:
                ok, reason = self._check_schedule(cap.schedule)
                if not ok:
                    cap._denied_calls += 1
                    return False, reason

            if tool_name in cap.constraints:
                constraint = cap.constraints[tool_name]
                ok, reason = self._check_constraint(constraint, tool_name, args, cost)
                if not ok:
                    cap._denied_calls += 1
                    return False, reason
                constraint._call_times.append(time.time())

            return True, None

    def get_allowed_tools(self, agent_name: str) -> set[str] | None:
        if agent_name not in self._agents:
            return None
        return self._agents[agent_name].allow

    def get_denied_tools(self, agent_name: str) -> set[str]:
        if agent_name not in self._agents:
            return set()
        return set(self._agents[agent_name].deny)

    def stats(self) -> dict[str, dict]:
        result = {}
        for name, cap in self._agents.items():
            result[name] = {
                "allowed_tools": sorted(cap.allow) if cap.allow else None,
                "denied_tools": sorted(cap.deny),
                "constraints": list(cap.constraints.keys()),
                "has_schedule": cap.schedule is not None,
                "total_checks": cap._total_calls,
                "denied_checks": cap._denied_calls,
            }
        return result
