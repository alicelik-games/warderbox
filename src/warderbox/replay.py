"""Action replay: re-execute logged actions for debugging and audit.

Reads action history from a SQLite audit log and replays them
through an WarderBox instance, comparing results.

Usage:
    from warderbox.replay import ActionReplayer

    replayer = ActionReplayer(
        db_path="audit.db",
        executors={"run_sql": my_sql_fn, "send_email": my_email_fn},
    )

    # Replay all actions and compare outcomes
    report = replayer.replay_all(shield)

    # Replay a single action by ID
    result = replayer.replay_one("abc123", shield)

    # Dry run — show what would be replayed without executing
    plan = replayer.dry_run()

Replay runs real tools again, so it is careful about what it runs:

* The log must verify (pass ``audit_key=`` for a keyed log and, if you keep
  one, ``expected_head=``); otherwise :class:`ReplayIntegrityError` is raised
  and nothing runs.
* Calls are replayed oldest first, in the order they were recorded.
* A call the log records as blocked is checked again but never run: if the
  shield would now allow it, the result says so, and the tool is not called.
* A call whose arguments were masked in the log ("[REDACTED]", "j***@***.org")
  is skipped: running it with placeholders would do something else.
"""

from __future__ import annotations

import json
import re
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from warderbox.action import Action
from warderbox.logger import ActionLogger


class ReplayIntegrityError(RuntimeError):
    """The audit log does not verify, so its entries are not replayed."""


class _NotReplayed(Exception):
    """Raised in place of a tool the log says was blocked."""


# What DataMasker leaves behind: "[REDACTED]", "[API_KEY_REDACTED]",
# "j***@***.org", "****-****-****-1111", "[UNMASKABLE_OBJECT]".
_MASKED_RE = re.compile(r"REDACTED\]|\[UNMASKABLE_OBJECT\]|\*\*\*")


def _masked(value: Any) -> bool:
    stack = [value]
    while stack:
        item = stack.pop()
        if isinstance(item, str):
            if _MASKED_RE.search(item):
                return True
        elif isinstance(item, dict):
            stack.extend(item.keys())
            stack.extend(item.values())
        elif isinstance(item, (list, tuple)):
            stack.extend(item)
    return False


@dataclass
class ReplayResult:
    """Result of replaying a single action."""
    action_id: str
    tool_name: str
    original_blocked: bool
    replayed_blocked: bool
    original_error: str | None
    replayed_error: str | None
    match: bool
    details: str


@dataclass
class ReplayReport:
    """Summary of replaying all actions."""
    total: int
    matched: int
    mismatched: int
    skipped: int
    results: list[ReplayResult]
    # Why each skipped call (by action id) was not replayed.
    skipped_reasons: dict[str, str] = field(default_factory=dict)

    @property
    def success_rate(self) -> float:
        if self.total == 0:
            return 1.0
        return self.matched / self.total


class ActionReplayer:
    """Replays logged actions through a shield for comparison."""

    def __init__(
        self,
        db_path: str | Path,
        executors: dict[str, Callable] | None = None,
        audit_key: str | bytes | None = None,
        expected_head: dict[str, Any] | None = None,
    ) -> None:
        self._logger = ActionLogger(db_path, audit_key=audit_key)
        self._executors = executors or {}
        self._expected_head = expected_head

    def _verified(self) -> None:
        report = self._logger.verify_report(self._expected_head)
        if not report["ok"]:
            raise ReplayIntegrityError(
                f"audit log does not verify ({report['reason']}); nothing was replayed"
            )

    def _recent_rows(self, limit: int) -> list[dict]:
        """The most recent *limit* entries, oldest first."""
        rows = self._logger._conn.execute(
            "SELECT * FROM (SELECT *, rowid AS _rowid FROM actions "
            "ORDER BY COALESCE(seq, -1) DESC, rowid DESC LIMIT ?) "
            "ORDER BY COALESCE(seq, -1), _rowid",
            (limit,),
        ).fetchall()
        return [dict(row) for row in rows]

    @staticmethod
    def _args(row: dict) -> Any:
        return json.loads(row["args"]) if isinstance(row["args"], str) else row["args"]

    def _not_replayable(self, row: dict) -> str | None:
        if _masked(self._args(row)):
            return "arguments were masked in the log; replaying them would run a different call"
        return None

    def register_executor(self, name: str, func: Callable) -> None:
        self._executors[name] = func

    def dry_run(self, limit: int = 100) -> list[dict]:
        """Show what actions would be replayed without executing."""
        plan = []
        for row in self._recent_rows(limit):
            blocked = bool(row["blocked"])
            reason = self._not_replayable(row)
            plan.append({
                "id": row["id"],
                "tool": row["tool_name"],
                "args": (row["args"] or "")[:100],
                "risk": row["risk"],
                "blocked": blocked,
                "has_executor": row["tool_name"] in self._executors,
                # A blocked call is re-checked but never run.
                "replayable": reason is None and not blocked,
                "reason": reason or ("blocked: checked again, not run" if blocked else None),
            })
        return plan

    def replay_one(self, action_id: str, shield) -> ReplayResult:
        """Replay a single action by its ID."""
        self._verified()
        rows = self._logger._conn.execute(
            "SELECT * FROM actions WHERE id = ?", (action_id,)
        ).fetchall()

        if not rows:
            raise ValueError(f"Action '{action_id}' not found in log")

        row = dict(rows[0])
        return self._replay_row(row, shield)

    def replay_all(self, shield, limit: int = 100) -> ReplayReport:
        """Replay the most recent *limit* logged actions, oldest first, and
        compare with the original results."""
        self._verified()
        rows = self._recent_rows(limit)
        results = []
        matched = 0
        mismatched = 0
        skipped = 0
        reasons: dict[str, str] = {}

        for row in rows:
            tool_name = row["tool_name"]
            if tool_name not in self._executors:
                skipped += 1
                reasons[row["id"]] = f"no executor for '{tool_name}'"
                continue
            why = self._not_replayable(row)
            if why is not None:
                skipped += 1
                reasons[row["id"]] = why
                continue

            result = self._replay_row(row, shield)
            results.append(result)
            if result.match:
                matched += 1
            else:
                mismatched += 1

        return ReplayReport(
            total=len(results),
            matched=matched,
            mismatched=mismatched,
            skipped=skipped,
            results=results,
            skipped_reasons=reasons,
        )

    def _replay_row(self, row: dict, shield) -> ReplayResult:
        tool_name = row["tool_name"]
        original_blocked = bool(row["blocked"])
        original_error = row.get("error")

        args = self._args(row)

        executor = self._executors.get(tool_name)
        if executor is None:
            return ReplayResult(
                action_id=row["id"],
                tool_name=tool_name,
                original_blocked=original_blocked,
                replayed_blocked=False,
                original_error=original_error,
                replayed_error=None,
                match=False,
                details=f"No executor for '{tool_name}'",
            )

        why = self._not_replayable(row)
        if why is not None:
            return ReplayResult(
                action_id=row["id"], tool_name=tool_name,
                original_blocked=original_blocked, replayed_blocked=False,
                original_error=original_error, replayed_error=None,
                match=False, details=f"Not replayed: {why}",
            )
        cost = row.get("cost", 0) or 0
        if original_blocked:
            # Ask the shield again, but never run what was blocked: a policy
            # that has since loosened must not turn replay into execution.
            def executor(*_a: Any, **_k: Any) -> Any:
                raise _NotReplayed("originally blocked; not executed on replay")

            cost = 0

        # Legacy / signature-less captures store positional args as
        # {"args": [...]}; unpack those positionally instead of as kwargs.
        if (
            isinstance(args, dict)
            and set(args.keys()) == {"args"}
            and isinstance(args["args"], list)
        ):
            call_args, call_kwargs = tuple(args["args"]), {}
        else:
            call_args, call_kwargs = (), args

        action = Action(tool_name=tool_name, args=args, cost=cost)
        result = shield.execute(
            action=action,
            func=executor,
            args=call_args,
            kwargs=call_kwargs,
            cost=cost,
            risk_override=None,
        )
        if original_blocked and not result.blocked:
            return ReplayResult(
                action_id=row["id"], tool_name=tool_name,
                original_blocked=True, replayed_blocked=False,
                original_error=original_error, replayed_error=result.error,
                match=False,
                details="Mismatch: originally blocked, now allowed (not executed)",
            )

        match = original_blocked == result.blocked
        if original_error and result.error:
            match = match and True
        elif original_error != (result.error is not None and result.error or None):
            match = False

        details = "OK" if match else (
            f"Mismatch: original_blocked={original_blocked}, "
            f"replayed_blocked={result.blocked}"
        )

        return ReplayResult(
            action_id=row["id"],
            tool_name=tool_name,
            original_blocked=original_blocked,
            replayed_blocked=result.blocked,
            original_error=original_error,
            replayed_error=result.error,
            match=match,
            details=details,
        )

    def close(self) -> None:
        self._logger.close()
