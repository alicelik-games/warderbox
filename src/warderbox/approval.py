"""Human-in-the-loop approval workflows for AI agent actions.

Provides configurable approval gates that pause execution until a human
approves or denies the action. Supports timeout with auto-deny, callback-
based approval, and escalation chains.

Usage:
    approver = ApprovalManager(
        default_timeout=30.0,
        on_approval_request=my_callback,
    )

    # Register tool-specific policies
    approver.require_approval("send_email", timeout=60.0)
    approver.require_approval("delete_record", auto_deny=True)

    # Check in shield flow
    decision = approver.request_approval(action)
    if decision.approved:
        execute(action)
"""

from __future__ import annotations

import threading
import time
import warnings
from collections import Counter, deque
from dataclasses import dataclass
from enum import Enum

_RISK_RANK = {"LOW": 0, "MEDIUM": 1, "HIGH": 2, "CRITICAL": 3}


def _risk_rank(level: str) -> int:
    return _RISK_RANK.get(str(level).upper(), 0)


class ApprovalDecision(Enum):
    APPROVED = "approved"
    DENIED = "denied"
    TIMEOUT = "timeout"
    ESCALATED = "escalated"
    NOT_REQUIRED = "not_required"


@dataclass
class ApprovalResult:
    decision: ApprovalDecision
    tool_name: str
    approver: str | None = None
    reason: str | None = None
    elapsed: float = 0.0
    # Set when on_approval_request raised: nobody may have been asked.
    notify_error: str | None = None

    @property
    def approved(self) -> bool:
        return self.decision in (
            ApprovalDecision.APPROVED,
            ApprovalDecision.NOT_REQUIRED,
        )


@dataclass
class ApprovalPolicy:
    timeout: float = 30.0
    auto_deny_on_timeout: bool = True
    escalate_to: callable | None = None
    required_for_risk: str | None = None
    # CRITICAL calls to this tool go to a person instead of being blocked.
    # Off unless require_approval(..., allow_critical=True) set it.
    allow_critical: bool = False


class ApprovalManager:
    """Manages human-in-the-loop approval for agent actions."""

    def __init__(
        self,
        default_timeout: float = 30.0,
        on_approval_request: callable | None = None,
        auto_approve_low_risk: bool | None = None,
        max_history: int = 10_000,
    ) -> None:
        if auto_approve_low_risk is not None:
            # It never did anything: a tool named in require_approval() always
            # asks, whatever the call's risk. Kept so existing code still runs.
            warnings.warn(
                "ApprovalManager(auto_approve_low_risk=...) has no effect and will "
                "be removed: tools named in require_approval() always ask a person.",
                DeprecationWarning,
                stacklevel=2,
            )
        self._default_timeout = default_timeout
        self._on_request = on_approval_request
        self._auto_approve_low = auto_approve_low_risk
        self._policies: dict[str, ApprovalPolicy] = {}
        self._pending: dict[str, threading.Event] = {}
        self._decisions: dict[str, ApprovalResult] = {}
        # Recent decisions only; the counts in stats() cover every decision.
        self._history: deque[ApprovalResult] = deque(maxlen=max_history)
        self._counts: Counter[str] = Counter()
        self._lock = threading.Lock()

    def require_approval(
        self,
        tool_name: str,
        timeout: float | None = None,
        auto_deny: bool = True,
        escalate_to: callable | None = None,
        allow_critical: bool = False,
    ) -> None:
        """Ask a person before *tool_name* runs.

        CRITICAL calls (destructive SQL, custom critical rules) are blocked
        outright even here. ``allow_critical=True`` sends them to a person
        instead, for this tool only: they run only after ``approve()`` names
        an approver, and a timeout, a denial or a missing approval manager
        still blocks them. It cannot be combined with ``escalate_to``, which
        can approve without anyone being asked.
        """
        if allow_critical and escalate_to is not None:
            raise ValueError(
                f"require_approval('{tool_name}'): allow_critical=True cannot be "
                f"combined with escalate_to; a CRITICAL call must be approved "
                f"by a person through approve()"
            )
        self._policies[tool_name] = ApprovalPolicy(
            timeout=timeout or self._default_timeout,
            auto_deny_on_timeout=auto_deny,
            escalate_to=escalate_to,
            allow_critical=bool(allow_critical),
        )

    def allows_critical(self, tool_name: str) -> bool:
        """Whether CRITICAL calls to *tool_name* may be sent for approval."""
        with self._lock:
            policy = self._policies.get(tool_name)
        return bool(policy and policy.allow_critical)

    def require_approval_for_risk(
        self,
        risk_level: str,
        timeout: float | None = None,
        auto_deny: bool = True,
    ) -> None:
        """Ask a person before any call at or above *risk_level*. CRITICAL
        calls stay blocked: only ``require_approval(tool, allow_critical=True)``
        sends them for approval, one named tool at a time."""
        policy = ApprovalPolicy(
            timeout=timeout or self._default_timeout,
            auto_deny_on_timeout=auto_deny,
            required_for_risk=risk_level.upper(),
        )
        self._policies[f"__risk__{risk_level.upper()}"] = policy

    def needs_approval(self, tool_name: str, risk_level: str = "LOW") -> bool:
        if tool_name in self._policies:
            return True
        current = _risk_rank(risk_level)
        return any(
            policy.required_for_risk is not None
            and _risk_rank(policy.required_for_risk) <= current
            for policy in self._policies.values()
        )

    def _risk_policy(self, risk_level: str) -> ApprovalPolicy | None:
        """Pick the strictest applicable risk threshold at or below *risk_level*."""
        current = _risk_rank(risk_level)
        candidates = [
            policy for policy in self._policies.values()
            if policy.required_for_risk is not None
            and _risk_rank(policy.required_for_risk) <= current
        ]
        if not candidates:
            return None
        return max(
            candidates,
            key=lambda policy: _risk_rank(policy.required_for_risk or "LOW"),
        )

    def request_approval(
        self,
        tool_name: str,
        args: dict | None = None,
        risk_level: str = "LOW",
        action_id: str | None = None,
    ) -> ApprovalResult:
        if not self.needs_approval(tool_name, risk_level):
            result = ApprovalResult(
                decision=ApprovalDecision.NOT_REQUIRED,
                tool_name=tool_name,
            )
            return result

        policy = self._policies.get(tool_name)
        if not policy:
            policy = self._risk_policy(risk_level) or ApprovalPolicy()

        request_id = action_id or f"{tool_name}_{time.time()}"

        event = threading.Event()
        with self._lock:
            self._pending[request_id] = event

        notify_error = None
        if self._on_request:
            try:
                self._on_request(
                    request_id=request_id,
                    tool_name=tool_name,
                    args=args or {},
                    risk_level=risk_level,
                )
            except Exception as e:
                # The request keeps waiting: someone may still answer through
                # pending_requests. The failure is recorded on the decision so
                # a denial caused by it can be told apart from a real "no".
                notify_error = f"{type(e).__name__}: {e}"

        start = time.time()
        approved = event.wait(timeout=policy.timeout)
        elapsed = time.time() - start

        with self._lock:
            self._pending.pop(request_id, None)

            if request_id in self._decisions:
                result = self._decisions.pop(request_id)
                result.tool_name = tool_name
                result.elapsed = elapsed
            elif approved:
                result = ApprovalResult(
                    decision=ApprovalDecision.APPROVED,
                    tool_name=tool_name,
                    elapsed=elapsed,
                )
            else:
                if policy.escalate_to:
                    try:
                        escalation = policy.escalate_to(
                            tool_name=tool_name,
                            args=args,
                            risk_level=risk_level,
                        )
                        if escalation:
                            result = ApprovalResult(
                                decision=ApprovalDecision.APPROVED,
                                tool_name=tool_name,
                                approver="escalation",
                                elapsed=elapsed,
                            )
                        else:
                            result = ApprovalResult(
                                decision=ApprovalDecision.ESCALATED,
                                tool_name=tool_name,
                                reason="Escalation denied",
                                elapsed=elapsed,
                            )
                    except Exception:
                        result = ApprovalResult(
                            decision=ApprovalDecision.DENIED,
                            tool_name=tool_name,
                            reason="Escalation failed",
                            elapsed=elapsed,
                        )
                elif policy.auto_deny_on_timeout:
                    result = ApprovalResult(
                        decision=ApprovalDecision.TIMEOUT,
                        tool_name=tool_name,
                        reason=f"Approval timed out after {policy.timeout}s",
                        elapsed=elapsed,
                    )
                else:
                    # auto_deny_on_timeout=False is not "approve"; it means
                    # a human must still review the pending action. Surface
                    # this explicitly so callers can route it to a queue
                    # instead of silently treating it as a denial.
                    result = ApprovalResult(
                        decision=ApprovalDecision.ESCALATED,
                        tool_name=tool_name,
                        reason=(
                            "Approval timed out; auto-deny disabled, "
                            "manual review required"
                        ),
                        elapsed=elapsed,
                    )

        if notify_error is not None:
            result.notify_error = notify_error
            if not result.approved:
                note = f"approval request could not be sent ({notify_error})"
                result.reason = f"{result.reason}; {note}" if result.reason else note
        with self._lock:
            self._history.append(result)
            self._counts["total"] += 1
            self._counts[f"decision:{result.decision.value}"] += 1
            if result.approved:
                self._counts["approved"] += 1
        return result

    def approve(
        self,
        request_id: str,
        approver: str | None = None,
        reason: str | None = None,
    ) -> bool:
        with self._lock:
            event = self._pending.get(request_id)
            if not event:
                return False
            self._decisions[request_id] = ApprovalResult(
                decision=ApprovalDecision.APPROVED,
                tool_name="",
                approver=approver,
                reason=reason,
            )
            event.set()
            return True

    def deny(
        self,
        request_id: str,
        approver: str | None = None,
        reason: str | None = None,
    ) -> bool:
        with self._lock:
            event = self._pending.get(request_id)
            if not event:
                return False
            self._decisions[request_id] = ApprovalResult(
                decision=ApprovalDecision.DENIED,
                tool_name="",
                approver=approver,
                reason=reason,
            )
            event.set()
            return True

    @property
    def pending_count(self) -> int:
        with self._lock:
            return len(self._pending)

    def pending_requests(self) -> list[str]:
        """Return the ids of approval requests currently awaiting a decision."""
        with self._lock:
            return list(self._pending.keys())

    @property
    def history(self) -> list[ApprovalResult]:
        """The most recent decisions (``max_history`` of them)."""
        with self._lock:
            return list(self._history)

    def stats(self) -> dict:
        with self._lock:
            counts = dict(self._counts)
        return {
            "total_requests": counts.get("total", 0),
            "approved": counts.get("approved", 0),
            "denied": counts.get(f"decision:{ApprovalDecision.DENIED.value}", 0),
            "timed_out": counts.get(f"decision:{ApprovalDecision.TIMEOUT.value}", 0),
            "pending": self.pending_count,
        }
