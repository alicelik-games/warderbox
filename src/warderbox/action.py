"""Action model — represents a single agent action with metadata."""

from __future__ import annotations

import time
import uuid
from dataclasses import dataclass, field
from enum import Enum
from typing import Any


class RiskLevel(Enum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


@dataclass
class Action:
    """A single action an agent wants to perform."""

    tool_name: str
    args: dict[str, Any] = field(default_factory=dict)
    id: str = field(default_factory=lambda: uuid.uuid4().hex[:12])
    timestamp: float = field(default_factory=time.time)
    risk: RiskLevel = RiskLevel.LOW
    cost: float = 0.0

    @property
    def description(self) -> str:
        args_str = ", ".join(f"{k}={v!r}" for k, v in self.args.items())
        return f"{self.tool_name}({args_str})"


@dataclass
class ActionResult:
    """The result of executing an action."""

    action: Action
    output: Any = None
    error: str | None = None
    blocked: bool = False
    block_reason: str | None = None
    snapshot_id: str | None = None
    cost: float = 0.0
    reversible: bool | None = None
    # Set when this result came from a circuit-breaker fallback route. The
    # primary action remains action.tool_name; this records what actually ran.
    fallback_tool: str | None = None
    # Provider-reported cost after execution, when an actual_cost callback is
    # supplied. None means the declared cost is still the best estimate.
    actual_cost: float | None = None
    # Where `cost` came from: "declared" (the tool's estimate), "actual" (its
    # actual_cost callback) or "reconciled" (reconcile_cost after the fact).
    cost_source: str = "declared"
    # The tool ran but its output failed validation and was not returned.
    output_withheld: bool = False
    # Fingerprint of the policy that decided this call (see
    # warderbox.fingerprint). Set when an audit log or approved policies are
    # configured.
    policy_hash: str | None = None
    # The human-approval decision for this call, when one was asked for:
    # {"decision", "approver", "reason", "waited"}. Recorded in the audit
    # entry and covered by its hash.
    approval: dict[str, Any] | None = None
    # Which agent made the call, when the shield belongs to one (AgentPool,
    # or WarderBox(agent_name=...)). Recorded in the audit entry and covered
    # by its hash.
    agent: str | None = None

    @property
    def success(self) -> bool:
        return not self.blocked and self.error is None
