"""Approval history stays bounded in long-running processes while the counts
in stats() still cover every decision; the parameter that never did anything
says so instead of suggesting low-risk calls skip approval."""

from __future__ import annotations

import warnings

import pytest

from warderbox import ApprovalManager


def _decide(manager: ApprovalManager, approve: bool) -> None:
    def on_request(request_id, **_):
        if approve:
            manager.approve(request_id, approver="ops")
        else:
            manager.deny(request_id, approver="ops")

    manager._on_request = on_request
    manager.request_approval("send_payment", {"amount": 1})


def test_history_is_bounded_but_stats_count_everything():
    manager = ApprovalManager(default_timeout=2, max_history=5)
    manager.require_approval("send_payment")
    for i in range(12):
        _decide(manager, approve=i % 3 != 0)

    assert len(manager.history) == 5
    stats = manager.stats()
    assert stats["total_requests"] == 12
    assert stats["approved"] == 8
    assert stats["denied"] == 4


def test_auto_approve_low_risk_warns_and_changes_nothing():
    with pytest.warns(DeprecationWarning, match="no effect"):
        manager = ApprovalManager(default_timeout=0.2, auto_approve_low_risk=True)
    manager.require_approval("send_payment")
    result = manager.request_approval("send_payment", {"amount": 1})
    assert result.approved is False  # still asked a person (and timed out)


def test_default_construction_does_not_warn():
    with warnings.catch_warnings():
        warnings.simplefilter("error")
        ApprovalManager()
