"""A cost or budget that is not a real, non-negative amount must not switch
the budget limit off: it is refused, and a call carrying one does not run."""

from __future__ import annotations

import math

import pytest

from warderbox import WarderBox
from warderbox.budget import BudgetTracker
from warderbox.policy import load_policy

BAD = [math.nan, -5.0, -0.01, math.inf, -math.inf]


@pytest.mark.parametrize("budget", [math.nan, -1.0, math.inf, -math.inf, "5", True])
def test_invalid_budget_is_refused(budget):
    with pytest.raises((ValueError, TypeError)):
        BudgetTracker(budget=budget)
    with pytest.raises((ValueError, TypeError)):
        WarderBox(budget=budget)


@pytest.mark.parametrize("budget", [None, 0, 0.0, 1, 2.5])
def test_valid_budgets_are_accepted(budget):
    assert BudgetTracker(budget=budget).budget == budget


@pytest.mark.parametrize("cost", BAD)
def test_tool_declared_with_invalid_cost_is_refused(cost):
    shield = WarderBox(budget=1.0)
    with pytest.raises(ValueError):
        @shield.tool(cost=cost)
        def call() -> str:
            return "ok"


@pytest.mark.parametrize("cost", BAD)
def test_invalid_cost_at_call_time_blocks_and_keeps_the_limit(cost):
    shield = WarderBox(budget=1.0)
    ran: list[int] = []

    @shield.tool(cost=0.4)
    def call() -> str:
        ran.append(1)
        return "ok"

    from warderbox.action import Action

    result = shield.execute(Action("call", {}), lambda: ran.append(1), cost=cost)
    assert result.blocked
    assert ran == []
    # The limit still holds afterwards.
    outcomes = [call().blocked for _ in range(5)]
    assert outcomes == [False, False, True, True, True]
    assert shield._budget.spent == pytest.approx(0.8)


@pytest.mark.parametrize("cost", BAD)
def test_tracker_refuses_invalid_reservations_and_records(cost):
    bt = BudgetTracker(budget=1.0)
    with pytest.raises(ValueError):
        bt.reserve("a", "t", cost)
    with pytest.raises(ValueError):
        bt.record("a", "t", cost)
    assert bt.spent == 0.0
    assert bt.reserved == 0.0


@pytest.mark.parametrize("actual", BAD)
def test_invalid_commit_cost_is_refused(actual):
    bt = BudgetTracker(budget=1.0)
    res = bt.reserve("a", "t", 0.4)
    with pytest.raises(ValueError):
        bt.commit(res.reservation_id, actual_cost=actual)


@pytest.mark.parametrize("actual", BAD)
def test_invalid_reconcile_is_refused_and_keeps_the_limit(actual):
    shield = WarderBox(budget=1.0)

    @shield.tool(cost=0.4)
    def call() -> str:
        return "ok"

    first = call()
    with pytest.raises(ValueError):
        shield.reconcile_cost(first.action.id, actual)
    assert shield._budget.spent == pytest.approx(0.4)
    assert [call().blocked for _ in range(3)] == [False, True, True]


def test_valid_reconcile_still_works():
    shield = WarderBox(budget=1.0)

    @shield.tool(cost=0.4)
    def call() -> str:
        return "ok"

    first = call()
    assert shield.reconcile_cost(first.action.id, 0.1) is True
    assert shield._budget.spent == pytest.approx(0.1)


@pytest.mark.parametrize("value", [math.nan, -1, "lots"])
def test_policy_with_invalid_budget_is_refused(value):
    with pytest.raises((ValueError, TypeError)):
        WarderBox.from_config({"budget": value})


def test_policy_nan_budget_from_json_text_is_refused(tmp_path):
    path = tmp_path / "p.json"
    path.write_text('{"budget": NaN}')
    with pytest.raises(ValueError):
        load_policy(path)


@pytest.mark.parametrize("actual", [math.nan, -10.0])
def test_unusable_actual_cost_reports_keep_the_declared_cost(actual):
    shield = WarderBox(budget=1.0)

    @shield.tool(cost=0.4, actual_cost=lambda out: actual)
    def call() -> str:
        return "ok"

    assert [call().blocked for _ in range(3)] == [False, False, True]
