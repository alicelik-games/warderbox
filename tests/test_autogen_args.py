"""AutoGen wrappers must show the rule engine every argument the function
receives, however the call mixes positional and keyword arguments."""

from __future__ import annotations

from warderbox import WarderBox
from warderbox.integrations.autogen import shield_autogen_functions


def _wrapped():
    ran: list[str] = []

    def run_sql(query, dry_run=False):
        ran.append(query)
        return "done"

    shield = WarderBox()
    return shield, shield_autogen_functions(shield, {"run_sql": run_sql})["run_sql"], ran


def test_positional_sql_with_a_keyword_argument_is_blocked():
    _, run_sql, ran = _wrapped()

    out = run_sql("DROP TABLE users", dry_run=False)

    assert out.startswith("[BLOCKED]")
    assert ran == []


def test_keyword_and_positional_calls_are_still_blocked():
    _, run_sql, ran = _wrapped()

    assert run_sql(query="DROP TABLE users").startswith("[BLOCKED]")
    assert run_sql("DROP TABLE users").startswith("[BLOCKED]")
    assert ran == []


def test_arguments_are_recorded_under_their_parameter_names():
    shield, run_sql, ran = _wrapped()

    assert run_sql("SELECT 1", dry_run=True) == "done"

    assert ran == ["SELECT 1"]
    assert shield.last_result().action.args == {"query": "SELECT 1", "dry_run": True}
