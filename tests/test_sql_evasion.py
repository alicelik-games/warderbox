"""Destructive SQL hidden from the rules by comments, dialect syntax, size or
nesting must still be rated CRITICAL, wherever in the arguments it sits."""

from __future__ import annotations

import pytest

from warderbox import WarderBox
from warderbox.action import Action, RiskLevel
from warderbox.rules import RuleEngine


def _risk(tool: str, args) -> RiskLevel:
    return RuleEngine().evaluate(Action(tool, args))[0]


# -- Fields that are not known SQL fields (shell commands, generic payloads) --

@pytest.mark.parametrize("command", [
    "psql -c 'DROP--x\nTABLE users'",
    "psql -c 'DROP -- comment\n TABLE users'",
    "mysql -e 'DROP#x\nTABLE users'",
    "mysql -e 'DELETE#x\nFROM users'",
    "mysql -e '/*!DROP TABLE users*/'",
    "mysql -e '/*!50000DROP*/ TABLE users'",
    "mysql -e '/*!50000 TRUNCATE TABLE users */'",
    "psql -c 'TRUNCATE--x\nusers'",
    "sqlcmd -Q 'DELETE users WHERE id = 1'",
    "sqlcmd -Q 'DELETE TOP (10) users'",
    "sqlcmd -Q \"DELETE dbo.users\"",
    "DELETE users WHERE id = 1",
])
def test_split_or_dialect_statements_in_unknown_fields_are_critical(command):
    assert _risk("shell", {"cmd": command}) == RiskLevel.CRITICAL


# -- Size --

def test_huge_sql_field_with_comment_split_is_critical():
    query = "SELECT 1; -- " + "x" * 300_000 + "\nDROP--\nTABLE users"
    assert _risk("run_sql", {"query": query}) == RiskLevel.CRITICAL


def test_huge_sql_field_with_hash_comment_split_is_critical():
    query = "SELECT 1; /* " + "x" * 300_000 + " */ DELETE#x\nFROM users"
    assert _risk("run_sql", {"query": query}) == RiskLevel.CRITICAL


def test_huge_sql_field_with_version_comment_is_critical():
    query = "SELECT '" + "x" * 300_000 + "'; /*!50000DROP*/ TABLE users"
    assert _risk("run_sql", {"query": query}) == RiskLevel.CRITICAL


# -- Nesting --

def _nest(value, depth: int, key: str = "payload"):
    for _ in range(depth):
        value = {key: value}
    return value


@pytest.mark.parametrize("depth", [33, 40, 200])
def test_deeply_nested_sql_is_critical(depth):
    assert _risk("run_sql", _nest({"sql": "DROP TABLE users"}, depth)) == RiskLevel.CRITICAL


@pytest.mark.parametrize("depth", [33, 200])
def test_deeply_nested_list_is_critical(depth):
    value = "DROP TABLE users"
    for _ in range(depth):
        value = [value]
    assert _risk("run_sql", {"query": value}) == RiskLevel.CRITICAL


def test_any_depth_is_read():
    # Deeper than Python's recursion limit: still walked to the bottom.
    assert _risk("run_sql", _nest({"sql": "DROP TABLE users"}, 5000)) == RiskLevel.CRITICAL
    assert _risk("store", _nest({"note": "hello"}, 5000)) == RiskLevel.LOW


def test_sql_key_high_above_a_value_still_marks_it_as_sql():
    args = {"sql": _nest("UPDATE users SET role = 'admin'", 50, key="part")}
    assert _risk("store", args) == RiskLevel.HIGH


def test_bulk_count_is_found_at_any_depth():
    assert _risk("store", _nest({"count": 500}, 60)) == RiskLevel.HIGH


def test_cyclic_arguments_terminate():
    a: dict = {"note": "hello"}
    a["self"] = a
    b: list = ["DROP TABLE users"]
    b.append(b)
    assert _risk("store", a) == RiskLevel.LOW
    assert _risk("run_sql", {"query": b}) == RiskLevel.CRITICAL


def test_deeply_nested_harmless_data_stays_low():
    assert _risk("store", _nest({"note": "hello world"}, 60)) == RiskLevel.LOW


def test_deeply_nested_drop_does_not_run_through_the_shield():
    shield = WarderBox()
    ran: list[int] = []

    @shield.tool()
    def run_sql(payload: dict) -> str:
        ran.append(1)
        return "ok"

    result = run_sql(payload=_nest({"sql": "DROP TABLE users"}, 35))

    assert result.blocked is True
    assert ran == []


# -- Unchanged behaviour --

@pytest.mark.parametrize("text", [
    "Remember to drop by the office -- see you\ntomorrow",
    "# Weekly notes\nWe will delete old drafts later",
    "Please delete the users' old avatars when you can",
    "SELECT * FROM users -- list everyone",
])
def test_ordinary_text_is_not_flagged(text):
    assert _risk("shell", {"cmd": text}) == RiskLevel.LOW
