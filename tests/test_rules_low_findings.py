"""UPDATEs whose WHERE is a constant that is always true, and bulk sizes given
as text, floats or long lists, are rated like their plain forms."""

from __future__ import annotations

import pytest

from warderbox.action import Action, RiskLevel
from warderbox.rules import RuleEngine


def _risk(tool: str, args) -> RiskLevel:
    return RuleEngine().evaluate(Action(tool, args))[0]


@pytest.mark.parametrize("where", [
    "1<>0", "1 != 2", "2 > 1", "0 < 1", "1 >= 1", "3 <= 4", "'a' <> 'b'",
    "'x' = 'x'", "(1 <> 0)", "id = 5 OR 1 <> 0", "1.5 > 1",
])
def test_always_true_constant_where_is_high(where):
    sql = f"UPDATE users SET role = 'admin' WHERE {where}"
    assert _risk("run_sql", {"query": sql}) == RiskLevel.HIGH
    assert _risk("shell", {"cmd": f"psql -c \"{sql}\""}) == RiskLevel.HIGH


@pytest.mark.parametrize("where", [
    "1 <> 1", "2 < 1", "id = 5", "id > 1000", "amount > 100", "amount > 0.5",
    "id >= 10", "deleted_at IS NULL", "deleted_at IS NOT NULL AND tenant_id = 3",
    "id > 0 AND tenant_id = 3", "1 = 1 AND id = 5", "1 <> 0 AND id = 5",
])
def test_real_or_false_filters_stay_low(where):
    sql = f"UPDATE users SET role = 'admin' WHERE {where}"
    assert _risk("run_sql", {"query": sql}) == RiskLevel.LOW


# A lone "col IS NOT NULL" or "col > 0" usually means every row (an id
# column); it may be a real filter, so it goes to HIGH (approval), not CRITICAL.
@pytest.mark.parametrize("where", [
    "id IS NOT NULL", "users.id IS NOT NULL", "(id IS NOT NULL)", "id > 0",
    "id >= 0", "id > -1", "id >= -5", "id>0", "0 < id", "0 <= id", "-1 < id",
    "id = 5 OR id IS NOT NULL", "id = 5 OR id > 0",
])
def test_broad_single_filter_is_high(where):
    sql = f"UPDATE users SET role = 'admin' WHERE {where}"
    assert _risk("run_sql", {"query": sql}) == RiskLevel.HIGH
    assert _risk("shell", {"cmd": f"psql -c \"{sql}\""}) == RiskLevel.HIGH
    assert _risk("db", {"query": sql}) == RiskLevel.HIGH


@pytest.mark.parametrize("args", [
    {"count": "500"}, {"limit": 500.0}, {"limit": " 250 "}, {"count": 101.5},
    {"ids": list(range(500))}, {"recipients": [f"u{i}" for i in range(150)]},
    {"payload": {"records": [{"n": i} for i in range(101)]}},
    {"items": tuple(range(200))},
])
def test_bulk_sizes_in_any_form_are_high(args):
    assert _risk("process", args) == RiskLevel.HIGH


@pytest.mark.parametrize("args", [
    {"count": "50"}, {"limit": 100.0}, {"count": "lots"}, {"ids": list(range(100))},
    {"history": [f"m{i}" for i in range(500)]}, {"count": True}, {"limit": float("nan")},
])
def test_small_or_unrelated_values_stay_low(args):
    assert _risk("process", args) == RiskLevel.LOW


@pytest.mark.parametrize("where, expected", [
    ("1<>0", RiskLevel.HIGH), ("2 > 1", RiskLevel.HIGH), ("'a' <> 'b'", RiskLevel.HIGH),
    ("1 <> 1", RiskLevel.LOW), ("id = 5", RiskLevel.LOW), ("id > 0", RiskLevel.HIGH),
    ("id IS NOT NULL", RiskLevel.HIGH), ("0 < id", RiskLevel.HIGH),
    ("id > 1000", RiskLevel.LOW), ("id > 0 AND tenant_id = 3", RiskLevel.LOW),
])
def test_same_ratings_without_sqlglot(monkeypatch, where, expected):
    from warderbox import rules

    monkeypatch.setattr(rules, "_ast_labels", lambda text: set())
    rules._classify_sql.cache_clear()
    try:
        sql = f"UPDATE users SET role = 'admin' WHERE {where}"
        assert _risk("run_sql", {"query": sql}) == expected
    finally:
        rules._classify_sql.cache_clear()


@pytest.mark.parametrize("codec", ["utf-16-le", "utf-16-be", "utf-16"])
def test_utf16_bytes_are_read(codec):
    data = "DROP TABLE users".encode(codec)
    assert _risk("run_sql", {"query": data}) == RiskLevel.CRITICAL
    assert _risk("shell", {"payload": data}) == RiskLevel.CRITICAL


def test_utf16_harmless_bytes_stay_low():
    assert _risk("store", {"blob": "hello world".encode("utf-16")}) == RiskLevel.LOW


@pytest.mark.parametrize("where", [
    "'a' = 'a'", "'x' <> 'y'", "id = 5 OR 'a' = 'a'", "name = 'bob' OR 1 = 1",
])
def test_string_tautology_in_untyped_field(where):
    query = f"UPDATE users SET admin = 1 WHERE {where}"
    assert _risk("db", {"query": query}) == RiskLevel.HIGH
    assert _risk("db", {"payload": query + "; SELECT 1"}) == RiskLevel.HIGH


@pytest.mark.parametrize("where", ["name = 'bob'", "'a' = 'b'", "id = 5 AND 'a' = 'a'"])
def test_real_string_filters_in_untyped_field_stay_low(where):
    assert _risk("db", {"query": f"UPDATE users SET admin = 1 WHERE {where}"}) == RiskLevel.LOW
