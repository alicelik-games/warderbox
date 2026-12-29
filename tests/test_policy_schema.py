"""A policy file means exactly what it says: misspelled keys, wrong types and
rules that would match everything are refused when it is loaded, instead of
silently leaving a protection out."""

from __future__ import annotations

import json
import math

import pytest

from warderbox import WarderBox
from warderbox.action import Action, RiskLevel
from warderbox.policy import load_policy, validate_policy

GOOD_RULE = {
    "name": "no_rm", "match": {"args_contain": "rm -rf"}, "risk": "critical",
    "reason": "no rm",
}


def _write(tmp_path, config, name="p.json"):
    path = tmp_path / name
    path.write_text(json.dumps(config))
    return path


def _issues(tmp_path, config):
    return validate_policy(_write(tmp_path, config))


@pytest.mark.parametrize("config, needle", [
    ({"rule": [GOOD_RULE]}, "rule"),
    ({"budjet": 5}, "budjet"),
    ({"webhook": [{"url": "https://example.com"}]}, "webhook"),
    ({"tool_limit": {"send_email": {"rpm": 5}}}, "tool_limit"),
])
def test_unknown_top_level_keys_are_refused(tmp_path, config, needle):
    issues = _issues(tmp_path, config)
    assert any(needle in i and "unknown" in i for i in issues), issues
    with pytest.raises(ValueError):
        load_policy(_write(tmp_path, config))


def test_unknown_key_names_the_likely_intended_key(tmp_path):
    issues = _issues(tmp_path, {"budjet": 5})
    assert any("budget" in i for i in issues)


@pytest.mark.parametrize("match", [
    {"arg_regex": "prod"},
    {"args_contains": "secret"},
    {},
    {"args_regex": ""},
    {"args_contain": ""},
    {"tool_in": []},
    {"args_regex": "("},
    {"tool": 5},
    {"tool_in": "send_email"},
])
def test_bad_rule_matches_are_refused(tmp_path, match):
    rule = {**GOOD_RULE, "match": match}
    assert _issues(tmp_path, {"rules": [rule]})
    with pytest.raises(ValueError):
        load_policy(_write(tmp_path, {"rules": [rule]}))


@pytest.mark.parametrize("rule", [
    {**GOOD_RULE, "risk": "CRITICAL!"},
    {**GOOD_RULE, "risks": "critical"},
    {**GOOD_RULE, "reason": 5},
    "not a rule",
])
def test_bad_rules_are_refused(tmp_path, rule):
    assert _issues(tmp_path, {"rules": [rule]})


@pytest.mark.parametrize("limits", [
    {"send_email": {"rpm": "5"}},
    {"send_email": {"rpm": 0}},
    {"send_email": {"rpm": -1}},
    {"send_email": {"rpm": True}},
    {"send_email": {"rmp": 5}},
    {"send_email": {}},
    {"send_email": 5},
])
def test_bad_tool_limits_are_refused(tmp_path, limits):
    assert _issues(tmp_path, {"tool_limits": limits})
    with pytest.raises(ValueError):
        load_policy(_write(tmp_path, {"tool_limits": limits}))


@pytest.mark.parametrize("key, value", [
    ("global_rpm", "60"), ("global_rpm", 0), ("global_rph", "x"), ("global_rph", True),
    ("budget", -1), ("auto_snapshot", "yes"), ("max_snapshots", -5), ("db_path", 5),
    ("mode", "prod"), ("rules", {"a": 1}), ("webhooks", "https://x"),
])
def test_bad_values_are_refused(tmp_path, key, value):
    assert _issues(tmp_path, {key: value})


def test_nan_budget_is_refused(tmp_path):
    path = tmp_path / "p.json"
    path.write_text('{"budget": NaN}')
    assert validate_policy(path)


@pytest.mark.parametrize("hook", [
    {"url": "https://example.com", "events": ["action_block"]},
    {"url": "https://example.com", "event": ["action_blocked"]},
    {"url": "https://example.com", "events": "action_blocked"},
    {"url": "https://example.com", "headers": {"X": 5}},
    {"events": ["action_blocked"]},
])
def test_bad_webhooks_are_refused(tmp_path, hook):
    assert _issues(tmp_path, {"webhooks": [hook]})


@pytest.mark.parametrize("state", [
    {"backend": "sqlite", "paht": "s.db"},
    {"backend": "sqlite", "path": "s.db", "ttl": 5},
])
def test_bad_state_sections_are_refused(tmp_path, state):
    assert _issues(tmp_path, {"state": state})


def test_from_config_refuses_the_same_mistakes():
    with pytest.raises(ValueError, match="budjet"):
        WarderBox.from_config({"budjet": 5})
    with pytest.raises(ValueError):
        WarderBox.from_config({"rules": [{**GOOD_RULE, "match": {"arg_regex": "x"}}]})


def test_the_shipped_example_policy_loads(tmp_path):
    from pathlib import Path

    example = Path(__file__).resolve().parent.parent / "examples" / "policy.json"
    assert validate_policy(example) == []
    config = json.loads(example.read_text())
    config.pop("db_path", None)
    shield = WarderBox.from_config(config)
    assert shield._idempotency is not None


def test_a_full_valid_policy_loads_and_works(tmp_path):
    config = {
        "budget": 5, "mode": "production", "auto_snapshot": True, "max_snapshots": 10,
        "global_rpm": 60, "global_rph": 600,
        "tool_limits": {"send_email": {"rpm": 5, "rph": 20}},
        "rules": [GOOD_RULE, {"name": "t", "match": {"tool_in": ["a", "b"]}, "risk": "high"}],
        "webhooks": [{"url": "https://example.com/h", "events": ["action_blocked"],
                      "headers": {"X-Token": "t"}}],
        "namespace": "ns",
        "idempotency": {"ttl": 600, "tools": ["send_email"]},
    }
    assert _issues(tmp_path, config) == []
    shield = load_policy(_write(tmp_path, config))
    assert shield._rules.evaluate(Action("shell", {"cmd": "rm -rf /"}))[0] == RiskLevel.CRITICAL
    assert shield._idempotency.is_protected("send_email")
    assert shield._idempotency.ttl_for("send_email") == 600


@pytest.mark.parametrize("section", [
    {"tools": ["send_email"]},
    {"enabled": True, "tools": ["send_email"]},
    {"tools": {"send_payment": {"ttl": 86400}, "send_email": {}}},
])
def test_idempotency_sections_load(tmp_path, section):
    shield = load_policy(_write(tmp_path, {"idempotency": section}))
    assert shield._idempotency is not None


def test_idempotency_per_tool_ttl_from_policy(tmp_path):
    shield = load_policy(_write(tmp_path, {"idempotency": {
        "ttl": 60, "tools": {"send_payment": {"ttl": 86400}, "send_email": {}},
    }}))
    assert shield._idempotency.ttl_for("send_payment") == 86400
    assert shield._idempotency.ttl_for("send_email") == 60


def test_disabled_idempotency_section_sets_nothing(tmp_path):
    shield = load_policy(_write(tmp_path, {"idempotency": {"enabled": False}}))
    assert shield._idempotency is None


@pytest.mark.parametrize("section", [
    {"enabled": True},
    {"tools": []},
    {"tools": ["a"], "ttl": 0},
    {"tools": ["a"], "ttl": math.inf},
    {"tools": {"a": {"tll": 5}}},
    {"tools": ["a"], "enable": True},
    {"tools": ["a"], "enabled": "yes"},
    "on",
])
def test_bad_idempotency_sections_are_refused(tmp_path, section):
    assert _issues(tmp_path, {"idempotency": section})
