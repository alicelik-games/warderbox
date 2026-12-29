"""add_protected_tool(tool, ttl=...) sets how long that tool's calls are
remembered; other tools keep the default."""

from __future__ import annotations

import math
import time

import pytest

from warderbox import WarderBox
from warderbox.idempotency import DedupeResult, IdempotencyGuard


def _later(monkeypatch, seconds: float) -> None:
    now = time.time() + seconds
    monkeypatch.setattr(time, "time", lambda: now)


def test_tool_ttl_outlives_the_default(monkeypatch):
    guard = IdempotencyGuard(default_ttl=3600)
    guard.add_protected_tool("send_payment", ttl=86400)
    shield = WarderBox()
    shield.set_idempotency(guard)
    sent: list[int] = []

    @shield.tool()
    def send_payment(to: str, amount: int) -> str:
        sent.append(amount)
        return "sent"

    assert send_payment(to="supplier", amount=100).success
    _later(monkeypatch, 2 * 3600)
    again = send_payment(to="supplier", amount=100)

    assert again.blocked
    assert sent == [100]


def test_tool_ttl_expires_when_it_should(monkeypatch):
    guard = IdempotencyGuard(default_ttl=3600)
    guard.add_protected_tool("ping", ttl=60)
    guard.begin("ping", {"a": 1})
    guard.complete("ping", {"a": 1}, "ok")
    _later(monkeypatch, 120)
    assert guard.begin("ping", {"a": 1})[0] == DedupeResult.ALLOWED


def test_in_flight_marker_uses_the_tool_ttl(monkeypatch):
    guard = IdempotencyGuard(default_ttl=60)
    guard.add_protected_tool("send_payment", ttl=86400)
    assert guard.begin("send_payment", {"a": 1})[0] == DedupeResult.ALLOWED
    _later(monkeypatch, 3600)
    assert guard.begin("send_payment", {"a": 1})[0] == DedupeResult.DUPLICATE


def test_other_tools_keep_the_default(monkeypatch):
    guard = IdempotencyGuard(default_ttl=60)
    guard.add_protected_tool("slow", ttl=86400)
    guard.add_protected_tool("fast")
    guard.begin("fast", {"a": 1})
    guard.complete("fast", {"a": 1}, "ok")
    _later(monkeypatch, 120)
    assert guard.begin("fast", {"a": 1})[0] == DedupeResult.ALLOWED


def test_explicit_record_ttl_still_wins(monkeypatch):
    guard = IdempotencyGuard(default_ttl=60)
    guard.add_protected_tool("t", ttl=86400)
    guard.record("t", {"a": 1}, "ok", ttl=10)
    _later(monkeypatch, 30)
    assert guard.check("t", {"a": 1})[0] == DedupeResult.ALLOWED


@pytest.mark.parametrize("ttl", [0, -1, math.nan, math.inf, "60", True])
def test_invalid_ttl_is_refused(ttl):
    with pytest.raises((ValueError, TypeError)):
        IdempotencyGuard().add_protected_tool("t", ttl=ttl)
    with pytest.raises((ValueError, TypeError)):
        IdempotencyGuard(default_ttl=ttl)


def test_tool_ttl_is_part_of_the_policy_fingerprint():
    shield = WarderBox()
    guard = IdempotencyGuard()
    guard.add_protected_tool("send_payment", ttl=86400)
    shield.set_idempotency(guard)
    before = shield.policy_fingerprint()
    guard.add_protected_tool("send_payment", ttl=60)
    assert shield.policy_fingerprint() != before


def test_protected_tools_are_part_of_the_policy_fingerprint():
    shield = WarderBox()
    guard = IdempotencyGuard()
    guard.add_protected_tool("send_payment")
    shield.set_idempotency(guard)
    before = shield.policy_fingerprint()
    guard.remove_protected_tool("send_payment")
    assert shield.policy_fingerprint() != before


def test_pinned_policy_blocks_after_protection_is_removed():
    guard = IdempotencyGuard()
    guard.add_protected_tool("send_payment")
    probe = WarderBox()
    probe.set_idempotency(guard)

    @probe.tool()
    def send_payment(to: str) -> str:
        return "sent"

    pinned = probe.policy_fingerprint()
    shield = WarderBox(approved_policy_hashes=[pinned])
    shield.set_idempotency(guard)
    shield.tool()(send_payment.__wrapped__)
    assert shield.policy_fingerprint() == pinned
    guard.remove_protected_tool("send_payment")
    ran = shield.execute(
        __import__("warderbox").Action("send_payment", {"to": "x"}), lambda **k: "sent",
        kwargs={"to": "x"},
    )
    assert ran.blocked
