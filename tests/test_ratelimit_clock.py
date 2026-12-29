"""Changing the system clock does not reset a local rate limit."""

from __future__ import annotations

import time

from warderbox import WarderBox


def test_setting_the_clock_back_keeps_the_limit(monkeypatch):
    shield = WarderBox(global_rpm=2)

    @shield.tool()
    def ping() -> str:
        return "pong"

    assert ping().success and ping().success
    real = time.time
    monkeypatch.setattr(time, "time", lambda: real() + 7200)  # clock jumps ahead 2h
    assert ping().blocked
    monkeypatch.setattr(time, "time", lambda: real() - 7200)  # and back
    assert ping().blocked
