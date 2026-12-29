"""Schedules mean what their message says: hours run from the start hour up
to (not including) the end hour, days are inclusive, and both may wrap."""

from __future__ import annotations

from datetime import datetime, timedelta

import pytest

from warderbox import capabilities
from warderbox.capabilities import CapabilityManager


def _at(monkeypatch, hour: int, weekday: int = 2):
    # 2026-12-28 is a Monday.
    moment = datetime(2026, 12, 28, hour, 59) + timedelta(days=weekday)

    class _Clock(datetime):
        @classmethod
        def now(cls, tz=None):
            return moment

    monkeypatch.setattr(capabilities, "datetime", _Clock)


def _allowed(schedule) -> bool:
    caps = CapabilityManager()
    caps.grant("bot", allow=["t"], schedule=schedule)
    return caps.check("bot", "t")[0]


@pytest.mark.parametrize("hour, expected", [(8, False), (9, True), (16, True), (17, False)])
def test_end_hour_is_exclusive(monkeypatch, hour, expected):
    _at(monkeypatch, hour)
    assert _allowed({"hours": (9, 17)}) is expected


@pytest.mark.parametrize("hour, expected", [(21, False), (22, True), (3, True), (6, False)])
def test_overnight_hours(monkeypatch, hour, expected):
    _at(monkeypatch, hour)
    assert _allowed({"hours": (22, 6)}) is expected


@pytest.mark.parametrize("weekday, expected", [(0, True), (4, True), (5, False), (6, False)])
def test_days_are_inclusive(monkeypatch, weekday, expected):
    _at(monkeypatch, 12, weekday)
    assert _allowed({"days": (0, 4)}) is expected


def test_whole_day(monkeypatch):
    _at(monkeypatch, 23)
    assert _allowed({"hours": (0, 24)}) is True


@pytest.mark.parametrize("schedule", [
    {"hour": (9, 17)}, {"hours": (9,)}, {"hours": (9, 25)}, {"hours": ("9", "17")},
    {"days": (0, 7)}, {"hours": (9, 9)}, "9-17",
])
def test_bad_schedules_are_refused(schedule):
    with pytest.raises((ValueError, TypeError)):
        CapabilityManager().grant("bot", allow=["t"], schedule=schedule)
