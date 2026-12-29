"""Persisted quota counters fail closed: a write that cannot be saved does not
let the call through, the file is replaced atomically, and a damaged file
stops startup instead of resetting every counter to zero."""

from __future__ import annotations

import json
import os

import pytest

from warderbox import QuotaManager, QuotaPeriod, WarderBox


def _manager(path, limit=3):
    qm = QuotaManager(persist_path=str(path))
    qm.set_quota("send_email", QuotaPeriod.DAILY, limit)
    return qm


def test_counts_survive_a_restart(tmp_path):
    path = tmp_path / "q.json"
    qm = _manager(path)
    assert qm.reserve("send_email")[0] and qm.reserve("send_email")[0]
    reborn = _manager(path)
    assert reborn.get_usage("send_email")[0]["current_calls"] == 2


def test_damaged_file_stops_startup(tmp_path):
    path = tmp_path / "q.json"
    _manager(path).reserve("send_email")
    path.write_text('{"send_email": [{"period": "daily", "max_')
    with pytest.raises(ValueError, match="quota state"):
        QuotaManager(persist_path=str(path))


@pytest.mark.parametrize("content", ["[]", '{"send_email": "x"}', '{"send_email": [{"period": "daily"}]}'])
def test_file_of_the_wrong_shape_stops_startup(tmp_path, content):
    path = tmp_path / "q.json"
    path.write_text(content)
    with pytest.raises(ValueError, match="quota state"):
        QuotaManager(persist_path=str(path))


def test_missing_file_starts_empty(tmp_path):
    qm = QuotaManager(persist_path=str(tmp_path / "new.json"))
    assert qm.reserve("anything")[0] is True


def test_unsaved_reservation_does_not_run(tmp_path, monkeypatch):
    path = tmp_path / "q.json"
    qm = _manager(path)
    shield = WarderBox()
    shield.set_quota(qm)
    ran: list[int] = []

    @shield.tool()
    def send_email(to: str) -> str:
        ran.append(1)
        return "sent"

    def fail(*a, **k):
        raise OSError("disk full")

    monkeypatch.setattr(os, "replace", fail)
    result = send_email(to="a")

    assert result.blocked
    assert ran == []
    monkeypatch.undo()
    # The failed reservation was not counted.
    assert qm.get_usage("send_email")[0]["current_calls"] == 0
    assert send_email(to="a").success


def test_write_is_atomic(tmp_path, monkeypatch):
    path = tmp_path / "q.json"
    qm = _manager(path)
    qm.reserve("send_email")
    before = path.read_text()

    real_replace = os.replace

    def crash(src, dst):
        raise OSError("power cut")

    monkeypatch.setattr(os, "replace", crash)
    with pytest.raises(OSError):
        qm.reserve("send_email")
    monkeypatch.setattr(os, "replace", real_replace)
    assert path.read_text() == before
    assert json.loads(before)
    assert not [p for p in tmp_path.iterdir() if p.name != "q.json"]
