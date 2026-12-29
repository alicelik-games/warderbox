"""Rows without a hash are accepted only as the pre-chain history the log
recorded when it was first opened by a hash-chain version. A row added later
without a hash is a forgery and must fail verification."""

from __future__ import annotations

import json
import sqlite3

import pytest

from warderbox import WarderBox
from warderbox.action import Action, ActionResult
from warderbox.logger import ActionLogger, _hash_payload


def _entry():
    return ActionResult(action=Action(tool_name="ping", args={"a": 1}), output="ok")


def _forge(path, rowid=None):
    conn = sqlite3.connect(path)
    cols = "id, tool_name, args, risk, cost, blocked, output, timestamp"
    vals = (
        "forged", "transfer_money", json.dumps({"to": "attacker", "amount": 50000}),
        "low", 0.0, 0, json.dumps("sent"), 1.0,
    )
    if rowid is None:
        conn.execute(f"INSERT INTO actions ({cols}) VALUES (?,?,?,?,?,?,?,?)", vals)
    else:
        conn.execute(
            f"INSERT INTO actions (rowid, {cols}) VALUES (?,?,?,?,?,?,?,?,?)", (rowid, *vals)
        )
    conn.commit()
    conn.close()


@pytest.mark.parametrize("key", [None, "k"])
@pytest.mark.parametrize("rowid", [None, -5])
def test_unhashed_row_added_to_a_chained_log_fails(tmp_path, key, rowid):
    path = tmp_path / "a.db"
    logger = ActionLogger(path, audit_key=key)
    for _ in range(3):
        logger.log(_entry())
    anchor = logger.audit_head()
    logger.close()

    _forge(path, rowid)

    reopened = ActionLogger(path, audit_key=key)
    report = reopened.verify_report()
    assert report["ok"] is False
    assert "no hash" in report["reason"]
    assert reopened.verify_integrity(expected_head=anchor) is False
    # Writing more entries does not make the forged row acceptable.
    reopened.log(_entry())
    assert reopened.verify_integrity() is False


def test_unhashed_row_in_an_empty_log_fails(tmp_path):
    path = tmp_path / "a.db"
    ActionLogger(path).close()
    _forge(path)
    assert ActionLogger(path).verify_integrity() is False


def test_shield_verify_audit_catches_the_forgery(tmp_path):
    path = str(tmp_path / "a.db")
    shield = WarderBox(db_path=path, audit_key="k")

    @shield.tool()
    def ping() -> str:
        return "pong"

    ping()
    assert shield.verify_audit()
    _forge(path)
    assert WarderBox(db_path=path, audit_key="k").verify_audit() is False


def _pre_chain_db(path, unhashed=2, hashed=True):
    conn = sqlite3.connect(path)
    conn.execute(
        """CREATE TABLE actions (id TEXT PRIMARY KEY, tool_name TEXT NOT NULL,
        args TEXT, risk TEXT, cost REAL DEFAULT 0, blocked INTEGER DEFAULT 0,
        block_reason TEXT, error TEXT, output TEXT, snapshot_id TEXT,
        fallback_tool TEXT, reversible INTEGER, prev_hash TEXT, entry_hash TEXT,
        timestamp REAL NOT NULL)"""
    )
    for i in range(unhashed):
        conn.execute(
            "INSERT INTO actions (id, tool_name, timestamp) VALUES (?, 't', ?)",
            (f"old{i}", float(i)),
        )
    if hashed:
        payload = {
            "id": "hashed", "tool_name": "t", "args": "{}", "risk": "low", "cost": 0.0,
            "blocked": 0, "block_reason": None, "error": None, "output": None,
            "snapshot_id": None, "fallback_tool": None, "reversible": None,
            "timestamp": 9.0, "prev_hash": None,
        }
        conn.execute(
            """INSERT INTO actions (id, tool_name, args, risk, cost, blocked, timestamp,
            entry_hash) VALUES ('hashed', 't', '{}', 'low', 0.0, 0, 9.0, ?)""",
            (_hash_payload(payload),),
        )
    conn.commit()
    conn.close()


@pytest.mark.parametrize("hashed", [True, False])
def test_pre_chain_history_still_verifies(tmp_path, hashed):
    path = tmp_path / "old.db"
    _pre_chain_db(path, unhashed=2, hashed=hashed)

    logger = ActionLogger(path)
    assert logger.verify_integrity()
    logger.log(_entry())
    logger.close()
    assert ActionLogger(path).verify_integrity()


def test_forgery_after_migrating_pre_chain_history_fails(tmp_path):
    path = tmp_path / "old.db"
    _pre_chain_db(path, unhashed=2)
    ActionLogger(path).close()

    _forge(path)

    assert ActionLogger(path).verify_integrity() is False


def test_removing_pre_chain_history_fails(tmp_path):
    path = tmp_path / "old.db"
    _pre_chain_db(path, unhashed=2)
    ActionLogger(path).close()

    conn = sqlite3.connect(path)
    conn.execute("DELETE FROM actions WHERE id = 'old0'")
    conn.commit()
    conn.close()

    assert ActionLogger(path).verify_integrity() is False


def _drop_legacy_record(path):
    """Make the chain state look like one written before this check existed."""
    conn = sqlite3.connect(path)
    chain = json.loads(
        conn.execute("SELECT value FROM audit_meta WHERE key='chain'").fetchone()[0]
    )
    chain.pop("legacy", None)
    conn.execute(
        "UPDATE audit_meta SET value=? WHERE key='chain'", (json.dumps(chain, sort_keys=True),)
    )
    conn.commit()
    conn.close()


def test_logs_from_the_previous_release_are_upgraded(tmp_path):
    path = tmp_path / "old.db"
    _pre_chain_db(path, unhashed=2)
    logger = ActionLogger(path)
    logger.log(_entry())
    logger.close()
    _drop_legacy_record(path)

    assert ActionLogger(path).verify_integrity()
    _forge(path)
    assert ActionLogger(path).verify_integrity() is False


def test_forgery_appended_before_the_upgrade_is_still_caught(tmp_path):
    # An unhashed row stored after hashed rows cannot be pre-chain history.
    path = tmp_path / "a.db"
    logger = ActionLogger(path)
    logger.log(_entry())
    logger.close()
    _drop_legacy_record(path)
    _forge(path)

    assert ActionLogger(path).verify_integrity() is False


def test_anchor_records_the_pre_chain_count(tmp_path):
    path = tmp_path / "old.db"
    _pre_chain_db(path, unhashed=2)
    logger = ActionLogger(path)
    logger.log(_entry())
    anchor = logger.audit_head()
    assert anchor["legacy"] == 2
    assert logger.verify_integrity(expected_head=anchor)
    assert not logger.verify_integrity(expected_head={**anchor, "legacy": 1})


def test_keyed_logs_from_the_previous_release_are_upgraded(tmp_path):
    path = tmp_path / "a.db"
    logger = ActionLogger(path, audit_key="k")
    logger.log(_entry())
    logger.log(_entry())
    # Rewrite the signed chain state the way the previous release stored it.
    chain = json.loads(logger._conn.execute(
        "SELECT value FROM audit_meta WHERE key='chain'"
    ).fetchone()[0])
    chain.pop("legacy")
    logger._conn.execute(
        "UPDATE audit_meta SET value=? WHERE key='chain'", (json.dumps(chain, sort_keys=True),)
    )
    logger._conn.execute(
        "UPDATE audit_meta SET value=? WHERE key='mac'", (logger._mac(chain),)
    )
    logger._conn.commit()
    logger.close()

    upgraded = ActionLogger(path, audit_key="k")
    assert upgraded.verify_report() == {"ok": True, "reason": None, "entries": 2, "keyed": True}
    upgraded.log(_entry())
    assert upgraded.verify_integrity()
    upgraded.close()

    _forge(path)
    assert ActionLogger(path, audit_key="k").verify_integrity() is False


def test_unkeyed_log_opened_with_a_key_stays_unkeyed_until_adopted(tmp_path):
    path = tmp_path / "a.db"
    logger = ActionLogger(path)
    logger.log(_entry())
    logger.close()
    _drop_legacy_record(path)

    ActionLogger(path, audit_key="k").close()

    assert ActionLogger(path).verify_integrity()
