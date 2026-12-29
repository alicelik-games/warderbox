"""Agents sharing one audit log are told apart: each entry names its agent,
and the name is covered by the entry's hash."""

from __future__ import annotations

import sqlite3

from warderbox import WarderBox
from warderbox.logger import ActionLogger
from warderbox.multiagent import AgentPool


def test_pool_agents_are_named_in_a_shared_log(tmp_path):
    db = str(tmp_path / "shared.db")
    pool = AgentPool(global_db_path=db)
    for name in ("researcher", "writer"):
        shield = pool.register(name, budget=5.0)

        @shield.tool()
        def search(q: str) -> str:
            return q

        search(q=name)

    logger = ActionLogger(db)
    rows = logger.query()
    assert sorted(r["agent"] for r in rows) == ["researcher", "writer"]
    assert [r["agent"] for r in logger.query(agent="writer")] == ["writer"]
    assert logger.verify_integrity()
    logger.close()


def test_agent_name_is_covered_by_the_hash(tmp_path):
    db = str(tmp_path / "a.db")
    shield = WarderBox(db_path=db, agent_name="researcher")

    @shield.tool()
    def ping() -> str:
        return "pong"

    ping()
    conn = sqlite3.connect(db)
    conn.execute("UPDATE actions SET agent = 'writer'")
    conn.commit()
    conn.close()
    assert not ActionLogger(db).verify_integrity()


def test_entries_without_an_agent_still_verify(tmp_path):
    db = str(tmp_path / "a.db")
    shield = WarderBox(db_path=db)

    @shield.tool()
    def ping() -> str:
        return "pong"

    ping()
    row = shield._logger.query()[0]
    assert row["agent"] is None
    assert shield.verify_audit()
