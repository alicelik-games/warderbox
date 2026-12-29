"""The CLI and compliance reports say whether the audit log verifies, and log
text cannot drive the terminal."""

from __future__ import annotations

import json
import sqlite3
import subprocess
import sys

from warderbox import WarderBox
from warderbox.compliance import ComplianceReporter


def _cli(db, *argv, env=None):
    return subprocess.run(
        [sys.executable, "-m", "warderbox", "--db", str(db), *argv],
        capture_output=True, text=True, env=env,
    )


def _log(path, key=None):
    shield = WarderBox(db_path=str(path), audit_key=key)

    @shield.tool()
    def ping() -> str:
        return "pong"

    ping()
    ping()
    return shield


def _forge(path):
    conn = sqlite3.connect(path)
    conn.execute(
        "INSERT INTO actions (id, tool_name, args, timestamp) VALUES ('f', 'transfer', '{}', 1.0)"
    )
    conn.commit()
    conn.close()


def test_verify_command(tmp_path):
    db = tmp_path / "a.db"
    shield = _log(db)
    anchor = tmp_path / "anchor.json"
    anchor.write_text(json.dumps(shield.audit_head()))

    ok = _cli(db, "verify")
    assert ok.returncode == 0 and "OK: 2 entries" in ok.stdout
    assert _cli(db, "verify", "--anchor", str(anchor)).returncode == 0

    _forge(db)
    bad = _cli(db, "verify")
    assert bad.returncode == 1 and "FAILED" in bad.stderr


def test_verify_keyed_log_uses_the_environment_key(tmp_path):
    import os

    db = tmp_path / "a.db"
    _log(db, key="k")
    env = {**os.environ, "WARDERBOX_AUDIT_KEY": "k"}
    assert _cli(db, "verify", env=env).returncode == 0
    env.pop("WARDERBOX_AUDIT_KEY")
    assert _cli(db, "verify", env=env).returncode == 1


def test_logs_and_stats_warn_about_an_unverified_log(tmp_path):
    db = tmp_path / "a.db"
    _log(db)
    assert "WARNING" not in _cli(db, "logs").stderr
    _forge(db)
    for command in ("logs", "stats"):
        out = _cli(db, command)
        assert out.returncode == 0
        assert "does not verify" in out.stderr


def test_log_text_cannot_send_terminal_escapes(tmp_path):
    db = tmp_path / "a.db"
    shield = WarderBox(db_path=str(db))

    @shield.tool()
    def ping(note: str) -> str:
        raise RuntimeError("boom\x1b[2J\x1b]0;owned\x07\rfake OK line")

    ping(note="\x1b[31mred\x1b[0m")
    out = _cli(db, "logs").stdout
    assert "\x1b" not in out and "\x07" not in out and "\r" not in out
    assert "\\x1b" in out


def test_compliance_report_states_integrity(tmp_path):
    db = tmp_path / "a.db"
    _log(db)
    report = ComplianceReporter(str(db)).generate_report()
    assert report.verified and report.integrity["entries"] == 2
    assert "Integrity: verified" in report.summary

    _forge(db)
    report = ComplianceReporter(str(db)).generate_report()
    assert report.verified is False
    assert "NOT VERIFIED" in report.summary
    assert report.anomalies[0].startswith("Audit log does not verify")
    assert report.to_dict()["integrity"]["verified"] is False
    assert "NOT VERIFIED" in ComplianceReporter(str(db)).to_html()


def test_compliance_report_for_keyed_log(tmp_path):
    db = tmp_path / "a.db"
    _log(db, key="k")
    assert ComplianceReporter(str(db), audit_key="k").generate_report().verified
    assert not ComplianceReporter(str(db), audit_key="wrong").generate_report().verified
