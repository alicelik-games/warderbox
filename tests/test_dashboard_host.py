"""The dashboard serves local audit data: a page on another site must not be
able to read it by pointing its own hostname at 127.0.0.1 (DNS rebinding)."""

from __future__ import annotations

import http.client
import socket

import pytest

from warderbox import WarderBox
from warderbox.dashboard import start_dashboard


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


@pytest.fixture
def dashboard():
    shield = WarderBox()

    @shield.tool()
    def lookup(account: str) -> str:
        return "ok"

    lookup(account="acme")
    port = _free_port()
    server = start_dashboard(shield, port=port, open_browser=False)
    yield port, server
    server.shutdown()
    server.server_close()


def _get(port: int, path: str, host: str | None):
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    headers = {} if host is None else {"Host": host}
    conn.putrequest("GET", path, skip_host=True)
    for k, v in headers.items():
        conn.putheader(k, v)
    conn.endheaders()
    resp = conn.getresponse()
    body = resp.read()
    conn.close()
    return resp, body


@pytest.mark.parametrize("host", [
    "attacker.example:{port}",
    "attacker.example",
    "localhost.attacker.example:{port}",
    "127.0.0.1.nip.io:{port}",
])
@pytest.mark.parametrize("path", ["/", "/api/history", "/api/stats"])
def test_foreign_host_names_are_refused(dashboard, host, path):
    port, _ = dashboard
    resp, body = _get(port, path, host.format(port=port))
    assert resp.status == 403
    assert b"lookup" not in body


def test_missing_host_header_is_refused(dashboard):
    port, _ = dashboard
    resp, _ = _get(port, "/api/history", None)
    assert resp.status == 403


@pytest.mark.parametrize("host", [
    "127.0.0.1:{port}", "localhost:{port}", "[::1]:{port}", "LOCALHOST:{port}",
])
def test_local_names_still_work(dashboard, host):
    port, _ = dashboard
    resp, body = _get(port, "/api/history", host.format(port=port))
    assert resp.status == 200
    assert b"lookup" in body


def test_pages_cannot_be_framed_or_leak_referrers(dashboard):
    port, _ = dashboard
    resp, _ = _get(port, "/", f"127.0.0.1:{port}")
    assert resp.getheader("X-Frame-Options") == "DENY"
    assert "frame-ancestors 'none'" in resp.getheader("Content-Security-Policy")
    assert resp.getheader("Referrer-Policy") == "no-referrer"
    api, _ = _get(port, "/api/history", f"127.0.0.1:{port}")
    assert api.getheader("Cache-Control") == "no-store"


def test_extra_host_names_can_be_allowed_explicitly():
    shield = WarderBox()
    port = _free_port()
    server = start_dashboard(
        shield, port=port, open_browser=False, allowed_hosts=["warderbox.lan"],
    )
    try:
        assert _get(port, "/api/stats", f"warderbox.lan:{port}")[0].status == 200
        assert _get(port, "/api/stats", f"other.lan:{port}")[0].status == 403
    finally:
        server.shutdown()
        server.server_close()
