"""Spans leave the process (export_json, export_otlp, a collector), so
secrets in their attributes and events are masked like the audit log's."""

from __future__ import annotations

import json

import pytest

from warderbox import Tracer, WarderBox
from warderbox.masking import DataMasker

SECRET = "hunter2xyz"
ERROR = f"db login failed for admin password={SECRET}"


def _dump(tracer: Tracer) -> str:
    return json.dumps(tracer.export_otlp()) + json.dumps([s.to_dict() for s in tracer.spans()])


def test_tool_error_messages_are_masked_in_spans():
    shield = WarderBox()
    tracer = Tracer()
    shield.set_tracer(tracer)

    @shield.tool()
    def login(user: str) -> str:
        raise RuntimeError(ERROR)

    result = login(user="admin")

    assert result.error  # the caller still gets the real error
    assert SECRET not in _dump(tracer)
    assert "REDACTED" in _dump(tracer)


def test_interrupted_call_message_is_masked():
    shield = WarderBox()
    tracer = Tracer()
    shield.set_tracer(tracer)

    @shield.tool()
    def login(user: str) -> str:
        raise KeyboardInterrupt(ERROR)

    with pytest.raises(KeyboardInterrupt):
        login(user="admin")
    assert SECRET not in _dump(tracer)


def test_shield_custom_patterns_apply_to_spans():
    shield = WarderBox()
    masker = DataMasker()
    masker.add_pattern("internal_id", r"ACME-\d{6}", "[ACME_ID]")
    shield.set_masker(masker)
    tracer = Tracer()
    shield.set_tracer(tracer)

    @shield.tool()
    def lookup(ref: str) -> str:
        raise ValueError("no record ACME-123456")

    lookup(ref="x")
    assert "ACME-123456" not in _dump(tracer)


def test_direct_tracer_use_is_masked():
    tracer = Tracer()
    tracer.record_action("login", {}, "error", error=ERROR)
    with tracer.span("job", attributes={"conn": f"postgres://app:{SECRET}@db/x"}) as span:
        span.set_attribute("note", f"token={SECRET}")
        span.add_event("retry", {"why": ERROR})
    with pytest.raises(RuntimeError), tracer.span("boom"):
        raise RuntimeError(ERROR)
    assert SECRET not in _dump(tracer)


def test_masking_can_be_turned_off_explicitly():
    tracer = Tracer(mask=False)
    tracer.record_action("login", {}, "error", error=ERROR)
    assert SECRET in _dump(tracer)


def test_non_string_attributes_are_kept():
    tracer = Tracer()
    with tracer.span("job", attributes={"n": 3, "ok": True, "cost": 0.5}) as span:
        span.set_attribute("count", 7)
    attrs = tracer.spans()[0].attributes
    assert attrs["n"] == 3 and attrs["ok"] is True and attrs["cost"] == 0.5 and attrs["count"] == 7
