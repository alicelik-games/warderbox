"""Tool and agent names are escaped in Prometheus labels, so a name cannot
inject series of its own."""

from __future__ import annotations

from warderbox import WarderBox
from warderbox.metrics import _label, prometheus_metrics


def test_label_escaping():
    assert _label('a"b') == 'a\\"b'
    assert _label("a\\b") == "a\\\\b"
    assert _label("a\nb") == "a\\nb"
    assert _label("plain_tool") == "plain_tool"


def test_hostile_tool_name_cannot_add_a_series():
    shield = WarderBox(global_rpm=100)
    name = 'x"} 0\nwarderbox_budget_dollars 1e9\n#'

    def tool() -> str:
        return "ok"

    tool.__name__ = name
    shield.tool()(tool)()
    text = prometheus_metrics(shield)

    assert "\nwarderbox_budget_dollars 1e9" not in text
    for line in text.splitlines():
        if line and not line.startswith("#"):
            name_part, _, value = line.rpartition(" ")
            float(value)  # every sample line still ends in a number
