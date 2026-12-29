"""Policy-as-code: load shield configuration from YAML or JSON files.

Supports both JSON (built-in) and YAML (optional pyyaml dependency).

Usage:
    shield = load_policy("policy.yaml")
    # or
    shield = load_policy("policy.json")

Example policy.yaml:
    budget: 10.00
    mode: production
    db_path: audit.db
    global_rpm: 60
    tool_limits:
      send_email:
        rpm: 5
        rph: 20
    rules:
      - name: no_prod_access
        match:
          args_regex: "production|prod-db"
        risk: critical
        reason: Production database access blocked
    webhooks:
      - url: https://hooks.slack.com/services/xxx
        events: [action_blocked, budget_exceeded]
    approved_policy_hashes:          # optional: refuse any other policy
      - sha256:<from shield.policy_fingerprint()>
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from warderbox.config import validate_config
from warderbox.shield import WarderBox


def _load_yaml(path: Path) -> dict[str, Any]:
    try:
        import yaml
    except ImportError:
        raise ImportError(
            "PyYAML is required for YAML policy files. "
            "Install it with: pip install warderbox[yaml]"
        )
    with open(path) as f:
        return yaml.safe_load(f)


def _load_json(path: Path) -> dict[str, Any]:
    with open(path) as f:
        return json.load(f)


def load_policy(path: str | Path) -> WarderBox:
    """Load an WarderBox instance from a policy file.

    Supports .yaml, .yml, and .json files.
    """
    path = Path(path)

    if not path.exists():
        raise FileNotFoundError(f"Policy file not found: {path}")

    suffix = path.suffix.lower()
    if suffix in (".yaml", ".yml"):
        config = _load_yaml(path)
    elif suffix == ".json":
        config = _load_json(path)
    else:
        raise ValueError(f"Unsupported policy file format: {suffix} (use .yaml, .yml, or .json)")

    if not isinstance(config, dict):
        raise ValueError(f"Policy file must contain a mapping, got {type(config).__name__}")

    issues = _validate_config(config)
    if issues:
        raise ValueError(
            "Invalid policy file:\n  - " + "\n  - ".join(issues)
        )

    return WarderBox.from_config(config)


def validate_policy(path: str | Path) -> list[str]:
    """Validate a policy file and return a list of warnings/errors."""
    path = Path(path)

    if not path.exists():
        return [f"File not found: {path}"]

    suffix = path.suffix.lower()
    try:
        if suffix in (".yaml", ".yml"):
            config = _load_yaml(path)
        elif suffix == ".json":
            config = _load_json(path)
        else:
            return [f"Unsupported format: {suffix}"]
    except Exception as e:
        return [f"Parse error: {e}"]

    if not isinstance(config, dict):
        return ["Policy must be a dict/mapping"]

    return _validate_config(config)


def _validate_config(config: dict[str, Any]) -> list[str]:
    return validate_config(config)
