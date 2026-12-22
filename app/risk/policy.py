"""
Risk policy loader for AEGIS-Recon Risk Engine V2.

Loads and strictly validates the risk scoring policy from configs/risk_policy.yaml.
Falls back to built-in defaults when the file is missing or malformed.
"""

from __future__ import annotations

import math
from pathlib import Path

from app.core.logging import get_logger
from app.risk.models import RiskPolicyWeights

logger = get_logger(__name__)

_DEFAULT_POLICY_PATH = Path(__file__).parent.parent.parent / "configs" / "risk_policy.yaml"


def _validate_policy_value(field_name: str, value: object) -> object:
    """Validate a single YAML policy value against type and range constraints."""
    if field_name in ("policy_version", "policy_name"):
        if not isinstance(value, str) or not value.strip():
            raise ValueError(f"{field_name} must be a non-empty string")
        return value.strip()

    if field_name == "renormalize_missing_epss":
        if not isinstance(value, bool):
            raise ValueError(f"{field_name} must be a boolean")
        return value

    # All remaining fields are finite numeric weights or multipliers
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValueError(f"{field_name} must be numeric, got {type(value).__name__}")
    num = float(value)
    if not math.isfinite(num) or num < 0.0:
        raise ValueError(f"{field_name} must be finite and >= 0, got {value!r}")
    if field_name.endswith("_multiplier") and num > 2.0:
        raise ValueError(f"{field_name} must be <= 2.0, got {value!r}")
    return num


def load_policy(policy_path: Path | None = None) -> RiskPolicyWeights:
    """
    Load and validate risk scoring policy from YAML file.

    Falls back to built-in defaults if the file doesn't exist or is invalid.
    """
    path = policy_path or _DEFAULT_POLICY_PATH

    if not path.exists():
        logger.info("risk_policy_using_defaults", reason="file_not_found", path=str(path))
        return RiskPolicyWeights()

    try:
        import yaml  # type: ignore[import-untyped]

        with path.open(encoding="utf-8") as f:
            data = yaml.safe_load(f) or {}

        if not isinstance(data, dict):
            raise ValueError("Risk policy YAML must be a mapping at top level.")

        weights = RiskPolicyWeights()
        for field_name in RiskPolicyWeights.__dataclass_fields__:
            if field_name in data:
                validated = _validate_policy_value(field_name, data[field_name])
                setattr(weights, field_name, validated)

        logger.info(
            "risk_policy_loaded",
            path=str(path),
            version=weights.policy_version,
            name=weights.policy_name,
            max_base_score=weights.max_base_score,
        )
        return weights

    except ImportError:
        logger.warning("risk_policy_yaml_not_available", fallback="defaults")
        return RiskPolicyWeights()

    except Exception as exc:  # noqa: BLE001
        logger.warning("risk_policy_load_failed", error=str(exc), fallback="defaults")
        return RiskPolicyWeights()
