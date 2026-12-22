"""
Risk Engine V2 for AEGIS-Recon.

Integrates ALL prioritized risk dimensions on a strictly normalized [0, 100] scale:
- CVSS base score (default 35 pts max)
- CISA KEV active exploitation status (default +20 pts)
- FIRST EPSS 30-day exploit probability (default 15 pts max; None = unavailable,
  optionally renormalized across available signals instead of conflated with 0.0)
- Public exploit references (default +5 pts)
- Asset criticality (default 0–10 pts)
- Asset / service exposure (default 0–5 pts; uses asset_exposure when known)
- Correlation match confidence (default 0.5–5 pts)
- Evidence provenance tier (default 0–5 pts)
- Environment multiplier (PRODUCTION=1.0, STAGING=0.9, TEST=0.7, DEV=0.6, LAB=0.5)

Default additive weights sum cleanly to EXACTLY 100.0 (no arbitrary saturation
above 100 before clamping). Every score is reproducible, explainable, and tagged
with `scoring_policy_version`.
"""

from __future__ import annotations

import math

from app.config import get_settings
from app.core.logging import get_logger
from app.risk.factors import (
    asset_criticality_factor,
    asset_exposure_factor,
    confidence_factor,
    cvss_factor,
    epss_factor,
    evidence_factor,
    exploit_ref_factor,
    kev_factor,
)
from app.risk.models import RiskAssessmentV2, RiskPolicyWeights, ScoringFactor
from app.risk.policy import load_policy

logger = get_logger(__name__)

_policy: RiskPolicyWeights | None = None


def get_policy() -> RiskPolicyWeights:
    """Return the current risk policy, loading it from Settings.risk_policy_path."""
    global _policy
    if _policy is None:
        settings = get_settings()
        _policy = load_policy(settings.risk_policy_path_resolved)
    return _policy


def reset_policy_cache() -> None:
    """Clear the cached risk policy (for testing or policy reload)."""
    global _policy
    _policy = None


def calculate_risk_v2(
    *,
    cvss_score: float | None = None,
    cvss_severity: str = "unknown",
    confidence: str = "low",
    evidence_type: str = "hypothesis",
    is_kev: bool = False,
    has_exploit_ref: bool = False,
    epss_probability: float | None = None,  # None = unavailable, NOT 0
    service_name: str = "",
    port: int = 0,
    match_method: str = "",
    asset_criticality: str = "LOW",
    asset_environment: str = "LAB",
    asset_exposure: str = "UNKNOWN",
    policy: RiskPolicyWeights | None = None,
) -> RiskAssessmentV2:
    """
    Calculate an explainable, context-aware priority score (0–100).

    Missing EPSS semantics:
        `epss_probability=None` means EPSS data is unavailable. When
        `weights.renormalize_missing_epss` is True, the score is normalized
        against the available weight denominator (`max_base - epss_weight`) so
        missing data is not silently treated as a 0.0 probability.
    """
    weights = policy or get_policy()
    factors: list[ScoringFactor] = []
    raw_score = 0.0

    # ── Factor 1: CVSS ────────────────────────────────────────────────────────
    f_cvss = cvss_factor(cvss_score, cvss_severity, weights)
    factors.append(f_cvss)
    raw_score += f_cvss.impact

    # ── Factor 2: KEV ─────────────────────────────────────────────────────────
    f_kev = kev_factor(is_kev, weights)
    if f_kev:
        factors.append(f_kev)
        raw_score += f_kev.impact

    # ── Factor 3: EPSS ────────────────────────────────────────────────────────
    f_epss = epss_factor(epss_probability, weights)
    factors.append(f_epss)
    raw_score += f_epss.impact
    epss_missing = epss_probability is None or not math.isfinite(float(epss_probability))

    # ── Factor 4: Exploit Reference ───────────────────────────────────────────
    f_exp_ref = exploit_ref_factor(has_exploit_ref, weights)
    if f_exp_ref:
        factors.append(f_exp_ref)
        raw_score += f_exp_ref.impact

    # ── Factor 5: Match Confidence ────────────────────────────────────────────
    f_conf = confidence_factor(confidence, match_method, weights)
    factors.append(f_conf)
    raw_score += f_conf.impact

    # ── Factor 6: Evidence Type ───────────────────────────────────────────────
    f_ev = evidence_factor(evidence_type, weights)
    factors.append(f_ev)
    raw_score += f_ev.impact

    # ── Factor 7: Asset / Service Exposure ────────────────────────────────────
    f_exposure = asset_exposure_factor(asset_exposure, service_name, port, weights)
    factors.append(f_exposure)
    raw_score += f_exposure.impact

    # ── Factor 8: Asset Criticality ───────────────────────────────────────────
    f_crit = asset_criticality_factor(asset_criticality, weights)
    factors.append(f_crit)
    raw_score += f_crit.impact

    # ── Normalize to 0–100 (and handle missing EPSS neutrally) ───────────────
    max_possible = weights.max_base_score
    available_denominator = max_possible
    if epss_missing and weights.renormalize_missing_epss and weights.epss_weight > 0:
        available_denominator = max(max_possible - weights.epss_weight, 1.0)
        pre_norm = raw_score
        raw_score = (raw_score / available_denominator) * 100.0
        factors.append(
            ScoringFactor(
                name="Missing-Data Normalization",
                impact=round(raw_score - pre_norm, 2),
                detail=(
                    f"EPSS unavailable; normalized {pre_norm:.2f}/{available_denominator:.1f} "
                    f"to 0–100 scale ({raw_score:.2f})."
                ),
                weight_used=available_denominator,
            )
        )
    elif max_possible > 0 and abs(max_possible - 100.0) > 1e-6:
        pre_norm = raw_score
        raw_score = (raw_score / max_possible) * 100.0
        factors.append(
            ScoringFactor(
                name="Policy Scale Normalization",
                impact=round(raw_score - pre_norm, 2),
                detail=(
                    f"Scaled custom policy sum {pre_norm:.2f}/{max_possible:.1f} "
                    f"to 0–100 scale ({raw_score:.2f})."
                ),
                weight_used=max_possible,
            )
        )

    # ── Environment multiplier ────────────────────────────────────────────────
    env_multipliers = {
        "PRODUCTION": weights.env_production_multiplier,
        "STAGING": weights.env_staging_multiplier,
        "TEST": weights.env_test_multiplier,
        "DEV": weights.env_dev_multiplier,
        "LAB": weights.env_lab_multiplier,
    }
    multiplier = env_multipliers.get(
        (asset_environment or "LAB").strip().upper(),
        weights.env_lab_multiplier,
    )

    if multiplier != 1.0:
        pre_mult = raw_score
        raw_score *= multiplier
        factors.append(
            ScoringFactor(
                name="Environment Multiplier",
                impact=round(raw_score - pre_mult, 2),
                detail=(
                    f"Environment: {asset_environment}. Score multiplied by {multiplier:.2f}x."
                ),
                weight_used=multiplier,
            )
        )

    # ── Clamp and classify ────────────────────────────────────────────────────
    final_score = min(max(raw_score, 0.0), 100.0)
    label = _score_to_label(final_score)

    logger.debug(
        "risk_v2_calculated",
        score=round(final_score, 1),
        label=label,
        asset_criticality=asset_criticality,
        asset_environment=asset_environment,
        asset_exposure=asset_exposure,
        is_kev=is_kev,
        epss_available=not epss_missing,
        policy_version=weights.policy_version,
    )

    return RiskAssessmentV2(
        priority_score=round(final_score, 1),
        priority_label=label,
        cvss_score=cvss_score,
        cvss_severity=cvss_severity,
        epss_probability=None if epss_missing else float(epss_probability),  # type: ignore[arg-type]
        factors=factors,
        evidence_type=evidence_type,
        confidence=confidence,
        asset_criticality=(asset_criticality or "LOW").strip().upper(),
        asset_environment=(asset_environment or "LAB").strip().upper(),
        asset_exposure=(asset_exposure or "UNKNOWN").strip().upper(),
        scoring_policy_version=weights.policy_version,
        scoring_policy_name=weights.policy_name,
    )


def _score_to_label(score: float) -> str:
    """Convert numeric priority score to a label."""
    if score >= 80:
        return "critical"
    elif score >= 60:
        return "high"
    elif score >= 40:
        return "medium"
    elif score >= 20:
        return "low"
    return "informational"
