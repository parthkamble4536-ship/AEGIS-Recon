"""
Individual risk factor calculators for AEGIS-Recon Risk Engine V2.

Each function takes validated/clamped inputs and returns a ScoringFactor.
Factors are composable and mathematically bounded.
"""

from __future__ import annotations

import math

from app.risk.models import RiskPolicyWeights, ScoringFactor

HIGH_VALUE_SERVICES = frozenset(
    {
        "http",
        "https",
        "ssl/http",
        "ssh",
        "ftp",
        "smb",
        "microsoft-ds",
        "netbios-ssn",
        "rdp",
        "ms-wbt-server",
        "telnet",
        "mysql",
        "postgresql",
        "mssql",
        "msrpc",
    }
)
HIGH_VALUE_PORTS = frozenset(
    {21, 22, 23, 25, 80, 135, 139, 443, 445, 3306, 3389, 4848, 5432, 8080, 8443, 8484, 9200}
)


def _clamp_finite(value: float, low: float, high: float) -> float | None:
    """Return value clamped to [low, high], or None if NaN/Inf."""
    if not math.isfinite(value):
        return None
    return min(max(value, low), high)


def cvss_factor(
    cvss_score: float | None,
    cvss_severity: str,
    weights: RiskPolicyWeights,
) -> ScoringFactor:
    """CVSS base score contribution (clamped 0-10 → 0-cvss_weight)."""
    if cvss_score is None:
        return ScoringFactor(
            name="CVSS Base Score",
            impact=0.0,
            detail="No CVSS score available. Score based on other factors only.",
            weight_used=weights.cvss_weight,
        )
    clamped = _clamp_finite(float(cvss_score), 0.0, 10.0)
    if clamped is None:
        return ScoringFactor(
            name="CVSS Base Score",
            impact=0.0,
            detail="Invalid non-finite CVSS score ignored.",
            weight_used=weights.cvss_weight,
        )
    contribution = (clamped / 10.0) * weights.cvss_weight
    return ScoringFactor(
        name="CVSS Base Score",
        impact=round(contribution, 2),
        detail=f"CVSS {clamped:.1f}/10 ({cvss_severity}) scaled to {contribution:.2f} points.",
        weight_used=weights.cvss_weight,
    )


def kev_factor(is_kev: bool, weights: RiskPolicyWeights) -> ScoringFactor | None:
    """CISA KEV listing bonus. Returns None if not in KEV."""
    if not is_kev:
        return None
    return ScoringFactor(
        name="CISA KEV Listed",
        impact=weights.kev_bonus,
        detail="CVE is in CISA Known Exploited Vulnerabilities — confirmed actively exploited.",
        weight_used=weights.kev_bonus,
    )


def epss_factor(
    epss_probability: float | None,
    weights: RiskPolicyWeights,
) -> ScoringFactor:
    """
    EPSS probability contribution.

    CRITICAL: epss_probability=None means UNAVAILABLE, not low risk.
    When unavailable, 0 direct points are added here and the engine records/applies
    missing-data renormalization when `weights.renormalize_missing_epss` is True.
    """
    if epss_probability is None:
        return ScoringFactor(
            name="EPSS Score",
            impact=0.0,
            detail="EPSS data unavailable — not interpreted as low risk.",
            weight_used=weights.epss_weight,
        )
    clamped = _clamp_finite(float(epss_probability), 0.0, 1.0)
    if clamped is None:
        return ScoringFactor(
            name="EPSS Score",
            impact=0.0,
            detail="EPSS data unavailable (non-finite value) — not interpreted as low risk.",
            weight_used=weights.epss_weight,
        )
    contribution = clamped * weights.epss_weight
    return ScoringFactor(
        name="EPSS Score",
        impact=round(contribution, 2),
        detail=(
            f"EPSS probability {clamped:.4f} "
            f"(~{clamped * 100:.1f}% chance of exploitation within 30 days)."
        ),
        weight_used=weights.epss_weight,
    )


def exploit_ref_factor(has_exploit_ref: bool, weights: RiskPolicyWeights) -> ScoringFactor | None:
    """Public exploit reference bonus."""
    if not has_exploit_ref:
        return None
    return ScoringFactor(
        name="Exploit Reference",
        impact=weights.exploit_ref_bonus,
        detail="Public exploit references found in NVD data.",
        weight_used=weights.exploit_ref_bonus,
    )


def confidence_factor(
    confidence: str, match_method: str, weights: RiskPolicyWeights
) -> ScoringFactor:
    """Match confidence contribution."""
    conf_map = {
        "high": ("HIGH", weights.confidence_high),
        "medium": ("MEDIUM", weights.confidence_medium),
        "low": ("LOW", weights.confidence_low),
    }
    label, points = conf_map.get(
        (confidence or "").strip().lower(), ("LOW", weights.confidence_low)
    )
    return ScoringFactor(
        name="Match Confidence",
        impact=points,
        detail=f"Confidence: {label}. Method: {match_method or 'unknown'}.",
        weight_used=max(weights.confidence_high, weights.confidence_medium, weights.confidence_low),
    )


def evidence_factor(evidence_type: str, weights: RiskPolicyWeights) -> ScoringFactor:
    """Evidence type contribution."""
    norm = (evidence_type or "").strip().lower()
    ev_map = {
        "observed": weights.evidence_observed,
        "external_intelligence": weights.evidence_external,
        "hypothesis": weights.evidence_hypothesis,
        "recommendation": weights.evidence_recommendation,
    }
    points = ev_map.get(norm, weights.evidence_hypothesis)
    explanations = {
        "observed": "Directly observed in scan output.",
        "external_intelligence": "Correlated from authoritative external source (NVD/CISA KEV).",
        "hypothesis": "Inferred from version/product match — NOT confirmed. Verify manually.",
        "recommendation": "Suggested action — not a finding.",
    }
    return ScoringFactor(
        name="Evidence Type",
        impact=points,
        detail=f"Evidence: {norm or 'hypothesis'}. {explanations.get(norm, '')}",
        weight_used=weights.evidence_observed,
    )


def service_exposure_factor(
    service_name: str,
    port: int,
    weights: RiskPolicyWeights,
) -> ScoringFactor | None:
    """Bonus for commonly targeted services/ports."""
    if service_name.lower() in HIGH_VALUE_SERVICES or port in HIGH_VALUE_PORTS:
        return ScoringFactor(
            name="Service Exposure",
            impact=weights.service_exposure_bonus,
            detail=f"Service {service_name}:{port} is commonly targeted.",
            weight_used=weights.service_exposure_bonus,
        )
    return None


def asset_exposure_factor(
    asset_exposure: str,
    service_name: str,
    port: int,
    weights: RiskPolicyWeights,
) -> ScoringFactor:
    """
    Unified exposure contribution integrating asset network exposure and service type.

    - EXTERNALLY_EXPOSED: full asset_exposure_external points
    - INTERNAL: asset_exposure_internal points (0.0 by default)
    - UNKNOWN: service_exposure_bonus if commonly targeted service/port, else 0.0
      (avoids double-counting exposure when asset exposure is explicitly known).
    """
    exp = (asset_exposure or "UNKNOWN").strip().upper()
    if exp == "EXTERNALLY_EXPOSED":
        return ScoringFactor(
            name="Asset Exposure",
            impact=weights.asset_exposure_external,
            detail="Asset is externally exposed to untrusted networks.",
            weight_used=weights.asset_exposure_external,
        )
    if exp == "INTERNAL":
        return ScoringFactor(
            name="Asset Exposure",
            impact=weights.asset_exposure_internal,
            detail="Asset is restricted to internal network scope.",
            weight_used=weights.asset_exposure_external,
        )
    # UNKNOWN exposure — fall back to service/port risk signal
    svc_factor = service_exposure_factor(service_name, port, weights)
    if svc_factor is not None:
        return ScoringFactor(
            name="Service Exposure",
            impact=min(weights.service_exposure_bonus, weights.asset_exposure_external),
            detail=(f"Asset exposure UNKNOWN; service {service_name}:{port} is commonly targeted."),
            weight_used=weights.asset_exposure_external,
        )
    return ScoringFactor(
        name="Asset Exposure",
        impact=0.0,
        detail="Asset exposure UNKNOWN; non-standard/low-exposure service.",
        weight_used=weights.asset_exposure_external,
    )


def asset_criticality_factor(
    criticality: str,
    weights: RiskPolicyWeights,
) -> ScoringFactor:
    """Asset criticality bonus."""
    crit_norm = (criticality or "LOW").strip().upper()
    crit_map = {
        "CRITICAL": weights.asset_criticality_critical,
        "HIGH": weights.asset_criticality_high,
        "MEDIUM": weights.asset_criticality_medium,
        "LOW": weights.asset_criticality_low,
    }
    points = crit_map.get(crit_norm, 0.0)
    return ScoringFactor(
        name="Asset Criticality",
        impact=points,
        detail=(
            f"Asset criticality: {crit_norm}. "
            f"{'Business-critical asset — higher priority.' if points > 0 else 'Low criticality asset.'}"
        ),
        weight_used=weights.asset_criticality_critical,
    )
