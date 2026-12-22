"""
Risk policy models for AEGIS-Recon Risk Engine V2.

Defines the configurable weight structure loaded from configs/risk_policy.yaml.
Default additive maximum sums to exactly 100.0 points:
    35 (CVSS) + 20 (KEV) + 15 (EPSS) + 5 (Exploit Ref)
    + 10 (Asset Criticality) + 5 (Asset/Service Exposure)
    + 5 (Match Confidence) + 5 (Evidence Type) = 100.0
"""

from __future__ import annotations

from dataclasses import dataclass, field


@dataclass
class RiskPolicyWeights:
    """
    Configurable weights for each risk factor.

    Every weight must be finite and >= 0. Default weights sum to 100.0 before
    the environment multiplier is applied.
    """

    # Intelligence signals (75.0 max)
    cvss_weight: float = 35.0
    kev_bonus: float = 20.0
    epss_weight: float = 15.0
    exploit_ref_bonus: float = 5.0
    renormalize_missing_epss: bool = True

    # Match quality (5.0 max)
    confidence_high: float = 5.0
    confidence_medium: float = 2.5
    confidence_low: float = 0.5

    # Evidence type (5.0 max)
    evidence_observed: float = 5.0
    evidence_external: float = 4.0
    evidence_hypothesis: float = 1.5
    evidence_recommendation: float = 0.0

    # Asset context (15.0 max: 10 criticality + 5 exposure)
    asset_criticality_critical: float = 10.0
    asset_criticality_high: float = 7.0
    asset_criticality_medium: float = 4.0
    asset_criticality_low: float = 0.0

    asset_exposure_external: float = 5.0
    asset_exposure_unknown: float = 2.5
    asset_exposure_internal: float = 0.0
    # Applied when exposure is UNKNOWN and the service/port is commonly targeted
    service_exposure_bonus: float = 2.5

    # Environment multiplier (applied after summing factors)
    env_production_multiplier: float = 1.0
    env_staging_multiplier: float = 0.9
    env_test_multiplier: float = 0.7
    env_dev_multiplier: float = 0.6
    env_lab_multiplier: float = 0.5

    # Policy metadata
    policy_version: str = "v2.1"
    policy_name: str = "default"

    @property
    def max_base_score(self) -> float:
        """Maximum achievable raw score prior to environment multiplier."""
        return (
            self.cvss_weight
            + self.kev_bonus
            + self.epss_weight
            + self.exploit_ref_bonus
            + max(self.confidence_high, self.confidence_medium, self.confidence_low)
            + max(
                self.evidence_observed,
                self.evidence_external,
                self.evidence_hypothesis,
                self.evidence_recommendation,
            )
            + max(
                self.asset_criticality_critical,
                self.asset_criticality_high,
                self.asset_criticality_medium,
                self.asset_criticality_low,
            )
            + max(
                self.asset_exposure_external,
                self.asset_exposure_unknown,
                self.asset_exposure_internal,
                self.service_exposure_bonus,
            )
        )


@dataclass
class ScoringFactor:
    """A single factor that contributed to a risk score."""

    name: str
    impact: float
    detail: str
    weight_used: float = 0.0


@dataclass
class RiskAssessmentV2:
    """
    Extended risk assessment with full factor breakdown (Risk Engine V2).

    Backward-compatible extension of the original RiskAssessment.
    """

    priority_score: float = 0.0
    priority_label: str = "informational"
    cvss_score: float | None = None
    cvss_severity: str = "unknown"
    epss_probability: float | None = None  # None = unavailable, not low risk
    factors: list[ScoringFactor] = field(default_factory=list)
    evidence_type: str = "hypothesis"
    confidence: str = "low"

    # Asset context
    asset_criticality: str = "LOW"
    asset_environment: str = "LAB"
    asset_exposure: str = "UNKNOWN"

    # Reproducibility
    scoring_policy_version: str = "v2.1"
    scoring_policy_name: str = "default"
