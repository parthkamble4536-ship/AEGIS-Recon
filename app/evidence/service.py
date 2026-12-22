"""
Evidence service for AEGIS-Recon Phase 6+.

Constructs tamper-evident, hash-chained evidence records covering ALL record fields
via canonical JSON SHA-256 hashing (plus optional HMAC-SHA256 signing), verifies
chain integrity against tampering, and answers "Why did AEGIS flag this?".
"""

from __future__ import annotations

import hashlib
import hmac
import uuid
from datetime import UTC, datetime
from typing import Any

from app.config import get_settings
from app.core.audit import GENESIS_HASH, canonical_json, verify_hmac_signature
from app.core.logging import get_logger
from app.evidence.models import Evidence, EvidenceChain, EvidenceSource, EvidenceType
from app.evidence.repository import (
    compute_record_hash,
    create_evidence,
    list_evidence_for_finding,
)

logger = get_logger(__name__)

EVIDENCE_HASH_VERSION = "v2"


def _now_utc() -> str:
    return datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def compute_evidence_content_hash(
    *,
    evidence_id: str,
    finding_id: str,
    evidence_type: EvidenceType | str,
    source: EvidenceSource | str,
    source_reference: str,
    collected_at: str,
    description: str,
    raw_data: str | None = None,
    hash_version: str = EVIDENCE_HASH_VERSION,
) -> str:
    """
    Compute canonical SHA-256 hash over ALL substantive evidence fields.

    Any modification to evidence_id, finding_id, evidence_type, source,
    source_reference, collected_at, description, or raw_data invalidates the hash.
    """
    ev_type = evidence_type.value if isinstance(evidence_type, EvidenceType) else str(evidence_type)
    ev_src = source.value if isinstance(source, EvidenceSource) else str(source)
    payload = canonical_json(
        {
            "collected_at": collected_at,
            "description": description,
            "evidence_id": evidence_id,
            "evidence_type": ev_type,
            "finding_id": finding_id,
            "hash_version": hash_version,
            "raw_data": raw_data if raw_data is not None else "",
            "source": ev_src,
            "source_reference": source_reference,
        }
    )
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def _create_hashed_evidence(
    *,
    finding_id: str,
    evidence_type: EvidenceType,
    source: EvidenceSource,
    source_reference: str,
    description: str,
    raw_data: str | None = None,
) -> Evidence:
    """Factory that computes canonical v2 content_hash over all fields and persists."""
    evidence_id = str(uuid.uuid4())
    collected_at = _now_utc()
    content_hash = compute_evidence_content_hash(
        evidence_id=evidence_id,
        finding_id=finding_id,
        evidence_type=evidence_type,
        source=source,
        source_reference=source_reference,
        collected_at=collected_at,
        description=description,
        raw_data=raw_data,
        hash_version=EVIDENCE_HASH_VERSION,
    )
    evidence = Evidence(
        evidence_id=evidence_id,
        finding_id=finding_id,
        evidence_type=evidence_type,
        source=source,
        source_reference=source_reference,
        collected_at=collected_at,
        content_hash=content_hash,
        description=description,
        raw_data=raw_data,
        hash_version=EVIDENCE_HASH_VERSION,
    )
    return create_evidence(evidence)


def build_evidence_chain(finding_id: str) -> EvidenceChain:
    """Build the full evidence chain for a finding from the database."""
    items = list_evidence_for_finding(finding_id)
    return EvidenceChain(finding_id=finding_id, items=items)


def verify_evidence_chain(
    finding_id: str,
    *,
    items: list[Evidence] | None = None,
    hmac_key: str | None = None,
) -> dict[str, Any]:
    """
    Verify integrity of every evidence record and hash-chain link for a finding.

    Detects:
    - Field tampering (recomputed canonical SHA-256 mismatch on any v2 record)
    - Broken hash-chain linkage (deleted, inserted, or reordered records)
    - Forged or missing HMAC-SHA256 signature (when `EVIDENCE_HMAC_KEY` is configured)
    """
    chain_items = items if items is not None else list_evidence_for_finding(finding_id)
    secret = hmac_key if hmac_key is not None else get_settings().evidence_hmac_key

    expected_prev = GENESIS_HASH
    tampered_records: list[dict[str, str]] = []
    broken_links: list[dict[str, str]] = []
    invalid_signatures: list[str] = []
    legacy_unverified_count = 0

    for item in chain_items:
        # Legacy v1 records written before canonical v2 hashing cannot be recomputed identically
        if not item.record_hash:
            legacy_unverified_count += 1
            if item.content_hash:
                expected_prev = item.content_hash
            continue

        if item.prev_hash != expected_prev:
            broken_links.append(
                {
                    "evidence_id": item.evidence_id,
                    "expected_prev_hash": expected_prev,
                    "actual_prev_hash": item.prev_hash,
                }
            )

        if item.hash_version == EVIDENCE_HASH_VERSION:
            recomputed_content = compute_evidence_content_hash(
                evidence_id=item.evidence_id,
                finding_id=item.finding_id,
                evidence_type=item.evidence_type,
                source=item.source,
                source_reference=item.source_reference,
                collected_at=item.collected_at,
                description=item.description,
                raw_data=item.raw_data,
                hash_version=item.hash_version,
            )
            if not hmac.compare_digest(
                recomputed_content.encode("utf-8"),
                item.content_hash.encode("utf-8"),
            ):
                tampered_records.append(
                    {
                        "evidence_id": item.evidence_id,
                        "reason": "content_hash_mismatch",
                        "expected_hash": recomputed_content,
                        "stored_hash": item.content_hash,
                    }
                )

        recomputed_record = compute_record_hash(item.prev_hash, item.content_hash)
        if not hmac.compare_digest(
            recomputed_record.encode("utf-8"),
            item.record_hash.encode("utf-8"),
        ):
            tampered_records.append(
                {
                    "evidence_id": item.evidence_id,
                    "reason": "record_hash_mismatch",
                    "expected_hash": recomputed_record,
                    "stored_hash": item.record_hash,
                }
            )

        if secret and not verify_hmac_signature(item.record_hash, item.signature, secret):
            invalid_signatures.append(item.evidence_id)

        expected_prev = item.record_hash

    valid = not tampered_records and not broken_links and not invalid_signatures
    signature_status = (
        "verified"
        if (secret and not invalid_signatures)
        else ("invalid" if invalid_signatures else "not_configured")
    )

    return {
        "finding_id": finding_id,
        "valid": valid,
        "checked_count": len(chain_items),
        "verified_v2_count": len(chain_items) - legacy_unverified_count,
        "legacy_count": legacy_unverified_count,
        "tampered_records": tampered_records,
        "broken_links": broken_links,
        "invalid_signatures": invalid_signatures,
        "signature_status": signature_status,
        "head_hash": expected_prev,
        "hash_version": EVIDENCE_HASH_VERSION,
    }


def record_nmap_evidence(
    finding_id: str,
    description: str,
    raw_nmap_output: str = "",
) -> Evidence:
    """Record directly-observed Nmap evidence (OBSERVED tier)."""
    return _create_hashed_evidence(
        finding_id=finding_id,
        evidence_type=EvidenceType.OBSERVED,
        source=EvidenceSource.NMAP,
        source_reference="nmap-scan",
        description=description,
        raw_data=raw_nmap_output or None,
    )


def record_nvd_evidence(
    finding_id: str,
    cve_id: str,
    description: str,
    nvd_url: str = "",
    raw_data: str | None = None,
) -> Evidence:
    """Record NVD intelligence evidence (EXTERNAL_INTELLIGENCE tier)."""
    source_ref = nvd_url or f"https://nvd.nist.gov/vuln/detail/{cve_id}"
    return _create_hashed_evidence(
        finding_id=finding_id,
        evidence_type=EvidenceType.EXTERNAL_INTELLIGENCE,
        source=EvidenceSource.NVD,
        source_reference=source_ref,
        description=description,
        raw_data=raw_data,
    )


def record_kev_evidence(
    finding_id: str,
    cve_id: str,
    kev_due_date: str = "",
    raw_data: str | None = None,
) -> Evidence:
    """Record CISA KEV evidence (EXTERNAL_INTELLIGENCE tier)."""
    description = f"{cve_id} is listed in the CISA Known Exploited Vulnerabilities catalog."
    if kev_due_date:
        description += f" Remediation due: {kev_due_date}."

    return _create_hashed_evidence(
        finding_id=finding_id,
        evidence_type=EvidenceType.EXTERNAL_INTELLIGENCE,
        source=EvidenceSource.CISA_KEV,
        source_reference="https://www.cisa.gov/known-exploited-vulnerabilities-catalog",
        description=description,
        raw_data=raw_data,
    )


def record_epss_evidence(
    finding_id: str,
    cve_id: str,
    probability: float,
    percentile: float,
    raw_data: str | None = None,
) -> Evidence:
    """
    Record EPSS score evidence (EXTERNAL_INTELLIGENCE tier).

    Normalizes percentile for display: values in [0, 1] (FIRST.org API format)
    are converted to percentage (0–100); values > 1 are displayed directly.
    """
    pct_display = percentile * 100.0 if 0.0 <= percentile <= 1.0 else percentile
    description = (
        f"{cve_id} has an EPSS probability of {probability:.1%} "
        f"(percentile {pct_display:.1f}). Higher probability indicates "
        f"greater likelihood of exploitation in the wild."
    )
    return _create_hashed_evidence(
        finding_id=finding_id,
        evidence_type=EvidenceType.EXTERNAL_INTELLIGENCE,
        source=EvidenceSource.EPSS,
        source_reference="https://api.first.org/data/v1/epss",
        description=description,
        raw_data=raw_data,
    )


def record_version_match_hypothesis(
    finding_id: str,
    cve_id: str,
    matched_version: str,
    match_method: str,
) -> Evidence:
    """
    Record a version-match hypothesis evidence item.

    CRITICAL: A version match is NEVER a confirmed vulnerability.
    This function ALWAYS assigns EvidenceType.HYPOTHESIS.
    """
    description = (
        f"Version match hypothesis: {cve_id} may affect version {matched_version!r} "
        f"based on {match_method}. Manual verification required. "
        f"Version presence does not confirm vulnerability."
    )
    return _create_hashed_evidence(
        finding_id=finding_id,
        evidence_type=EvidenceType.HYPOTHESIS,
        source=EvidenceSource.AEGIS_RULE,
        source_reference=f"match:{match_method}",
        description=description,
    )


def record_analyst_evidence(
    finding_id: str,
    *,
    evidence_type: EvidenceType,
    source: EvidenceSource,
    source_reference: str = "",
    description: str,
    raw_data: str | None = None,
) -> Evidence:
    """Record analyst-submitted evidence using canonical v2 hashing and chaining."""
    return _create_hashed_evidence(
        finding_id=finding_id,
        evidence_type=evidence_type,
        source=source,
        source_reference=source_reference,
        description=description,
        raw_data=raw_data,
    )


def explain_why_flagged(finding_id: str) -> dict[str, Any]:
    """
    Construct a human-readable, integrity-verified explanation for why AEGIS flagged this finding.

    If no pre-existing evidence records are stored for this finding, synthesizes and
    persists the full provenance chain from persisted finding telemetry.
    """
    chain = build_evidence_chain(finding_id)
    if not chain.items:
        try:
            from app.db.repository import get_finding

            finding = get_finding(finding_id)
        except Exception:
            finding = None
        if finding:
            cve_id = finding.get("cve_id") or "UNKNOWN"
            version = finding.get("version") or ""
            ip = finding.get("ip") or "target"
            port = finding.get("port") or 0
            proto = finding.get("protocol") or "tcp"
            svc = finding.get("service_name") or "service"
            product = finding.get("product") or ""
            banner_desc = f"{product} {version}".strip() or svc
            ev_detail = finding.get("evidence_detail") or ""
            match_detail = finding.get("match_detail") or ""
            confidence = finding.get("confidence") or "medium"
            is_kev = bool(finding.get("is_kev"))
            epss_prob = finding.get("epss_probability")
            epss_pct = finding.get("epss_percentile")

            record_nmap_evidence(
                finding_id=finding_id,
                description=f"Port {port}/{proto} observed open running {banner_desc} on host {ip}.",
                raw_nmap_output=f"port={port} proto={proto} service={svc} product={product} version={version}",
            )

            record_version_match_hypothesis(
                finding_id=finding_id,
                cve_id=cve_id,
                matched_version=version or "detected",
                match_method=match_detail or f"confidence_{confidence}",
            )

            record_nvd_evidence(
                finding_id=finding_id,
                cve_id=cve_id,
                description=ev_detail
                or finding.get("description")
                or f"Intelligence correlated for {cve_id}",
            )

            if is_kev:
                record_kev_evidence(
                    finding_id=finding_id,
                    cve_id=cve_id,
                    kev_due_date=finding.get("kev_due_date") or "",
                )

            if epss_prob is not None:
                record_epss_evidence(
                    finding_id=finding_id,
                    cve_id=cve_id,
                    probability=float(epss_prob),
                    percentile=float(epss_pct) if epss_pct is not None else 0.0,
                )

            chain = build_evidence_chain(finding_id)

    if not chain.items:
        return {
            "finding_id": finding_id,
            "explanation": "No evidence records found for this finding.",
            "evidence_count": 0,
            "strongest_type": None,
            "sources": [],
            "items": [],
            "integrity": {"valid": True, "checked_count": 0},
        }

    explanation_parts = [
        f"[{item.source.value.upper()}] {item.description}" for item in chain.items
    ]
    integrity = verify_evidence_chain(finding_id, items=chain.items)

    result = chain.summary()
    result["explanation"] = " | ".join(explanation_parts)
    result["integrity"] = integrity
    result["items"] = [
        {
            "evidence_id": e.evidence_id,
            "evidence_type": e.evidence_type.value,
            "source": e.source.value,
            "source_reference": e.source_reference,
            "collected_at": e.collected_at,
            "content_hash": e.content_hash,
            "prev_hash": e.prev_hash,
            "record_hash": e.record_hash,
            "signature": e.signature,
            "hash_version": e.hash_version,
            "description": e.description,
        }
        for e in chain.items
    ]
    return result
