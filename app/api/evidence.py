"""
API endpoints for evidence, provenance, and tamper-evident integrity verification.

Routes:
    GET  /api/findings/{finding_id}/evidence         — All evidence for a finding
    POST /api/findings/{finding_id}/evidence         — Add analyst evidence (canonical SHA-256 + chain)
    GET  /api/findings/{finding_id}/evidence/verify  — Verify hash chain & HMAC signatures
    GET  /api/findings/{finding_id}/why              — "Why did AEGIS flag this?" explanation
    GET  /api/audit/verify                           — Verify global append-only audit_log chain
"""

from __future__ import annotations

import uuid
from datetime import UTC, datetime
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel

from app.core.audit import record_audit_event, verify_audit_chain
from app.core.auth import enforce_api_key
from app.core.logging import get_logger
from app.core.ratelimit import _get_client_ip, limit_api_rate, limit_write_rate
from app.evidence.models import Evidence, EvidenceSource, EvidenceType
from app.evidence.repository import create_evidence, list_evidence_for_finding
from app.evidence.service import (
    EVIDENCE_HASH_VERSION,
    compute_evidence_content_hash,
    explain_why_flagged,
    verify_evidence_chain,
)

router = APIRouter()
logger = get_logger(__name__)


class EvidenceCreateRequest(BaseModel):
    """Body for POST /api/findings/{id}/evidence (analyst-added evidence)."""

    evidence_type: str
    source: str = "analyst"
    source_reference: str = ""
    description: str
    raw_data: str | None = None


@router.get(
    "/findings/{finding_id}/evidence",
    tags=["evidence"],
    dependencies=[Depends(enforce_api_key), Depends(limit_api_rate)],
)
def get_finding_evidence(finding_id: str) -> list[dict[str, Any]]:
    """Return all evidence records for a finding in chain order."""
    items = list_evidence_for_finding(finding_id)
    return [
        {
            "evidence_id": e.evidence_id,
            "finding_id": e.finding_id,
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
        for e in items
    ]


@router.post(
    "/findings/{finding_id}/evidence",
    tags=["evidence"],
    status_code=201,
    dependencies=[Depends(enforce_api_key), Depends(limit_write_rate)],
)
def add_finding_evidence(
    finding_id: str,
    body: EvidenceCreateRequest,
    request: Request,
) -> dict[str, Any]:
    """Add an analyst-supplied, hash-chained evidence record to a finding."""
    valid_types = {t.value for t in EvidenceType}
    if body.evidence_type not in valid_types:
        raise HTTPException(
            status_code=422,
            detail=f"Invalid evidence_type {body.evidence_type!r}. Must be one of: {sorted(valid_types)}",
        )

    valid_sources = {s.value for s in EvidenceSource}
    if body.source not in valid_sources:
        raise HTTPException(
            status_code=422,
            detail=f"Invalid source {body.source!r}. Must be one of: {sorted(valid_sources)}",
        )

    evidence_id = str(uuid.uuid4())
    now = datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
    ev_type = EvidenceType(body.evidence_type)
    ev_source = EvidenceSource(body.source)

    content_hash = compute_evidence_content_hash(
        evidence_id=evidence_id,
        finding_id=finding_id,
        evidence_type=ev_type,
        source=ev_source,
        source_reference=body.source_reference,
        collected_at=now,
        description=body.description,
        raw_data=body.raw_data,
        hash_version=EVIDENCE_HASH_VERSION,
    )

    evidence = Evidence(
        evidence_id=evidence_id,
        finding_id=finding_id,
        evidence_type=ev_type,
        source=ev_source,
        source_reference=body.source_reference,
        collected_at=now,
        content_hash=content_hash,
        description=body.description,
        raw_data=body.raw_data,
        hash_version=EVIDENCE_HASH_VERSION,
    )

    try:
        created = create_evidence(evidence)
    except Exception as exc:
        raise HTTPException(status_code=500, detail=f"Failed to save evidence: {exc}") from exc

    record_audit_event(
        action="evidence_added",
        user_id=body.source,
        target=finding_id,
        detail={
            "evidence_id": created.evidence_id,
            "evidence_type": created.evidence_type.value,
            "record_hash": created.record_hash,
        },
        ip_address=_get_client_ip(request),
    )

    return {
        "evidence_id": created.evidence_id,
        "finding_id": created.finding_id,
        "evidence_type": created.evidence_type.value,
        "source": created.source.value,
        "source_reference": created.source_reference,
        "collected_at": created.collected_at,
        "content_hash": created.content_hash,
        "prev_hash": created.prev_hash,
        "record_hash": created.record_hash,
        "signature": created.signature,
        "hash_version": created.hash_version,
        "description": created.description,
    }


@router.get(
    "/findings/{finding_id}/evidence/verify",
    tags=["evidence"],
    dependencies=[Depends(enforce_api_key), Depends(limit_api_rate)],
)
def verify_finding_evidence(finding_id: str) -> dict[str, Any]:
    """Cryptographically verify evidence hashes, hash-chain links, and HMAC signatures."""
    return verify_evidence_chain(finding_id)


@router.get(
    "/findings/{finding_id}/why",
    tags=["evidence"],
    dependencies=[Depends(enforce_api_key), Depends(limit_api_rate)],
)
def get_why_flagged(finding_id: str) -> dict[str, Any]:
    """Return an integrity-verified explanation of why AEGIS flagged this finding."""
    return explain_why_flagged(finding_id)


@router.get(
    "/audit/verify",
    tags=["evidence"],
    dependencies=[Depends(enforce_api_key), Depends(limit_api_rate)],
)
def verify_global_audit_log() -> dict[str, Any]:
    """Cryptographically verify the global append-only `audit_log` hash chain."""
    return verify_audit_chain()
