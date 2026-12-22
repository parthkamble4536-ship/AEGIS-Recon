"""
Evidence repository for AEGIS-Recon Phase 6+.

Append-only, hash-chained CRUD operations for the `evidence` table in SQLite.
Each new evidence row links via `prev_hash` to the preceding record for the same
finding, forming a tamper-evident chain (`record_hash = SHA256(prev_hash|content_hash)`).
"""

from __future__ import annotations

import hashlib
import threading
from typing import Any

from app.core.audit import GENESIS_HASH, compute_hmac_signature
from app.core.logging import get_logger
from app.db.database import get_db
from app.evidence.models import Evidence, EvidenceSource, EvidenceType

logger = get_logger(__name__)
_evidence_lock = threading.Lock()


def compute_record_hash(prev_hash: str, content_hash: str) -> str:
    """Link content_hash to prev_hash via SHA-256."""
    return hashlib.sha256(f"{prev_hash}|{content_hash}".encode()).hexdigest()


def create_evidence(evidence: Evidence) -> Evidence:
    """Persist a hash-chained Evidence record to the database."""
    with _evidence_lock, get_db() as conn:
        prev_row = conn.execute(
            "SELECT record_hash, content_hash FROM evidence "
            "WHERE finding_id = ? ORDER BY rowid DESC LIMIT 1",
            (evidence.finding_id,),
        ).fetchone()
        prev_hash = (prev_row[0] or prev_row[1] or GENESIS_HASH) if prev_row else GENESIS_HASH
        record_hash = evidence.record_hash or compute_record_hash(prev_hash, evidence.content_hash)
        signature = evidence.signature or compute_hmac_signature(record_hash)

        evidence.prev_hash = prev_hash
        evidence.record_hash = record_hash
        evidence.signature = signature

        conn.execute(
            """
            INSERT INTO evidence (
                evidence_id, finding_id, evidence_type, source,
                source_reference, collected_at, content_hash,
                prev_hash, record_hash, signature, hash_version,
                description, raw_data
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                evidence.evidence_id,
                evidence.finding_id,
                evidence.evidence_type.value,
                evidence.source.value,
                evidence.source_reference,
                evidence.collected_at,
                evidence.content_hash,
                evidence.prev_hash,
                evidence.record_hash,
                evidence.signature,
                evidence.hash_version,
                evidence.description,
                evidence.raw_data,
            ),
        )
    logger.debug(
        "evidence_created",
        evidence_id=evidence.evidence_id,
        finding_id=evidence.finding_id,
        record_hash=evidence.record_hash[:12],
    )
    return evidence


def get_evidence(evidence_id: str) -> Evidence | None:
    """Retrieve a single Evidence record by ID."""
    with get_db() as conn:
        row = conn.execute(
            "SELECT evidence_id, finding_id, evidence_type, source, source_reference, "
            "collected_at, content_hash, description, raw_data, "
            "prev_hash, record_hash, signature, hash_version "
            "FROM evidence WHERE evidence_id = ?",
            (evidence_id,),
        ).fetchone()

    if row is None:
        return None
    return _row_to_evidence(row)


def list_evidence_for_finding(finding_id: str) -> list[Evidence]:
    """Return all evidence records for a given finding, in chain insertion order."""
    with get_db() as conn:
        rows = conn.execute(
            "SELECT evidence_id, finding_id, evidence_type, source, source_reference, "
            "collected_at, content_hash, description, raw_data, "
            "prev_hash, record_hash, signature, hash_version "
            "FROM evidence WHERE finding_id = ? ORDER BY rowid ASC",
            (finding_id,),
        ).fetchall()

    return [_row_to_evidence(row) for row in rows]


def delete_evidence(evidence_id: str) -> bool:
    """Delete an evidence record. Returns True if deleted."""
    with get_db() as conn:
        cursor = conn.execute("DELETE FROM evidence WHERE evidence_id = ?", (evidence_id,))
    return cursor.rowcount > 0


def _row_to_evidence(row: tuple[Any, ...]) -> Evidence:
    """Convert a DB row tuple to an Evidence dataclass."""
    return Evidence(
        evidence_id=row[0],
        finding_id=row[1],
        evidence_type=EvidenceType(row[2]),
        source=EvidenceSource(row[3]),
        source_reference=row[4] or "",
        collected_at=row[5] or "",
        content_hash=row[6] or "",
        description=row[7] or "",
        raw_data=row[8],
        prev_hash=row[9] or "",
        record_hash=row[10] or "",
        signature=row[11] or "",
        hash_version=row[12] or "v1",
    )
