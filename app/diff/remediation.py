"""
Remediation guidance repository for AEGIS-Recon Phase 7.

Updates remediation fields on findings with a hash-chained audit log entry.
Sources must be trusted references only — NEVER AI-fabricated text.
"""

from __future__ import annotations

from typing import Any

from app.core.audit import append_audit_entry
from app.core.logging import get_logger
from app.db.database import get_db

logger = get_logger(__name__)


def update_finding_remediation(
    finding_id: str,
    vendor: str = "",
    fixed_version: str = "",
    advisory_url: str = "",
    recommended_action: str = "",
    updated_by: str = "analyst",
) -> dict[str, Any] | None:
    """
    Update remediation guidance fields for a finding and record an audit entry.

    All remediation data must come from trusted sources
    (vendor advisories, NVD references, CISA KEV).
    Never pass AI-generated text directly into these fields.
    """
    with get_db() as conn:
        cursor = conn.execute(
            """UPDATE findings
               SET remediation_vendor = ?,
                   remediation_fixed_version = ?,
                   remediation_advisory_url = ?,
                   remediation_recommended_action = ?
               WHERE id = ?""",
            (
                vendor or None,
                fixed_version or None,
                advisory_url or None,
                recommended_action or None,
                finding_id,
            ),
        )
        if cursor.rowcount == 0:
            return None

        append_audit_entry(
            conn,
            action="finding_remediation_updated",
            user_id=updated_by,
            target=finding_id,
            detail={
                "vendor": vendor,
                "fixed_version": fixed_version,
                "advisory_url": advisory_url,
            },
        )
        row = conn.execute("SELECT * FROM findings WHERE id = ?", (finding_id,)).fetchone()

    if row is None:
        return None

    logger.info("remediation_updated", finding_id=finding_id, updated_by=updated_by)
    return dict(row)
