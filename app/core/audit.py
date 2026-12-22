"""
Tamper-evident, append-only audit log for AEGIS-Recon.

Every audit entry is linked to the preceding entry via a SHA-256 hash chain:
    payload_hash = SHA256(canonical_json(entry_fields))
    entry_hash   = SHA256(prev_hash + "|" + payload_hash)

If `EVIDENCE_HMAC_KEY` is configured in Settings, each entry also stores an
HMAC-SHA256 signature computed over `entry_hash` so an attacker with raw SQLite
write access cannot recompute a forged chain without possessing the secret key.

All writes are serialized with a module-level threading.Lock to prevent chain
forks under concurrent requests.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import threading
import uuid
from datetime import UTC, datetime
from typing import Any

from app.config import get_settings
from app.core.logging import get_logger
from app.db.database import get_db

logger = get_logger(__name__)

GENESIS_HASH = "0" * 64
_chain_lock = threading.Lock()


def canonical_json(data: dict[str, Any]) -> str:
    """Serialize a dict deterministically for cryptographic hashing."""
    return json.dumps(data, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def compute_hmac_signature(value: str, key: str | None = None) -> str:
    """Compute hex HMAC-SHA256 over value if a signing key is configured."""
    secret = key if key is not None else get_settings().evidence_hmac_key
    if not secret:
        return ""
    return hmac.new(secret.encode("utf-8"), value.encode("utf-8"), hashlib.sha256).hexdigest()


def verify_hmac_signature(value: str, signature: str, key: str | None = None) -> bool:
    """Verify an HMAC-SHA256 signature in constant time."""
    secret = key if key is not None else get_settings().evidence_hmac_key
    if not secret:
        return True
    if not signature:
        return False
    expected = compute_hmac_signature(value, secret)
    return hmac.compare_digest(expected.encode("utf-8"), signature.encode("utf-8"))


def compute_audit_entry_hash(
    *,
    entry_id: str,
    timestamp: str,
    user_id: str,
    action: str,
    target: str,
    detail: str,
    ip_address: str,
    prev_hash: str,
) -> str:
    """Compute the SHA-256 hash-chain digest for an audit_log entry."""
    payload = canonical_json(
        {
            "action": action,
            "detail": detail,
            "id": entry_id,
            "ip_address": ip_address,
            "target": target,
            "timestamp": timestamp,
            "user_id": user_id,
        }
    )
    payload_hash = hashlib.sha256(payload.encode("utf-8")).hexdigest()
    return hashlib.sha256(f"{prev_hash}|{payload_hash}".encode()).hexdigest()


def append_audit_entry(
    conn: Any,
    *,
    action: str,
    user_id: str = "system",
    target: str = "",
    detail: str | dict[str, Any] = "",
    ip_address: str = "",
    timestamp: str | None = None,
) -> dict[str, str]:
    """
    Append a hash-chained audit entry using an active DB connection/transaction.

    Caller must hold the transaction (e.g., inside `with get_db() as conn:`).
    """
    with _chain_lock:
        entry_id = str(uuid.uuid4())
        ts = timestamp or datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
        detail_str = detail if isinstance(detail, str) else canonical_json(detail)
        user_str = user_id or "system"
        target_str = target or ""
        ip_str = ip_address or ""

        prev_row = conn.execute(
            "SELECT entry_hash FROM audit_log ORDER BY rowid DESC LIMIT 1"
        ).fetchone()
        if prev_row is None:
            prev_hash = GENESIS_HASH
        elif isinstance(prev_row, dict):
            prev_hash = str(prev_row.get("entry_hash") or GENESIS_HASH)
        else:
            prev_hash = str(prev_row[0] or GENESIS_HASH)

        entry_hash = compute_audit_entry_hash(
            entry_id=entry_id,
            timestamp=ts,
            user_id=user_str,
            action=action,
            target=target_str,
            detail=detail_str,
            ip_address=ip_str,
            prev_hash=prev_hash,
        )
        signature = compute_hmac_signature(entry_hash)

        conn.execute(
            """
            INSERT INTO audit_log
                (id, timestamp, user_id, action, target, detail, ip_address,
                 prev_hash, entry_hash, signature)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                entry_id,
                ts,
                user_str,
                action,
                target_str,
                detail_str,
                ip_str,
                prev_hash,
                entry_hash,
                signature,
            ),
        )

    return {
        "id": entry_id,
        "timestamp": ts,
        "prev_hash": prev_hash,
        "entry_hash": entry_hash,
        "signature": signature,
    }


def record_audit_event(
    *,
    action: str,
    user_id: str = "system",
    target: str = "",
    detail: str | dict[str, Any] = "",
    ip_address: str = "",
    best_effort: bool = True,
) -> dict[str, str] | None:
    """
    Record an audit event in its own DB transaction.

    When `best_effort=True`, failures when the DB is uninitialized (e.g., isolated
    unit tests) are logged at debug level instead of crashing the request path.
    """
    try:
        with get_db() as conn:
            return append_audit_entry(
                conn,
                action=action,
                user_id=user_id,
                target=target,
                detail=detail,
                ip_address=ip_address,
            )
    except Exception as exc:  # noqa: BLE001
        if best_effort:
            logger.debug("audit_event_skipped", action=action, error=str(exc))
            return None
        raise


def verify_audit_chain(hmac_key: str | None = None) -> dict[str, Any]:
    """
    Recompute and verify the integrity of the entire `audit_log` hash chain.

    Detects:
    - Modified fields in any historical entry
    - Broken prev_hash linkage (deleted or reordered entries)
    - Missing or forged HMAC signatures (when signing key is configured)
    """
    secret = hmac_key if hmac_key is not None else get_settings().evidence_hmac_key

    with get_db() as conn:
        rows = conn.execute(
            """
            SELECT id, timestamp, user_id, action, target, detail, ip_address,
                   prev_hash, entry_hash, signature
            FROM audit_log
            ORDER BY rowid ASC
            """
        ).fetchall()

    expected_prev = GENESIS_HASH
    tampered: list[dict[str, str]] = []
    broken_links: list[dict[str, str]] = []
    legacy_unhashed = 0
    invalid_signatures: list[str] = []

    for row in rows:
        entry_id = row[0] or ""
        ts = row[1] or ""
        user_id = row[2] or ""
        action = row[3] or ""
        target = row[4] or ""
        detail = row[5] or ""
        ip_address = row[6] or ""
        prev_hash = row[7] or ""
        stored_hash = row[8] or ""
        signature = row[9] or ""

        # Rows written prior to hash-chaining migration have empty entry_hash
        if not stored_hash:
            legacy_unhashed += 1
            continue

        if prev_hash != expected_prev:
            broken_links.append(
                {
                    "id": entry_id,
                    "expected_prev_hash": expected_prev,
                    "actual_prev_hash": prev_hash,
                }
            )

        recomputed = compute_audit_entry_hash(
            entry_id=entry_id,
            timestamp=ts,
            user_id=user_id,
            action=action,
            target=target,
            detail=detail,
            ip_address=ip_address,
            prev_hash=prev_hash,
        )
        if not hmac.compare_digest(recomputed.encode("utf-8"), stored_hash.encode("utf-8")):
            tampered.append(
                {
                    "id": entry_id,
                    "expected_hash": recomputed,
                    "stored_hash": stored_hash,
                }
            )

        if secret and not verify_hmac_signature(stored_hash, signature, secret):
            invalid_signatures.append(entry_id)

        expected_prev = stored_hash

    valid = not tampered and not broken_links and not invalid_signatures
    signature_status = (
        "verified"
        if (secret and not invalid_signatures)
        else ("invalid" if invalid_signatures else "not_configured")
    )
    return {
        "valid": valid,
        "checked_count": len(rows),
        "hashed_count": len(rows) - legacy_unhashed,
        "legacy_unhashed_count": legacy_unhashed,
        "tampered_entries": tampered,
        "broken_links": broken_links,
        "invalid_signatures": invalid_signatures,
        "signature_status": signature_status,
        "head_hash": expected_prev,
    }
