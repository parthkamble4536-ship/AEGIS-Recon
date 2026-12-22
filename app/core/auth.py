"""
API Key authentication for AEGIS-Recon.

Design principles:
- Constant-time comparison on UTF-8 bytes via secrets.compare_digest (prevents timing
  attacks and avoids TypeError on non-ASCII header values).
- Single shared key loaded from settings (no DB lookup on hot path).
- When `API_KEY_REQUIRED=true` and `API_KEY` is blank, requests fail CLOSED (HTTP 503).
- When `API_KEY_REQUIRED=false` and `API_KEY` is blank, auth is disabled for local dev
  convenience (with a prominent startup warning when bound to a non-loopback host).
- Health endpoint (`/api/health`) is always public — it reveals no sensitive data.
"""

from __future__ import annotations

import ipaddress
import secrets

from fastapi import Header, HTTPException, Request, status

from app.config import get_settings
from app.core.audit import record_audit_event
from app.core.logging import get_logger

logger = get_logger(__name__)


def is_loopback_host(host: str) -> bool:
    """Return True if host refers strictly to the local loopback interface."""
    normalized = (host or "").strip().lower()
    if normalized == "localhost":
        return True
    try:
        return ipaddress.ip_address(normalized).is_loopback
    except ValueError:
        return False


def _validate_api_key(
    x_api_key: str | None,
    *,
    client_ip: str = "",
    path: str = "",
) -> None:
    """Shared authentication enforcement logic."""
    settings = get_settings()
    configured_key = settings.api_key

    if not configured_key:
        if settings.api_key_required:
            logger.error("auth_misconfigured_missing_api_key", path=path)
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                detail="Server authentication is required but API_KEY is not configured.",
            )
        return

    if x_api_key is None or not x_api_key.strip():
        logger.warning("auth_missing_key", path=path, client_ip=client_ip)
        record_audit_event(
            action="auth_missing_key",
            user_id="anonymous",
            target=path,
            detail={"reason": "missing_x_api_key"},
            ip_address=client_ip,
        )
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Missing X-API-Key header.",
            headers={"WWW-Authenticate": "ApiKey"},
        )

    if not secrets.compare_digest(
        x_api_key.encode("utf-8"),
        configured_key.encode("utf-8"),
    ):
        logger.warning(
            "auth_invalid_key",
            path=path,
            client_ip=client_ip,
            partial=x_api_key[:4] + "****" if len(x_api_key) > 4 else "****",
        )
        record_audit_event(
            action="auth_invalid_key",
            user_id="anonymous",
            target=path,
            detail={"reason": "invalid_x_api_key"},
            ip_address=client_ip,
        )
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid API key.",
            headers={"WWW-Authenticate": "ApiKey"},
        )


def require_api_key(x_api_key: str | None = Header(default=None)) -> None:
    """FastAPI dependency (and direct helper) enforcing X-API-Key auth."""
    _validate_api_key(x_api_key)


def enforce_api_key(
    request: Request,
    x_api_key: str | None = Header(default=None),
) -> None:
    """Request-aware FastAPI dependency enforcing X-API-Key auth with audit metadata."""
    client_ip = request.client.host if request.client else ""
    _validate_api_key(x_api_key, client_ip=client_ip, path=request.url.path)
