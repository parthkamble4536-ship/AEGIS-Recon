"""Health check endpoint (intentionally public — exposes no secrets or scan data)."""

from __future__ import annotations

from fastapi import APIRouter

from app import __version__
from app.config import get_settings
from app.core.logging import get_logger
from app.db.database import get_connection
from app.scanner.profiles import has_raw_socket_privileges

logger = get_logger(__name__)
router = APIRouter()


@router.get("/health")
async def health_check() -> dict:
    """Health check — verifies the API and database are operational."""
    settings = get_settings()
    db_ok = False
    try:
        conn = get_connection()
        conn.execute("SELECT 1")
        db_ok = True
    except Exception as e:
        logger.debug("health_check_db_probe_failed", error=str(e))

    return {
        "status": "healthy" if db_ok else "degraded",
        "service": "aegis-recon",
        "version": __version__,
        "database": "connected" if db_ok else "disconnected",
        "auth_configured": bool(settings.api_key),
        "auth_required": settings.api_key_required,
        "scan_privilege_mode": "syn_privileged"
        if has_raw_socket_privileges()
        else ("tcp_connect_unprivileged" if settings.nmap_unprivileged_fallback else "restricted"),
    }
