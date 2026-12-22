"""
Scan API endpoints for AEGIS-Recon.

POST /api/scans            — Start a new scan (auth + scan rate limit + concurrency gate)
GET  /api/scans            — List all scans (auth + read rate limit)
GET  /api/scans/{scan_id}  — Get scan details with hosts and services (auth + read rate limit)
"""

from __future__ import annotations

import threading
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from pydantic import BaseModel, Field

from app.config import get_settings
from app.core.audit import record_audit_event
from app.core.auth import enforce_api_key
from app.core.errors import AllowlistError, AllowlistLoadError, ValidationError
from app.core.logging import get_logger
from app.core.ratelimit import _get_client_ip, limit_api_rate, limit_scan_rate
from app.core.validation import Allowlist, validate_ports, validate_profile, validate_target
from app.db.repository import (
    get_all_scans,
    get_hosts_for_scan,
    get_scan,
    get_services_for_scan,
    save_parsed_scan,
    save_scan,
)
from app.parser.nmap_xml import parse_nmap_xml
from app.scanner.runner import run_scan

logger = get_logger(__name__)
router = APIRouter()

_concurrency_lock = threading.Lock()
_active_scans = 0


class ScanRequest(BaseModel):
    """Request body for starting a new scan."""

    target: str = Field(..., description="Target IP, CIDR, or hostname (must be in allowlist)")
    profile: str = Field(default="quick", description="Scan profile: quick, standard, thorough")
    ports: str | None = Field(
        default=None, description="Optional port specification (e.g., '22,80,443')"
    )


class ScanResponse(BaseModel):
    """Response for a scan operation."""

    scan_id: str
    target: str
    profile: str
    status: str
    message: str
    effective_mode: str = "syn_privileged"


@router.post(
    "/scans",
    response_model=ScanResponse,
    dependencies=[Depends(enforce_api_key), Depends(limit_scan_rate)],
)
async def create_scan(request_body: ScanRequest, request: Request) -> ScanResponse:
    """
    Start a new scan.

    Validates target, profile, and ports against the allowlist, enforces
    `max_concurrent_scans`, runs Nmap safely (`shell=False`), parses XML, and
    persists results with a hash-chained audit trail.
    """
    global _active_scans
    settings = get_settings()
    client_ip = _get_client_ip(request)

    try:
        allowlist = Allowlist.from_yaml(settings.allowlist_path_resolved)
    except AllowlistLoadError as e:
        raise HTTPException(status_code=500, detail=str(e))

    try:
        target = validate_target(request_body.target, allowlist)
        profile = validate_profile(request_body.profile, allowlist)
        ports = validate_ports(request_body.ports)
    except (ValidationError, AllowlistError) as exc:
        record_audit_event(
            action="target_rejected",
            user_id="api",
            target=request_body.target[:200],
            detail={"error": type(exc).__name__, "message": exc.message},
            ip_address=client_ip,
        )
        raise

    # Enforce allowlist.max_concurrent_scans safely
    with _concurrency_lock:
        if _active_scans >= allowlist.max_concurrent_scans:
            raise HTTPException(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                detail=(
                    f"Maximum concurrent scans ({allowlist.max_concurrent_scans}) reached. "
                    "Retry after current scan completes."
                ),
                headers={"Retry-After": "10"},
            )
        _active_scans += 1

    try:
        result = run_scan(
            target,
            profile,
            nmap_path=settings.nmap_path,
            timeout=settings.nmap_timeout,
            ports=ports,
            unprivileged_fallback=settings.nmap_unprivileged_fallback,
        )
    finally:
        with _concurrency_lock:
            _active_scans = max(0, _active_scans - 1)

    save_scan(result)

    if result.xml_output:
        try:
            parsed = parse_nmap_xml(result.xml_output)
            save_parsed_scan(result.scan_id, parsed)
        except Exception as e:
            logger.error("parse_failed_after_scan", scan_id=result.scan_id, error=str(e))

    record_audit_event(
        action=f"scan_{result.status}",
        user_id="api",
        target=target,
        detail={
            "scan_id": result.scan_id,
            "profile": profile,
            "effective_mode": result.effective_mode,
            "exit_code": result.exit_code,
        },
        ip_address=client_ip,
    )

    status_msg = {
        "completed": "Scan completed successfully.",
        "timeout": f"Scan timed out after {settings.nmap_timeout}s. Partial results may be available.",
        "failed": f"Scan failed: {result.error_message or 'unknown error'}",
    }

    return ScanResponse(
        scan_id=result.scan_id,
        target=target,
        profile=profile,
        status=result.status,
        message=status_msg.get(result.status, "Unknown status."),
        effective_mode=result.effective_mode,
    )


@router.get(
    "/scans",
    dependencies=[Depends(enforce_api_key), Depends(limit_api_rate)],
)
async def list_scans(
    limit: int = Query(default=50, ge=1, le=100),
    offset: int = Query(default=0, ge=0),
) -> dict[str, Any]:
    """List all scans, newest first."""
    scans = get_all_scans(limit=limit, offset=offset)
    return {"scans": scans, "count": len(scans)}


@router.get(
    "/scans/{scan_id}",
    dependencies=[Depends(enforce_api_key), Depends(limit_api_rate)],
)
async def get_scan_detail(scan_id: str) -> dict[str, Any]:
    """Get full scan details including hosts and services."""
    scan = get_scan(scan_id)
    if not scan:
        raise HTTPException(status_code=404, detail="Scan not found")

    hosts = get_hosts_for_scan(scan_id)
    services = get_services_for_scan(scan_id)

    return {
        "scan": scan,
        "hosts": hosts,
        "services": services,
    }
