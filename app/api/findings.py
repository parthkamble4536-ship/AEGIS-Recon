"""
Findings API endpoints for AEGIS-Recon.

GET  /api/findings/{scan_id}          — Get findings for a scan (auth + read rate limit)
POST /api/findings/{scan_id}/enrich   — Trigger CVE + KEV + EPSS + Asset-context Risk V2 enrichment
GET  /api/findings/detail/{finding_id} — Get a single finding detail (auth + read rate limit)
"""

from __future__ import annotations

import json
from dataclasses import asdict
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Request

from app.assets.service import get_asset_context_for_ip
from app.config import get_settings
from app.core.audit import record_audit_event
from app.core.auth import enforce_api_key
from app.core.logging import get_logger
from app.core.ratelimit import _get_client_ip, limit_api_rate, limit_scan_rate
from app.db.repository import (
    get_finding,
    get_findings_for_scan,
    get_scan,
    get_services_for_scan,
    save_finding,
)
from app.evidence.service import (
    record_epss_evidence,
    record_kev_evidence,
    record_nmap_evidence,
    record_nvd_evidence,
    record_version_match_hypothesis,
)
from app.intel.cache import cache_get, cache_get_stale, cache_set
from app.intel.epss.client import EPSSClient
from app.intel.kev import KEVCatalog, fetch_kev_catalog, parse_kev_from_cache
from app.intel.matcher import match_service_cves
from app.risk.engine import calculate_risk_v2

logger = get_logger(__name__)
router = APIRouter()


@router.get(
    "/findings/{scan_id}",
    dependencies=[Depends(enforce_api_key), Depends(limit_api_rate)],
)
async def get_scan_findings(scan_id: str) -> dict[str, Any]:
    """Get all findings for a scan."""
    scan = get_scan(scan_id)
    if not scan:
        raise HTTPException(status_code=404, detail="Scan not found")

    findings = get_findings_for_scan(scan_id)
    return {"scan_id": scan_id, "findings": findings, "count": len(findings)}


@router.post(
    "/findings/{scan_id}/enrich",
    dependencies=[Depends(enforce_api_key), Depends(limit_scan_rate)],
)
async def enrich_scan(scan_id: str, request: Request) -> dict[str, Any]:
    """
    Trigger CVE enrichment for a scan using Risk Engine V2.

    Integrates:
    - NVD API 2.0 correlation (CPE + range + token fallback with FP suppression)
    - CISA KEV active-exploitation status
    - FIRST EPSS 30-day probability (None = unavailable, never 0.0)
    - Asset context (criticality, environment, exposure) from inventory
    - 4-tier hash-chained evidence provenance records
    """
    scan = get_scan(scan_id)
    if not scan:
        raise HTTPException(status_code=404, detail="Scan not found")

    settings = get_settings()
    services = get_services_for_scan(scan_id)

    if not services:
        return {"scan_id": scan_id, "message": "No services to enrich.", "findings_created": 0}

    kev_catalog = _load_kev_catalog(settings.kev_cache_ttl)
    epss_client = EPSSClient(cache_ttl=settings.epss_cache_ttl)
    epss_cache_mem: dict[str, tuple[float | None, float | None]] = {}
    asset_cache_mem: dict[str, dict[str, Any]] = {}

    findings_created = 0

    for svc in services:
        product = svc.get("product", "")
        version = svc.get("version", "")
        if not product:
            continue

        host_ip = svc.get("ip") or scan.get("target", "")
        if host_ip not in asset_cache_mem:
            asset_cache_mem[host_ip] = get_asset_context_for_ip(host_ip)
        asset_ctx = asset_cache_mem[host_ip]

        cpe_list: list[str] = []
        cpe_raw = svc.get("cpe", "[]")
        try:
            cpe_list = json.loads(cpe_raw) if isinstance(cpe_raw, str) else cpe_raw
        except json.JSONDecodeError:
            cpe_list = []

        try:
            matches = match_service_cves(
                product=product,
                version=version,
                cpe_list=cpe_list,
                api_key=settings.nvd_api_key,
                rate_limit=settings.nvd_rate_limit,
                nvd_cache_ttl=settings.nvd_cache_ttl,
                kev_catalog=kev_catalog,
            )
        except Exception as e:
            logger.warning("enrichment_error", service_id=svc["id"], error=str(e))
            continue

        for match in matches:
            if match.cve_id not in epss_cache_mem:
                epss_obj = epss_client.get_score(match.cve_id)
                if epss_obj is not None:
                    epss_cache_mem[match.cve_id] = (epss_obj.probability, epss_obj.percentile)
                else:
                    epss_cache_mem[match.cve_id] = (None, None)
            epss_prob, epss_pct = epss_cache_mem[match.cve_id]

            risk = calculate_risk_v2(
                cvss_score=match.cvss_score,
                cvss_severity=match.severity,
                confidence=match.confidence,
                evidence_type=match.evidence_type,
                is_kev=match.is_kev,
                has_exploit_ref=match.has_exploit_ref,
                epss_probability=epss_prob,
                service_name=svc.get("service_name", ""),
                port=svc.get("port", 0),
                match_method=match.match_method,
                asset_criticality=str(asset_ctx.get("criticality", "LOW")),
                asset_environment=str(asset_ctx.get("environment", "LAB")),
                asset_exposure=str(asset_ctx.get("exposure", "UNKNOWN")),
            )

            finding = {
                "service_id": svc["id"],
                "scan_id": scan_id,
                "cve_id": match.cve_id,
                "title": match.title,
                "description": match.description[:2000],
                "cvss_score": match.cvss_score,
                "cvss_vector": match.cvss_vector,
                "severity": match.severity,
                "confidence": match.confidence,
                "evidence_type": match.evidence_type,
                "evidence_detail": match.evidence_detail,
                "source": match.source,
                "source_url": match.source_url,
                "is_kev": 1 if match.is_kev else 0,
                "kev_due_date": match.kev_due_date,
                "priority_score": risk.priority_score,
                "priority_label": risk.priority_label,
                "priority_factors": [asdict(f) for f in risk.factors],
                "epss_probability": epss_prob,
                "epss_percentile": epss_pct,
                "scoring_policy_version": risk.scoring_policy_version,
                "asset_criticality": risk.asset_criticality,
                "asset_environment": risk.asset_environment,
                "asset_exposure": risk.asset_exposure,
                "verification_required": True,
                "match_detail": match.match_method,
                "intel_timestamp": match.intel_timestamp,
            }

            try:
                finding_id = save_finding(finding)
                findings_created += 1
                _persist_evidence_chain(
                    finding_id=finding_id,
                    svc=svc,
                    host_ip=host_ip,
                    match=match,
                    epss_prob=epss_prob,
                    epss_pct=epss_pct,
                )
            except Exception as e:
                logger.warning("finding_save_error", cve_id=match.cve_id, error=str(e))

    record_audit_event(
        action="scan_enriched",
        user_id="api",
        target=scan_id,
        detail={"findings_created": findings_created, "policy": "v2.1"},
        ip_address=_get_client_ip(request),
    )
    logger.info("enrichment_complete", scan_id=scan_id, findings=findings_created)

    return {
        "scan_id": scan_id,
        "message": f"Enrichment complete. {findings_created} findings created.",
        "findings_created": findings_created,
    }


def _persist_evidence_chain(
    *,
    finding_id: str,
    svc: dict[str, Any],
    host_ip: str,
    match: Any,
    epss_prob: float | None,
    epss_pct: float | None,
) -> None:
    """Persist the tamper-evident 4-tier evidence chain for a newly created finding."""
    port = svc.get("port", 0)
    proto = svc.get("protocol", "tcp")
    product = svc.get("product", "")
    version = svc.get("version", "")
    svc_name = svc.get("service_name", "service")
    banner_desc = f"{product} {version}".strip() or svc_name

    record_nmap_evidence(
        finding_id=finding_id,
        description=f"Port {port}/{proto} observed open running {banner_desc} on host {host_ip}.",
        raw_nmap_output=f"port={port} proto={proto} service={svc_name} product={product} version={version}",
    )
    record_version_match_hypothesis(
        finding_id=finding_id,
        cve_id=match.cve_id,
        matched_version=version or "detected",
        match_method=match.match_method,
    )
    record_nvd_evidence(
        finding_id=finding_id,
        cve_id=match.cve_id,
        description=match.evidence_detail or f"NVD intelligence correlated for {match.cve_id}.",
        nvd_url=match.source_url,
    )
    if match.is_kev:
        record_kev_evidence(
            finding_id=finding_id,
            cve_id=match.cve_id,
            kev_due_date=match.kev_due_date,
        )
    if epss_prob is not None:
        record_epss_evidence(
            finding_id=finding_id,
            cve_id=match.cve_id,
            probability=epss_prob,
            percentile=epss_pct if epss_pct is not None else 0.0,
        )


@router.get(
    "/findings/detail/{finding_id}",
    dependencies=[Depends(enforce_api_key), Depends(limit_api_rate)],
)
async def get_finding_detail(finding_id: str) -> dict[str, Any]:
    """Get detailed information about a single finding."""
    finding = get_finding(finding_id)
    if not finding:
        raise HTTPException(status_code=404, detail="Finding not found")
    return {"finding": finding}


def _load_kev_catalog(cache_ttl: int) -> KEVCatalog | None:
    """Load KEV catalog with caching."""
    cache_key = "kev:catalog"

    cached = cache_get(cache_key)
    if cached:
        try:
            return parse_kev_from_cache(cached)
        except Exception as e:
            logger.debug("kev_cache_parse_failed", error=str(e))

    try:
        catalog = fetch_kev_catalog()
        cache_set(
            cache_key,
            "kev",
            json.dumps(
                {
                    "title": catalog.title,
                    "catalogVersion": catalog.catalog_version,
                    "dateReleased": catalog.date_released,
                    "count": catalog.count,
                    "vulnerabilities": [
                        {
                            "cveID": e.cve_id,
                            "vendorProject": e.vendor,
                            "product": e.product,
                            "vulnerabilityName": e.vulnerability_name,
                            "dateAdded": e.date_added,
                            "dueDate": e.due_date,
                            "shortDescription": e.short_description,
                            "requiredAction": e.required_action,
                            "knownRansomwareCampaignUse": e.known_ransomware_use,
                        }
                        for e in catalog.entries.values()
                    ],
                }
            ),
            cache_ttl,
        )
        return catalog
    except Exception as e:
        logger.warning("kev_download_failed", error=str(e))

    stale_data, _ = cache_get_stale(cache_key)
    if stale_data:
        try:
            logger.warning("kev_using_stale_cache")
            return parse_kev_from_cache(stale_data)
        except Exception as e:
            logger.debug("kev_stale_cache_parse_failed", error=str(e))

    return None
