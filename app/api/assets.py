"""
Asset inventory API endpoints for AEGIS-Recon.

All endpoints enforce consistent API key authentication and tiered rate limiting.
"""

from __future__ import annotations

import uuid

from fastapi import APIRouter, Depends, HTTPException, Request

from app.assets.models import Asset
from app.assets.repository import (
    create_asset,
    delete_asset,
    get_asset,
    list_assets,
    update_asset,
)
from app.assets.schemas import AssetCreate, AssetResponse, AssetUpdate
from app.core.audit import record_audit_event
from app.core.auth import enforce_api_key
from app.core.ratelimit import _get_client_ip, limit_api_rate, limit_write_rate

router = APIRouter()


def _asset_to_response(asset: Asset) -> AssetResponse:
    """Convert Asset dataclass to API response schema."""
    return AssetResponse(
        asset_id=asset.asset_id,
        hostname=asset.hostname,
        ip=asset.ip,
        environment=asset.environment,
        criticality=asset.criticality,
        exposure=asset.exposure,
        owner=asset.owner,
        business_service=asset.business_service,
        internet_exposed=asset.internet_exposed,
        notes=asset.notes,
        created_at=asset.created_at,
        updated_at=asset.updated_at,
    )


@router.get(
    "/assets",
    response_model=list[AssetResponse],
    dependencies=[Depends(enforce_api_key), Depends(limit_api_rate)],
)
def list_all_assets() -> list[AssetResponse]:
    """List all assets ordered by criticality (CRITICAL first) then by IP."""
    assets = list_assets()
    return [_asset_to_response(a) for a in assets]


@router.post(
    "/assets",
    response_model=AssetResponse,
    status_code=201,
    dependencies=[Depends(enforce_api_key), Depends(limit_write_rate)],
)
def create_new_asset(body: AssetCreate, request: Request) -> AssetResponse:
    """Register a new asset in the inventory."""
    asset = Asset(
        asset_id=str(uuid.uuid4()),
        hostname=body.hostname,
        ip=body.ip,
        environment=body.environment,
        criticality=body.criticality,
        owner=body.owner,
        business_service=body.business_service,
        internet_exposed=body.internet_exposed,
        notes=body.notes,
    )
    created = create_asset(asset)
    record_audit_event(
        action="asset_created",
        user_id="api",
        target=created.asset_id,
        detail={"ip": created.ip, "criticality": str(created.criticality)},
        ip_address=_get_client_ip(request),
    )
    return _asset_to_response(created)


@router.get(
    "/assets/{asset_id}",
    response_model=AssetResponse,
    dependencies=[Depends(enforce_api_key), Depends(limit_api_rate)],
)
def get_single_asset(asset_id: str) -> AssetResponse:
    """Retrieve a single asset by ID."""
    asset = get_asset(asset_id)
    if asset is None:
        raise HTTPException(status_code=404, detail=f"Asset '{asset_id}' not found.")
    return _asset_to_response(asset)


@router.put(
    "/assets/{asset_id}",
    response_model=AssetResponse,
    dependencies=[Depends(enforce_api_key), Depends(limit_write_rate)],
)
def update_existing_asset(asset_id: str, body: AssetUpdate, request: Request) -> AssetResponse:
    """Update an existing asset's fields (only provided non-null fields)."""
    updates = {k: v for k, v in body.model_dump().items() if v is not None}
    updated = update_asset(asset_id, updates)
    if updated is None:
        raise HTTPException(status_code=404, detail=f"Asset '{asset_id}' not found.")
    record_audit_event(
        action="asset_updated",
        user_id="api",
        target=asset_id,
        detail={"fields": sorted(updates.keys())},
        ip_address=_get_client_ip(request),
    )
    return _asset_to_response(updated)


@router.delete(
    "/assets/{asset_id}",
    status_code=204,
    dependencies=[Depends(enforce_api_key), Depends(limit_write_rate)],
)
def remove_asset(asset_id: str, request: Request) -> None:
    """Remove an asset from the inventory."""
    removed = delete_asset(asset_id)
    if not removed:
        raise HTTPException(status_code=404, detail=f"Asset '{asset_id}' not found.")
    record_audit_event(
        action="asset_deleted",
        user_id="api",
        target=asset_id,
        ip_address=_get_client_ip(request),
    )
