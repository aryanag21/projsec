"""Asset inventory, relationship, and NetworkX graph query API routes."""

from typing import Annotated, cast

from fastapi import APIRouter, Depends, Query, Request, status

from app.api.deps import AdminUserDep, CurrentUserDep
from app.assets.schemas import (
    AssetCreateRequest,
    AssetGraphResponse,
    AssetResponse,
    AssetUpdateRequest,
    AttackPathResponse,
    RelationshipCreateRequest,
    RelationshipResponse,
)
from app.assets.service import AssetService
from shared.schemas.enums import AssetType

router = APIRouter(tags=["assets"])


def get_asset_service(request: Request) -> AssetService:
    """Return AssetService singleton."""
    return cast(AssetService, request.app.state.asset_service)


AssetServiceDep = Annotated[AssetService, Depends(get_asset_service)]


@router.get("/environments/{env_id}/assets", response_model=list[AssetResponse])
async def list_assets(
    env_id: str,
    _user: CurrentUserDep,
    asset_service: AssetServiceDep,
    asset_type: Annotated[AssetType | None, Query()] = None,
) -> list[AssetResponse]:
    """List assets within an environment."""
    return asset_service.list_assets(env_id, asset_type=asset_type)


@router.post(
    "/environments/{env_id}/assets",
    response_model=AssetResponse,
    status_code=status.HTTP_201_CREATED,
)
async def create_asset(
    env_id: str,
    payload: AssetCreateRequest,
    admin: AdminUserDep,
    asset_service: AssetServiceDep,
) -> AssetResponse:
    """Register an asset in an environment (administrator only)."""
    return await asset_service.create_asset(env_id, payload, actor=admin)


@router.get("/assets/{asset_id}", response_model=AssetResponse)
async def get_asset(
    asset_id: str,
    _user: CurrentUserDep,
    asset_service: AssetServiceDep,
) -> AssetResponse:
    """Fetch asset details by ID."""
    return asset_service.get_asset(asset_id)


@router.patch("/assets/{asset_id}", response_model=AssetResponse)
async def update_asset(
    asset_id: str,
    payload: AssetUpdateRequest,
    admin: AdminUserDep,
    asset_service: AssetServiceDep,
) -> AssetResponse:
    """Update asset criticality, exposure, or metadata (administrator only)."""
    return await asset_service.update_asset(asset_id, payload, actor=admin)


@router.delete("/assets/{asset_id}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_asset(
    asset_id: str,
    admin: AdminUserDep,
    asset_service: AssetServiceDep,
) -> None:
    """Delete an asset and its graph edges (administrator only)."""
    await asset_service.delete_asset(asset_id, actor=admin)


@router.post(
    "/environments/{env_id}/relationships",
    response_model=RelationshipResponse,
    status_code=status.HTTP_201_CREATED,
)
async def create_relationship(
    env_id: str,
    payload: RelationshipCreateRequest,
    admin: AdminUserDep,
    asset_service: AssetServiceDep,
) -> RelationshipResponse:
    """Create a directed relationship edge between two environment assets."""
    return await asset_service.create_relationship(env_id, payload, actor=admin)


@router.get("/assets/{asset_id}/graph", response_model=AssetGraphResponse)
async def get_asset_graph(
    asset_id: str,
    _user: CurrentUserDep,
    asset_service: AssetServiceDep,
    depth: Annotated[int, Query(ge=1, le=5)] = 2,
) -> AssetGraphResponse:
    """Query the NetworkX N-hop neighbourhood around an asset."""
    return asset_service.get_asset_graph(asset_id, depth=depth)


@router.get("/environments/{env_id}/attack-paths", response_model=list[AttackPathResponse])
async def get_attack_paths(
    env_id: str,
    _user: CurrentUserDep,
    asset_service: AssetServiceDep,
) -> list[AttackPathResponse]:
    """Return paths linking exposed (external/dmz) assets to high/critical assets."""
    return asset_service.list_attack_paths(env_id)
