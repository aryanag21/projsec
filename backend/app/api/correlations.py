"""Cross-layer correlation and prioritised risk intelligence API routes."""

from typing import Annotated, cast

from fastapi import APIRouter, Depends, Request

from app.api.deps import CurrentUserDep
from app.correlation.correlator import (
    AssetPriorityResponse,
    CorrelationEngine,
    CorrelationGroupResponse,
)

router = APIRouter(tags=["correlation"])


def get_correlation_engine(request: Request) -> CorrelationEngine:
    """Return CorrelationEngine singleton."""
    return cast(CorrelationEngine, request.app.state.correlation_engine)


CorrelationEngineDep = Annotated[CorrelationEngine, Depends(get_correlation_engine)]


@router.post(
    "/environments/{env_id}/correlate", response_model=list[CorrelationGroupResponse]
)
async def run_environment_correlation(
    env_id: str,
    _user: CurrentUserDep,
    engine: CorrelationEngineDep,
) -> list[CorrelationGroupResponse]:
    """Run cross-layer correlation across all active environment findings."""
    return await engine.correlate_environment(env_id)


@router.get(
    "/environments/{env_id}/correlations", response_model=list[CorrelationGroupResponse]
)
async def list_environment_correlations(
    env_id: str,
    _user: CurrentUserDep,
    engine: CorrelationEngineDep,
) -> list[CorrelationGroupResponse]:
    """List cross-layer correlation groups ordered by composite risk."""
    return engine.list_correlations(env_id)


@router.get(
    "/findings/{finding_id}/related", response_model=list[CorrelationGroupResponse]
)
async def get_related_correlations(
    finding_id: str,
    _user: CurrentUserDep,
    engine: CorrelationEngineDep,
) -> list[CorrelationGroupResponse]:
    """Return correlation groups that include a specific finding."""
    return engine.get_related_correlations(finding_id)


@router.get(
    "/environments/{env_id}/priorities", response_model=list[AssetPriorityResponse]
)
async def list_asset_priorities(
    env_id: str,
    _user: CurrentUserDep,
    engine: CorrelationEngineDep,
) -> list[AssetPriorityResponse]:
    """Rank environment assets by explainable composite risk and attack-path exposure."""
    return engine.list_asset_priorities(env_id)
