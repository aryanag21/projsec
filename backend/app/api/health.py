"""Health and database readiness probes."""

from fastapi import APIRouter, Request
from pydantic import BaseModel

from app.workers.db_engine import check_database_readiness

router = APIRouter(prefix="/health", tags=["health"])


class HealthResponse(BaseModel):
    status: str
    app_name: str
    version: str
    environment: str
    os_family: str
    packaging_profile: str
    sast_profile: str
    ai_enabled: bool


class ReadinessResponse(BaseModel):
    status: str
    database_connected: bool
    journal_mode: str


@router.get("", response_model=HealthResponse)
async def get_health(request: Request) -> HealthResponse:
    """Return service metadata and active licensing/SAST configuration profiles."""
    settings = request.app.state.settings
    return HealthResponse(
        status="ok",
        app_name=settings.app_name,
        version=settings.app_version,
        environment=settings.environment,
        os_family=settings.os_family,
        packaging_profile=settings.packaging_profile.value,
        sast_profile=settings.sast_profile.value,
        ai_enabled=settings.ai_enabled,
    )


@router.get("/ready", response_model=ReadinessResponse)
async def get_readiness(request: Request) -> ReadinessResponse:
    """Verify SQLite WAL connectivity."""
    engine = request.app.state.db_engine
    connected, journal_mode = check_database_readiness(engine)
    return ReadinessResponse(
        status="ready" if connected else "degraded",
        database_connected=connected,
        journal_mode=journal_mode,
    )
