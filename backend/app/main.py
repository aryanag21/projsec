"""FastAPI application factory, lifecycle management, and middleware."""

import os
import sys
import uuid
from collections.abc import AsyncIterator, Awaitable, Callable
from contextlib import asynccontextmanager
from pathlib import Path

from alembic import command
from alembic.config import Config as AlembicConfig
from fastapi import FastAPI, HTTPException, Request, Response
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles

from app.api.assets import router as assets_router
from app.api.audit import router as audit_router
from app.api.auth import router as auth_router
from app.api.correlations import router as correlations_router
from app.api.environments import router as environments_router
from app.api.findings import router as findings_router
from app.api.health import router as health_router
from app.api.platform_ops import router as platform_ops_router
from app.api.remediation import router as remediation_router
from app.api.reports import router as reports_router
from app.api.scans import router as scans_router
from app.assets.service import AssetService
from app.auth.crypto import load_or_create_jwt_secret
from app.auth.service import AuthService, LoginRateLimiter
from app.core.audit import AuditService
from app.core.config import Settings, get_settings
from app.core.errors import register_exception_handlers
from app.core.logging import configure_logging, request_id_ctx
from app.correlation.correlator import CorrelationEngine
from app.correlation.graph import AssetGraphService
from app.findings.service import FindingService
from app.reports.ai_helper import OptionalLocalAiHelper
from app.reports.generator import ReportGenerator
from app.risk.verifier import RemediationVerifier
from app.scans.orchestrator import ScanOrchestrator
from app.scans.project_audit import ProjectAuditService
from app.scans.registry import ToolRegistry
from app.scopes.gate import ScopeGate
from app.scopes.service import EnvironmentService
from app.workers.db_engine import build_session_factory, create_sqlite_engine
from app.workers.db_writer import DatabaseWriter
from worker.communication.client import LinuxWorkerClient


def resolve_bundle_path(*parts: str) -> Path:
    """Resolve asset or migration paths across checkouts, installs, and frozen bundles."""
    candidates: list[Path] = []
    meipass = getattr(sys, "_MEIPASS", None)
    if isinstance(meipass, str) and meipass:
        candidates.append(Path(meipass))
    home_override = os.environ.get("SECPLATFORM_HOME", "").strip()
    if home_override:
        candidates.append(Path(home_override))
    candidates.append(Path(__file__).resolve().parents[2])
    candidates.append(Path.cwd())
    for base in candidates:
        target = base.joinpath(*parts)
        if target.exists():
            return target
    return Path(__file__).resolve().parents[2].joinpath(*parts)


def ensure_database_migrated(settings: Settings) -> None:
    """Ensure local SQLite tables are migrated cleanly on first startup with zero setup."""
    settings.ensure_directories()
    alembic_ini = resolve_bundle_path("backend", "alembic.ini")
    migrations_dir = resolve_bundle_path("backend", "migrations")
    if not alembic_ini.is_file() or not migrations_dir.is_dir():
        return
    alembic_cfg = AlembicConfig(str(alembic_ini))
    alembic_cfg.set_main_option("script_location", str(migrations_dir))
    alembic_cfg.set_main_option("prepend_sys_path", str(migrations_dir.parent))
    alembic_cfg.set_main_option("sqlalchemy.url", settings.sqlite_url)
    command.upgrade(alembic_cfg, "head")


def create_app(settings_override: Settings | None = None) -> FastAPI:
    """Construct the FastAPI backend instance with isolated runtime state."""
    settings = settings_override or get_settings()

    @asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncIterator[None]:
        ensure_database_migrated(settings)
        configure_logging(
            level=settings.log_level,
            log_json=settings.log_json,
            log_file=settings.logs_dir / "backend.log",
        )
        engine = create_sqlite_engine(
            settings.sqlite_url, busy_timeout_ms=settings.sqlite_busy_timeout_ms
        )
        session_factory = build_session_factory(engine)
        writer = DatabaseWriter(session_factory)
        writer.start()

        configured_secret = (
            settings.jwt_secret.get_secret_value() if settings.jwt_secret is not None else None
        )
        jwt_secret = load_or_create_jwt_secret(settings.keys_dir, configured_secret)
        rate_limiter = LoginRateLimiter(
            max_attempts=settings.auth_max_failed_attempts,
            lockout_seconds=settings.auth_lockout_seconds,
        )
        auth_service = AuthService(
            session_factory=session_factory,
            writer=writer,
            jwt_secret=jwt_secret,
            jwt_ttl_minutes=settings.jwt_ttl_minutes,
            rate_limiter=rate_limiter,
        )
        audit_service = AuditService(writer)
        environment_service = EnvironmentService(session_factory=session_factory, writer=writer)
        scope_gate = ScopeGate()
        graph_service = AssetGraphService()
        with session_factory() as session:
            graph_service.hydrate_from_session(session)
        asset_service = AssetService(
            session_factory=session_factory,
            writer=writer,
            graph_service=graph_service,
        )
        finding_service = FindingService(session_factory=session_factory, writer=writer)
        tool_registry = ToolRegistry(
            settings=settings, include_mock=(settings.environment != "prod")
        )
        worker_client = (
            LinuxWorkerClient(
                base_url=settings.linux_worker_url,
                auth_token=settings.worker_token.get_secret_value(),
            )
            if settings.linux_worker_url and settings.worker_token
            else None
        )
        correlation_engine = CorrelationEngine(
            session_factory=session_factory,
            writer=writer,
            graph_service=graph_service,
        )
        scan_orchestrator = ScanOrchestrator(
            settings=settings,
            session_factory=session_factory,
            writer=writer,
            environment_service=environment_service,
            asset_service=asset_service,
            finding_service=finding_service,
            scope_gate=scope_gate,
            tool_registry=tool_registry,
            worker_client=worker_client,
            on_scan_completed=correlation_engine.correlate_environment,
        )
        remediation_verifier = RemediationVerifier(
            session_factory=session_factory,
            writer=writer,
            orchestrator=scan_orchestrator,
        )
        report_generator = ReportGenerator(
            settings=settings,
            session_factory=session_factory,
            writer=writer,
        )
        project_audit_service = ProjectAuditService(
            settings=settings,
            session_factory=session_factory,
            writer=writer,
            environment_service=environment_service,
            asset_service=asset_service,
            finding_service=finding_service,
            scope_gate=scope_gate,
            tool_registry=tool_registry,
            orchestrator=scan_orchestrator,
            correlation_engine=correlation_engine,
        )
        ai_helper = OptionalLocalAiHelper(settings=settings)

        app.state.settings = settings
        app.state.db_engine = engine
        app.state.session_factory = session_factory
        app.state.db_writer = writer
        app.state.jwt_secret = jwt_secret
        app.state.auth_service = auth_service
        app.state.audit_service = audit_service
        app.state.environment_service = environment_service
        app.state.scope_gate = scope_gate
        app.state.graph_service = graph_service
        app.state.asset_service = asset_service
        app.state.finding_service = finding_service
        app.state.tool_registry = tool_registry
        app.state.scan_orchestrator = scan_orchestrator
        app.state.correlation_engine = correlation_engine
        app.state.remediation_verifier = remediation_verifier
        app.state.report_generator = report_generator
        app.state.project_audit_service = project_audit_service
        app.state.ai_helper = ai_helper
        app.state.worker_client = worker_client
        try:
            yield
        finally:
            await scan_orchestrator.shutdown()
            writer.stop()
            engine.dispose()

    app = FastAPI(
        title=settings.app_name,
        version=settings.app_version,
        lifespan=lifespan,
    )
    app.state.settings = settings
    register_exception_handlers(app)

    @app.middleware("http")
    async def attach_request_id(
        request: Request, call_next: Callable[[Request], Awaitable[Response]]
    ) -> Response:
        req_id = request.headers.get("X-Request-ID") or str(uuid.uuid4())
        token = request_id_ctx.set(req_id)
        try:
            response = await call_next(request)
            response.headers["X-Request-ID"] = req_id
            return response
        finally:
            request_id_ctx.reset(token)

    app.include_router(health_router, prefix="/api/v1")
    app.include_router(auth_router, prefix="/api/v1")
    app.include_router(audit_router, prefix="/api/v1")
    app.include_router(environments_router, prefix="/api/v1")
    app.include_router(assets_router, prefix="/api/v1")
    app.include_router(scans_router, prefix="/api/v1")
    app.include_router(findings_router, prefix="/api/v1")
    app.include_router(correlations_router, prefix="/api/v1")
    app.include_router(remediation_router, prefix="/api/v1")
    app.include_router(reports_router, prefix="/api/v1")
    app.include_router(platform_ops_router, prefix="/api/v1")

    dist_dir = resolve_bundle_path("frontend", "dist")
    index_html = dist_dir / "index.html"
    if dist_dir.is_dir() and index_html.is_file():
        assets_dir = dist_dir / "assets"
        if assets_dir.is_dir():
            app.mount("/assets", StaticFiles(directory=assets_dir), name="frontend-assets")

        @app.get("/{full_path:path}", include_in_schema=False)
        async def serve_spa(full_path: str) -> FileResponse:
            if full_path.startswith("api/"):
                raise HTTPException(status_code=404, detail="API endpoint not found")
            candidate = (dist_dir / full_path).resolve()
            if full_path and candidate.is_relative_to(dist_dir.resolve()) and candidate.is_file():
                return FileResponse(candidate)
            return FileResponse(index_html)

    return app


app = create_app()
