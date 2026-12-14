import asyncio
import contextlib
from contextlib import asynccontextmanager

from bson.errors import InvalidId
from pydantic import ValidationError
import structlog
from fastapi import Depends, FastAPI, Request
from fastapi.exception_handlers import request_validation_exception_handler
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from starlette.routing import Route

from app.core.config import settings
from app.core.request_context import bind_request_context
from app.core import log_sink
from app.core.logging import configure_logging
from app.core.middleware import RequestIDMiddleware, SecurityHeadersMiddleware
from app.mcp import server as mcp_server
from app.mcp import user_server as mcp_user_server
from app.models.scan import Scan
from app.db.mongo import close_mongo_connection, connect_to_mongo, get_database
from app.routers import (
    access_report,
    alerts,
    admin_ai_analytics,
    admin_broadcasts,
    admin_data,
    admin_project_data,
    auto_fix_quota,
    finding_reviews,
    admin_downloads,
    admin_mcp_tokens,
    admin_digest,
    admin_live_alerts,
    admin_project_insights,
    admin_webhook_channels,
    oauth_consent,
    admin_scan_engine,
    admin_scanner_status,
    ai_analysis,
    ai_provider_config,
    ai_remediation,
    api_keys,
    audit_logs,
    auth,
    mfa,
    compliance,
    connections,
    dashboard,
    downloads,
    notifications,
    operations,
    projects,
    public_repos,
    repo_lookup,
    remediation_settings,
    repo_credentials,
    report_templates,
    review_threads,
    risk_acknowledgements,
    scanner_scans,
    scans,
    users,
    vulnerabilities,
    workspace_settings,
)
from app.services import (
    ai_job_queue_service,
    ai_remediation_queue_service,
    broadcast_service,
    cloud_scan_service,
    digest_service,
    finding_review_service,
    live_alert_service,
    pricing_service,
    notification_service,
    compliance_queue_service,
    project_stats_service,
    scan_queue_service,
    vulnerability_service,
    webhook_channel_service,
)
from app.services.oauth import OAuthProviderError

logger = structlog.get_logger(__name__)


@asynccontextmanager
async def lifespan(app: FastAPI):
    configure_logging()
    await connect_to_mongo()
    log_flush_task = asyncio.create_task(log_sink.flush_loop())
    # Scans the scanner CLI uploads were once typed "local"; they all come from pipelines, so
    # they are CI/CD now. Idempotent, and a no-op once the old rows are gone.
    await Scan.get_pymongo_collection().update_many({"scan_type": "local"}, {"$set": {"scan_type": "cicd"}})
    # False positives marked before admin review existed were never reviewed: back to blocking as
    # pending requests (docs/FINDING_REVIEW.md). Idempotent -- a migrated row carries a review.
    # Vulnerability identity gained the file (same line in two files = two rows). Idempotent.
    await vulnerability_service.migrate_file_key()
    await finding_review_service.migrate_unreviewed_false_positives()
    # Same for accepted risks that were set by direct triage, and the new risk-review switch inherits the
    # old review switch's value so no upgrade loosens review. Both idempotent.
    await finding_review_service.migrate_risk_review_toggle()
    await finding_review_service.migrate_review_defaults_v2()
    await finding_review_service.migrate_unreviewed_accepted_risks()
    # Review modes replace the two switches, and every review gets an identity and an `exempt` flag.
    # Both idempotent (docs/RISK_ETA_REVIEW_THREAD_NOTIFICATIONS_PLAN.md).
    await finding_review_service.migrate_review_modes_v3()
    await finding_review_service.migrate_review_fields_v3()
    # Severity-based remediation windows, and a 14-day end date for every risk acceptance that has none
    # (docs/BROADCAST_RISK_SLA_ADMIN_VISIBILITY_PLAN.md). Both idempotent; a failure must not stop boot.
    try:
        await finding_review_service.migrate_risk_windows_v1()
        await finding_review_service.migrate_risk_eta_backfill_v1()
    except Exception:
        logger.warning("Risk window / end-date backfill migration failed on startup", exc_info=True)
    try:
        await finding_review_service.expire_accepted_risks()
    except Exception:
        logger.warning("Accepted-risk expiry sweep failed on startup", exc_info=True)
    # A major or minor portal release makes an admin broadcast DRAFT (never a send); first boot only
    # records the version. Idempotent and never raises (docs/BROADCAST_RISK_SLA_ADMIN_VISIBILITY_PLAN.md).
    await broadcast_service.check_portal_release()
    # The single workspace alert webhook becomes the "Admin alerts" webhook channel. Idempotent.
    try:
        await webhook_channel_service.migrate_legacy_webhook()
    except Exception:
        logger.warning("Workspace webhook -> channel migration failed on startup", exc_info=True)
    if not cloud_scan_service.scanner_available():
        # Loud and immediate on boot, rather than a surprise buried in the first cloud scan's
        # error_message — every cloud scan will fail until SCANNER_BINARY_PATH is fixed and the
        # backend is restarted (this setting is only read at process startup).
        logger.warning(
            "Scanner binary %r not found (SCANNER_BINARY_PATH) — cloud scans will fail until this "
            "is fixed and the backend is restarted.",
            settings.scanner_binary_path,
        )
        # Notified at boot rather than from a health poller: SCANNER_BINARY_PATH is only read at
        # startup, so this condition cannot appear or clear while the process is running. A
        # poller would re-report the same unchanging fact forever.
        await notification_service.notify(
            "scanner.unhealthy",
            title="Scanner binary not found",
            body=(
                f"SCANNER_BINARY_PATH={settings.scanner_binary_path!r} does not resolve to an "
                "executable. Cloud scans will fail until it is fixed and the backend restarted."
            ),
            link="/admin/scanner-status",
            severity="error",
        )
    # Backfill/reconcile the denormalized per-project findings counters (no-op after first boot).
    # Non-fatal: stats degrade to stale counters if it fails, the app still boots.
    try:
        await project_stats_service.reconcile_project_finding_counts()
    except Exception:
        logger.warning("Project findings-counter reconciliation failed on startup", exc_info=True)
    await scan_queue_service.sweep_stale_workdirs()  # leftovers from a previous process's hard death
    poll_task = asyncio.create_task(scan_queue_service.poll_loop())
    ai_poll_task = asyncio.create_task(ai_job_queue_service.poll_loop())
    remediation_poll_task = asyncio.create_task(ai_remediation_queue_service.poll_loop())
    compliance_poll_task = asyncio.create_task(compliance_queue_service.poll_loop())
    pricing_task = asyncio.create_task(pricing_service.refresh_loop())
    digest_task = asyncio.create_task(digest_service.scheduler_loop())
    live_alert_task = asyncio.create_task(live_alert_service.watch_loop())
    async with contextlib.AsyncExitStack() as stack:
        for name in ("mcp_server", "mcp_user_server"):
            mcp = getattr(app.state, name, None)
            if mcp is not None:
                await stack.enter_async_context(mcp.session_manager.run())
        yield
    pricing_task.cancel()
    digest_task.cancel()
    live_alert_task.cancel()
    poll_task.cancel()
    ai_poll_task.cancel()
    remediation_poll_task.cancel()
    compliance_poll_task.cancel()
    with contextlib.suppress(asyncio.CancelledError):
        await poll_task
    with contextlib.suppress(asyncio.CancelledError):
        await ai_poll_task
    with contextlib.suppress(asyncio.CancelledError):
        await remediation_poll_task
    with contextlib.suppress(asyncio.CancelledError):
        await compliance_poll_task
    log_flush_task.cancel()
    with contextlib.suppress(asyncio.CancelledError):
        await log_flush_task
    await close_mongo_connection()


def create_app() -> FastAPI:
    # The interactive docs and schema map every route, admin ones included, to anyone: dev only.
    expose_docs = settings.app_env == "development"
    app = FastAPI(
        title="thinkShield Portal API",
        version=settings.portal_version,
        lifespan=lifespan,
        dependencies=[Depends(bind_request_context)],
        docs_url="/docs" if expose_docs else None,
        redoc_url="/redoc" if expose_docs else None,
        openapi_url="/openapi.json" if expose_docs else None,
    )

    app.add_middleware(
        CORSMiddleware,
        allow_origins=settings.cors_origins,
        allow_credentials=True,
        allow_methods=["*"],
        allow_headers=["*"],
        # Without this, `fetch`'s Response.headers can't see Content-Disposition cross-origin,
        # so the frontend's download filename (project-repo-date.pdf) silently falls back to a
        # hardcoded default — browsers expose only a fixed "safelist" of headers by default.
        expose_headers=["Content-Disposition"],
    )
    # Added before RequestIDMiddleware on purpose: the request-id binding must stay the outermost
    # layer, or the unhandled-exception handler below no longer sees the id it echoes back.
    app.add_middleware(SecurityHeadersMiddleware)
    # Added after CORS so it's the outermost layer (Starlette wraps in reverse add order) —
    # every request gets a request_id bound before anything else runs.
    app.add_middleware(RequestIDMiddleware)

    app.include_router(auth.router, prefix="/api/v1")
    app.include_router(mfa.router, prefix="/api/v1")
    app.include_router(mfa.admin_router, prefix="/api/v1")
    app.include_router(users.router, prefix="/api/v1")
    app.include_router(audit_logs.router, prefix="/api/v1")
    app.include_router(projects.router, prefix="/api/v1")
    app.include_router(access_report.router, prefix="/api/v1")
    app.include_router(dashboard.router, prefix="/api/v1")
    app.include_router(api_keys.router, prefix="/api/v1")
    app.include_router(scans.router, prefix="/api/v1")
    app.include_router(scanner_scans.router, prefix="/api/v1")
    app.include_router(connections.router, prefix="/api/v1")
    app.include_router(repo_credentials.router, prefix="/api/v1")
    app.include_router(public_repos.router, prefix="/api/v1")
    app.include_router(repo_lookup.router, prefix="/api/v1")
    app.include_router(downloads.router, prefix="/api/v1")
    app.include_router(downloads.ci_router, prefix="/api/v1")
    app.include_router(admin_downloads.router, prefix="/api/v1")
    app.include_router(admin_broadcasts.router, prefix="/api/v1")
    app.include_router(admin_mcp_tokens.router, prefix="/api/v1")
    app.include_router(admin_project_insights.router, prefix="/api/v1")
    app.include_router(admin_webhook_channels.router, prefix="/api/v1")
    app.include_router(admin_digest.router, prefix="/api/v1")
    app.include_router(admin_live_alerts.router, prefix="/api/v1")
    app.include_router(oauth_consent.router, prefix="/api/v1")
    app.include_router(admin_scanner_status.router, prefix="/api/v1")
    app.include_router(admin_scan_engine.router, prefix="/api/v1")
    app.include_router(admin_data.router, prefix="/api/v1")
    app.include_router(admin_project_data.router, prefix="/api/v1")
    app.include_router(auto_fix_quota.router, prefix="/api/v1")
    app.include_router(finding_reviews.router, prefix="/api/v1")
    app.include_router(review_threads.router, prefix="/api/v1")
    app.include_router(risk_acknowledgements.router, prefix="/api/v1")
    app.include_router(risk_acknowledgements.public_router, prefix="/api/v1")
    app.include_router(report_templates.router, prefix="/api/v1")
    app.include_router(ai_analysis.router, prefix="/api/v1")
    app.include_router(ai_analysis.finding_scan_router, prefix="/api/v1")
    app.include_router(ai_provider_config.router, prefix="/api/v1")
    app.include_router(ai_provider_config.settings_router, prefix="/api/v1")
    app.include_router(admin_ai_analytics.router, prefix="/api/v1")
    app.include_router(admin_ai_analytics.pricing_router, prefix="/api/v1")
    app.include_router(ai_remediation.router, prefix="/api/v1")
    app.include_router(remediation_settings.router, prefix="/api/v1")
    app.include_router(compliance.router, prefix="/api/v1")
    app.include_router(compliance.project_router, prefix="/api/v1")
    app.include_router(vulnerabilities.router, prefix="/api/v1")
    app.include_router(workspace_settings.router, prefix="/api/v1")
    app.include_router(workspace_settings.project_router, prefix="/api/v1")
    app.include_router(alerts.router, prefix="/api/v1")
    app.include_router(notifications.router, prefix="/api/v1")
    app.include_router(operations.router, prefix="/api/v1")
    app.include_router(operations.queue_router, prefix="/api/v1")

    if settings.mcp_enabled:
        # Admin MCP server (docs/ADMIN_MCP.md). A plain Route, not a Mount: a Mount at /mcp answers
        # POST /mcp with a 307 to /mcp/, which MCP clients do not follow. Its session manager is
        # run by the lifespan above.
        mcp_app, app.state.mcp_server = mcp_server.build()
        app.router.routes.append(Route("/mcp", endpoint=mcp_app))
        # User MCP over OAuth (docs/USER_MCP_OAUTH.md): same plain-Route rule. The discovery
        # documents and /register /authorize /token /revoke must sit at the backend root.
        user_app, app.state.mcp_user_server = mcp_user_server.build()
        app.router.routes.append(Route("/mcp/user", endpoint=user_app))
        app.router.routes.extend(mcp_user_server.oauth_routes())

    @app.exception_handler(OAuthProviderError)
    async def oauth_provider_error_handler(request: Request, exc: OAuthProviderError):
        # A GitHub/Azure DevOps API call failed (bad/expired token, rate limit, outage) — 502 signals
        # our server is fine but the upstream provider isn't, distinct from a validation 4xx.
        return JSONResponse(status_code=502, content={"detail": str(exc)})

    def _is_bad_object_id(exc: ValidationError) -> bool:
        """Whether a ValidationError is Beanie rejecting a malformed document id.

        Beanie validates the id through PydanticObjectId rather than raising bson's InvalidId,
        so the marker is the error message. Checked rather than catching ValidationError
        wholesale: a response-model serialization failure is a genuine server bug and must keep
        surfacing as a 500, not get quietly relabelled "not found".
        """
        return bool(errs := exc.errors()) and all(
            "PydanticObjectId" in str(e.get("msg", "")) for e in errs
        )

    @app.exception_handler(InvalidId)
    @app.exception_handler(ValidationError)
    async def invalid_object_id_handler(request: Request, exc: Exception):
        # Every `Document.get(id)` raises rather than returning None when the id isn't a valid
        # ObjectId, so any hand-typed, truncated or stale URL reached the client as a raw 500 —
        # an unhandled crash in the logs, and a plain-text body that breaks the frontend's
        # .json() parse on the way out. A malformed id is "no such thing", which is a 404.
        # Handled once here rather than guarded at each call site, so routes added later can't
        # reintroduce it.
        if isinstance(exc, ValidationError) and not _is_bad_object_id(exc):
            raise exc
        return JSONResponse(status_code=404, content={"detail": "Not found"})

    @app.exception_handler(RequestValidationError)
    async def validation_error_handler(request: Request, exc: RequestValidationError):
        # FastAPI's default 422 echoes each rejected value back as `input`: a password typed into
        # the wrong field would travel back (and into client logs). Field and reason stay.
        exc = RequestValidationError(
            [{k: v for k, v in e.items() if k not in ("input", "ctx")} for e in exc.errors()]
        )
        return await request_validation_exception_handler(request, exc)

    @app.exception_handler(Exception)
    async def unhandled_exception_handler(request: Request, exc: Exception):
        # Logged at ERROR with the request id so `portal.error` reaches a developer with something to
        # search for; the client gets JSON, never a stack trace. Starlette re-raises after this returns,
        # so uvicorn still logs the traceback (error_alert_service skips that duplicate).
        request_id = structlog.contextvars.get_contextvars().get("request_id")
        logger.error("unhandled exception", method=request.method, path=request.url.path, exc_info=exc)
        return JSONResponse(
            status_code=500,
            content={"detail": "Internal server error", "request_id": request_id},
            headers={"X-Request-ID": request_id} if request_id else None,
        )

    @app.get("/health")
    async def health():
        mongo_ok = True
        try:
            await get_database().command("ping")
        except Exception:
            mongo_ok = False
        scanner_ok = cloud_scan_service.scanner_available()
        healthy = mongo_ok and scanner_ok
        # Anonymous and probed by anything that can reach the host, so it answers "up or not" and
        # nothing else: no datastore engine, no scanner build. The status code is the contract
        # (the compose healthcheck and load balancers read it). Admins get the detail, including the
        # deployed scanner build, from the MCP `get_scanner_status`/`get_system_health` tools and the
        # digest's scanner card.
        body = {"status": "ok" if healthy else "degraded"}
        return JSONResponse(status_code=200 if healthy else 503, content=body)

    return app


app = create_app()
