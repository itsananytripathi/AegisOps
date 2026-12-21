"""FastAPI application factory and entry point for AegisOps."""

from __future__ import annotations

import logging
import uuid
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse

from aegisops.act.dispatcher import ActionDispatcher
from aegisops.approval.service import ApprovalService
from aegisops.auth.gateway import GatewayIdentitySigner
from aegisops.auth.oauth import GoogleOAuthService
from aegisops.config import Settings, get_settings
from aegisops.connect.workspace_mcp import WorkspaceToolClient, build_workspace_mcp_client
from aegisops.experience.api_routes import build_routers
from aegisops.quality.policies import (
    configure_logging,
    correlation_id_var,
    install_access_log_filters,
)
from aegisops.storage.audit import AuditLogger
from aegisops.storage.checkpointer import create_checkpointer
from aegisops.storage.db import DatabaseManager
from aegisops.think.graph import WorkflowOrchestrator

logger = logging.getLogger(__name__)


def create_app(
    custom_settings: Settings | None = None,
    *,
    mcp_client: WorkspaceToolClient | None = None,
    oauth_service: GoogleOAuthService | None = None,
) -> FastAPI:
    """Create a configured, testable AegisOps FastAPI application."""
    cfg = custom_settings or get_settings()
    cfg.validate_for_startup()
    configure_logging(cfg.log_level)

    db_manager = DatabaseManager(
        cfg.database_url,
        pool_size=cfg.db_pool_size,
        max_overflow=cfg.db_max_overflow,
    )
    # Create tables automatically in dev/test; production uses Alembic migrations.
    if not cfg.is_production:
        db_manager.create_schema()

    audit = AuditLogger()
    gateway_signer: GatewayIdentitySigner | None = None
    if cfg.gateway_identity_enabled:
        gateway_signer = GatewayIdentitySigner(
            private_key_pem=cfg.gateway_identity_private_key_pem,
            issuer=cfg.gateway_identity_issuer,
            audience=cfg.gateway_identity_audience,
            ttl_seconds=cfg.gateway_identity_ttl_seconds,
            header_name=cfg.gateway_identity_header,
        )
    oauth = oauth_service or GoogleOAuthService(cfg)

    async def _delegated_access_token_provider(user_id: str) -> str:
        with db_manager.session() as db:
            return await oauth.get_valid_access_token(db, user_id=user_id)

    client = mcp_client or build_workspace_mcp_client(
        cfg,
        gateway_signer=gateway_signer,
        access_token_provider=None
        if cfg.gateway_identity_enabled
        else _delegated_access_token_provider,
    )
    approvals = ApprovalService(proposal_ttl_minutes=cfg.proposal_ttl_minutes, audit=audit)
    dispatcher = ActionDispatcher(client, approvals)

    @asynccontextmanager
    async def lifespan(application: FastAPI) -> AsyncIterator[None]:
        # Re-assert access-log query redaction after Uvicorn applies its logger config.
        install_access_log_filters()
        async with create_checkpointer(cfg.database_url) as checkpointer:
            orchestrator = WorkflowOrchestrator(
                settings=cfg,
                mcp_client=client,
                approval_service=approvals,
                audit=audit,
                checkpointer=checkpointer,
            )
            application.state.orchestrator = orchestrator
            yield
        db_manager.dispose()

    # Default orchestrator used before lifespan starts (e.g. TestClient without lifespan).
    default_orchestrator = WorkflowOrchestrator(
        settings=cfg,
        mcp_client=client,
        approval_service=approvals,
        audit=audit,
        checkpointer=None,
    )

    application = FastAPI(
        title="AegisOps",
        version="0.1.0",
        description="Human-approved, tool-using AI agent for Google Workspace.",
        lifespan=lifespan,
    )
    application.state.settings = cfg
    application.state.db_manager = db_manager
    application.state.mcp_client = client
    application.state.approval_service = approvals
    application.state.dispatcher = dispatcher
    application.state.oauth_service = oauth
    application.state.gateway_signer = gateway_signer
    application.state.orchestrator = default_orchestrator

    application.add_middleware(
        CORSMiddleware,
        allow_origins=cfg.cors_origins_list,
        allow_credentials=True,
        allow_methods=["GET", "POST", "DELETE", "OPTIONS"],
        allow_headers=["Authorization", "Content-Type", "X-Correlation-ID"],
    )

    @application.middleware("http")
    async def correlation_and_security_headers(request: Request, call_next):
        corr_id = request.headers.get("X-Correlation-ID") or uuid.uuid4().hex
        token = correlation_id_var.set(corr_id)
        try:
            response = await call_next(request)
        finally:
            correlation_id_var.reset(token)

        response.headers["X-Correlation-ID"] = corr_id
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
        if request.url.path.startswith(("/auth", "/approvals", "/workspace")):
            response.headers["Cache-Control"] = "no-store"
        return response

    @application.exception_handler(Exception)
    async def unhandled_exception_handler(_request: Request, exc: Exception) -> JSONResponse:
        logger.exception("Unhandled error: %s", type(exc).__name__)
        return JSONResponse(
            status_code=500,
            content={
                "detail": "An internal error occurred.",
                "correlation_id": correlation_id_var.get() or None,
            },
        )

    for router in build_routers(
        settings=cfg,
        db_manager=db_manager,
        oauth_service=oauth,
        approval_service=approvals,
        dispatcher=dispatcher,
        orchestrator=default_orchestrator,
        mcp_client=client,
        audit=audit,
        gateway_signer=gateway_signer,
    ):
        application.include_router(router)

    return application


app = create_app()
