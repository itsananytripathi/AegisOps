"""Authenticated FastAPI routers for AegisOps."""

from __future__ import annotations

import logging
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response, status
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict, EmailStr, Field
from sqlalchemy import desc, select
from sqlalchemy.orm import Session

from aegisops.act.dispatcher import ActionDispatcher
from aegisops.approval.models import ApprovalRequest
from aegisops.approval.service import ApprovalError, ApprovalService
from aegisops.auth.gateway import GatewayIdentitySigner
from aegisops.auth.oauth import GoogleOAuthService, OAuthConfigurationError, OAuthFlowError
from aegisops.auth.security import (
    SESSION_COOKIE_NAME,
    AuthenticatedUser,
    authenticate_credentials,
    create_user,
    extract_bearer_or_cookie_token,
    issue_session_token,
    make_current_user_dependency,
    revoke_session,
    verify_session_token,
)
from aegisops.config import Settings
from aegisops.connect.workspace_mcp import WorkspaceToolClient
from aegisops.quality.metrics import metrics
from aegisops.quality.policies import InputValidationError, correlation_id_var
from aegisops.sense.intake import resolve_timezone
from aegisops.sense.models import IdentityContext, UserRequest
from aegisops.storage.audit import AuditLogger
from aegisops.storage.db import DatabaseManager, WorkflowRecord, ensure_utc
from aegisops.think.graph import WorkflowOrchestrator

logger = logging.getLogger(__name__)


class RegisterRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    email: EmailStr
    password: str = Field(min_length=8, max_length=128)
    display_name: str = Field(default="", max_length=128)
    timezone: str = Field(default="UTC", max_length=64)


class LoginRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    email: EmailStr
    password: str = Field(min_length=1, max_length=128)


def _workflow_to_dict(
    wf: WorkflowRecord, proposals: list[dict[str, Any]] | None = None
) -> dict[str, Any]:
    return {
        "workflow_id": wf.workflow_id,
        "conversation_id": wf.conversation_id,
        "correlation_id": wf.correlation_id,
        "request_text": wf.request_text,
        "status": wf.status,
        "intent": wf.intent_json,
        "context": wf.context_json,
        "plan": wf.plan_json,
        "final_response": wf.final_response,
        "errors": wf.errors_json,
        "latency_ms": wf.latency_ms,
        "llm_calls": wf.llm_calls,
        "created_at": ensure_utc(wf.created_at).isoformat(),
        "updated_at": ensure_utc(wf.updated_at).isoformat(),
        "proposals": proposals if proposals is not None else [],
    }


def _set_session_cookie(response: Response, token: str, settings: Settings) -> None:
    response.set_cookie(
        key=SESSION_COOKIE_NAME,
        value=token,
        httponly=True,
        secure=settings.cookie_secure or settings.is_production,
        samesite="lax",
        max_age=settings.session_ttl_minutes * 60,
        path="/",
    )


def build_routers(
    *,
    settings: Settings,
    db_manager: DatabaseManager,
    oauth_service: GoogleOAuthService,
    approval_service: ApprovalService,
    dispatcher: ActionDispatcher,
    orchestrator: WorkflowOrchestrator,
    mcp_client: WorkspaceToolClient,
    audit: AuditLogger,
    gateway_signer: GatewayIdentitySigner | None = None,
) -> list[APIRouter]:
    """Build all authenticated API routers bound to the given app services."""
    current_user_dep = make_current_user_dependency(db_manager.get_db, settings)

    system_router = APIRouter(tags=["system"])
    auth_router = APIRouter(prefix="/auth", tags=["auth"])
    workspace_router = APIRouter(prefix="/workspace", tags=["workspace"])
    workflow_router = APIRouter(prefix="/workflows", tags=["workflows"])
    approval_router = APIRouter(prefix="/approvals", tags=["approvals"])
    audit_router = APIRouter(prefix="/audit", tags=["audit"])

    # ---- System ----
    @system_router.get("/health")
    async def health() -> dict[str, str]:
        return {"status": "ok", "service": "aegisops"}

    @system_router.get("/ready", response_model=None)
    async def ready() -> Response | dict[str, Any]:
        db_ok = db_manager.ping()
        mcp_ok = await mcp_client.health_check()
        overall = "ready" if db_ok else "degraded"
        payload = {
            "status": overall,
            "database": "ok" if db_ok else "unavailable",
            "workspace_mcp": "ok" if mcp_ok else "unavailable",
            "workspace_mcp_mode": settings.workspace_mcp_mode,
        }
        if not db_ok:
            return JSONResponse(status_code=status.HTTP_503_SERVICE_UNAVAILABLE, content=payload)
        return payload

    @system_router.get("/internal/jwks.json")
    async def internal_jwks() -> dict[str, Any]:
        if gateway_signer is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="Gateway identity signing is not enabled",
            )
        return gateway_signer.jwks()

    @system_router.get("/metrics")
    async def get_metrics(
        _user: AuthenticatedUser = Depends(current_user_dep),
    ) -> dict[str, Any]:
        return metrics.snapshot()

    # ---- Auth ----
    @auth_router.post("/register", status_code=status.HTTP_201_CREATED)
    async def register(
        body: RegisterRequest,
        response: Response,
        db: Session = Depends(db_manager.get_db),
    ) -> dict[str, Any]:
        try:
            tz = resolve_timezone(body.timezone, settings.default_timezone)
            user = create_user(
                db,
                email=body.email,
                password=body.password,
                display_name=body.display_name,
                timezone=tz,
            )
        except ValueError as exc:
            raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=str(exc)) from exc

        token, session_row = issue_session_token(db, user=user, settings=settings)
        _set_session_cookie(response, token, settings)
        audit.record(
            db,
            event_type="auth.registered",
            status="succeeded",
            actor_user_id=user.user_id,
            details={"session_id": session_row.session_id},
        )
        return {
            "access_token": token,
            "token_type": "bearer",
            "expires_at": ensure_utc(session_row.expires_at).isoformat(),
            "user": {
                "user_id": user.user_id,
                "email": user.email,
                "display_name": user.display_name,
                "timezone": user.timezone,
                "google_account_email": user.google_account_email,
            },
        }

    @auth_router.post("/login")
    async def login(
        body: LoginRequest,
        response: Response,
        db: Session = Depends(db_manager.get_db),
    ) -> dict[str, Any]:
        user = authenticate_credentials(db, email=body.email, password=body.password)
        if user is None:
            metrics.inc("auth.login_failed")
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid email or password",
            )
        token, session_row = issue_session_token(db, user=user, settings=settings)
        _set_session_cookie(response, token, settings)
        audit.record(
            db,
            event_type="auth.login",
            status="succeeded",
            actor_user_id=user.user_id,
            details={"session_id": session_row.session_id},
        )
        return {
            "access_token": token,
            "token_type": "bearer",
            "expires_at": ensure_utc(session_row.expires_at).isoformat(),
            "user": {
                "user_id": user.user_id,
                "email": user.email,
                "display_name": user.display_name,
                "timezone": user.timezone,
                "google_account_email": user.google_account_email,
            },
        }

    @auth_router.post("/logout")
    async def logout(
        response: Response,
        user: AuthenticatedUser = Depends(current_user_dep),
        db: Session = Depends(db_manager.get_db),
    ) -> dict[str, str]:
        revoke_session(db, session_id=user.session_id, user_id=user.user_id)
        response.delete_cookie(SESSION_COOKIE_NAME, path="/")
        audit.record(
            db,
            event_type="auth.logout",
            status="succeeded",
            actor_user_id=user.user_id,
            details={"session_id": user.session_id},
        )
        return {"status": "logged_out"}

    @auth_router.get("/me")
    async def me(user: AuthenticatedUser = Depends(current_user_dep)) -> dict[str, Any]:
        return {
            "user_id": user.user_id,
            "email": user.email,
            "display_name": user.display_name,
            "timezone": user.timezone,
            "google_account_email": user.google_account_email,
        }

    # ---- Workspace OAuth Account Management ----
    @workspace_router.get("/oauth/start")
    async def oauth_start(
        user: AuthenticatedUser = Depends(current_user_dep),
        db: Session = Depends(db_manager.get_db),
    ) -> dict[str, str]:
        try:
            auth_url, state = oauth_service.build_authorization_url(
                db, user_id=user.user_id, login_hint=user.email
            )
        except OAuthConfigurationError as exc:
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE, detail=str(exc)
            ) from exc
        audit.record(
            db,
            event_type="workspace.oauth_started",
            status="pending",
            actor_user_id=user.user_id,
        )
        return {"authorization_url": auth_url, "state": state}

    @workspace_router.get("/oauth/callback")
    async def oauth_callback(
        request: Request,
        code: str | None = Query(default=None),
        state: str | None = Query(default=None),
        error: str | None = Query(default=None),
        db: Session = Depends(db_manager.get_db),
    ) -> dict[str, Any]:
        # Optional authenticated session (present on API calls and same-origin browser flows;
        # may be absent on cross-port redirects from Streamlit UI -> Google -> API callback).
        session_user: AuthenticatedUser | None = None
        raw_token = extract_bearer_or_cookie_token(request)
        if raw_token:
            session_user = verify_session_token(db, token=raw_token, settings=settings)

        if error:
            if session_user is None:
                raise HTTPException(
                    status_code=status.HTTP_401_UNAUTHORIZED,
                    detail="Authentication required",
                    headers={"WWW-Authenticate": "Bearer"},
                )
            audit.record(
                db,
                event_type="workspace.oauth_denied",
                status="denied",
                actor_user_id=session_user.user_id,
                details={"oauth_error": error},
            )
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=f"Google authorization denied or cancelled: {error}",
            )
        if not code or not state:
            if session_user is None:
                raise HTTPException(
                    status_code=status.HTTP_401_UNAUTHORIZED,
                    detail="Authentication required",
                    headers={"WWW-Authenticate": "Bearer"},
                )
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Missing required OAuth 'code' or 'state' parameter",
            )

        # Fail closed with 401 when neither a valid session nor a known server-issued state exists.
        from aegisops.storage.db import OAuthStateRecord

        state_row = db.get(OAuthStateRecord, state)
        if session_user is None and state_row is None:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid OAuth state or authentication required",
                headers={"WWW-Authenticate": "Bearer"},
            )

        try:
            token_row = await oauth_service.exchange_code(
                db,
                code=code,
                state=state,
                expected_user_id=session_user.user_id if session_user else None,
            )
        except (OAuthFlowError, OAuthConfigurationError) as exc:
            audit.record(
                db,
                event_type="workspace.oauth_failed",
                status="denied",
                actor_user_id=session_user.user_id if session_user else None,
                details={"reason": str(exc)},
            )
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc

        audit.record(
            db,
            event_type="workspace.oauth_connected",
            status="succeeded",
            actor_user_id=token_row.user_id,
            details={"google_email": token_row.google_email, "scopes": token_row.scopes_json},
        )
        return {
            "status": "connected",
            "google_email": token_row.google_email,
            "scopes": token_row.scopes_json,
        }

    @workspace_router.get("/status")
    async def workspace_status(
        user: AuthenticatedUser = Depends(current_user_dep),
        db: Session = Depends(db_manager.get_db),
    ) -> dict[str, Any]:
        return oauth_service.get_status(db, user_id=user.user_id)

    @workspace_router.delete("/disconnect")
    async def workspace_disconnect(
        user: AuthenticatedUser = Depends(current_user_dep),
        db: Session = Depends(db_manager.get_db),
    ) -> dict[str, Any]:
        disconnected = await oauth_service.revoke_and_disconnect(db, user_id=user.user_id)
        audit.record(
            db,
            event_type="workspace.disconnected",
            status="succeeded" if disconnected else "noop",
            actor_user_id=user.user_id,
        )
        return {"disconnected": disconnected}

    # ---- Workflows ----
    @workflow_router.post("", status_code=status.HTTP_201_CREATED)
    async def create_workflow(
        body: UserRequest,
        request: Request,
        user: AuthenticatedUser = Depends(current_user_dep),
        db: Session = Depends(db_manager.get_db),
    ) -> dict[str, Any]:
        # In real HTTP mode require a connected Google account; in mock dev mode allow user email.
        google_email = user.google_account_email
        if not google_email:
            if settings.workspace_mcp_mode == "mock":
                google_email = user.email
            else:
                raise HTTPException(
                    status_code=status.HTTP_400_BAD_REQUEST,
                    detail="Connect a Google Workspace account before running workflows",
                )

        identity = IdentityContext(
            user_id=user.user_id,
            email=user.email,
            google_account_email=google_email,
            timezone=user.timezone,
        )
        active_orchestrator = getattr(request.app.state, "orchestrator", orchestrator)
        try:
            wf, proposals = await active_orchestrator.start_workflow(
                db,
                request=body,
                identity=identity,
                correlation_id=correlation_id_var.get() or None,
            )
        except InputValidationError as exc:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_CONTENT, detail=str(exc)
            ) from exc
        except ValueError as exc:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc

        return _workflow_to_dict(wf, proposals)

    @workflow_router.get("")
    async def list_workflows(
        limit: int = Query(default=25, ge=1, le=100),
        user: AuthenticatedUser = Depends(current_user_dep),
        db: Session = Depends(db_manager.get_db),
    ) -> list[dict[str, Any]]:
        rows = list(
            db.scalars(
                select(WorkflowRecord)
                .where(WorkflowRecord.user_id == user.user_id)
                .order_by(desc(WorkflowRecord.created_at))
                .limit(limit)
            ).all()
        )
        output = []
        for wf in rows:
            props = [
                p.model_dump(mode="json")
                for p in approval_service.list_for_workflow(
                    db, workflow_id=wf.workflow_id, actor_user_id=user.user_id
                )
            ]
            output.append(_workflow_to_dict(wf, props))
        return output

    @workflow_router.get("/{workflow_id}")
    async def get_workflow(
        workflow_id: str,
        user: AuthenticatedUser = Depends(current_user_dep),
        db: Session = Depends(db_manager.get_db),
    ) -> dict[str, Any]:
        wf = db.get(WorkflowRecord, workflow_id)
        if wf is None or wf.user_id != user.user_id:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Workflow not found")
        props = [
            p.model_dump(mode="json")
            for p in approval_service.list_for_workflow(
                db, workflow_id=wf.workflow_id, actor_user_id=user.user_id
            )
        ]
        return _workflow_to_dict(wf, props)

    # ---- Approvals & Execution ----
    @approval_router.get("/pending")
    async def list_pending_approvals(
        user: AuthenticatedUser = Depends(current_user_dep),
        db: Session = Depends(db_manager.get_db),
    ) -> list[dict[str, Any]]:
        return [
            p.model_dump(mode="json")
            for p in approval_service.list_pending(db, actor_user_id=user.user_id)
        ]

    @approval_router.get("/{action_id}")
    async def get_approval(
        action_id: str,
        user: AuthenticatedUser = Depends(current_user_dep),
        db: Session = Depends(db_manager.get_db),
    ) -> dict[str, Any]:
        try:
            proposal = approval_service.get_proposal(
                db, action_id=action_id, actor_user_id=user.user_id
            )
        except ApprovalError as exc:
            raise HTTPException(status_code=exc.status_code, detail=str(exc)) from exc
        return proposal.model_dump(mode="json")

    @approval_router.post("/{action_id}/decision")
    async def decide_approval(
        action_id: str,
        body: ApprovalRequest,
        request: Request,
        user: AuthenticatedUser = Depends(current_user_dep),
        db: Session = Depends(db_manager.get_db),
    ) -> dict[str, Any]:
        try:
            proposal = approval_service.apply_decision(
                db,
                action_id=action_id,
                actor_user_id=user.user_id,
                request=body,
            )
            if body.decision == "approve" and body.execute_on_approve:
                active_google_email = user.google_account_email or (
                    user.email if settings.workspace_mcp_mode == "mock" else None
                )
                proposal = await dispatcher.execute_approved_action(
                    db,
                    action_id=proposal.action_id,
                    actor_user_id=user.user_id,
                    actor_google_account_email=active_google_email,
                    expected_parameters_sha256=proposal.parameters_sha256,
                )
        except ApprovalError as exc:
            raise HTTPException(status_code=exc.status_code, detail=str(exc)) from exc
        except ValueError as exc:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_CONTENT, detail=str(exc)
            ) from exc

        active_orchestrator = getattr(request.app.state, "orchestrator", orchestrator)
        active_orchestrator.refresh_workflow_status(
            db, workflow_id=proposal.workflow_id, user_id=user.user_id
        )
        return proposal.model_dump(mode="json")

    @approval_router.post("/{action_id}/execute")
    async def execute_approval(
        action_id: str,
        request: Request,
        expected_parameters_sha256: str | None = Query(default=None),
        user: AuthenticatedUser = Depends(current_user_dep),
        db: Session = Depends(db_manager.get_db),
    ) -> dict[str, Any]:
        active_google_email = user.google_account_email or (
            user.email if settings.workspace_mcp_mode == "mock" else None
        )
        try:
            proposal = await dispatcher.execute_approved_action(
                db,
                action_id=action_id,
                actor_user_id=user.user_id,
                actor_google_account_email=active_google_email,
                expected_parameters_sha256=expected_parameters_sha256,
            )
        except ApprovalError as exc:
            raise HTTPException(status_code=exc.status_code, detail=str(exc)) from exc

        active_orchestrator = getattr(request.app.state, "orchestrator", orchestrator)
        active_orchestrator.refresh_workflow_status(
            db, workflow_id=proposal.workflow_id, user_id=user.user_id
        )
        return proposal.model_dump(mode="json")

    # ---- Audit ----
    @audit_router.get("")
    async def list_audit_events(
        workflow_id: str | None = Query(default=None),
        action_id: str | None = Query(default=None),
        limit: int = Query(default=100, ge=1, le=500),
        user: AuthenticatedUser = Depends(current_user_dep),
        db: Session = Depends(db_manager.get_db),
    ) -> list[dict[str, Any]]:
        events = audit.list_for_user(
            db,
            user_id=user.user_id,
            workflow_id=workflow_id,
            action_id=action_id,
            limit=limit,
        )
        return [
            {
                "event_id": ev.event_id,
                "timestamp": ensure_utc(ev.timestamp).isoformat(),
                "correlation_id": ev.correlation_id,
                "actor_user_id": ev.actor_user_id,
                "workflow_id": ev.workflow_id,
                "action_id": ev.action_id,
                "event_type": ev.event_type,
                "decision": ev.decision,
                "status": ev.status,
                "details": ev.details_json,
            }
            for ev in events
        ]

    return [
        system_router,
        auth_router,
        workspace_router,
        workflow_router,
        approval_router,
        audit_router,
    ]
