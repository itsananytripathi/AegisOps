"""Append-only audit trail with automatic secret and sensitive content redaction."""

from __future__ import annotations

import logging
import uuid
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import desc, select
from sqlalchemy.orm import Session

from aegisops.quality.policies import correlation_id_var, redact_dict
from aegisops.storage.db import AuditEventRecord

logger = logging.getLogger("aegisops.audit")


class AuditLogger:
    """Records immutable, redacted audit events for every security-relevant action."""

    def record(
        self,
        db: Session,
        *,
        event_type: str,
        status: str,
        actor_user_id: str | None = None,
        workflow_id: str | None = None,
        action_id: str | None = None,
        decision: str | None = None,
        correlation_id: str | None = None,
        details: dict[str, Any] | None = None,
        redact_bodies: bool = True,
        commit: bool = True,
    ) -> AuditEventRecord:
        """Append a redacted audit record to persistent storage."""
        corr = correlation_id or correlation_id_var.get() or uuid.uuid4().hex
        safe_details = redact_dict(details or {}, redact_body_content=redact_bodies)

        event = AuditEventRecord(
            event_id=f"aud_{uuid.uuid4().hex}",
            timestamp=datetime.now(UTC),
            correlation_id=corr,
            actor_user_id=actor_user_id,
            workflow_id=workflow_id,
            action_id=action_id,
            event_type=event_type,
            decision=decision,
            status=status,
            details_json=safe_details
            if isinstance(safe_details, dict)
            else {"value": safe_details},
        )
        db.add(event)
        if commit:
            db.commit()
            db.refresh(event)
        else:
            db.flush()

        logger.info(
            "audit event=%s status=%s action_id=%s workflow_id=%s",
            event_type,
            status,
            action_id or "-",
            workflow_id or "-",
        )
        return event

    def list_for_user(
        self,
        db: Session,
        *,
        user_id: str,
        workflow_id: str | None = None,
        action_id: str | None = None,
        limit: int = 100,
    ) -> list[AuditEventRecord]:
        """Query audit events strictly scoped to the authenticated user."""
        stmt = select(AuditEventRecord).where(AuditEventRecord.actor_user_id == user_id)
        if workflow_id:
            stmt = stmt.where(AuditEventRecord.workflow_id == workflow_id)
        if action_id:
            stmt = stmt.where(AuditEventRecord.action_id == action_id)
        stmt = stmt.order_by(desc(AuditEventRecord.timestamp)).limit(min(max(limit, 1), 500))
        return list(db.scalars(stmt).all())


audit_logger = AuditLogger()
