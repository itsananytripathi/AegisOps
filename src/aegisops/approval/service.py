"""Server-enforced, persistent approval lifecycle and execution verification.

Security guarantees:
- Every proposal binds user_id, google_account_email, action_type, canonical parameters,
  SHA-256 hash, version, expiry, and unique idempotency key.
- APPROVE authorizes ONLY the exact proposal version and hash.
- EDIT marks the old proposal `superseded` and creates a NEW version requiring fresh approval.
- REJECT permanently prevents execution.
- Atomic compare-and-swap claim transitions `not_started` -> `executing`, blocking duplicates
  and concurrent replays.
"""

from __future__ import annotations

import hmac
import uuid
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy import desc, select, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from aegisops.approval.models import (
    ActionProposal,
    ActionType,
    ApprovalRequest,
    validate_and_normalize_parameters,
)
from aegisops.quality.metrics import metrics
from aegisops.storage.audit import AuditLogger, audit_logger
from aegisops.storage.crypto import canonical_parameters_hash
from aegisops.storage.db import ActionProposalRecord, IdempotencyRecord, ensure_utc


class ApprovalError(Exception):
    """Base error for approval policy violations."""

    status_code = 400


class ProposalNotFoundError(ApprovalError):
    status_code = 404


class UnauthorizedApprovalError(ApprovalError):
    status_code = 403


class ApprovalConflictError(ApprovalError):
    status_code = 409


class ApprovalExpiredError(ApprovalError):
    status_code = 410


class ParameterTamperingError(ApprovalError):
    status_code = 422


def _to_schema(row: ActionProposalRecord) -> ActionProposal:
    return ActionProposal(
        action_id=row.action_id,
        workflow_id=row.workflow_id,
        user_id=row.user_id,
        google_account_email=row.google_account_email,
        action_type=row.action_type,  # type: ignore[arg-type]
        parameters=row.parameters_json,
        parameters_sha256=row.parameters_sha256,
        version=row.version,
        parent_action_id=row.parent_action_id,
        created_at=ensure_utc(row.created_at),
        expires_at=ensure_utc(row.expires_at),
        approval_status=row.approval_status,  # type: ignore[arg-type]
        approval_decision=row.approval_decision,  # type: ignore[arg-type]
        decided_by=row.decided_by,
        decided_at=ensure_utc(row.decided_at) if row.decided_at else None,
        idempotency_key=row.idempotency_key,
        execution_status=row.execution_status,  # type: ignore[arg-type]
        execution_result=row.execution_result_json,
        external_resource_id=row.external_resource_id,
        error_message=row.error_message,
        correlation_id=row.correlation_id,
        executed_at=ensure_utc(row.executed_at) if row.executed_at else None,
    )


class ApprovalService:
    """Durable, action-specific approval state machine."""

    def __init__(
        self,
        *,
        proposal_ttl_minutes: int = 30,
        audit: AuditLogger | None = None,
    ) -> None:
        self._ttl_minutes = proposal_ttl_minutes
        self._audit = audit or audit_logger

    def create_proposal(
        self,
        db: Session,
        *,
        workflow_id: str,
        user_id: str,
        google_account_email: str,
        action_type: ActionType,
        parameters: dict[str, Any],
        correlation_id: str,
        version: int = 1,
        parent_action_id: str | None = None,
        ttl_minutes: int | None = None,
        commit: bool = True,
    ) -> ActionProposal:
        """Validate, hash, persist, and audit a new pending action proposal."""
        normalized = validate_and_normalize_parameters(action_type, parameters)
        params_hash = canonical_parameters_hash(normalized)
        now = datetime.now(UTC)
        expires_at = now + timedelta(minutes=ttl_minutes or self._ttl_minutes)
        action_id = f"act_{uuid.uuid4().hex}"
        idempotency_key = f"idem_{workflow_id}_{action_id}_{params_hash[:12]}"

        row = ActionProposalRecord(
            action_id=action_id,
            workflow_id=workflow_id,
            user_id=user_id,
            google_account_email=google_account_email.lower(),
            action_type=action_type,
            parameters_json=normalized,
            parameters_sha256=params_hash,
            version=version,
            parent_action_id=parent_action_id,
            approval_status="pending",
            approval_decision=None,
            decided_by=None,
            decided_at=None,
            idempotency_key=idempotency_key,
            execution_status="not_started",
            correlation_id=correlation_id,
            created_at=now,
            expires_at=expires_at,
        )
        db.add(row)
        db.flush()

        self._audit.record(
            db,
            event_type="proposal.created",
            status="pending",
            actor_user_id=user_id,
            workflow_id=workflow_id,
            action_id=action_id,
            correlation_id=correlation_id,
            details={
                "action_type": action_type,
                "version": version,
                "parent_action_id": parent_action_id,
                "parameters_sha256": params_hash,
                "parameters": normalized,
                "expires_at": expires_at.isoformat(),
            },
            commit=False,
        )
        if commit:
            db.commit()
            db.refresh(row)
        metrics.inc("approval.created")
        return _to_schema(row)

    def _get_owned_record(
        self, db: Session, *, action_id: str, actor_user_id: str
    ) -> ActionProposalRecord:
        row = db.get(ActionProposalRecord, action_id)
        if row is None:
            raise ProposalNotFoundError(f"Proposal '{action_id}' not found")
        if row.user_id != actor_user_id:
            self._audit.record(
                db,
                event_type="approval.cross_user_blocked",
                status="denied",
                actor_user_id=actor_user_id,
                workflow_id=row.workflow_id,
                action_id=row.action_id,
                correlation_id=row.correlation_id,
                details={"owner_mismatch": True},
                commit=True,
            )
            metrics.inc("security.cross_user_blocked")
            raise UnauthorizedApprovalError("Not authorized to access this proposal")
        return row

    def get_proposal(self, db: Session, *, action_id: str, actor_user_id: str) -> ActionProposal:
        row = self._get_owned_record(db, action_id=action_id, actor_user_id=actor_user_id)
        self._mark_expired_if_needed(db, row)
        return _to_schema(row)

    def list_pending(self, db: Session, *, actor_user_id: str) -> list[ActionProposal]:
        stmt = (
            select(ActionProposalRecord)
            .where(
                ActionProposalRecord.user_id == actor_user_id,
                ActionProposalRecord.approval_status == "pending",
            )
            .order_by(desc(ActionProposalRecord.created_at))
        )
        rows = list(db.scalars(stmt).all())
        active: list[ActionProposal] = []
        for row in rows:
            if self._mark_expired_if_needed(db, row):
                continue
            active.append(_to_schema(row))
        return active

    def list_for_workflow(
        self, db: Session, *, workflow_id: str, actor_user_id: str
    ) -> list[ActionProposal]:
        stmt = (
            select(ActionProposalRecord)
            .where(
                ActionProposalRecord.workflow_id == workflow_id,
                ActionProposalRecord.user_id == actor_user_id,
            )
            .order_by(ActionProposalRecord.created_at)
        )
        rows = list(db.scalars(stmt).all())
        for row in rows:
            self._mark_expired_if_needed(db, row)
        return [_to_schema(row) for row in rows]

    def _mark_expired_if_needed(self, db: Session, row: ActionProposalRecord) -> bool:
        if (
            row.approval_status in {"pending", "approved"}
            and row.execution_status == "not_started"
            and ensure_utc(row.expires_at) <= datetime.now(UTC)
        ):
            row.approval_status = "expired"
            db.commit()
            db.refresh(row)
            return True
        return False

    def apply_decision(
        self,
        db: Session,
        *,
        action_id: str,
        actor_user_id: str,
        request: ApprovalRequest,
    ) -> ActionProposal:
        """Apply APPROVE, EDIT, or REJECT to a single proposal owned by actor_user_id."""
        row = self._get_owned_record(db, action_id=action_id, actor_user_id=actor_user_id)

        if self._mark_expired_if_needed(db, row):
            raise ApprovalExpiredError("Proposal has expired and cannot be acted upon")

        if request.expected_parameters_sha256 is not None:
            if not hmac.compare_digest(request.expected_parameters_sha256, row.parameters_sha256):
                self._audit.record(
                    db,
                    event_type="approval.hash_mismatch",
                    status="denied",
                    actor_user_id=actor_user_id,
                    workflow_id=row.workflow_id,
                    action_id=row.action_id,
                    decision=request.decision,
                    correlation_id=row.correlation_id,
                    details={"reason": "expected_parameters_sha256_mismatch"},
                    commit=True,
                )
                metrics.inc("security.hash_mismatch")
                raise ParameterTamperingError(
                    "Proposal parameters hash does not match; refresh and review again"
                )

        # Verify stored parameters have not been tampered with in the database.
        recomputed = canonical_parameters_hash(row.parameters_json)
        if not hmac.compare_digest(recomputed, row.parameters_sha256):
            raise ParameterTamperingError("Stored proposal integrity check failed")

        now = datetime.now(UTC)

        if request.decision == "reject":
            if (
                row.approval_status not in {"pending", "approved"}
                or row.execution_status != "not_started"
            ):
                raise ApprovalConflictError(
                    f"Cannot reject proposal in status "
                    f"'{row.approval_status}' / '{row.execution_status}'"
                )
            row.approval_status = "rejected"
            row.approval_decision = "reject"
            row.decided_by = actor_user_id
            row.decided_at = now
            self._audit.record(
                db,
                event_type="approval.rejected",
                status="rejected",
                actor_user_id=actor_user_id,
                workflow_id=row.workflow_id,
                action_id=row.action_id,
                decision="reject",
                correlation_id=row.correlation_id,
                details={"action_type": row.action_type, "version": row.version},
                commit=False,
            )
            db.commit()
            db.refresh(row)
            metrics.inc("approval.rejected")
            return _to_schema(row)

        if request.decision == "edit":
            if row.approval_status != "pending" and not (
                row.approval_status == "approved" and row.execution_status == "not_started"
            ):
                raise ApprovalConflictError(
                    f"Cannot edit proposal in status "
                    f"'{row.approval_status}' / '{row.execution_status}'"
                )
            if not request.edited_parameters:
                raise ApprovalError("edited_parameters is required for decision='edit'")

            # Validate edited parameters before superseding the old proposal.
            new_proposal = self.create_proposal(
                db,
                workflow_id=row.workflow_id,
                user_id=row.user_id,
                google_account_email=row.google_account_email,
                action_type=row.action_type,  # type: ignore[arg-type]
                parameters=request.edited_parameters,
                correlation_id=row.correlation_id,
                version=row.version + 1,
                parent_action_id=row.action_id,
                commit=False,
            )

            row.approval_status = "superseded"
            row.approval_decision = "edit"
            row.decided_by = actor_user_id
            row.decided_at = now
            self._audit.record(
                db,
                event_type="approval.edited_superseded",
                status="superseded",
                actor_user_id=actor_user_id,
                workflow_id=row.workflow_id,
                action_id=row.action_id,
                decision="edit",
                correlation_id=row.correlation_id,
                details={
                    "old_version": row.version,
                    "old_hash": row.parameters_sha256,
                    "new_action_id": new_proposal.action_id,
                    "new_version": new_proposal.version,
                    "new_hash": new_proposal.parameters_sha256,
                },
                commit=False,
            )
            db.commit()
            metrics.inc("approval.edited")
            return new_proposal

        if request.decision == "approve":
            if row.approval_status != "pending":
                raise ApprovalConflictError(
                    f"Proposal is '{row.approval_status}' and cannot be approved"
                )
            if request.edited_parameters is not None:
                raise ParameterTamperingError(
                    "Cannot modify parameters during approve; submit decision='edit' instead"
                )
            row.approval_status = "approved"
            row.approval_decision = "approve"
            row.decided_by = actor_user_id
            row.decided_at = now
            self._audit.record(
                db,
                event_type="approval.approved",
                status="approved",
                actor_user_id=actor_user_id,
                workflow_id=row.workflow_id,
                action_id=row.action_id,
                decision="approve",
                correlation_id=row.correlation_id,
                details={
                    "action_type": row.action_type,
                    "version": row.version,
                    "parameters_sha256": row.parameters_sha256,
                },
                commit=False,
            )
            db.commit()
            db.refresh(row)
            metrics.inc("approval.approved")
            return _to_schema(row)

        raise ApprovalError(f"Unsupported approval decision: {request.decision}")

    def claim_for_execution(
        self,
        db: Session,
        *,
        action_id: str,
        actor_user_id: str,
        actor_google_account_email: str | None = None,
        expected_parameters_sha256: str | None = None,
    ) -> ActionProposal:
        """Final server-side verification + atomic single-use execution claim.

        Uses row-level `FOR UPDATE` locking on PostgreSQL plus an atomic
        `UPDATE ... WHERE execution_status = 'not_started'` and unique idempotency
        insert to guarantee at-most-once execution under concurrency.
        """
        is_postgres = bool(db.bind and db.bind.dialect.name == "postgresql")
        stmt = select(ActionProposalRecord).where(ActionProposalRecord.action_id == action_id)
        if is_postgres:
            stmt = stmt.with_for_update()
        row = db.scalar(stmt)
        if row is None:
            raise ProposalNotFoundError(f"Proposal '{action_id}' not found")
        if row.user_id != actor_user_id:
            db.rollback()
            self._audit.record(
                db,
                event_type="approval.cross_user_blocked",
                status="denied",
                actor_user_id=actor_user_id,
                workflow_id=row.workflow_id,
                action_id=row.action_id,
                correlation_id=row.correlation_id,
                details={"owner_mismatch": True},
                commit=True,
            )
            metrics.inc("security.cross_user_blocked")
            raise UnauthorizedApprovalError("Not authorized to access this proposal")

        if self._mark_expired_if_needed(db, row):
            raise ApprovalExpiredError("Approved proposal expired before execution")

        # Account binding: reject if user reconnected a different Google account!
        if actor_google_account_email is not None:
            normalized_actor_acct = actor_google_account_email.strip().lower()
            if normalized_actor_acct != row.google_account_email.strip().lower():
                db.rollback()
                self._audit.record(
                    db,
                    event_type="approval.account_mismatch_blocked",
                    status="denied",
                    actor_user_id=actor_user_id,
                    workflow_id=row.workflow_id,
                    action_id=row.action_id,
                    correlation_id=row.correlation_id,
                    details={"reason": "connected_google_account_changed"},
                    commit=True,
                )
                metrics.inc("security.account_mismatch_blocked")
                raise ApprovalConflictError(
                    "Connected Google account changed since this proposal was created; "
                    "create a new proposal for the active account"
                )

        if row.approval_status != "approved":
            db.rollback()
            raise ApprovalConflictError(
                f"Action cannot execute because approval_status is '{row.approval_status}'"
            )

        # Verify parameter hash integrity immediately before dispatching write.
        recomputed = canonical_parameters_hash(row.parameters_json)
        if not hmac.compare_digest(recomputed, row.parameters_sha256):
            db.rollback()
            metrics.inc("security.tampered_execution_blocked")
            raise ParameterTamperingError(
                "Proposal parameters integrity check failed before execution"
            )

        if expected_parameters_sha256 is not None and not hmac.compare_digest(
            expected_parameters_sha256, row.parameters_sha256
        ):
            db.rollback()
            raise ParameterTamperingError("Execution hash mismatch")

        # Check idempotency record
        existing_idem = db.get(IdempotencyRecord, row.idempotency_key)
        if existing_idem is not None:
            db.rollback()
            metrics.inc("security.duplicate_execution_blocked")
            raise ApprovalConflictError(
                f"Duplicate execution prevented; idempotency status is '{existing_idem.status}'"
            )

        # Atomic compare-and-swap preventing concurrent double execution
        result = db.execute(
            update(ActionProposalRecord)
            .where(
                ActionProposalRecord.action_id == action_id,
                ActionProposalRecord.user_id == actor_user_id,
                ActionProposalRecord.approval_status == "approved",
                ActionProposalRecord.execution_status == "not_started",
            )
            .values(execution_status="executing")
        )
        if result.rowcount != 1:
            db.rollback()
            metrics.inc("security.replay_execution_blocked")
            raise ApprovalConflictError("Action is already executing or has already been executed")

        try:
            db.add(
                IdempotencyRecord(
                    idempotency_key=row.idempotency_key,
                    action_id=row.action_id,
                    user_id=row.user_id,
                    status="executing",
                    result_json=None,
                )
            )
            db.commit()
        except IntegrityError as exc:
            db.rollback()
            metrics.inc("security.duplicate_execution_blocked")
            raise ApprovalConflictError(
                "Duplicate execution prevented by idempotency constraint"
            ) from exc

        db.refresh(row)
        return _to_schema(row)

    def record_execution_outcome(
        self,
        db: Session,
        *,
        action_id: str,
        execution_status: str,
        execution_result: dict[str, Any] | None = None,
        external_resource_id: str | None = None,
        error_message: str | None = None,
    ) -> ActionProposal:
        """Persist final execution status, idempotency result, and audit record."""
        row = db.get(ActionProposalRecord, action_id)
        if row is None:
            raise ProposalNotFoundError(f"Proposal '{action_id}' not found")

        row.execution_status = execution_status
        row.execution_result_json = execution_result
        row.external_resource_id = external_resource_id
        row.error_message = error_message
        row.executed_at = datetime.now(UTC)

        idem = db.get(IdempotencyRecord, row.idempotency_key)
        if idem is not None:
            idem.status = execution_status
            idem.result_json = execution_result

        self._audit.record(
            db,
            event_type=f"action.execution.{execution_status}",
            status=execution_status,
            actor_user_id=row.user_id,
            workflow_id=row.workflow_id,
            action_id=row.action_id,
            decision=row.approval_decision,
            correlation_id=row.correlation_id,
            details={
                "action_type": row.action_type,
                "parameters_sha256": row.parameters_sha256,
                "external_resource_id": external_resource_id,
                "error_message": error_message,
            },
            commit=False,
        )
        db.commit()
        db.refresh(row)
        return _to_schema(row)
