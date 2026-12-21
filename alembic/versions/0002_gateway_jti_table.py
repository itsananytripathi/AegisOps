"""Add shared gateway_jti_replays table for distributed replay protection.

Revision ID: 0002_gateway_jti
Revises: 0001_initial
Create Date: 2026-12-21
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "0002_gateway_jti"
down_revision = "0001_initial"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "gateway_jti_replays",
        sa.Column("jti", sa.String(length=128), primary_key=True),
        sa.Column("issuer", sa.String(length=255), nullable=False),
        sa.Column("audience", sa.String(length=255), nullable=False),
        sa.Column("user_id", sa.String(length=64), nullable=False),
        sa.Column("seen_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
    )
    op.create_index("ix_gateway_jti_expires", "gateway_jti_replays", ["expires_at"])


def downgrade() -> None:
    op.drop_index("ix_gateway_jti_expires", table_name="gateway_jti_replays")
    op.drop_table("gateway_jti_replays")
