"""Add immutable case investigation reports.

Revision ID: 0004_case_reports
Revises: 0003_knowledge
Create Date: 2026-12-01
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0004_case_reports"
down_revision: str | None = "0003_knowledge"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "case_reports",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("case_id", sa.Uuid(), nullable=False),
        sa.Column(
            "generated_at",
            sa.DateTime(timezone=True),
            server_default=sa.func.now(),
            nullable=False,
        ),
        sa.Column("model_name", sa.String(length=128), nullable=False),
        sa.Column(
            "prompt_version",
            sa.String(length=16),
            server_default="1",
            nullable=False,
        ),
        sa.Column("packet_hash", sa.String(length=64), nullable=False),
        sa.Column(
            "validation_status",
            sa.String(length=32),
            server_default="validated",
            nullable=False,
        ),
        sa.Column("report_json", sa.JSON(), nullable=True),
        sa.Column("error_summary", sa.String(length=255), nullable=True),
        sa.CheckConstraint(
            "validation_status IN ('validated','rejected','failed')",
            name="ck_case_reports_validation_status",
        ),
        sa.ForeignKeyConstraint(
            ["case_id"],
            ["cases.id"],
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_case_reports_case_id", "case_reports", ["case_id"])
    op.create_index(
        "ix_case_reports_case_generated",
        "case_reports",
        ["case_id", "generated_at"],
    )


def downgrade() -> None:
    op.drop_index("ix_case_reports_case_generated", table_name="case_reports")
    op.drop_index("ix_case_reports_case_id", table_name="case_reports")
    op.drop_table("case_reports")
