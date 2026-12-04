"""Add analyst verdict columns to case_reports.

Revision ID: 0005_report_verdict
Revises: 0004_case_reports
Create Date: 2026-12-03
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0005_report_verdict"
down_revision: str | None = "0004_case_reports"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    with op.batch_alter_table("case_reports") as batch_op:
        batch_op.add_column(
            sa.Column("analyst_verdict", sa.String(length=32), nullable=True)
        )
        batch_op.add_column(
            sa.Column("analyst_note", sa.String(length=1000), nullable=True)
        )
        batch_op.create_check_constraint(
            "ck_case_reports_analyst_verdict",
            "analyst_verdict IS NULL OR analyst_verdict IN ('confirmed','disputed','inconclusive')",
        )


def downgrade() -> None:
    with op.batch_alter_table("case_reports") as batch_op:
        batch_op.drop_constraint(
            "ck_case_reports_analyst_verdict", type_="check"
        )
        batch_op.drop_column("analyst_note")
        batch_op.drop_column("analyst_verdict")
