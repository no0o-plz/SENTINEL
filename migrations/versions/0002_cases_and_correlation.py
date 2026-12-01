"""Add process correlation fields and case evidence tables.

Revision ID: 0002_cases
Revises: 0001_initial
Create Date: 2026-11-30
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0002_cases"
down_revision: str | None = "0001_initial"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.add_column(
        "events",
        sa.Column("process_guid", sa.String(length=64), nullable=True),
    )
    op.add_column(
        "events",
        sa.Column("parent_process_guid", sa.String(length=64), nullable=True),
    )
    op.add_column(
        "events",
        sa.Column("parent_process_id", sa.Integer(), nullable=True),
    )
    op.create_index(
        "ix_events_endpoint_process_guid",
        "events",
        ["endpoint_id", "process_guid"],
    )
    op.create_index(
        "ix_events_endpoint_parent_process_guid",
        "events",
        ["endpoint_id", "parent_process_guid"],
    )
    op.create_index(
        "ix_events_endpoint_event_time",
        "events",
        ["endpoint_id", "event_time"],
    )

    op.create_table(
        "cases",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("title", sa.String(length=255), nullable=False),
        sa.Column(
            "status",
            sa.String(length=32),
            server_default="open",
            nullable=False,
        ),
        sa.Column(
            "severity",
            sa.String(length=32),
            server_default="medium",
            nullable=False,
        ),
        sa.Column("analyst_summary", sa.Text(), nullable=True),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.func.now(),
            nullable=False,
        ),
        sa.Column(
            "updated_at",
            sa.DateTime(timezone=True),
            server_default=sa.func.now(),
            nullable=False,
        ),
        sa.CheckConstraint(
            "status IN ('open','investigating','closed')",
            name="ck_cases_status",
        ),
        sa.CheckConstraint(
            "severity IN ('low','medium','high','critical')",
            name="ck_cases_severity",
        ),
        sa.PrimaryKeyConstraint("id"),
    )

    op.create_table(
        "case_evidence",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("case_id", sa.Uuid(), nullable=False),
        sa.Column("event_id", sa.Uuid(), nullable=False),
        sa.Column("relationship", sa.String(length=64), nullable=False),
        sa.Column("rationale", sa.Text(), nullable=False),
        sa.Column(
            "linked_at",
            sa.DateTime(timezone=True),
            server_default=sa.func.now(),
            nullable=False,
        ),
        sa.ForeignKeyConstraint(
            ["case_id"],
            ["cases.id"],
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["event_id"],
            ["events.id"],
            ondelete="RESTRICT",
        ),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint(
            "case_id",
            "event_id",
            name="uq_case_evidence_case_event",
        ),
    )
    op.create_index("ix_case_evidence_case_id", "case_evidence", ["case_id"])
    op.create_index("ix_case_evidence_event_id", "case_evidence", ["event_id"])

    op.create_table(
        "case_findings",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("case_id", sa.Uuid(), nullable=False),
        sa.Column("rule_id", sa.String(length=64), nullable=False),
        sa.Column(
            "rule_version",
            sa.String(length=16),
            server_default="1",
            nullable=False,
        ),
        sa.Column("summary", sa.String(length=255), nullable=False),
        sa.Column("rationale", sa.Text(), nullable=False),
        sa.Column(
            "confidence",
            sa.String(length=16),
            server_default="high",
            nullable=False,
        ),
        sa.Column("anchor_event_id", sa.Uuid(), nullable=False),
        sa.Column("matched_event_ids", sa.JSON(), nullable=False),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.func.now(),
            nullable=False,
        ),
        sa.ForeignKeyConstraint(
            ["case_id"],
            ["cases.id"],
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["anchor_event_id"],
            ["events.id"],
            ondelete="RESTRICT",
        ),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_case_findings_case_id", "case_findings", ["case_id"])
    op.create_index(
        "ix_case_findings_anchor_event_id",
        "case_findings",
        ["anchor_event_id"],
    )


def downgrade() -> None:
    op.drop_index("ix_case_findings_anchor_event_id", table_name="case_findings")
    op.drop_index("ix_case_findings_case_id", table_name="case_findings")
    op.drop_table("case_findings")
    op.drop_index("ix_case_evidence_event_id", table_name="case_evidence")
    op.drop_index("ix_case_evidence_case_id", table_name="case_evidence")
    op.drop_table("case_evidence")
    op.drop_table("cases")
    op.drop_index("ix_events_endpoint_event_time", table_name="events")
    op.drop_index(
        "ix_events_endpoint_parent_process_guid",
        table_name="events",
    )
    op.drop_index("ix_events_endpoint_process_guid", table_name="events")
    op.drop_column("events", "parent_process_id")
    op.drop_column("events", "parent_process_guid")
    op.drop_column("events", "process_guid")
