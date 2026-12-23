"""Initial v3.0 SQLAlchemy schema: alerts, tickets, ioc_lookups.

Revision ID: 0001_v3_initial_schema
Revises:
Create Date: 2026-12-23 15:46:00
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "0001_v3_initial_schema"
down_revision = None
branch_labels = None
depends_on = None


def _table_names() -> set[str]:
    bind = op.get_bind()
    return set(sa.inspect(bind).get_table_names())


def _index_names(table: str) -> set[str]:
    bind = op.get_bind()
    return {idx["name"] for idx in sa.inspect(bind).get_indexes(table)}


def upgrade() -> None:
    existing = _table_names()

    if "alerts" not in existing:
        op.create_table(
            "alerts",
            sa.Column("id", sa.Integer(), primary_key=True, autoincrement=True),
            sa.Column("timestamp", sa.String(length=64), nullable=False),
            sa.Column("source_ip", sa.String(length=64), nullable=False),
            sa.Column("destination_ip", sa.String(length=64), nullable=False, server_default=""),
            sa.Column("username", sa.String(length=128), nullable=False, server_default=""),
            sa.Column("event_type", sa.String(length=128), nullable=False),
            sa.Column("severity", sa.String(length=32), nullable=False),
            sa.Column("description", sa.Text(), nullable=False),
            sa.Column("is_false_positive", sa.Boolean(), nullable=False, server_default=sa.false()),
            sa.Column("asset", sa.String(length=128), nullable=False, server_default=""),
            sa.Column("location", sa.String(length=128), nullable=False, server_default=""),
            sa.Column("detection_tool", sa.String(length=64), nullable=False, server_default=""),
            sa.Column("raw_log", sa.Text(), nullable=False, server_default=""),
            sa.Column("mitre_id", sa.String(length=64), nullable=False, server_default=""),
            sa.Column("mitre_tactic", sa.String(length=128), nullable=False, server_default=""),
            sa.Column("rationale", sa.Text(), nullable=False, server_default=""),
            sa.Column("is_custom", sa.Boolean(), nullable=False, server_default=sa.false()),
            sa.Column("created_at", sa.String(length=64), nullable=False),
        )

    alert_indexes = _index_names("alerts")
    for idx_name, col_name in (
        ("ix_alerts_severity", "severity"),
        ("ix_alerts_event_type", "event_type"),
        ("ix_alerts_timestamp", "timestamp"),
        ("ix_alerts_detection_tool", "detection_tool"),
    ):
        if idx_name not in alert_indexes:
            op.create_index(idx_name, "alerts", [col_name], unique=False)

    if "tickets" not in existing:
        op.create_table(
            "tickets",
            sa.Column("id", sa.String(length=64), primary_key=True),
            sa.Column(
                "alert_id",
                sa.Integer(),
                sa.ForeignKey("alerts.id", ondelete="CASCADE"),
                nullable=False,
            ),
            sa.Column("action", sa.String(length=64), nullable=False),
            sa.Column("notes", sa.Text(), nullable=False),
            sa.Column("status", sa.String(length=32), nullable=False),
            sa.Column("time_handled", sa.String(length=64), nullable=False),
            sa.Column("correct", sa.Boolean(), nullable=False),
            sa.Column("recommended_actions", sa.Text(), nullable=False),
            sa.UniqueConstraint("alert_id", name="uq_tickets_alert_id"),
        )

    if "ix_tickets_time_handled" not in _index_names("tickets"):
        op.create_index("ix_tickets_time_handled", "tickets", ["time_handled"], unique=False)

    if "ioc_lookups" not in existing:
        op.create_table(
            "ioc_lookups",
            sa.Column("id", sa.Integer(), primary_key=True, autoincrement=True),
            sa.Column(
                "alert_id",
                sa.Integer(),
                sa.ForeignKey("alerts.id", ondelete="CASCADE"),
                nullable=False,
            ),
            sa.Column("ioc_id", sa.String(length=128), nullable=False),
            sa.Column("ioc_type", sa.String(length=32), nullable=False),
            sa.Column("value", sa.Text(), nullable=False),
            sa.Column("provider", sa.String(length=128), nullable=False),
            sa.Column("verdict_badge", sa.String(length=128), nullable=False),
            sa.Column("confidence_score", sa.String(length=64), nullable=False),
            sa.Column("summary", sa.Text(), nullable=False),
            sa.Column("details_json", sa.Text(), nullable=False, server_default="{}"),
            sa.Column("looked_up_at", sa.String(length=64), nullable=False),
            sa.UniqueConstraint("alert_id", "ioc_id", name="uq_ioc_lookups_alert_ioc"),
        )

    if "ix_ioc_lookups_alert_id" not in _index_names("ioc_lookups"):
        op.create_index("ix_ioc_lookups_alert_id", "ioc_lookups", ["alert_id"], unique=False)


def downgrade() -> None:
    op.drop_table("ioc_lookups")
    op.drop_table("tickets")
    op.drop_table("alerts")
