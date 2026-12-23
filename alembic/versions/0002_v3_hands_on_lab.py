"""Hands-on lab schema additions: campaigns, note rubric grading, sensor_logs.

Revision ID: 0002_v3_hands_on_lab
Revises: 0001_v3_initial_schema
Create Date: 2026-12-23 16:10:00
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "0002_v3_hands_on_lab"
down_revision = "0001_v3_initial_schema"
branch_labels = None
depends_on = None


def _table_names() -> set[str]:
    return set(sa.inspect(op.get_bind()).get_table_names())


def _column_names(table: str) -> set[str]:
    return {c["name"] for c in sa.inspect(op.get_bind()).get_columns(table)}


def _index_names(table: str) -> set[str]:
    return {idx["name"] for idx in sa.inspect(op.get_bind()).get_indexes(table)}


def upgrade() -> None:
    alert_cols = _column_names("alerts")
    with op.batch_alter_table("alerts") as batch:
        if "campaign_id" not in alert_cols:
            batch.add_column(sa.Column("campaign_id", sa.String(length=32), nullable=False, server_default=""))
        if "campaign_name" not in alert_cols:
            batch.add_column(sa.Column("campaign_name", sa.String(length=128), nullable=False, server_default=""))
        if "campaign_stage" not in alert_cols:
            batch.add_column(sa.Column("campaign_stage", sa.Integer(), nullable=False, server_default="0"))

    if "ix_alerts_campaign_id" not in _index_names("alerts"):
        op.create_index("ix_alerts_campaign_id", "alerts", ["campaign_id"], unique=False)

    ticket_cols = _column_names("tickets")
    with op.batch_alter_table("tickets") as batch:
        if "note_score" not in ticket_cols:
            batch.add_column(sa.Column("note_score", sa.Integer(), nullable=False, server_default="0"))
        if "rubric_json" not in ticket_cols:
            batch.add_column(sa.Column("rubric_json", sa.Text(), nullable=False, server_default="[]"))
        if "elapsed_seconds" not in ticket_cols:
            batch.add_column(sa.Column("elapsed_seconds", sa.Integer(), nullable=False, server_default="0"))

    if "sensor_logs" not in _table_names():
        op.create_table(
            "sensor_logs",
            sa.Column("id", sa.Integer(), primary_key=True, autoincrement=True),
            sa.Column(
                "alert_id",
                sa.Integer(),
                sa.ForeignKey("alerts.id", ondelete="CASCADE"),
                nullable=True,
            ),
            sa.Column("timestamp", sa.String(length=64), nullable=False),
            sa.Column("source", sa.String(length=64), nullable=False),
            sa.Column("event_id", sa.String(length=32), nullable=False, server_default=""),
            sa.Column("level", sa.String(length=24), nullable=False, server_default="INFO"),
            sa.Column("host", sa.String(length=128), nullable=False, server_default=""),
            sa.Column("username", sa.String(length=128), nullable=False, server_default=""),
            sa.Column("src_ip", sa.String(length=64), nullable=False, server_default=""),
            sa.Column("dst_ip", sa.String(length=64), nullable=False, server_default=""),
            sa.Column("message", sa.Text(), nullable=False),
            sa.Column("raw_event", sa.Text(), nullable=False, server_default=""),
        )

    log_indexes = _index_names("sensor_logs")
    for idx_name, col_name in (
        ("ix_sensor_logs_timestamp", "timestamp"),
        ("ix_sensor_logs_source", "source"),
        ("ix_sensor_logs_host", "host"),
        ("ix_sensor_logs_username", "username"),
        ("ix_sensor_logs_alert_id", "alert_id"),
    ):
        if idx_name not in log_indexes:
            op.create_index(idx_name, "sensor_logs", [col_name], unique=False)


def downgrade() -> None:
    op.drop_table("sensor_logs")
    with op.batch_alter_table("tickets") as batch:
        batch.drop_column("elapsed_seconds")
        batch.drop_column("rubric_json")
        batch.drop_column("note_score")
    op.drop_index("ix_alerts_campaign_id", table_name="alerts")
    with op.batch_alter_table("alerts") as batch:
        batch.drop_column("campaign_stage")
        batch.drop_column("campaign_name")
        batch.drop_column("campaign_id")
