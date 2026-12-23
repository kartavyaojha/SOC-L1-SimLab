"""SQLAlchemy 2.0 ORM models for SOC-L1 SimLab v3.0.

Compatible with both SQLite (zero-setup default) and PostgreSQL (via DATABASE_URL).
"""

from __future__ import annotations

from sqlalchemy import (
    Boolean,
    ForeignKey,
    Index,
    Integer,
    String,
    Text,
    UniqueConstraint,
)
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, relationship


class Base(DeclarativeBase):
    """Base declarative class for all SOC-L1 SimLab ORM entities."""


class AlertModel(Base):
    __tablename__ = "alerts"
    __table_args__ = (
        Index("ix_alerts_severity", "severity"),
        Index("ix_alerts_event_type", "event_type"),
        Index("ix_alerts_timestamp", "timestamp"),
        Index("ix_alerts_detection_tool", "detection_tool"),
        Index("ix_alerts_campaign_id", "campaign_id"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    timestamp: Mapped[str] = mapped_column(String(64), nullable=False)
    source_ip: Mapped[str] = mapped_column(String(64), nullable=False)
    destination_ip: Mapped[str] = mapped_column(String(64), nullable=False, default="")
    username: Mapped[str] = mapped_column(String(128), nullable=False, default="")
    event_type: Mapped[str] = mapped_column(String(128), nullable=False)
    severity: Mapped[str] = mapped_column(String(32), nullable=False)
    description: Mapped[str] = mapped_column(Text, nullable=False)
    is_false_positive: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    asset: Mapped[str] = mapped_column(String(128), nullable=False, default="")
    location: Mapped[str] = mapped_column(String(128), nullable=False, default="")
    detection_tool: Mapped[str] = mapped_column(String(64), nullable=False, default="")
    raw_log: Mapped[str] = mapped_column(Text, nullable=False, default="")
    mitre_id: Mapped[str] = mapped_column(String(64), nullable=False, default="")
    mitre_tactic: Mapped[str] = mapped_column(String(128), nullable=False, default="")
    rationale: Mapped[str] = mapped_column(Text, nullable=False, default="")
    campaign_id: Mapped[str] = mapped_column(String(32), nullable=False, default="")
    campaign_name: Mapped[str] = mapped_column(String(128), nullable=False, default="")
    campaign_stage: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    is_custom: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    created_at: Mapped[str] = mapped_column(String(64), nullable=False)

    ticket: Mapped[TicketModel | None] = relationship(
        back_populates="alert",
        uselist=False,
        cascade="all, delete-orphan",
    )
    ioc_lookups: Mapped[list[IOCLookupModel]] = relationship(
        back_populates="alert",
        cascade="all, delete-orphan",
    )
    sensor_logs: Mapped[list[SensorLogModel]] = relationship(
        back_populates="alert",
        cascade="all, delete-orphan",
    )

    def to_dict(self) -> dict[str, object]:
        return {
            "id": self.id,
            "timestamp": self.timestamp,
            "source_ip": self.source_ip,
            "destination_ip": self.destination_ip,
            "username": self.username,
            "event_type": self.event_type,
            "severity": self.severity,
            "description": self.description,
            "is_false_positive": self.is_false_positive,
            "asset": self.asset,
            "location": self.location,
            "detection_tool": self.detection_tool,
            "raw_log": self.raw_log,
            "mitre_id": self.mitre_id,
            "mitre_tactic": self.mitre_tactic,
            "rationale": self.rationale,
            "campaign_id": self.campaign_id,
            "campaign_name": self.campaign_name,
            "campaign_stage": self.campaign_stage,
            "is_custom": self.is_custom,
            "created_at": self.created_at,
        }


class TicketModel(Base):
    __tablename__ = "tickets"
    __table_args__ = (
        UniqueConstraint("alert_id", name="uq_tickets_alert_id"),
        Index("ix_tickets_time_handled", "time_handled"),
    )

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    alert_id: Mapped[int] = mapped_column(
        Integer,
        ForeignKey("alerts.id", ondelete="CASCADE"),
        nullable=False,
    )
    action: Mapped[str] = mapped_column(String(64), nullable=False)
    notes: Mapped[str] = mapped_column(Text, nullable=False)
    status: Mapped[str] = mapped_column(String(32), nullable=False)
    time_handled: Mapped[str] = mapped_column(String(64), nullable=False)
    correct: Mapped[bool] = mapped_column(Boolean, nullable=False)
    recommended_actions: Mapped[str] = mapped_column(Text, nullable=False)
    note_score: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    rubric_json: Mapped[str] = mapped_column(Text, nullable=False, default="[]")
    elapsed_seconds: Mapped[int] = mapped_column(Integer, nullable=False, default=0)

    alert: Mapped[AlertModel] = relationship(back_populates="ticket")


class IOCLookupModel(Base):
    """Persisted Threat Intel lookup audit trail for each alert investigation."""

    __tablename__ = "ioc_lookups"
    __table_args__ = (
        UniqueConstraint("alert_id", "ioc_id", name="uq_ioc_lookups_alert_ioc"),
        Index("ix_ioc_lookups_alert_id", "alert_id"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    alert_id: Mapped[int] = mapped_column(
        Integer,
        ForeignKey("alerts.id", ondelete="CASCADE"),
        nullable=False,
    )
    ioc_id: Mapped[str] = mapped_column(String(128), nullable=False)
    ioc_type: Mapped[str] = mapped_column(String(32), nullable=False)
    value: Mapped[str] = mapped_column(Text, nullable=False)
    provider: Mapped[str] = mapped_column(String(128), nullable=False)
    verdict_badge: Mapped[str] = mapped_column(String(128), nullable=False)
    confidence_score: Mapped[str] = mapped_column(String(64), nullable=False)
    summary: Mapped[str] = mapped_column(Text, nullable=False)
    details_json: Mapped[str] = mapped_column(Text, nullable=False, default="{}")
    looked_up_at: Mapped[str] = mapped_column(String(64), nullable=False)

    alert: Mapped[AlertModel] = relationship(back_populates="ioc_lookups")


class SensorLogModel(Base):
    """Multi-sensor SIEM log stream (correlated alert logs + realistic background noise)."""

    __tablename__ = "sensor_logs"
    __table_args__ = (
        Index("ix_sensor_logs_timestamp", "timestamp"),
        Index("ix_sensor_logs_source", "source"),
        Index("ix_sensor_logs_host", "host"),
        Index("ix_sensor_logs_username", "username"),
        Index("ix_sensor_logs_alert_id", "alert_id"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    alert_id: Mapped[int | None] = mapped_column(
        Integer,
        ForeignKey("alerts.id", ondelete="CASCADE"),
        nullable=True,
    )
    timestamp: Mapped[str] = mapped_column(String(64), nullable=False)
    source: Mapped[str] = mapped_column(String(64), nullable=False)
    event_id: Mapped[str] = mapped_column(String(32), nullable=False, default="")
    level: Mapped[str] = mapped_column(String(24), nullable=False, default="INFO")
    host: Mapped[str] = mapped_column(String(128), nullable=False, default="")
    username: Mapped[str] = mapped_column(String(128), nullable=False, default="")
    src_ip: Mapped[str] = mapped_column(String(64), nullable=False, default="")
    dst_ip: Mapped[str] = mapped_column(String(64), nullable=False, default="")
    message: Mapped[str] = mapped_column(Text, nullable=False)
    raw_event: Mapped[str] = mapped_column(Text, nullable=False, default="")

    alert: Mapped[AlertModel | None] = relationship(back_populates="sensor_logs")
