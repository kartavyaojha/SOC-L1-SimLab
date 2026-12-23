"""SQLAlchemy 2.0 persistence layer, seed loader, SIEM log engine, and rubric grading.

Supports SQLite (zero-setup default via SIMLAB_DB_PATH or data/simlab.db)
and PostgreSQL (via DATABASE_URL env var).
"""

from __future__ import annotations

import csv
import io
import json
import os
import re
import threading
import uuid
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterator

from sqlalchemy import Engine, case, create_engine, delete, event, func, or_, select
from sqlalchemy.orm import Session, joinedload, sessionmaker

from .enrichment import build_investigation_workbench, lookup_ioc_report
from .log_generator import build_background_noise_logs, build_sensor_logs_for_alert
from .models import AlertModel, Base, IOCLookupModel, SensorLogModel, TicketModel
from .playbooks import evaluate_triage, get_playbook
from .rubric import evaluate_notes_rubric
from .schemas import (
    AlertCreate,
    AlertDetail,
    AlertImportResult,
    AlertPublic,
    AnalyticsSummary,
    BreakdownItem,
    CampaignSibling,
    RubricCheck,
    SensorLogRecord,
    ThreatIntelReport,
    TicketEvaluation,
    TicketRecord,
)

PROJECT_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_DB_PATH = PROJECT_ROOT / "data" / "simlab.db"
DEFAULT_SEED_CSV = PROJECT_ROOT / "data" / "alerts.csv"

_ENGINE_CACHE_LOCK = threading.Lock()
_ENGINE_CACHE: dict[str, tuple[Engine, sessionmaker[Session]]] = {}

CSV_HEADER_ALIASES: dict[str, str] = {
    "timestamp": "timestamp",
    "time": "timestamp",
    "date": "timestamp",
    "datetime": "timestamp",
    "created_at": "timestamp",
    "source_ip": "source_ip",
    "src_ip": "source_ip",
    "src": "source_ip",
    "source": "source_ip",
    "ip_src": "source_ip",
    "destination_ip": "destination_ip",
    "dst_ip": "destination_ip",
    "dest_ip": "destination_ip",
    "destination": "destination_ip",
    "dst": "destination_ip",
    "ip_dst": "destination_ip",
    "username": "username",
    "user": "username",
    "account": "username",
    "account_name": "username",
    "event_type": "event_type",
    "type": "event_type",
    "category": "event_type",
    "alert_type": "event_type",
    "incident_type": "event_type",
    "severity": "severity",
    "sev": "severity",
    "priority": "severity",
    "risk": "severity",
    "description": "description",
    "desc": "description",
    "summary": "description",
    "details": "description",
    "alert_description": "description",
    "is_false_positive": "is_false_positive",
    "false_positive": "is_false_positive",
    "fp": "is_false_positive",
    "is_fp": "is_false_positive",
    "asset": "asset",
    "host": "asset",
    "hostname": "asset",
    "device": "asset",
    "endpoint": "asset",
    "machine": "asset",
    "location": "location",
    "loc": "location",
    "geo": "location",
    "region": "location",
    "city": "location",
    "detection_tool": "detection_tool",
    "tool": "detection_tool",
    "source_tool": "detection_tool",
    "sensor": "detection_tool",
    "siem_tool": "detection_tool",
    "raw_log": "raw_log",
    "log": "raw_log",
    "raw": "raw_log",
    "rawlog": "raw_log",
    "event_log": "raw_log",
    "logs": "raw_log",
    "mitre_id": "mitre_id",
    "mitre": "mitre_id",
    "technique": "mitre_id",
    "technique_id": "mitre_id",
    "attck_id": "mitre_id",
    "mitre_tactic": "mitre_tactic",
    "tactic": "mitre_tactic",
    "attck_tactic": "mitre_tactic",
    "rationale": "rationale",
    "explanation": "rationale",
    "reason": "rationale",
    "answer_rationale": "rationale",
    "campaign_id": "campaign_id",
    "campaign_name": "campaign_name",
    "campaign_stage": "campaign_stage",
}

SEVERITY_MAP: dict[str, str] = {
    "critical": "Critical",
    "crit": "Critical",
    "high": "High",
    "medium": "Medium",
    "med": "Medium",
    "moderate": "Medium",
    "low": "Low",
    "info": "Low",
    "informational": "Low",
}

_QUERY_TOKEN_RE = re.compile(r'([a-zA-Z_]+):("([^"]+)"|(\S+))')


def utc_now_str() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")


def parse_bool(value: object) -> bool:
    if isinstance(value, bool):
        return value
    if value is None:
        return False
    text = str(value).strip().lower()
    if text in {"true", "1", "yes", "y", "t", "fp"}:
        return True
    if text in {"false", "0", "no", "n", "f", ""}:
        return False
    return False


def parse_int(value: object) -> int:
    try:
        return int(str(value or "0").strip())
    except ValueError:
        return 0


def normalize_severity(value: object) -> str:
    if value is None:
        return "Medium"
    key = str(value).strip().lower()
    return SEVERITY_MAP.get(key, "Medium")


def normalize_header(raw_header: str) -> str:
    cleaned = raw_header.strip().lstrip("\ufeff").lower().replace("-", "_").replace(" ", "_")
    while "__" in cleaned:
        cleaned = cleaned.replace("__", "_")
    return CSV_HEADER_ALIASES.get(cleaned, cleaned)


def get_db_path() -> Path:
    return Path(os.getenv("SIMLAB_DB_PATH", str(DEFAULT_DB_PATH)))


def get_database_url(db_path: Path | None = None) -> str:
    if db_path is not None:
        path = db_path.resolve()
        path.parent.mkdir(parents=True, exist_ok=True)
        return f"sqlite:///{path.as_posix()}"

    explicit_url = os.getenv("DATABASE_URL", "").strip()
    if explicit_url:
        if explicit_url.startswith("postgres://"):
            return explicit_url.replace("postgres://", "postgresql://", 1)
        return explicit_url

    path = get_db_path().resolve()
    path.parent.mkdir(parents=True, exist_ok=True)
    return f"sqlite:///{path.as_posix()}"


def get_seed_csv_path() -> Path:
    return Path(os.getenv("SIMLAB_SEED_CSV", str(DEFAULT_SEED_CSV)))


def get_engine_and_sessionmaker(db_path: Path | None = None) -> tuple[Engine, sessionmaker[Session]]:
    url = get_database_url(db_path)
    with _ENGINE_CACHE_LOCK:
        cached = _ENGINE_CACHE.get(url)
        if cached is not None:
            return cached

        connect_args = {"check_same_thread": False} if url.startswith("sqlite:") else {}
        engine = create_engine(url, connect_args=connect_args, future=True)

        if url.startswith("sqlite:"):

            @event.listens_for(engine, "connect")
            def _enable_sqlite_fks(dbapi_conn, _connection_record) -> None:
                cursor = dbapi_conn.cursor()
                cursor.execute("PRAGMA foreign_keys=ON")
                cursor.close()

        factory = sessionmaker(bind=engine, autoflush=False, expire_on_commit=False, future=True)
        _ENGINE_CACHE[url] = (engine, factory)
        return engine, factory


def get_database_dialect(db_path: Path | None = None) -> str:
    engine, _ = get_engine_and_sessionmaker(db_path)
    return engine.dialect.name


@contextmanager
def get_session(db_path: Path | None = None) -> Iterator[Session]:
    _, factory = get_engine_and_sessionmaker(db_path)
    session = factory()
    try:
        yield session
        session.commit()
    except Exception:
        session.rollback()
        raise
    finally:
        session.close()


def init_db(db_path: Path | None = None) -> None:
    engine, _ = get_engine_and_sessionmaker(db_path)
    Base.metadata.create_all(bind=engine)


def _alert_to_public(alert: AlertModel, triaged: bool) -> AlertPublic:
    return AlertPublic(
        id=alert.id,
        timestamp=alert.timestamp,
        source_ip=alert.source_ip,
        destination_ip=alert.destination_ip,
        username=alert.username,
        event_type=alert.event_type,
        severity=alert.severity,
        description=alert.description,
        asset=alert.asset,
        location=alert.location,
        detection_tool=alert.detection_tool,
        raw_log=alert.raw_log,
        mitre_id=alert.mitre_id,
        mitre_tactic=alert.mitre_tactic,
        campaign_id=alert.campaign_id or "",
        campaign_name=alert.campaign_name or "",
        campaign_stage=int(alert.campaign_stage or 0),
        is_custom=bool(alert.is_custom),
        triaged=triaged,
    )


def _ticket_to_record(ticket: TicketModel, alert: AlertModel) -> TicketRecord:
    raw_checks = []
    try:
        raw_checks = json.loads(ticket.rubric_json or "[]")
    except json.JSONDecodeError:
        raw_checks = []
    return TicketRecord(
        id=ticket.id,
        alert_id=ticket.alert_id,
        action=ticket.action,
        notes=ticket.notes,
        status=ticket.status,
        time_handled=ticket.time_handled,
        correct=bool(ticket.correct),
        recommended_actions=json.loads(ticket.recommended_actions),
        rationale=alert.rationale or "",
        note_score=int(ticket.note_score or 0),
        rubric_checks=[RubricCheck(**c) for c in raw_checks],
        elapsed_seconds=int(ticket.elapsed_seconds or 0),
        timestamp=alert.timestamp or "",
        event_type=alert.event_type or "",
        severity=alert.severity or "",
        source_ip=alert.source_ip or "",
        destination_ip=alert.destination_ip or "",
        username=alert.username or "",
        asset=alert.asset or "",
        location=alert.location or "",
        detection_tool=alert.detection_tool or "",
        mitre_id=alert.mitre_id or "",
        raw_log=alert.raw_log or "",
    )


def _lookup_to_report(row: IOCLookupModel) -> ThreatIntelReport:
    return ThreatIntelReport(
        ioc_id=row.ioc_id,
        ioc_type=row.ioc_type,
        value=row.value,
        provider=row.provider,
        verdict_badge=row.verdict_badge,
        confidence_score=row.confidence_score,
        summary=row.summary,
        details=json.loads(row.details_json or "{}"),
        looked_up_at=row.looked_up_at,
    )


def _log_to_record(row: SensorLogModel) -> SensorLogRecord:
    return SensorLogRecord(
        id=row.id,
        alert_id=row.alert_id,
        timestamp=row.timestamp,
        source=row.source,
        event_id=row.event_id,
        level=row.level,
        host=row.host,
        username=row.username,
        src_ip=row.src_ip,
        dst_ip=row.dst_ip,
        message=row.message,
        raw_event=row.raw_event,
    )


def _build_alert_model(data: dict[str, object], is_custom: bool = False) -> AlertModel:
    return AlertModel(
        timestamp=str(data.get("timestamp") or datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M")),
        source_ip=str(data.get("source_ip") or "0.0.0.0"),
        destination_ip=str(data.get("destination_ip") or ""),
        username=str(data.get("username") or ""),
        event_type=str(data["event_type"]),
        severity=normalize_severity(data.get("severity")),
        description=str(data["description"]),
        is_false_positive=parse_bool(data.get("is_false_positive")),
        asset=str(data.get("asset") or ""),
        location=str(data.get("location") or ""),
        detection_tool=str(data.get("detection_tool") or "SIEM"),
        raw_log=str(data.get("raw_log") or ""),
        mitre_id=str(data.get("mitre_id") or ""),
        mitre_tactic=str(data.get("mitre_tactic") or ""),
        rationale=str(data.get("rationale") or "Evaluated using standard SOC L1 runbook criteria."),
        campaign_id=str(data.get("campaign_id") or ""),
        campaign_name=str(data.get("campaign_name") or ""),
        campaign_stage=parse_int(data.get("campaign_stage")),
        is_custom=is_custom,
        created_at=utc_now_str(),
    )


def _insert_logs_for_alert(session: Session, alert: AlertModel) -> int:
    rows = build_sensor_logs_for_alert(alert.to_dict())
    session.add_all([SensorLogModel(**r) for r in rows])
    return len(rows)


def parse_csv_rows(csv_text: str) -> tuple[list[dict[str, object]], list[str]]:
    stripped = csv_text.strip()
    if not stripped:
        raise ValueError("CSV content is empty.")

    reader = csv.DictReader(io.StringIO(stripped))
    if not reader.fieldnames:
        raise ValueError("CSV header row is missing.")

    warnings: list[str] = []
    normalized_rows: list[dict[str, object]] = []

    for line_num, raw_row in enumerate(reader, start=2):
        if raw_row is None:
            continue
        mapped: dict[str, object] = {}
        for raw_key, raw_val in raw_row.items():
            if raw_key is None:
                continue
            canon_key = normalize_header(raw_key)
            val = raw_val.strip() if isinstance(raw_val, str) else raw_val
            if canon_key not in mapped or not mapped[canon_key]:
                mapped[canon_key] = val

        if not any(str(v or "").strip() for v in mapped.values()):
            continue

        event_type = str(mapped.get("event_type") or "").strip()
        description = str(mapped.get("description") or "").strip()
        if not event_type or not description:
            warnings.append(f"Row {line_num} skipped: missing required event_type or description.")
            continue

        mapped["event_type"] = event_type
        mapped["description"] = description
        mapped["source_ip"] = str(mapped.get("source_ip") or "").strip() or "0.0.0.0"
        mapped["timestamp"] = str(mapped.get("timestamp") or "").strip() or datetime.now(timezone.utc).strftime(
            "%Y-%m-%d %H:%M"
        )
        mapped["severity"] = normalize_severity(mapped.get("severity"))
        mapped["is_false_positive"] = parse_bool(mapped.get("is_false_positive"))
        mapped.setdefault("destination_ip", "")
        mapped.setdefault("username", "")
        mapped.setdefault("asset", "")
        mapped.setdefault("location", "")
        if not str(mapped.get("detection_tool") or "").strip():
            mapped["detection_tool"] = "SIEM"
        mapped.setdefault("raw_log", "")
        mapped.setdefault("mitre_id", "")
        mapped.setdefault("mitre_tactic", "")
        mapped.setdefault("campaign_id", "")
        mapped.setdefault("campaign_name", "")
        mapped["campaign_stage"] = parse_int(mapped.get("campaign_stage"))
        if not str(mapped.get("rationale") or "").strip():
            mapped["rationale"] = (
                "Closed as benign false positive per scenario metadata."
                if mapped["is_false_positive"]
                else "Escalated or investigated further per SOC L1 runbook criteria."
            )

        normalized_rows.append(mapped)

    return normalized_rows, warnings


def seed_sensor_logs_if_empty(db_path: Path | None = None) -> int:
    """Seed correlated sensor logs + benign background noise if sensor_logs table is empty."""
    init_db(db_path)
    with get_session(db_path) as session:
        count = session.scalar(select(func.count(SensorLogModel.id))) or 0
        if count > 0:
            return 0
        total = 0
        alerts = session.execute(select(AlertModel).order_by(AlertModel.id.asc())).scalars().all()
        for alert in alerts:
            total += _insert_logs_for_alert(session, alert)
        noise = build_background_noise_logs()
        session.add_all([SensorLogModel(**r) for r in noise])
        return total + len(noise)


def seed_alerts_if_empty(
    db_path: Path | None = None,
    seed_csv_path: Path | None = None,
) -> int:
    """Seed database from data/alerts.csv and populate multi-sensor SIEM logs."""
    init_db(db_path)
    seeded = 0
    with get_session(db_path) as session:
        count = session.scalar(select(func.count(AlertModel.id))) or 0
        if count == 0:
            csv_path = seed_csv_path or get_seed_csv_path()
            if csv_path.exists():
                rows, _ = parse_csv_rows(csv_path.read_text(encoding="utf-8"))
                models = [_build_alert_model(row, is_custom=False) for row in rows]
                session.add_all(models)
                session.flush()
                seeded = len(models)

    seed_sensor_logs_if_empty(db_path)
    return seeded


def list_alerts(
    severity: str | None = None,
    status: str = "all",
    search: str | None = None,
    detection_tool: str | None = None,
    campaign_id: str | None = None,
    db_path: Path | None = None,
) -> list[AlertPublic]:
    severity_rank = case(
        (AlertModel.severity == "Critical", 1),
        (AlertModel.severity == "High", 2),
        (AlertModel.severity == "Medium", 3),
        else_=4,
    )

    stmt = (
        select(AlertModel, TicketModel.id)
        .outerjoin(TicketModel, TicketModel.alert_id == AlertModel.id)
    )

    if severity and severity.lower() != "all":
        stmt = stmt.where(func.lower(AlertModel.severity) == severity.lower())

    if status == "open":
        stmt = stmt.where(TicketModel.id.is_(None))
    elif status == "triaged":
        stmt = stmt.where(TicketModel.id.is_not(None))

    if detection_tool and detection_tool.lower() != "all":
        stmt = stmt.where(func.lower(AlertModel.detection_tool) == detection_tool.lower())

    if campaign_id and campaign_id.lower() != "all":
        if campaign_id.lower() == "standalone":
            stmt = stmt.where(AlertModel.campaign_id == "")
        else:
            stmt = stmt.where(func.upper(AlertModel.campaign_id) == campaign_id.upper())

    if search and search.strip():
        pattern = f"%{search.strip().lower()}%"
        stmt = stmt.where(
            or_(
                func.lower(AlertModel.event_type).like(pattern),
                func.lower(AlertModel.description).like(pattern),
                func.lower(AlertModel.source_ip).like(pattern),
                func.lower(AlertModel.destination_ip).like(pattern),
                func.lower(AlertModel.username).like(pattern),
                func.lower(AlertModel.asset).like(pattern),
                func.lower(AlertModel.mitre_id).like(pattern),
                func.lower(AlertModel.campaign_id).like(pattern),
                func.lower(AlertModel.campaign_name).like(pattern),
            )
        )

    stmt = stmt.order_by(severity_rank, AlertModel.id.asc())

    with get_session(db_path) as session:
        rows = session.execute(stmt).all()
        return [_alert_to_public(alert, triaged=ticket_id is not None) for alert, ticket_id in rows]


def get_alert_detail(alert_id: int, db_path: Path | None = None) -> AlertDetail | None:
    with get_session(db_path) as session:
        alert = session.execute(
            select(AlertModel)
            .options(
                joinedload(AlertModel.ticket),
                joinedload(AlertModel.ioc_lookups),
                joinedload(AlertModel.sensor_logs),
            )
            .where(AlertModel.id == alert_id)
        ).unique().scalar_one_or_none()

        if alert is None:
            return None

        public = _alert_to_public(alert, triaged=alert.ticket is not None)
        workbench = build_investigation_workbench(alert.to_dict())
        saved_lookups = [
            _lookup_to_report(item)
            for item in sorted(alert.ioc_lookups, key=lambda x: x.id)
        ]
        related_logs = [
            _log_to_record(l)
            for l in sorted(alert.sensor_logs, key=lambda x: (x.timestamp, x.id))
        ]
        ticket_record = _ticket_to_record(alert.ticket, alert) if alert.ticket is not None else None

        campaign_siblings: list[CampaignSibling] = []
        if alert.campaign_id:
            sib_rows = session.execute(
                select(AlertModel, TicketModel.id)
                .outerjoin(TicketModel, TicketModel.alert_id == AlertModel.id)
                .where(AlertModel.campaign_id == alert.campaign_id)
                .order_by(AlertModel.campaign_stage.asc(), AlertModel.id.asc())
            ).all()
            campaign_siblings = [
                CampaignSibling(
                    id=s_alert.id,
                    event_type=s_alert.event_type,
                    severity=s_alert.severity,
                    campaign_stage=int(s_alert.campaign_stage or 0),
                    timestamp=s_alert.timestamp,
                    asset=s_alert.asset,
                    triaged=t_id is not None,
                )
                for s_alert, t_id in sib_rows
            ]

        return AlertDetail(
            **public.model_dump(),
            playbook=get_playbook(public.event_type),
            workbench=workbench,
            saved_lookups=saved_lookups,
            related_logs=related_logs,
            campaign_siblings=campaign_siblings,
            ticket=ticket_record,
        )


def search_sensor_logs(
    query: str | None = None,
    source: str | None = None,
    level: str | None = None,
    limit: int = 200,
    db_path: Path | None = None,
) -> list[SensorLogRecord]:
    """SIEM-style log query supporting field:value tokens (host:, user:, ip:, src:, dst:, source:, event_id:, level:, alert_id:)."""
    stmt = select(SensorLogModel)

    if source and source.lower() != "all":
        stmt = stmt.where(func.lower(SensorLogModel.source) == source.lower())
    if level and level.lower() != "all":
        stmt = stmt.where(func.lower(SensorLogModel.level) == level.lower())

    if query and query.strip():
        remaining = query.strip()
        for match in _QUERY_TOKEN_RE.finditer(query):
            field = match.group(1).lower()
            value = (match.group(3) or match.group(4) or "").strip()
            remaining = remaining.replace(match.group(0), " ")
            if not value:
                continue
            like = f"%{value.lower()}%"
            if field in ("host", "asset"):
                stmt = stmt.where(func.lower(SensorLogModel.host).like(like))
            elif field in ("user", "username", "account"):
                stmt = stmt.where(func.lower(SensorLogModel.username).like(like))
            elif field == "src":
                stmt = stmt.where(func.lower(SensorLogModel.src_ip).like(like))
            elif field == "dst":
                stmt = stmt.where(func.lower(SensorLogModel.dst_ip).like(like))
            elif field == "ip":
                stmt = stmt.where(
                    or_(
                        func.lower(SensorLogModel.src_ip).like(like),
                        func.lower(SensorLogModel.dst_ip).like(like),
                    )
                )
            elif field in ("source", "sensor", "tool"):
                stmt = stmt.where(func.lower(SensorLogModel.source).like(like))
            elif field in ("event_id", "eventid", "eid"):
                stmt = stmt.where(func.lower(SensorLogModel.event_id) == value.lower())
            elif field == "level":
                stmt = stmt.where(func.lower(SensorLogModel.level) == value.lower())
            elif field in ("alert", "alert_id"):
                try:
                    stmt = stmt.where(SensorLogModel.alert_id == int(value))
                except ValueError:
                    pass

        for term in remaining.split():
            pat = f"%{term.lower()}%"
            stmt = stmt.where(
                or_(
                    func.lower(SensorLogModel.message).like(pat),
                    func.lower(SensorLogModel.raw_event).like(pat),
                    func.lower(SensorLogModel.host).like(pat),
                    func.lower(SensorLogModel.username).like(pat),
                    func.lower(SensorLogModel.src_ip).like(pat),
                    func.lower(SensorLogModel.dst_ip).like(pat),
                    func.lower(SensorLogModel.event_id).like(pat),
                )
            )

    stmt = stmt.order_by(SensorLogModel.timestamp.asc(), SensorLogModel.id.asc()).limit(max(1, min(limit, 500)))
    with get_session(db_path) as session:
        rows = session.execute(stmt).scalars().all()
        return [_log_to_record(r) for r in rows]


def list_alert_lookups(alert_id: int, db_path: Path | None = None) -> list[ThreatIntelReport]:
    with get_session(db_path) as session:
        alert = session.get(AlertModel, alert_id)
        if alert is None:
            raise LookupError(f"Alert {alert_id} not found.")
        rows = session.execute(
            select(IOCLookupModel)
            .where(IOCLookupModel.alert_id == alert_id)
            .order_by(IOCLookupModel.id.asc())
        ).scalars().all()
        return [_lookup_to_report(row) for row in rows]


def lookup_alert_ioc(
    alert_id: int,
    ioc_id: str,
    db_path: Path | None = None,
) -> ThreatIntelReport:
    with get_session(db_path) as session:
        alert = session.get(AlertModel, alert_id)
        if alert is None:
            raise LookupError(f"Alert {alert_id} not found.")

        report = lookup_ioc_report(alert.to_dict(), ioc_id)
        if report is None:
            raise LookupError(f"Observable IOC '{ioc_id}' not found on alert {alert_id}.")

        now = utc_now_str()
        existing = session.execute(
            select(IOCLookupModel).where(
                IOCLookupModel.alert_id == alert_id,
                IOCLookupModel.ioc_id == ioc_id,
            )
        ).scalar_one_or_none()

        if existing is None:
            record = IOCLookupModel(
                alert_id=alert_id,
                ioc_id=report.ioc_id,
                ioc_type=report.ioc_type,
                value=report.value,
                provider=report.provider,
                verdict_badge=report.verdict_badge,
                confidence_score=report.confidence_score,
                summary=report.summary,
                details_json=json.dumps(report.details),
                looked_up_at=now,
            )
            session.add(record)
        else:
            existing.provider = report.provider
            existing.verdict_badge = report.verdict_badge
            existing.confidence_score = report.confidence_score
            existing.summary = report.summary
            existing.details_json = json.dumps(report.details)
            existing.looked_up_at = now

        return report.model_copy(update={"looked_up_at": now})


def create_custom_alert(payload: AlertCreate, db_path: Path | None = None) -> AlertPublic:
    with get_session(db_path) as session:
        alert = _build_alert_model(payload.model_dump(), is_custom=True)
        session.add(alert)
        session.flush()
        _insert_logs_for_alert(session, alert)
        return _alert_to_public(alert, triaged=False)


def delete_custom_alert(alert_id: int, db_path: Path | None = None) -> None:
    with get_session(db_path) as session:
        alert = session.get(AlertModel, alert_id)
        if alert is None:
            raise LookupError(f"Alert {alert_id} not found.")
        if not alert.is_custom:
            raise PermissionError("Built-in training alerts cannot be deleted.")
        session.delete(alert)


def import_alerts_from_csv_text(
    csv_text: str,
    db_path: Path | None = None,
) -> AlertImportResult:
    rows, warnings = parse_csv_rows(csv_text)
    if not rows:
        raise ValueError("No valid alert rows found. Ensure columns include at least event_type and description.")

    models = [_build_alert_model(row, is_custom=True) for row in rows]
    with get_session(db_path) as session:
        session.add_all(models)
        session.flush()
        for m in models:
            _insert_logs_for_alert(session, m)
        created = [_alert_to_public(m, triaged=False) for m in models]

    return AlertImportResult(
        imported_count=len(created),
        skipped_count=len(warnings),
        warnings=warnings,
        alerts=created,
    )


def submit_ticket(
    alert_id: int,
    action: str,
    notes: str,
    elapsed_seconds: int = 0,
    db_path: Path | None = None,
) -> TicketEvaluation:
    with get_session(db_path) as session:
        alert = session.execute(
            select(AlertModel)
            .options(joinedload(AlertModel.ticket), joinedload(AlertModel.ioc_lookups))
            .where(AlertModel.id == alert_id)
        ).unique().scalar_one_or_none()
        if alert is None:
            raise LookupError(f"Alert {alert_id} not found.")

        if alert.ticket is not None:
            raise FileExistsError(f"Alert {alert_id} has already been triaged.")

        is_fp = bool(alert.is_false_positive)
        is_correct, recommended = evaluate_triage(alert.event_type, is_fp, action)
        workbench = build_investigation_workbench(alert.to_dict())
        note_score, checks, example_note = evaluate_notes_rubric(
            alert=alert.to_dict(),
            notes=notes,
            action=action,
            looked_up_ioc_count=len(alert.ioc_lookups),
            total_ioc_count=len(workbench.observables),
        )

        status = "Open" if action == "Escalate" else "Closed"
        ticket = TicketModel(
            id=str(uuid.uuid4()),
            alert_id=alert_id,
            action=action,
            notes=notes,
            status=status,
            time_handled=utc_now_str(),
            correct=is_correct,
            recommended_actions=json.dumps(recommended),
            note_score=note_score,
            rubric_json=json.dumps([c.model_dump() for c in checks]),
            elapsed_seconds=max(0, int(elapsed_seconds or 0)),
        )
        session.add(ticket)
        session.flush()

        record = _ticket_to_record(ticket, alert)
        rationale = alert.rationale or ""

    return TicketEvaluation(
        ticket=record,
        correct=is_correct,
        recommended_actions=recommended,
        rationale=rationale,
        note_score=note_score,
        rubric_checks=checks,
        example_note=example_note,
    )


def delete_ticket(ticket_id: str, db_path: Path | None = None) -> None:
    """Reopen an alert by removing its submitted ticket."""
    with get_session(db_path) as session:
        ticket = session.get(TicketModel, ticket_id)
        if ticket is None:
            raise LookupError(f"Ticket {ticket_id} not found.")
        session.delete(ticket)


def list_tickets(db_path: Path | None = None) -> list[TicketRecord]:
    with get_session(db_path) as session:
        rows = session.execute(
            select(TicketModel, AlertModel)
            .join(AlertModel, AlertModel.id == TicketModel.alert_id)
            .order_by(TicketModel.time_handled.desc(), TicketModel.id.desc())
        ).all()
        return [_ticket_to_record(ticket, alert) for ticket, alert in rows]


def export_tickets_csv(db_path: Path | None = None) -> str:
    tickets = list_tickets(db_path)
    output = io.StringIO()
    fieldnames = [
        "ticket_id",
        "alert_id",
        "timestamp",
        "event_type",
        "severity",
        "action",
        "status",
        "correct",
        "note_score",
        "elapsed_seconds",
        "recommended_actions",
        "notes",
        "time_handled",
        "source_ip",
        "destination_ip",
        "username",
        "asset",
        "location",
        "detection_tool",
        "mitre_id",
        "rationale",
    ]
    writer = csv.DictWriter(output, fieldnames=fieldnames)
    writer.writeheader()
    for t in tickets:
        writer.writerow(
            {
                "ticket_id": t.id,
                "alert_id": t.alert_id,
                "timestamp": t.timestamp,
                "event_type": t.event_type,
                "severity": t.severity,
                "action": t.action,
                "status": t.status,
                "correct": t.correct,
                "note_score": t.note_score,
                "elapsed_seconds": t.elapsed_seconds,
                "recommended_actions": "; ".join(t.recommended_actions),
                "notes": t.notes,
                "time_handled": t.time_handled,
                "source_ip": t.source_ip,
                "destination_ip": t.destination_ip,
                "username": t.username,
                "asset": t.asset,
                "location": t.location,
                "detection_tool": t.detection_tool,
                "mitre_id": t.mitre_id,
                "rationale": t.rationale,
            }
        )
    return output.getvalue()


def get_analytics(db_path: Path | None = None) -> AnalyticsSummary:
    with get_session(db_path) as session:
        rows = session.execute(
            select(
                AlertModel.severity,
                AlertModel.event_type,
                TicketModel.action,
                TicketModel.correct,
                TicketModel.note_score,
                TicketModel.elapsed_seconds,
            ).outerjoin(TicketModel, TicketModel.alert_id == AlertModel.id)
        ).all()
        ioc_lookups_count = session.scalar(select(func.count(IOCLookupModel.id))) or 0
        total_logs_count = session.scalar(select(func.count(SensorLogModel.id))) or 0

    total_alerts = len(rows)
    triaged_rows = [r for r in rows if r.action is not None]
    triaged_count = len(triaged_rows)
    correct_tickets = sum(1 for r in triaged_rows if r.correct)
    accuracy_pct = round((correct_tickets / triaged_count * 100), 1) if triaged_count else 0.0
    avg_note_score = (
        round(sum(int(r.note_score or 0) for r in triaged_rows) / triaged_count, 1)
        if triaged_count
        else 0.0
    )
    timed_rows = [int(r.elapsed_seconds or 0) for r in triaged_rows if int(r.elapsed_seconds or 0) > 0]
    avg_elapsed_seconds = round(sum(timed_rows) / len(timed_rows), 1) if timed_rows else 0.0

    sev_order = ["Critical", "High", "Medium", "Low"]
    sev_stats: dict[str, dict[str, int]] = {s: {"total": 0, "triaged": 0, "correct": 0} for s in sev_order}
    event_stats: dict[str, dict[str, int]] = {}

    for r in rows:
        sev = r.severity
        if sev not in sev_stats:
            sev_stats[sev] = {"total": 0, "triaged": 0, "correct": 0}
        sev_stats[sev]["total"] += 1

        evt = r.event_type
        if evt not in event_stats:
            event_stats[evt] = {"total": 0, "triaged": 0, "correct": 0}
        event_stats[evt]["total"] += 1

        if r.action is not None:
            sev_stats[sev]["triaged"] += 1
            event_stats[evt]["triaged"] += 1
            if r.correct:
                sev_stats[sev]["correct"] += 1
                event_stats[evt]["correct"] += 1

    by_severity = [
        BreakdownItem(
            label=label,
            total=s["total"],
            triaged=s["triaged"],
            correct=s["correct"],
            accuracy_pct=round((s["correct"] / s["triaged"] * 100), 1) if s["triaged"] else 0.0,
        )
        for label, s in sev_stats.items()
        if s["total"] > 0
    ]

    by_event_type = [
        BreakdownItem(
            label=label,
            total=s["total"],
            triaged=s["triaged"],
            correct=s["correct"],
            accuracy_pct=round((s["correct"] / s["triaged"] * 100), 1) if s["triaged"] else 0.0,
        )
        for label, s in sorted(event_stats.items(), key=lambda kv: (-kv[1]["total"], kv[0]))
    ]

    return AnalyticsSummary(
        total_alerts=total_alerts,
        triaged_count=triaged_count,
        remaining_count=total_alerts - triaged_count,
        total_tickets=triaged_count,
        correct_tickets=correct_tickets,
        accuracy_pct=accuracy_pct,
        escalated_count=sum(1 for r in triaged_rows if r.action == "Escalate"),
        closed_fp_count=sum(1 for r in triaged_rows if r.action == "Close as False Positive"),
        more_info_count=sum(1 for r in triaged_rows if r.action == "Request More Info"),
        ioc_lookups_count=int(ioc_lookups_count),
        avg_note_score=avg_note_score,
        avg_elapsed_seconds=avg_elapsed_seconds,
        total_logs_count=int(total_logs_count),
        by_severity=by_severity,
        by_event_type=by_event_type,
    )


def reset_shift(
    include_custom_alerts: bool = False,
    db_path: Path | None = None,
    seed_csv_path: Path | None = None,
) -> dict[str, int]:
    init_db(db_path)
    with get_session(db_path) as session:
        deleted_lookups = session.execute(delete(IOCLookupModel)).rowcount or 0
        deleted_tickets = session.execute(delete(TicketModel)).rowcount or 0
        deleted_custom = 0
        if include_custom_alerts:
            deleted_custom = session.execute(delete(AlertModel).where(AlertModel.is_custom.is_(True))).rowcount or 0

    seeded = seed_alerts_if_empty(db_path=db_path, seed_csv_path=seed_csv_path)
    return {
        "deleted_tickets": deleted_tickets,
        "deleted_ioc_lookups": deleted_lookups,
        "deleted_custom_alerts": deleted_custom,
        "seeded_alerts": seeded,
    }
