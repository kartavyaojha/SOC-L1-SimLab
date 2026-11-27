"""SQLite persistence layer, seed loader, and forgiving CSV importer."""

from __future__ import annotations

import csv
import io
import json
import os
import sqlite3
import uuid
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterator

from .enrichment import build_investigation_workbench, lookup_ioc_report
from .playbooks import evaluate_triage, get_playbook
from .schemas import (
    AlertCreate,
    AlertDetail,
    AlertImportResult,
    AlertPublic,
    AnalyticsSummary,
    BreakdownItem,
    ThreatIntelReport,
    TicketEvaluation,
    TicketRecord,
)

PROJECT_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_DB_PATH = PROJECT_ROOT / "data" / "simlab.db"
DEFAULT_SEED_CSV = PROJECT_ROOT / "data" / "alerts.csv"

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


def utc_now_str() -> str:
    """Return current UTC timestamp string without deprecated naive utcnow()."""
    return datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")


def parse_bool(value: object) -> bool:
    """Parse mixed boolean representations from CSV/AI output safely."""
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


def normalize_severity(value: object) -> str:
    """Normalize severity strings to one of Critical, High, Medium, Low."""
    if value is None:
        return "Medium"
    key = str(value).strip().lower()
    return SEVERITY_MAP.get(key, "Medium")


def normalize_header(raw_header: str) -> str:
    """Normalize CSV column header casing/whitespace and map known aliases."""
    cleaned = raw_header.strip().lstrip("\ufeff").lower().replace("-", "_").replace(" ", "_")
    while "__" in cleaned:
        cleaned = cleaned.replace("__", "_")
    return CSV_HEADER_ALIASES.get(cleaned, cleaned)


def get_db_path() -> Path:
    return Path(os.getenv("SIMLAB_DB_PATH", str(DEFAULT_DB_PATH)))


def get_seed_csv_path() -> Path:
    return Path(os.getenv("SIMLAB_SEED_CSV", str(DEFAULT_SEED_CSV)))


@contextmanager
def get_connection(db_path: Path | None = None) -> Iterator[sqlite3.Connection]:
    path = db_path or get_db_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(path), check_same_thread=False)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON;")
    try:
        yield conn
        conn.commit()
    finally:
        conn.close()


def init_db(db_path: Path | None = None) -> None:
    """Create SQLite tables if they do not exist."""
    with get_connection(db_path) as conn:
        conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS alerts (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT NOT NULL,
                source_ip TEXT NOT NULL,
                destination_ip TEXT NOT NULL DEFAULT '',
                username TEXT NOT NULL DEFAULT '',
                event_type TEXT NOT NULL,
                severity TEXT NOT NULL,
                description TEXT NOT NULL,
                is_false_positive INTEGER NOT NULL DEFAULT 0,
                asset TEXT NOT NULL DEFAULT '',
                location TEXT NOT NULL DEFAULT '',
                detection_tool TEXT NOT NULL DEFAULT '',
                raw_log TEXT NOT NULL DEFAULT '',
                mitre_id TEXT NOT NULL DEFAULT '',
                mitre_tactic TEXT NOT NULL DEFAULT '',
                rationale TEXT NOT NULL DEFAULT '',
                is_custom INTEGER NOT NULL DEFAULT 0,
                created_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS tickets (
                id TEXT PRIMARY KEY,
                alert_id INTEGER NOT NULL UNIQUE REFERENCES alerts(id) ON DELETE CASCADE,
                action TEXT NOT NULL,
                notes TEXT NOT NULL,
                status TEXT NOT NULL,
                time_handled TEXT NOT NULL,
                correct INTEGER NOT NULL,
                recommended_actions TEXT NOT NULL
            );
            """
        )


def _row_to_alert_public(row: sqlite3.Row) -> AlertPublic:
    return AlertPublic(
        id=row["id"],
        timestamp=row["timestamp"],
        source_ip=row["source_ip"],
        destination_ip=row["destination_ip"],
        username=row["username"],
        event_type=row["event_type"],
        severity=row["severity"],
        description=row["description"],
        asset=row["asset"],
        location=row["location"],
        detection_tool=row["detection_tool"],
        raw_log=row["raw_log"],
        mitre_id=row["mitre_id"],
        mitre_tactic=row["mitre_tactic"],
        is_custom=bool(row["is_custom"]),
        triaged=bool(row["triaged"]),
    )


def _row_to_ticket_record(row: sqlite3.Row) -> TicketRecord:
    return TicketRecord(
        id=row["id"],
        alert_id=row["alert_id"],
        action=row["action"],
        notes=row["notes"],
        status=row["status"],
        time_handled=row["time_handled"],
        correct=bool(row["correct"]),
        recommended_actions=json.loads(row["recommended_actions"]),
        rationale=row["rationale"] or "",
        timestamp=row["timestamp"] or "",
        event_type=row["event_type"] or "",
        severity=row["severity"] or "",
        source_ip=row["source_ip"] or "",
        destination_ip=row["destination_ip"] or "",
        username=row["username"] or "",
        asset=row["asset"] or "",
        location=row["location"] or "",
        detection_tool=row["detection_tool"] or "",
        mitre_id=row["mitre_id"] or "",
        raw_log=row["raw_log"] or "",
    )


def _insert_alert_row(
    conn: sqlite3.Connection,
    data: dict[str, object],
    is_custom: bool = False,
) -> int:
    cursor = conn.execute(
        """
        INSERT INTO alerts (
            timestamp, source_ip, destination_ip, username, event_type,
            severity, description, is_false_positive, asset, location,
            detection_tool, raw_log, mitre_id, mitre_tactic, rationale,
            is_custom, created_at
        )
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            str(data.get("timestamp") or datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M")),
            str(data.get("source_ip") or "0.0.0.0"),
            str(data.get("destination_ip") or ""),
            str(data.get("username") or ""),
            str(data["event_type"]),
            normalize_severity(data.get("severity")),
            str(data["description"]),
            1 if parse_bool(data.get("is_false_positive")) else 0,
            str(data.get("asset") or ""),
            str(data.get("location") or ""),
            str(data.get("detection_tool") or "SIEM"),
            str(data.get("raw_log") or ""),
            str(data.get("mitre_id") or ""),
            str(data.get("mitre_tactic") or ""),
            str(data.get("rationale") or "Evaluated using standard SOC L1 runbook criteria."),
            1 if is_custom else 0,
            utc_now_str(),
        ),
    )
    return int(cursor.lastrowid)


def parse_csv_rows(csv_text: str) -> tuple[list[dict[str, object]], list[str]]:
    """Parse CSV text with forgiving header normalization, aliases, and defaults."""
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
            # Prefer non-empty value if an alias and canonical column both appear
            if canon_key not in mapped or not mapped[canon_key]:
                mapped[canon_key] = val

        # Skip completely blank lines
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
        if not str(mapped.get("rationale") or "").strip():
            mapped["rationale"] = (
                "Closed as benign false positive per scenario metadata."
                if mapped["is_false_positive"]
                else "Escalated or investigated further per SOC L1 runbook criteria."
            )

        normalized_rows.append(mapped)

    return normalized_rows, warnings


def seed_alerts_if_empty(
    db_path: Path | None = None,
    seed_csv_path: Path | None = None,
) -> int:
    """Seed database from data/alerts.csv when alerts table is empty."""
    init_db(db_path)
    with get_connection(db_path) as conn:
        count = conn.execute("SELECT COUNT(*) FROM alerts").fetchone()[0]
        if count > 0:
            return 0

        csv_path = seed_csv_path or get_seed_csv_path()
        if not csv_path.exists():
            return 0

        rows, _ = parse_csv_rows(csv_path.read_text(encoding="utf-8"))
        for row in rows:
            _insert_alert_row(conn, row, is_custom=False)
        return len(rows)


def list_alerts(
    severity: str | None = None,
    status: str = "all",
    search: str | None = None,
    detection_tool: str | None = None,
    db_path: Path | None = None,
) -> list[AlertPublic]:
    """List alerts with optional filters and triaged status."""
    query = """
        SELECT
            a.*,
            CASE WHEN t.id IS NOT NULL THEN 1 ELSE 0 END AS triaged
        FROM alerts a
        LEFT JOIN tickets t ON t.alert_id = a.id
        WHERE 1 = 1
    """
    params: list[object] = []

    if severity and severity.lower() != "all":
        query += " AND LOWER(a.severity) = LOWER(?)"
        params.append(severity)

    if status == "open":
        query += " AND t.id IS NULL"
    elif status == "triaged":
        query += " AND t.id IS NOT NULL"

    if detection_tool and detection_tool.lower() != "all":
        query += " AND LOWER(a.detection_tool) = LOWER(?)"
        params.append(detection_tool)

    if search and search.strip():
        like = f"%{search.strip().lower()}%"
        query += """
            AND (
                LOWER(a.event_type) LIKE ?
                OR LOWER(a.description) LIKE ?
                OR LOWER(a.source_ip) LIKE ?
                OR LOWER(a.destination_ip) LIKE ?
                OR LOWER(a.username) LIKE ?
                OR LOWER(a.asset) LIKE ?
                OR LOWER(a.mitre_id) LIKE ?
            )
        """
        params.extend([like] * 7)

    query += """
        ORDER BY
            CASE a.severity
                WHEN 'Critical' THEN 1
                WHEN 'High' THEN 2
                WHEN 'Medium' THEN 3
                ELSE 4
            END,
            a.id ASC
    """

    with get_connection(db_path) as conn:
        rows = conn.execute(query, params).fetchall()
        return [_row_to_alert_public(row) for row in rows]


def get_alert_detail(alert_id: int, db_path: Path | None = None) -> AlertDetail | None:
    """Fetch full alert details, playbook, and ticket (if already triaged)."""
    with get_connection(db_path) as conn:
        alert_row = conn.execute(
            """
            SELECT a.*, CASE WHEN t.id IS NOT NULL THEN 1 ELSE 0 END AS triaged
            FROM alerts a
            LEFT JOIN tickets t ON t.alert_id = a.id
            WHERE a.id = ?
            """,
            (alert_id,),
        ).fetchone()
        if not alert_row:
            return None

        ticket_row = conn.execute(
            """
            SELECT t.*, a.timestamp, a.event_type, a.severity, a.source_ip,
                   a.destination_ip, a.username, a.asset, a.location,
                   a.detection_tool, a.mitre_id, a.raw_log, a.rationale
            FROM tickets t
            JOIN alerts a ON a.id = t.alert_id
            WHERE t.alert_id = ?
            """,
            (alert_id,),
        ).fetchone()

        public = _row_to_alert_public(alert_row)
        workbench = build_investigation_workbench(dict(alert_row))
        return AlertDetail(
            **public.model_dump(),
            playbook=get_playbook(public.event_type),
            workbench=workbench,
            ticket=_row_to_ticket_record(ticket_row) if ticket_row else None,
        )


def lookup_alert_ioc(
    alert_id: int,
    ioc_id: str,
    db_path: Path | None = None,
) -> ThreatIntelReport:
    """Run simulated Threat Intel lookup for an observable on a given alert."""
    with get_connection(db_path) as conn:
        alert_row = conn.execute("SELECT * FROM alerts WHERE id = ?", (alert_id,)).fetchone()
        if not alert_row:
            raise LookupError(f"Alert {alert_id} not found.")
    report = lookup_ioc_report(dict(alert_row), ioc_id)
    if not report:
        raise LookupError(f"Observable IOC '{ioc_id}' not found on alert {alert_id}.")
    return report


def create_custom_alert(payload: AlertCreate, db_path: Path | None = None) -> AlertPublic:
    """Insert a single custom alert scenario."""
    with get_connection(db_path) as conn:
        alert_id = _insert_alert_row(conn, payload.model_dump(), is_custom=True)
        row = conn.execute(
            "SELECT *, 0 AS triaged FROM alerts WHERE id = ?",
            (alert_id,),
        ).fetchone()
        return _row_to_alert_public(row)


def import_alerts_from_csv_text(
    csv_text: str,
    db_path: Path | None = None,
) -> AlertImportResult:
    """Import custom alerts from an AI-friendly or standard CSV string."""
    rows, warnings = parse_csv_rows(csv_text)
    if not rows:
        raise ValueError("No valid alert rows found. Ensure columns include at least event_type and description.")

    created_ids: list[int] = []
    with get_connection(db_path) as conn:
        for row in rows:
            created_ids.append(_insert_alert_row(conn, row, is_custom=True))

        placeholders = ",".join("?" for _ in created_ids)
        inserted_rows = conn.execute(
            f"SELECT *, 0 AS triaged FROM alerts WHERE id IN ({placeholders}) ORDER BY id ASC",
            created_ids,
        ).fetchall()

    return AlertImportResult(
        imported_count=len(inserted_rows),
        skipped_count=len(warnings),
        warnings=warnings,
        alerts=[_row_to_alert_public(r) for r in inserted_rows],
    )


def submit_ticket(
    alert_id: int,
    action: str,
    notes: str,
    db_path: Path | None = None,
) -> TicketEvaluation:
    """Persist a triage decision for an alert and evaluate analyst accuracy."""
    with get_connection(db_path) as conn:
        alert_row = conn.execute("SELECT * FROM alerts WHERE id = ?", (alert_id,)).fetchone()
        if not alert_row:
            raise LookupError(f"Alert {alert_id} not found.")

        existing = conn.execute("SELECT id FROM tickets WHERE alert_id = ?", (alert_id,)).fetchone()
        if existing:
            raise FileExistsError(f"Alert {alert_id} has already been triaged.")

        is_fp = bool(alert_row["is_false_positive"])
        is_correct, recommended = evaluate_triage(alert_row["event_type"], is_fp, action)
        status = "Open" if action == "Escalate" else "Closed"
        ticket_id = str(uuid.uuid4())
        time_handled = utc_now_str()

        conn.execute(
            """
            INSERT INTO tickets (
                id, alert_id, action, notes, status, time_handled, correct, recommended_actions
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                ticket_id,
                alert_id,
                action,
                notes,
                status,
                time_handled,
                1 if is_correct else 0,
                json.dumps(recommended),
            ),
        )

        joined = conn.execute(
            """
            SELECT t.*, a.timestamp, a.event_type, a.severity, a.source_ip,
                   a.destination_ip, a.username, a.asset, a.location,
                   a.detection_tool, a.mitre_id, a.raw_log, a.rationale
            FROM tickets t
            JOIN alerts a ON a.id = t.alert_id
            WHERE t.id = ?
            """,
            (ticket_id,),
        ).fetchone()

    ticket = _row_to_ticket_record(joined)
    return TicketEvaluation(
        ticket=ticket,
        correct=is_correct,
        recommended_actions=recommended,
        rationale=alert_row["rationale"] or "",
    )


def list_tickets(db_path: Path | None = None) -> list[TicketRecord]:
    """Return all submitted tickets ordered newest-first."""
    with get_connection(db_path) as conn:
        rows = conn.execute(
            """
            SELECT t.*, a.timestamp, a.event_type, a.severity, a.source_ip,
                   a.destination_ip, a.username, a.asset, a.location,
                   a.detection_tool, a.mitre_id, a.raw_log, a.rationale
            FROM tickets t
            JOIN alerts a ON a.id = t.alert_id
            ORDER BY t.time_handled DESC, t.rowid DESC
            """
        ).fetchall()
        return [_row_to_ticket_record(r) for r in rows]


def export_tickets_csv(db_path: Path | None = None) -> str:
    """Serialize all tickets as CSV text."""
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
    """Compute persistent shift progress and accuracy breakdowns."""
    with get_connection(db_path) as conn:
        rows = conn.execute(
            """
            SELECT a.severity, a.event_type, t.action, t.correct
            FROM alerts a
            LEFT JOIN tickets t ON t.alert_id = a.id
            """
        ).fetchall()

    total_alerts = len(rows)
    triaged_rows = [r for r in rows if r["action"] is not None]
    triaged_count = len(triaged_rows)
    correct_tickets = sum(1 for r in triaged_rows if r["correct"])
    accuracy_pct = round((correct_tickets / triaged_count * 100), 1) if triaged_count else 0.0

    sev_order = ["Critical", "High", "Medium", "Low"]
    sev_stats: dict[str, dict[str, int]] = {s: {"total": 0, "triaged": 0, "correct": 0} for s in sev_order}
    event_stats: dict[str, dict[str, int]] = {}

    for r in rows:
        sev = r["severity"]
        if sev not in sev_stats:
            sev_stats[sev] = {"total": 0, "triaged": 0, "correct": 0}
        sev_stats[sev]["total"] += 1

        evt = r["event_type"]
        if evt not in event_stats:
            event_stats[evt] = {"total": 0, "triaged": 0, "correct": 0}
        event_stats[evt]["total"] += 1

        if r["action"] is not None:
            sev_stats[sev]["triaged"] += 1
            event_stats[evt]["triaged"] += 1
            if r["correct"]:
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
        escalated_count=sum(1 for r in triaged_rows if r["action"] == "Escalate"),
        closed_fp_count=sum(1 for r in triaged_rows if r["action"] == "Close as False Positive"),
        more_info_count=sum(1 for r in triaged_rows if r["action"] == "Request More Info"),
        by_severity=by_severity,
        by_event_type=by_event_type,
    )


def reset_shift(
    include_custom_alerts: bool = False,
    db_path: Path | None = None,
    seed_csv_path: Path | None = None,
) -> dict[str, int]:
    """Reset ticket progress and optionally remove custom alerts."""
    init_db(db_path)
    with get_connection(db_path) as conn:
        deleted_tickets = conn.execute("DELETE FROM tickets").rowcount
        deleted_custom = 0
        if include_custom_alerts:
            deleted_custom = conn.execute("DELETE FROM alerts WHERE is_custom = 1").rowcount

    seeded = seed_alerts_if_empty(db_path=db_path, seed_csv_path=seed_csv_path)
    return {
        "deleted_tickets": deleted_tickets,
        "deleted_custom_alerts": deleted_custom,
        "seeded_alerts": seeded,
    }
