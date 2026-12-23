"""FastAPI application entrypoint for SOC-L1 SimLab v3.0."""

from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI, File, HTTPException, Query, UploadFile
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, StreamingResponse
from fastapi.staticfiles import StaticFiles

from . import database
from .schemas import (
    AlertCreate,
    AlertDetail,
    AlertImportResult,
    AlertPublic,
    AnalyticsSummary,
    IOCLookupRequest,
    SensorLogRecord,
    ShiftResetRequest,
    ThreatIntelReport,
    TicketEvaluation,
    TicketRecord,
    TicketSubmit,
)

PROJECT_ROOT = Path(__file__).resolve().parent.parent
FRONTEND_DIST = PROJECT_ROOT / "frontend" / "dist"


@asynccontextmanager
async def lifespan(_: FastAPI):
    database.init_db()
    database.seed_alerts_if_empty()
    yield


app = FastAPI(
    title="SOC-L1 SimLab API",
    version="3.0.0",
    description="Next-Gen SOC Level 1 Hands-On Triage Lab REST API (SQLAlchemy 2.0 + Alembic)",
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=[
        "http://localhost:5173",
        "http://127.0.0.1:5173",
    ],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


@app.get("/api/health")
def health_check() -> dict[str, object]:
    analytics = database.get_analytics()
    return {
        "status": "ok",
        "version": "3.0.0",
        "db_dialect": database.get_database_dialect(),
        "total_alerts": analytics.total_alerts,
        "triaged_count": analytics.triaged_count,
        "ioc_lookups_count": analytics.ioc_lookups_count,
        "total_logs_count": analytics.total_logs_count,
    }


@app.get("/api/alerts", response_model=list[AlertPublic])
def get_alerts(
    severity: str | None = Query(default=None),
    status: str = Query(default="all", pattern="^(all|open|triaged)$"),
    search: str | None = Query(default=None),
    detection_tool: str | None = Query(default=None),
    campaign_id: str | None = Query(default=None),
) -> list[AlertPublic]:
    return database.list_alerts(
        severity=severity,
        status=status,
        search=search,
        detection_tool=detection_tool,
        campaign_id=campaign_id,
    )


@app.get("/api/alerts/{alert_id}", response_model=AlertDetail)
def get_alert(alert_id: int) -> AlertDetail:
    detail = database.get_alert_detail(alert_id)
    if not detail:
        raise HTTPException(status_code=404, detail=f"Alert {alert_id} not found.")
    return detail


@app.delete("/api/alerts/{alert_id}", status_code=204)
def remove_custom_alert(alert_id: int) -> None:
    try:
        database.delete_custom_alert(alert_id)
    except LookupError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except PermissionError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc


@app.get("/api/alerts/{alert_id}/lookups", response_model=list[ThreatIntelReport])
def get_alert_lookups(alert_id: int) -> list[ThreatIntelReport]:
    try:
        return database.list_alert_lookups(alert_id=alert_id)
    except LookupError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc


@app.post("/api/alerts/{alert_id}/lookup", response_model=ThreatIntelReport)
def lookup_ioc(alert_id: int, payload: IOCLookupRequest) -> ThreatIntelReport:
    try:
        return database.lookup_alert_ioc(alert_id=alert_id, ioc_id=payload.ioc_id)
    except LookupError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc


@app.post("/api/alerts", response_model=AlertPublic, status_code=201)
def create_alert(payload: AlertCreate) -> AlertPublic:
    return database.create_custom_alert(payload)


@app.post("/api/alerts/import", response_model=AlertImportResult, status_code=201)
async def import_alerts_csv(file: UploadFile = File(...)) -> AlertImportResult:
    raw_bytes = await file.read()
    try:
        csv_text = raw_bytes.decode("utf-8-sig")
    except UnicodeDecodeError:
        csv_text = raw_bytes.decode("latin-1")

    try:
        return database.import_alerts_from_csv_text(csv_text)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@app.get("/api/logs", response_model=list[SensorLogRecord])
def get_logs(
    q: str | None = Query(default=None),
    source: str | None = Query(default=None),
    level: str | None = Query(default=None),
    limit: int = Query(default=200, ge=1, le=500),
) -> list[SensorLogRecord]:
    return database.search_sensor_logs(query=q, source=source, level=level, limit=limit)


@app.post("/api/tickets", response_model=TicketEvaluation, status_code=201)
def create_ticket(payload: TicketSubmit) -> TicketEvaluation:
    try:
        return database.submit_ticket(
            alert_id=payload.alert_id,
            action=payload.action,
            notes=payload.notes,
            elapsed_seconds=payload.elapsed_seconds,
        )
    except LookupError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except FileExistsError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc


@app.delete("/api/tickets/{ticket_id}", status_code=204)
def reopen_ticket(ticket_id: str) -> None:
    try:
        database.delete_ticket(ticket_id)
    except LookupError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc


@app.get("/api/tickets", response_model=list[TicketRecord])
def get_tickets() -> list[TicketRecord]:
    return database.list_tickets()


@app.get("/api/tickets/export")
def export_tickets() -> StreamingResponse:
    csv_data = database.export_tickets_csv()
    return StreamingResponse(
        iter([csv_data]),
        media_type="text/csv",
        headers={"Content-Disposition": 'attachment; filename="soc_l1_tickets.csv"'},
    )


@app.get("/api/analytics", response_model=AnalyticsSummary)
def get_analytics() -> AnalyticsSummary:
    return database.get_analytics()


@app.post("/api/shift/reset")
def reset_shift(payload: ShiftResetRequest | None = None) -> dict[str, int]:
    include_custom = payload.include_custom_alerts if payload else False
    return database.reset_shift(include_custom_alerts=include_custom)


if FRONTEND_DIST.exists():
    assets_dir = FRONTEND_DIST / "assets"
    if assets_dir.exists():
        app.mount("/assets", StaticFiles(directory=str(assets_dir)), name="assets")

    @app.get("/{full_path:path}", include_in_schema=False)
    def serve_spa(full_path: str):
        if full_path.startswith("api/"):
            raise HTTPException(status_code=404, detail="API endpoint not found.")
        candidate = FRONTEND_DIST / full_path
        if full_path and candidate.is_file():
            return FileResponse(str(candidate))
        return FileResponse(str(FRONTEND_DIST / "index.html"))
