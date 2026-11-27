"""Pydantic schemas for SOC-L1 SimLab v2.0 API."""

from typing import Literal
from pydantic import BaseModel, Field, field_validator

SeverityLevel = Literal["Critical", "High", "Medium", "Low"]
TriageAction = Literal["Escalate", "Close as False Positive", "Request More Info"]


class SOPPlaybook(BaseModel):
    summary: str
    checklist: list[str]
    escalation_criteria: str


class ForensicArtifact(BaseModel):
    label: str
    value: str
    mono: bool = False


class ObservableIOC(BaseModel):
    id: str
    ioc_type: Literal["ip", "domain", "url", "hash", "file", "account"]
    value: str
    context: str


class ThreatIntelReport(BaseModel):
    ioc_id: str
    ioc_type: str
    value: str
    provider: str
    verdict_badge: str
    confidence_score: str
    summary: str
    details: dict[str, str]


class IOCLookupRequest(BaseModel):
    ioc_id: str


class AssetContext(BaseModel):
    hostname: str
    os: str
    asset_type: str
    criticality: str
    owner: str
    location: str
    status: str


class IdentityContext(BaseModel):
    username: str
    department: str
    role: str
    account_status: str
    baseline_location: str
    travel_approved: str


class ChangeContext(BaseModel):
    has_active_change: bool
    ticket_id: str
    window: str
    summary: str


class TimelineEvent(BaseModel):
    offset: str
    timestamp: str
    source: str
    event: str
    highlight: bool = False


class InvestigationWorkbench(BaseModel):
    forensics_title: str
    process_tree: list[str]
    artifacts: list[ForensicArtifact]
    observables: list[ObservableIOC]
    asset_context: AssetContext
    identity_context: IdentityContext
    change_context: ChangeContext
    timeline: list[TimelineEvent]


class TicketRecord(BaseModel):
    id: str
    alert_id: int
    action: str
    notes: str
    status: str
    time_handled: str
    correct: bool
    recommended_actions: list[str]
    rationale: str = ""
    # Joined alert context for Ticket Log
    timestamp: str = ""
    event_type: str = ""
    severity: str = ""
    source_ip: str = ""
    destination_ip: str = ""
    username: str = ""
    asset: str = ""
    location: str = ""
    detection_tool: str = ""
    mitre_id: str = ""
    raw_log: str = ""


class AlertPublic(BaseModel):
    """Public alert representation — deliberately omits answer spoilers before triage."""

    id: int
    timestamp: str
    source_ip: str
    destination_ip: str = ""
    username: str = ""
    event_type: str
    severity: str
    description: str
    asset: str = ""
    location: str = ""
    detection_tool: str = ""
    raw_log: str = ""
    mitre_id: str = ""
    mitre_tactic: str = ""
    is_custom: bool = False
    triaged: bool = False


class AlertDetail(AlertPublic):
    playbook: SOPPlaybook
    workbench: InvestigationWorkbench
    ticket: TicketRecord | None = None


class AlertCreate(BaseModel):
    timestamp: str = ""
    source_ip: str = "0.0.0.0"
    destination_ip: str = ""
    username: str = ""
    event_type: str = Field(..., min_length=2)
    severity: SeverityLevel = "Medium"
    description: str = Field(..., min_length=5)
    is_false_positive: bool = False
    asset: str = ""
    location: str = ""
    detection_tool: str = "SIEM"
    raw_log: str = ""
    mitre_id: str = ""
    mitre_tactic: str = ""
    rationale: str = ""


class AlertImportResult(BaseModel):
    imported_count: int
    skipped_count: int
    warnings: list[str] = Field(default_factory=list)
    alerts: list[AlertPublic] = Field(default_factory=list)


class TicketSubmit(BaseModel):
    alert_id: int
    action: TriageAction
    notes: str

    @field_validator("notes")
    @classmethod
    def notes_must_not_be_blank(cls, value: str) -> str:
        cleaned = value.strip()
        if not cleaned:
            raise ValueError("Analyst notes are required before submitting a triage decision.")
        return cleaned


class TicketEvaluation(BaseModel):
    ticket: TicketRecord
    correct: bool
    recommended_actions: list[str]
    rationale: str


class BreakdownItem(BaseModel):
    label: str
    total: int
    triaged: int
    correct: int
    accuracy_pct: float


class AnalyticsSummary(BaseModel):
    total_alerts: int
    triaged_count: int
    remaining_count: int
    total_tickets: int
    correct_tickets: int
    accuracy_pct: float
    escalated_count: int
    closed_fp_count: int
    more_info_count: int
    by_severity: list[BreakdownItem]
    by_event_type: list[BreakdownItem]


class ShiftResetRequest(BaseModel):
    include_custom_alerts: bool = False
