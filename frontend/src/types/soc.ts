export type Severity = "Critical" | "High" | "Medium" | "Low";
export type TriageAction = "Escalate" | "Close as False Positive" | "Request More Info";

export interface SOPPlaybook {
  summary: string;
  checklist: string[];
  escalation_criteria: string;
}

export interface ForensicArtifact {
  label: string;
  value: string;
  mono: boolean;
}

export interface ObservableIOC {
  id: string;
  ioc_type: "ip" | "domain" | "url" | "hash" | "file" | "account";
  value: string;
  context: string;
}

export interface ThreatIntelReport {
  ioc_id: string;
  ioc_type: string;
  value: string;
  provider: string;
  verdict_badge: string;
  confidence_score: string;
  summary: string;
  details: Record<string, string>;
}

export interface AssetContext {
  hostname: string;
  os: string;
  asset_type: string;
  criticality: string;
  owner: string;
  location: string;
  status: string;
}

export interface IdentityContext {
  username: string;
  department: string;
  role: string;
  account_status: string;
  baseline_location: string;
  travel_approved: string;
}

export interface ChangeContext {
  has_active_change: boolean;
  ticket_id: string;
  window: string;
  summary: string;
}

export interface TimelineEvent {
  offset: string;
  timestamp: string;
  source: string;
  event: string;
  highlight: boolean;
}

export interface InvestigationWorkbench {
  forensics_title: string;
  process_tree: string[];
  artifacts: ForensicArtifact[];
  observables: ObservableIOC[];
  asset_context: AssetContext;
  identity_context: IdentityContext;
  change_context: ChangeContext;
  timeline: TimelineEvent[];
}

export interface AlertPublic {
  id: number;
  timestamp: string;
  source_ip: string;
  destination_ip: string;
  username: string;
  event_type: string;
  severity: Severity | string;
  description: string;
  asset: string;
  location: string;
  detection_tool: string;
  raw_log: string;
  mitre_id: string;
  mitre_tactic: string;
  is_custom: boolean;
  triaged: boolean;
}

export interface TicketRecord {
  id: string;
  alert_id: number;
  action: TriageAction | string;
  notes: string;
  status: string;
  time_handled: string;
  correct: boolean;
  recommended_actions: string[];
  rationale: string;
  timestamp: string;
  event_type: string;
  severity: string;
  source_ip: string;
  destination_ip: string;
  username: string;
  asset: string;
  location: string;
  detection_tool: string;
  mitre_id: string;
  raw_log: string;
}

export interface AlertDetail extends AlertPublic {
  playbook: SOPPlaybook;
  workbench: InvestigationWorkbench;
  ticket: TicketRecord | null;
}

export interface TicketEvaluation {
  ticket: TicketRecord;
  correct: boolean;
  recommended_actions: string[];
  rationale: string;
}

export interface BreakdownItem {
  label: string;
  total: number;
  triaged: number;
  correct: number;
  accuracy_pct: number;
}

export interface AnalyticsSummary {
  total_alerts: number;
  triaged_count: number;
  remaining_count: number;
  total_tickets: number;
  correct_tickets: number;
  accuracy_pct: number;
  escalated_count: number;
  closed_fp_count: number;
  more_info_count: number;
  by_severity: BreakdownItem[];
  by_event_type: BreakdownItem[];
}

export interface AlertCreatePayload {
  timestamp?: string;
  source_ip: string;
  destination_ip?: string;
  username?: string;
  event_type: string;
  severity: Severity;
  description: string;
  is_false_positive: boolean;
  asset?: string;
  location?: string;
  detection_tool?: string;
  raw_log?: string;
  mitre_id?: string;
  mitre_tactic?: string;
  rationale?: string;
}

export interface AlertImportResult {
  imported_count: number;
  skipped_count: number;
  warnings: string[];
  alerts: AlertPublic[];
}
