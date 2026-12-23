import { useEffect, useMemo, useRef, useState } from "react";
import { useNavigate, useParams } from "react-router-dom";
import {
  ArrowLeft,
  ArrowUpRight,
  BookOpen,
  CheckCircle2,
  Clock,
  Copy,
  FileSearch,
  Globe,
  RotateCcw,
  ScrollText,
  Send,
  Server,
  ShieldCheck,
  Wrench,
  XCircle,
} from "lucide-react";
import { api } from "../api/client";
import { SeverityBadge } from "../components/SeverityBadge";
import { analyzeEmailHeaders, decodeBase64Smart } from "../utils/decoders";
import type {
  AlertDetail,
  ThreatIntelReport,
  TicketEvaluation,
  TriageAction,
} from "../types/soc";

const ACTIONS: { value: TriageAction; label: string; hint: string }[] = [
  {
    value: "Escalate",
    label: "Escalate to Tier 2 / IR",
    hint: "Confirmed or high-confidence malicious activity requiring containment or deep forensics.",
  },
  {
    value: "Close as False Positive",
    label: "Close as False Positive",
    hint: "Verified benign activity (approved maintenance, authorized scanner, expected user behavior).",
  },
  {
    value: "Request More Info",
    label: "Request More Info",
    hint: "Ambiguous signal requiring user confirmation, travel check, or additional telemetry before closing.",
  },
];

type WorkbenchTab = "forensics" | "intel" | "logs" | "cmdb" | "timeline" | "decode";

function formatElapsed(sec: number): string {
  const m = Math.floor(sec / 60);
  const s = sec % 60;
  return `${m}:${String(s).padStart(2, "0")}`;
}

export function InvestigationPage() {
  const { alertId } = useParams();
  const navigate = useNavigate();

  const [detail, setDetail] = useState<AlertDetail | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const [activeTab, setActiveTab] = useState<WorkbenchTab>("forensics");
  const [intelReports, setIntelReports] = useState<Record<string, ThreatIntelReport>>({});
  const [loadingIoc, setLoadingIoc] = useState<string | null>(null);

  const [action, setAction] = useState<TriageAction>("Escalate");
  const [notes, setNotes] = useState("");
  const [checkedSteps, setCheckedSteps] = useState<Set<number>>(new Set());
  const [submitting, setSubmitting] = useState(false);
  const [reopening, setReopening] = useState(false);
  const [evaluation, setEvaluation] = useState<TicketEvaluation | null>(null);
  const [copiedKey, setCopiedKey] = useState<string | null>(null);

  const [elapsedSeconds, setElapsedSeconds] = useState(0);
  const openedAtRef = useRef<number>(Date.now());

  const draftKey = alertId ? `simlab-draft-${alertId}` : "";
  const checklistKey = alertId ? `simlab-checklist-${alertId}` : "";

  useEffect(() => {
    if (!alertId) return;
    let active = true;
    setLoading(true);
    setEvaluation(null);
    setIntelReports({});
    setActiveTab("forensics");
    openedAtRef.current = Date.now();
    setElapsedSeconds(0);

    try {
      setNotes(localStorage.getItem(draftKey) ?? "");
      const savedSteps = JSON.parse(localStorage.getItem(checklistKey) ?? "[]");
      setCheckedSteps(new Set(Array.isArray(savedSteps) ? savedSteps : []));
    } catch {
      setNotes("");
      setCheckedSteps(new Set());
    }

    api
      .getAlert(Number(alertId))
      .then((data) => {
        if (!active) return;
        setDetail(data);
        const hydrated: Record<string, ThreatIntelReport> = {};
        for (const rep of data.saved_lookups ?? []) {
          hydrated[rep.ioc_id] = rep;
        }
        setIntelReports(hydrated);
        setError(null);
      })
      .catch((err: Error) => {
        if (active) setError(err.message);
      })
      .finally(() => {
        if (active) setLoading(false);
      });

    return () => {
      active = false;
    };
  }, [alertId, draftKey, checklistKey]);

  // Live timer while alert is open & untriaged
  useEffect(() => {
    if (!detail || detail.ticket) return;
    const id = window.setInterval(() => {
      setElapsedSeconds(Math.floor((Date.now() - openedAtRef.current) / 1000));
    }, 1000);
    return () => window.clearInterval(id);
  }, [detail]);

  const updateNotes = (value: string) => {
    setNotes(value);
    if (draftKey) {
      try {
        localStorage.setItem(draftKey, value);
      } catch {
        // ignore quota errors
      }
    }
  };

  const toggleStep = (idx: number) => {
    setCheckedSteps((prev) => {
      const next = new Set(prev);
      if (next.has(idx)) next.delete(idx);
      else next.add(idx);
      if (checklistKey) {
        try {
          localStorage.setItem(checklistKey, JSON.stringify(Array.from(next)));
        } catch {
          // ignore
        }
      }
      return next;
    });
  };

  const handleCopy = async (key: string, text: string) => {
    await navigator.clipboard.writeText(text);
    setCopiedKey(key);
    setTimeout(() => setCopiedKey(null), 1500);
  };

  const runLookup = async (iocId: string) => {
    if (!detail) return;
    setLoadingIoc(iocId);
    try {
      const report = await api.lookupIoc(detail.id, iocId);
      setIntelReports((prev) => ({ ...prev, [iocId]: report }));
      window.dispatchEvent(new Event("soc-shift-updated"));
    } catch (err) {
      setError(err instanceof Error ? err.message : "IOC lookup failed");
    } finally {
      setLoadingIoc(null);
    }
  };

  const runAllLookups = async () => {
    if (!detail) return;
    for (const obs of detail.workbench.observables) {
      if (!intelReports[obs.id]) {
        await runLookup(obs.id);
      }
    }
  };

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!detail) return;
    if (!notes.trim()) {
      setError("Please document your analyst investigation notes before submitting.");
      return;
    }

    setSubmitting(true);
    setError(null);
    try {
      const result = await api.submitTicket({
        alert_id: detail.id,
        action,
        notes: notes.trim(),
        elapsed_seconds: Math.max(1, Math.floor((Date.now() - openedAtRef.current) / 1000)),
      });
      setEvaluation(result);
      if (draftKey) localStorage.removeItem(draftKey);
      window.dispatchEvent(new Event("soc-shift-updated"));
      const refreshed = await api.getAlert(detail.id);
      setDetail(refreshed);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to submit ticket");
    } finally {
      setSubmitting(false);
    }
  };

  const handleReopen = async () => {
    if (!detail?.ticket) return;
    setReopening(true);
    try {
      await api.reopenTicket(detail.ticket.id);
      setEvaluation(null);
      setNotes(detail.ticket.notes);
      openedAtRef.current = Date.now();
      setElapsedSeconds(0);
      window.dispatchEvent(new Event("soc-shift-updated"));
      const refreshed = await api.getAlert(detail.id);
      setDetail(refreshed);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to reopen ticket");
    } finally {
      setReopening(false);
    }
  };

  const goToNextOpen = async () => {
    const open = await api.listAlerts({ status: "open" });
    if (open.length > 0) {
      navigate(`/investigate/${open[0].id}`);
    } else {
      navigate("/");
    }
  };

  const decodedCommand = useMemo(
    () => (detail?.workbench.encoded_command ? decodeBase64Smart(detail.workbench.encoded_command) : null),
    [detail?.workbench.encoded_command]
  );

  const headerAnalysis = useMemo(
    () => (detail?.workbench.raw_email_headers ? analyzeEmailHeaders(detail.workbench.raw_email_headers) : null),
    [detail?.workbench.raw_email_headers]
  );

  if (loading) return <div className="panel muted">Loading investigation workspace…</div>;

  if (!detail) {
    return (
      <div className="panel">
        <p style={{ color: "var(--sev-critical)" }}>{error ?? "Alert not found."}</p>
        <button type="button" className="btn btn-secondary" onClick={() => navigate("/")}>
          <ArrowLeft size={15} /> Return to Queue
        </button>
      </div>
    );
  }

  const existingTicket = detail.ticket;
  const wb = detail.workbench;
  const hasDecodeArtifacts = Boolean(wb.encoded_command || wb.raw_email_headers);
  const rubricChecks = evaluation?.rubric_checks ?? existingTicket?.rubric_checks ?? [];
  const noteScore = evaluation?.note_score ?? existingTicket?.note_score ?? 0;

  return (
    <div>
      <div className="page-header">
        <div>
          <button
            type="button"
            className="btn btn-ghost btn-sm"
            style={{ marginBottom: "0.5rem", marginLeft: "-0.5rem" }}
            onClick={() => navigate("/")}
          >
            <ArrowLeft size={14} /> Back to queue
          </button>
          <div style={{ display: "flex", alignItems: "center", gap: "0.6rem", flexWrap: "wrap" }}>
            <h1 className="page-title">
              #{String(detail.id).padStart(2, "0")} · {detail.event_type}
            </h1>
            <SeverityBadge severity={detail.severity} />
            {detail.mitre_id && (
              <span className="badge badge-neutral">
                {detail.mitre_id} {detail.mitre_tactic ? `· ${detail.mitre_tactic}` : ""}
              </span>
            )}
            {detail.campaign_id && (
              <span className="badge badge-neutral">
                {detail.campaign_id} · Stage {detail.campaign_stage}
              </span>
            )}
          </div>
          <p className="page-subtitle">{detail.description}</p>
        </div>

        {!existingTicket && (
          <div className="shift-readout" title="Elapsed investigation time">
            <Clock size={13} />
            <span>{formatElapsed(elapsedSeconds)}</span>
          </div>
        )}
      </div>

      {/* Compact workflow steps */}
      <div className="phase-strip" aria-label="Triage workflow steps">
        <span className={`phase-step ${activeTab === "forensics" || activeTab === "logs" || activeTab === "timeline" ? "active" : ""}`}>
          1. Inspect telemetry &amp; logs ({detail.related_logs.length})
        </span>
        <span className={`phase-step ${activeTab === "intel" || activeTab === "cmdb" || activeTab === "decode" ? "active" : ""}`}>
          2. Enrich intel ({Object.keys(intelReports).length}/{wb.observables.length}){hasDecodeArtifacts ? " & decode artifact" : ""}
        </span>
        <span className={`phase-step ${existingTicket ? "done" : ""}`}>
          {existingTicket ? `3. Submitted (Notes: ${noteScore}/100)` : "3. Commit graded ticket"}
        </span>
      </div>

      {/* Linked Campaign Kill Chain */}
      {detail.campaign_siblings.length > 0 && (
        <section className="panel" style={{ marginBottom: "1rem", padding: "0.95rem 1.15rem" }}>
          <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", gap: "0.5rem", flexWrap: "wrap", marginBottom: "0.6rem" }}>
            <span style={{ fontSize: "0.78rem", fontWeight: 600 }}>
              Campaign Chain — {detail.campaign_id}: {detail.campaign_name}
            </span>
            <span className="dim" style={{ fontSize: "0.74rem" }}>
              Correlate related stages before closing
            </span>
          </div>
          <div style={{ display: "flex", gap: "0.5rem", flexWrap: "wrap" }}>
            {detail.campaign_siblings.map((sib) => (
              <button
                key={sib.id}
                type="button"
                className={`btn btn-sm ${sib.id === detail.id ? "btn-primary" : "btn-secondary"}`}
                onClick={() => navigate(`/investigate/${sib.id}`)}
              >
                <span className="mono">S{sib.campaign_stage}</span>
                <span>{sib.event_type}</span>
                {sib.triaged && <CheckCircle2 size={12} />}
              </button>
            ))}
          </div>
        </section>
      )}

      <div className="inv-layout">
        <div style={{ display: "flex", flexDirection: "column", gap: "1rem" }}>
          <section className="panel">
            <div className="telemetry-grid">
              <div className="telemetry-item">
                <div className="telemetry-label">Timestamp</div>
                <div className="telemetry-val">{detail.timestamp}</div>
              </div>
              <div className="telemetry-item">
                <div className="telemetry-label">Source IP</div>
                <div className="telemetry-val">{detail.source_ip || "—"}</div>
              </div>
              <div className="telemetry-item">
                <div className="telemetry-label">Destination IP</div>
                <div className="telemetry-val">{detail.destination_ip || "—"}</div>
              </div>
              <div className="telemetry-item">
                <div className="telemetry-label">Username</div>
                <div className="telemetry-val">{detail.username || "—"}</div>
              </div>
              <div className="telemetry-item">
                <div className="telemetry-label">Asset</div>
                <div className="telemetry-val">{detail.asset || "—"}</div>
              </div>
              <div className="telemetry-item">
                <div className="telemetry-label">Location</div>
                <div className="telemetry-val">{detail.location || "—"}</div>
              </div>
              <div className="telemetry-item">
                <div className="telemetry-label">Sensor</div>
                <div className="telemetry-val">{detail.detection_tool || "—"}</div>
              </div>
              <div className="telemetry-item">
                <div className="telemetry-label">MITRE ATT&amp;CK</div>
                <div className="telemetry-val">
                  {detail.mitre_id ? `${detail.mitre_id} (${detail.mitre_tactic})` : "—"}
                </div>
              </div>
            </div>
          </section>

          <section className="panel">
            <div className="workbench-tabs" role="tablist" aria-label="Investigation evidence tabs">
              <button
                type="button"
                role="tab"
                aria-selected={activeTab === "forensics"}
                className={`tab-btn ${activeTab === "forensics" ? "active" : ""}`}
                onClick={() => setActiveTab("forensics")}
              >
                <FileSearch size={14} /> Forensics
              </button>
              <button
                type="button"
                role="tab"
                aria-selected={activeTab === "intel"}
                className={`tab-btn ${activeTab === "intel" ? "active" : ""}`}
                onClick={() => setActiveTab("intel")}
              >
                <Globe size={14} /> Threat Intel ({wb.observables.length})
              </button>
              <button
                type="button"
                role="tab"
                aria-selected={activeTab === "logs"}
                className={`tab-btn ${activeTab === "logs" ? "active" : ""}`}
                onClick={() => setActiveTab("logs")}
              >
                <ScrollText size={14} /> SIEM Logs ({detail.related_logs.length})
              </button>
              <button
                type="button"
                role="tab"
                aria-selected={activeTab === "cmdb"}
                className={`tab-btn ${activeTab === "cmdb" ? "active" : ""}`}
                onClick={() => setActiveTab("cmdb")}
              >
                <Server size={14} /> CMDB &amp; Changes
              </button>
              <button
                type="button"
                role="tab"
                aria-selected={activeTab === "timeline"}
                className={`tab-btn ${activeTab === "timeline" ? "active" : ""}`}
                onClick={() => setActiveTab("timeline")}
              >
                <Clock size={14} /> Timeline ({wb.timeline.length})
              </button>
              {hasDecodeArtifacts && (
                <button
                  type="button"
                  role="tab"
                  aria-selected={activeTab === "decode"}
                  className={`tab-btn ${activeTab === "decode" ? "active" : ""}`}
                  onClick={() => setActiveTab("decode")}
                >
                  <Wrench size={14} /> Artifact Decoder
                </button>
              )}
            </div>

            {activeTab === "forensics" && (
              <div role="tabpanel">
                <h4 style={{ marginTop: 0, marginBottom: "0.7rem", fontSize: "0.94rem" }}>
                  {wb.forensics_title}
                </h4>

                {wb.process_tree.length > 0 && (
                  <div style={{ marginBottom: "0.9rem" }}>
                    <div className="telemetry-label" style={{ marginBottom: "0.35rem" }}>
                      Execution / flow chain
                    </div>
                    <div className="process-chain">
                      {wb.process_tree.map((node, i) => (
                        <span key={`${node}-${i}`} style={{ display: "inline-flex", alignItems: "center", gap: "0.4rem" }}>
                          <span className="process-node">{node}</span>
                          {i < wb.process_tree.length - 1 && <span className="dim">→</span>}
                        </span>
                      ))}
                    </div>
                  </div>
                )}

                <div className="telemetry-grid" style={{ marginBottom: "1rem" }}>
                  {wb.artifacts.map((art) => (
                    <div key={art.label} className="telemetry-item" style={{ gridColumn: art.value.length > 45 ? "1 / -1" : undefined }}>
                      <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center" }}>
                        <div className="telemetry-label">{art.label}</div>
                        {art.mono && (
                          <button
                            type="button"
                            className="btn btn-ghost btn-sm"
                            style={{ padding: "0.1rem 0.4rem", fontSize: "0.7rem" }}
                            onClick={() => handleCopy(art.label, art.value)}
                          >
                            {copiedKey === art.label ? "Copied" : "Copy"}
                          </button>
                        )}
                      </div>
                      <div className="telemetry-val" style={{ fontFamily: art.mono ? "var(--font-mono)" : "var(--font-sans)" }}>
                        {art.value}
                      </div>
                    </div>
                  ))}
                </div>

                <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: "0.4rem" }}>
                  <div className="telemetry-label">Raw sensor log</div>
                  {detail.raw_log && (
                    <button
                      type="button"
                      className="btn btn-ghost btn-sm"
                      onClick={() => handleCopy("raw_log", detail.raw_log)}
                    >
                      <Copy size={13} /> {copiedKey === "raw_log" ? "Copied" : "Copy log"}
                    </button>
                  )}
                </div>
                <div className="terminal-block">{detail.raw_log || "No raw log payload attached."}</div>
              </div>
            )}

            {activeTab === "intel" && (
              <div role="tabpanel">
                <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", gap: "0.75rem", flexWrap: "wrap", marginBottom: "0.85rem" }}>
                  <p className="muted" style={{ margin: 0, fontSize: "0.83rem" }}>
                    Enrich extracted observables against simulated VirusTotal, AbuseIPDB, Domain, and IPAM feeds. Results persist in the database.
                  </p>
                  {wb.observables.length > 0 && (
                    <button type="button" className="btn btn-secondary btn-sm" onClick={runAllLookups}>
                      <ShieldCheck size={14} /> Enrich all
                    </button>
                  )}
                </div>

                {wb.observables.length === 0 ? (
                  <p className="muted">No external observables extracted for this alert.</p>
                ) : (
                  <div className="ioc-list">
                    {wb.observables.map((obs) => {
                      const rep = intelReports[obs.id];
                      return (
                        <div key={obs.id} className="ioc-card">
                          <div className="ioc-header">
                            <div>
                              <span className="badge badge-neutral" style={{ marginRight: "0.45rem" }}>
                                {obs.ioc_type.toUpperCase()}
                              </span>
                              <span className="mono" style={{ fontSize: "0.83rem", wordBreak: "break-all" }}>
                                {obs.value}
                              </span>
                              <div className="dim" style={{ fontSize: "0.75rem", marginTop: "0.2rem" }}>
                                {obs.context}
                              </div>
                            </div>

                            <button
                              type="button"
                              className="btn btn-cyan btn-sm"
                              disabled={loadingIoc === obs.id}
                              onClick={() => runLookup(obs.id)}
                            >
                              {loadingIoc === obs.id ? "Querying…" : rep ? "Refresh" : "Lookup"}
                            </button>
                          </div>

                          {rep && (
                            <div className="intel-report">
                              <div style={{ display: "flex", justifyContent: "space-between", flexWrap: "wrap", gap: "0.45rem", marginBottom: "0.4rem" }}>
                                <strong>{rep.provider}</strong>
                                <span className="badge badge-neutral">
                                  {rep.verdict_badge} · {rep.confidence_score}
                                </span>
                              </div>
                              <p className="muted" style={{ margin: "0 0 0.5rem", fontSize: "0.83rem" }}>{rep.summary}</p>
                              <div className="telemetry-grid">
                                {Object.entries(rep.details).map(([k, v]) => (
                                  <div key={k} className="telemetry-item">
                                    <div className="telemetry-label">{k}</div>
                                    <div className="telemetry-val">{v}</div>
                                  </div>
                                ))}
                              </div>
                            </div>
                          )}
                        </div>
                      );
                    })}
                  </div>
                )}
              </div>
            )}

            {activeTab === "logs" && (
              <div role="tabpanel">
                <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", gap: "0.5rem", flexWrap: "wrap", marginBottom: "0.75rem" }}>
                  <p className="muted" style={{ margin: 0, fontSize: "0.83rem" }}>
                    Correlated multi-sensor logs around this event. Pivot to Log Explorer to hunt background noise and related hosts.
                  </p>
                  <button
                    type="button"
                    className="btn btn-secondary btn-sm"
                    onClick={() => navigate(`/logs?q=${encodeURIComponent(detail.asset ? `host:${detail.asset}` : `ip:${detail.source_ip}`)}`)}
                  >
                    Pivot in Log Explorer <ArrowUpRight size={13} />
                  </button>
                </div>
                {detail.related_logs.length === 0 ? (
                  <p className="muted">No correlated sensor logs indexed for this alert.</p>
                ) : (
                  <div className="timeline-list">
                    {detail.related_logs.map((log) => (
                      <div key={log.id} className={`timeline-item ${log.level === "CRITICAL" || log.level === "HIGH" ? "highlight" : ""}`}>
                        <div className="mono dim" style={{ fontSize: "0.72rem" }}>
                          {log.timestamp.slice(11)}
                        </div>
                        <div>
                          <div style={{ display: "flex", gap: "0.45rem", flexWrap: "wrap", alignItems: "center", marginBottom: "0.2rem" }}>
                            <span className="badge badge-neutral">{log.source}</span>
                            <span className="mono dim" style={{ fontSize: "0.72rem" }}>EventID {log.event_id}</span>
                            <span className="mono dim" style={{ fontSize: "0.72rem" }}>{log.level}</span>
                          </div>
                          <div className="mono" style={{ fontSize: "0.78rem", color: "var(--text-primary)", wordBreak: "break-word" }}>
                            {log.message}
                          </div>
                        </div>
                      </div>
                    ))}
                  </div>
                )}
              </div>
            )}

            {activeTab === "cmdb" && (
              <div role="tabpanel" style={{ display: "flex", flexDirection: "column", gap: "0.95rem" }}>
                <div>
                  <h4 style={{ marginTop: 0, marginBottom: "0.5rem", fontSize: "0.88rem" }}>Asset Inventory (CMDB)</h4>
                  <div className="telemetry-grid">
                    <div className="telemetry-item"><div className="telemetry-label">Hostname</div><div className="telemetry-val">{wb.asset_context.hostname}</div></div>
                    <div className="telemetry-item"><div className="telemetry-label">OS</div><div className="telemetry-val">{wb.asset_context.os}</div></div>
                    <div className="telemetry-item"><div className="telemetry-label">Criticality</div><div className="telemetry-val">{wb.asset_context.criticality}</div></div>
                    <div className="telemetry-item"><div className="telemetry-label">Owner</div><div className="telemetry-val">{wb.asset_context.owner}</div></div>
                    <div className="telemetry-item"><div className="telemetry-label">Asset Type</div><div className="telemetry-val">{wb.asset_context.asset_type}</div></div>
                    <div className="telemetry-item"><div className="telemetry-label">Status</div><div className="telemetry-val">{wb.asset_context.status}</div></div>
                  </div>
                </div>

                <div>
                  <h4 style={{ marginTop: 0, marginBottom: "0.5rem", fontSize: "0.88rem" }}>Identity &amp; Travel</h4>
                  <div className="telemetry-grid">
                    <div className="telemetry-item"><div className="telemetry-label">Account</div><div className="telemetry-val">{wb.identity_context.username}</div></div>
                    <div className="telemetry-item"><div className="telemetry-label">Department / Role</div><div className="telemetry-val">{wb.identity_context.department} · {wb.identity_context.role}</div></div>
                    <div className="telemetry-item"><div className="telemetry-label">Account Status</div><div className="telemetry-val">{wb.identity_context.account_status}</div></div>
                    <div className="telemetry-item"><div className="telemetry-label">Baseline / Travel</div><div className="telemetry-val">{wb.identity_context.baseline_location} ({wb.identity_context.travel_approved})</div></div>
                  </div>
                </div>

                <div>
                  <h4 style={{ marginTop: 0, marginBottom: "0.5rem", fontSize: "0.88rem" }}>Change Management</h4>
                  <div className="ioc-card">
                    <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", gap: "0.5rem", flexWrap: "wrap", marginBottom: "0.3rem" }}>
                      <strong className="mono">Ticket: {wb.change_context.ticket_id}</strong>
                      <span className={`badge ${wb.change_context.has_active_change ? "badge-ok" : "badge-neutral"}`}>
                        {wb.change_context.window}
                      </span>
                    </div>
                    <p className="muted" style={{ margin: 0, fontSize: "0.83rem" }}>{wb.change_context.summary}</p>
                  </div>
                </div>
              </div>
            )}

            {activeTab === "timeline" && (
              <div role="tabpanel">
                <div className="timeline-list">
                  {wb.timeline.map((ev, idx) => (
                    <div key={`${ev.offset}-${idx}`} className={`timeline-item ${ev.highlight ? "highlight" : ""}`}>
                      <div className="mono" style={{ fontSize: "0.78rem", color: ev.highlight ? "var(--sev-critical)" : "var(--text-tertiary)", fontWeight: 600 }}>
                        {ev.offset}
                      </div>
                      <div>
                        <div style={{ display: "flex", gap: "0.5rem", alignItems: "center", flexWrap: "wrap", marginBottom: "0.2rem" }}>
                          <span className="badge badge-neutral">{ev.source}</span>
                          <span className="mono dim" style={{ fontSize: "0.74rem" }}>{ev.timestamp}</span>
                          {ev.highlight && <span className="badge badge-high">Triggering alert</span>}
                        </div>
                        <div className="mono" style={{ fontSize: "0.8rem", color: "var(--text-primary)" }}>{ev.event}</div>
                      </div>
                    </div>
                  ))}
                </div>
              </div>
            )}

            {activeTab === "decode" && (
              <div role="tabpanel" style={{ display: "flex", flexDirection: "column", gap: "1rem" }}>
                {wb.encoded_command && decodedCommand && (
                  <div>
                    <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", gap: "0.5rem", marginBottom: "0.45rem" }}>
                      <strong style={{ fontSize: "0.88rem" }}>Decoded PowerShell (-EncodedCommand)</strong>
                      <span className="badge badge-neutral">{"error" in decodedCommand ? "Error" : decodedCommand.mode}</span>
                    </div>
                    {"error" in decodedCommand ? (
                      <div className="feedback-banner incorrect">{decodedCommand.error}</div>
                    ) : (
                      <>
                        {decodedCommand.flags.length > 0 && (
                          <div style={{ display: "flex", gap: "0.4rem", flexWrap: "wrap", marginBottom: "0.5rem" }}>
                            {decodedCommand.flags.map((f) => (
                              <span key={f} className="badge badge-high">{f}</span>
                            ))}
                          </div>
                        )}
                        <div className="terminal-block">{decodedCommand.decoded}</div>
                      </>
                    )}
                  </div>
                )}

                {wb.raw_email_headers && headerAnalysis && (
                  <div>
                    <strong style={{ display: "block", fontSize: "0.88rem", marginBottom: "0.5rem" }}>
                      Raw SMTP Headers &amp; Alignment Check
                    </strong>
                    <div className="telemetry-grid" style={{ marginBottom: "0.65rem" }}>
                      <div className="telemetry-item"><div className="telemetry-label">SPF</div><div className="telemetry-val"><span className={`badge ${headerAnalysis.spf === "pass" ? "badge-ok" : "badge-critical"}`}>{headerAnalysis.spf.toUpperCase()}</span></div></div>
                      <div className="telemetry-item"><div className="telemetry-label">DKIM</div><div className="telemetry-val"><span className={`badge ${headerAnalysis.dkim === "pass" ? "badge-ok" : "badge-high"}`}>{headerAnalysis.dkim.toUpperCase()}</span></div></div>
                      <div className="telemetry-item"><div className="telemetry-label">DMARC</div><div className="telemetry-val"><span className={`badge ${headerAnalysis.dmarc === "pass" ? "badge-ok" : "badge-critical"}`}>{headerAnalysis.dmarc.toUpperCase()}</span></div></div>
                      <div className="telemetry-item"><div className="telemetry-label">Alignment</div><div className="telemetry-val"><span className={`badge ${headerAnalysis.domainMismatch ? "badge-critical" : "badge-ok"}`}>{headerAnalysis.domainMismatch ? "Mismatch" : "Aligned"}</span></div></div>
                    </div>
                    <div className="terminal-block" style={{ fontSize: "0.75rem" }}>{wb.raw_email_headers}</div>
                  </div>
                )}
              </div>
            )}
          </section>

          <section className="panel">
            <div style={{ display: "flex", alignItems: "center", gap: "0.45rem", marginBottom: "0.55rem" }}>
              <BookOpen size={16} color="var(--text-secondary)" />
              <h3 style={{ margin: 0, fontSize: "0.95rem", fontWeight: 600 }}>SOP Runbook &amp; Checklist</h3>
            </div>
            <p className="muted" style={{ marginTop: 0, fontSize: "0.84rem" }}>{detail.playbook.summary}</p>
            <div style={{ display: "flex", flexDirection: "column", gap: "0.45rem", marginBottom: "0.85rem" }}>
              {detail.playbook.checklist.map((step, i) => (
                <label
                  key={step}
                  style={{
                    display: "flex",
                    alignItems: "flex-start",
                    gap: "0.5rem",
                    cursor: "pointer",
                    color: checkedSteps.has(i) ? "var(--text-tertiary)" : "var(--text-primary)",
                    textDecoration: checkedSteps.has(i) ? "line-through" : "none",
                    fontSize: "0.84rem",
                  }}
                >
                  <input
                    type="checkbox"
                    checked={checkedSteps.has(i)}
                    onChange={() => toggleStep(i)}
                    style={{ marginTop: "0.2rem" }}
                  />
                  <span>{step}</span>
                </label>
              ))}
            </div>
            <div style={{ fontSize: "0.82rem", color: "var(--text-secondary)", background: "var(--bg-inset)", border: "1px solid var(--border)", padding: "0.62rem 0.85rem", borderRadius: "8px" }}>
              <b style={{ color: "var(--text-primary)" }}>Escalation criteria:</b> {detail.playbook.escalation_criteria}
            </div>
          </section>
        </div>

        {/* Sticky Right-Hand Graded Triage Panel */}
        <aside className="panel inv-sticky-aside">
          <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: "0.75rem" }}>
            <h3 style={{ margin: 0, fontSize: "0.98rem", fontWeight: 600 }}>Triage Decision</h3>
            {existingTicket && (
              <button
                type="button"
                className="btn btn-ghost btn-sm"
                disabled={reopening}
                onClick={handleReopen}
              >
                <RotateCcw size={13} /> {reopening ? "Reopening…" : "Reopen"}
              </button>
            )}
          </div>

          {(evaluation || existingTicket) && (
            <div
              className={`feedback-banner ${(evaluation?.correct ?? existingTicket?.correct) ? "correct" : "incorrect"}`}
              style={{ marginBottom: "0.95rem" }}
            >
              <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: "0.5rem", fontWeight: 600 }}>
                <span style={{ display: "inline-flex", alignItems: "center", gap: "0.4rem" }}>
                  {(evaluation?.correct ?? existingTicket?.correct) ? (
                    <>
                      <CheckCircle2 size={16} color="var(--status-ok)" />
                      <span>Decision correct</span>
                    </>
                  ) : (
                    <>
                      <XCircle size={16} color="var(--sev-high)" />
                      <span>Decision mismatch</span>
                    </>
                  )}
                </span>
                <span className="badge badge-neutral">Notes: {noteScore}/100</span>
              </div>

              <p style={{ margin: "0.45rem 0 0.25rem", fontSize: "0.82rem" }}>
                <b>Submitted:</b> {evaluation?.ticket.action ?? existingTicket?.action} · <b>Recommended:</b>{" "}
                {(evaluation?.recommended_actions ?? existingTicket?.recommended_actions ?? []).join(" or ")}
              </p>
              <p className="muted" style={{ margin: "0 0 0.6rem", fontSize: "0.81rem" }}>
                <b>Debrief:</b> {evaluation?.rationale ?? existingTicket?.rationale}
              </p>

              {rubricChecks.length > 0 && (
                <div style={{ display: "flex", flexDirection: "column", gap: "0.3rem", marginBottom: "0.65rem", borderTop: "1px solid var(--border)", paddingTop: "0.55rem" }}>
                  {rubricChecks.map((rc) => (
                    <div key={rc.criterion} style={{ fontSize: "0.78rem", display: "flex", gap: "0.4rem", alignItems: "flex-start" }}>
                      <span style={{ color: rc.passed ? "var(--status-ok)" : "var(--sev-high)", fontWeight: 700 }}>
                        {rc.passed ? "✓" : "○"}
                      </span>
                      <div>
                        <strong style={{ color: "var(--text-primary)" }}>{rc.criterion}:</strong>{" "}
                        <span className="muted">{rc.tip}</span>
                      </div>
                    </div>
                  ))}
                </div>
              )}

              {evaluation?.example_note && (
                <div style={{ borderTop: "1px solid var(--border)", paddingTop: "0.55rem", marginBottom: "0.65rem" }}>
                  <div className="telemetry-label" style={{ marginBottom: "0.25rem" }}>Example Tier-2 handoff note</div>
                  <div className="terminal-block" style={{ fontSize: "0.74rem" }}>{evaluation.example_note}</div>
                </div>
              )}

              <div style={{ display: "flex", gap: "0.5rem", flexWrap: "wrap" }}>
                <button type="button" className="btn btn-primary btn-sm" onClick={goToNextOpen}>
                  Next open alert
                </button>
                <button type="button" className="btn btn-secondary btn-sm" onClick={() => navigate("/")}>
                  Back to queue
                </button>
              </div>
            </div>
          )}

          {existingTicket ? (
            <div style={{ display: "flex", flexDirection: "column", gap: "0.55rem" }}>
              <div className="telemetry-item">
                <div className="telemetry-label">Ticket ID · Time Spent</div>
                <div className="telemetry-val" style={{ fontSize: "0.75rem" }}>
                  {existingTicket.id} · {formatElapsed(existingTicket.elapsed_seconds)}
                </div>
              </div>
              <div className="telemetry-item">
                <div className="telemetry-label">Recorded analyst notes</div>
                <div className="telemetry-val" style={{ fontFamily: "var(--font-sans)", fontSize: "0.83rem" }}>
                  {existingTicket.notes}
                </div>
              </div>
            </div>
          ) : (
            <form onSubmit={handleSubmit} style={{ display: "flex", flexDirection: "column", gap: "0.85rem" }}>
              <div style={{ display: "flex", flexDirection: "column", gap: "0.45rem" }}>
                {ACTIONS.map((opt) => (
                  <label
                    key={opt.value}
                    className={`action-option ${action === opt.value ? "selected" : ""}`}
                  >
                    <input
                      type="radio"
                      name="triage_action"
                      value={opt.value}
                      checked={action === opt.value}
                      onChange={() => setAction(opt.value)}
                      style={{ marginTop: "0.2rem" }}
                    />
                    <div>
                      <div style={{ fontWeight: 600, fontSize: "0.86rem" }}>{opt.label}</div>
                      <div className="muted" style={{ fontSize: "0.76rem" }}>{opt.hint}</div>
                    </div>
                  </label>
                ))}
              </div>

              <div className="field">
                <label htmlFor="analyst-notes">
                  Analyst handoff notes <span className="dim">(graded 0–100 on 5W1H + evidence)</span>
                </label>
                <textarea
                  id="analyst-notes"
                  className="textarea"
                  rows={5}
                  placeholder="Include impacted host, user/IP/IOC, evidence checked (logs, decoded command, CHG ticket, or SPF/DKIM), and recommended next step..."
                  value={notes}
                  onChange={(e) => updateNotes(e.target.value)}
                />
                <span className="dim" style={{ fontSize: "0.72rem" }}>
                  Draft auto-saved locally. Rubric checks: Asset · IOC · Evidence · Next step · Enrichment depth.
                </span>
              </div>

              {error && <div style={{ color: "var(--sev-critical)", fontSize: "0.82rem" }}>{error}</div>}

              <button type="submit" className="btn btn-primary" disabled={submitting}>
                <Send size={14} />
                {submitting ? "Submitting & grading…" : "Submit investigation"}
              </button>
            </form>
          )}
        </aside>
      </div>
    </div>
  );
}
