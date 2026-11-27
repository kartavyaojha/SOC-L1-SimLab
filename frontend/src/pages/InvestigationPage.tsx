import { useEffect, useState } from "react";
import { useNavigate, useParams } from "react-router-dom";
import {
  ArrowLeft,
  BookOpen,
  CheckCircle2,
  Clock,
  Copy,
  FileSearch,
  Globe,
  Send,
  Server,
  ShieldCheck,
  XCircle,
} from "lucide-react";
import { api } from "../api/client";
import { SeverityBadge } from "../components/SeverityBadge";
import type { AlertDetail, ThreatIntelReport, TicketEvaluation, TriageAction } from "../types/soc";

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

type WorkbenchTab = "forensics" | "intel" | "cmdb" | "timeline";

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
  const [evaluation, setEvaluation] = useState<TicketEvaluation | null>(null);
  const [copiedKey, setCopiedKey] = useState<string | null>(null);

  useEffect(() => {
    if (!alertId) return;
    let active = true;
    setLoading(true);
    setEvaluation(null);
    setNotes("");
    setCheckedSteps(new Set());
    setIntelReports({});
    setActiveTab("forensics");

    api
      .getAlert(Number(alertId))
      .then((data) => {
        if (!active) return;
        setDetail(data);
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
  }, [alertId]);

  const toggleStep = (idx: number) => {
    setCheckedSteps((prev) => {
      const next = new Set(prev);
      if (next.has(idx)) next.delete(idx);
      else next.add(idx);
      return next;
    });
  };

  const handleCopy = async (key: string, text: string) => {
    await navigator.clipboard.writeText(text);
    setCopiedKey(key);
    setTimeout(() => setCopiedKey(null), 1600);
  };

  const runLookup = async (iocId: string) => {
    if (!detail) return;
    setLoadingIoc(iocId);
    try {
      const report = await api.lookupIoc(detail.id, iocId);
      setIntelReports((prev) => ({ ...prev, [iocId]: report }));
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
      });
      setEvaluation(result);
      window.dispatchEvent(new Event("soc-shift-updated"));
      const refreshed = await api.getAlert(detail.id);
      setDetail(refreshed);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to submit ticket");
    } finally {
      setSubmitting(false);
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

  if (loading) return <div className="panel">Loading investigation workspace...</div>;

  if (!detail) {
    return (
      <div className="panel">
        <p style={{ color: "var(--sev-critical)" }}>{error ?? "Alert not found."}</p>
        <button type="button" className="btn btn-ghost" onClick={() => navigate("/")}>
          <ArrowLeft size={16} /> Return to War Room
        </button>
      </div>
    );
  }

  const existingTicket = detail.ticket;
  const wb = detail.workbench;

  return (
    <div>
      <div className="page-header">
        <div>
          <button
            type="button"
            className="btn btn-ghost"
            style={{ marginBottom: "0.75rem" }}
            onClick={() => navigate("/")}
          >
            <ArrowLeft size={15} /> Back to War Room
          </button>
          <div style={{ display: "flex", alignItems: "center", gap: "0.75rem", flexWrap: "wrap" }}>
            <h1 className="page-title">
              Incident #{detail.id}: {detail.event_type}
            </h1>
            <SeverityBadge severity={detail.severity} />
            {detail.mitre_id && (
              <span className="badge badge-neutral">
                {detail.mitre_id} {detail.mitre_tactic ? `• ${detail.mitre_tactic}` : ""}
              </span>
            )}
          </div>
          <p className="page-subtitle">{detail.description}</p>
        </div>
      </div>

      <div className="inv-layout">
        <div style={{ display: "flex", flexDirection: "column", gap: "1.15rem" }}>
          <section className="panel">
            <h3 style={{ marginTop: 0, marginBottom: "0.85rem" }}>Alert Summary Telemetry</h3>
            <div className="telemetry-grid">
              <div className="telemetry-item">
                <div className="telemetry-label">Timestamp</div>
                <div className="telemetry-val">{detail.timestamp}</div>
              </div>
              <div className="telemetry-item">
                <div className="telemetry-label">Source IP</div>
                <div className="telemetry-val">{detail.source_ip || "N/A"}</div>
              </div>
              <div className="telemetry-item">
                <div className="telemetry-label">Destination IP</div>
                <div className="telemetry-val">{detail.destination_ip || "N/A"}</div>
              </div>
              <div className="telemetry-item">
                <div className="telemetry-label">Username</div>
                <div className="telemetry-val">{detail.username || "N/A"}</div>
              </div>
              <div className="telemetry-item">
                <div className="telemetry-label">Asset</div>
                <div className="telemetry-val">{detail.asset || "N/A"}</div>
              </div>
              <div className="telemetry-item">
                <div className="telemetry-label">Location</div>
                <div className="telemetry-val">{detail.location || "N/A"}</div>
              </div>
              <div className="telemetry-item">
                <div className="telemetry-label">Detection Tool</div>
                <div className="telemetry-val">{detail.detection_tool || "N/A"}</div>
              </div>
              <div className="telemetry-item">
                <div className="telemetry-label">MITRE ATT&CK</div>
                <div className="telemetry-val">
                  {detail.mitre_id ? `${detail.mitre_id} (${detail.mitre_tactic})` : "N/A"}
                </div>
              </div>
            </div>
          </section>

          {/* 4-Panel SOC Investigation Workbench */}
          <section className="panel">
            <div className="workbench-tabs" role="tablist" aria-label="Investigation Evidence Tabs">
              <button
                type="button"
                role="tab"
                aria-selected={activeTab === "forensics"}
                className={`tab-btn ${activeTab === "forensics" ? "active" : ""}`}
                onClick={() => setActiveTab("forensics")}
              >
                <FileSearch size={15} /> Forensics & Artifacts
              </button>
              <button
                type="button"
                role="tab"
                aria-selected={activeTab === "intel"}
                className={`tab-btn ${activeTab === "intel" ? "active" : ""}`}
                onClick={() => setActiveTab("intel")}
              >
                <Globe size={15} /> Threat Intel Lookup ({wb.observables.length})
              </button>
              <button
                type="button"
                role="tab"
                aria-selected={activeTab === "cmdb"}
                className={`tab-btn ${activeTab === "cmdb" ? "active" : ""}`}
                onClick={() => setActiveTab("cmdb")}
              >
                <Server size={15} /> CMDB, Identity & Changes
              </button>
              <button
                type="button"
                role="tab"
                aria-selected={activeTab === "timeline"}
                className={`tab-btn ${activeTab === "timeline" ? "active" : ""}`}
                onClick={() => setActiveTab("timeline")}
              >
                <Clock size={15} /> Correlated Timeline ({wb.timeline.length})
              </button>
            </div>

            {activeTab === "forensics" && (
              <div>
                <h4 style={{ marginTop: 0, marginBottom: "0.7rem" }}>{wb.forensics_title}</h4>

                {wb.process_tree.length > 0 && (
                  <div style={{ marginBottom: "0.9rem" }}>
                    <div className="telemetry-label" style={{ marginBottom: "0.4rem" }}>
                      Execution / Flow Chain
                    </div>
                    <div className="process-chain">
                      {wb.process_tree.map((node, i) => (
                        <span key={`${node}-${i}`} style={{ display: "inline-flex", alignItems: "center", gap: "0.45rem" }}>
                          <span className="process-node">{node}</span>
                          {i < wb.process_tree.length - 1 && (
                            <span style={{ color: "var(--text-muted)" }}>→</span>
                          )}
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
                            className="btn btn-ghost"
                            style={{ padding: "0.15rem 0.45rem", fontSize: "0.72rem" }}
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

                <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: "0.5rem" }}>
                  <div className="telemetry-label">Raw Sensor Log</div>
                  {detail.raw_log && (
                    <button
                      type="button"
                      className="btn btn-ghost"
                      style={{ padding: "0.25rem 0.55rem", fontSize: "0.76rem" }}
                      onClick={() => handleCopy("raw_log", detail.raw_log)}
                    >
                      <Copy size={13} /> {copiedKey === "raw_log" ? "Copied" : "Copy Log"}
                    </button>
                  )}
                </div>
                <div className="terminal-block">{detail.raw_log || "No raw log payload attached."}</div>
              </div>
            )}

            {activeTab === "intel" && (
              <div>
                <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", gap: "0.75rem", flexWrap: "wrap", marginBottom: "0.9rem" }}>
                  <div>
                    <h4 style={{ margin: 0 }}>Observable Threat Intelligence</h4>
                    <p style={{ margin: "0.2rem 0 0", fontSize: "0.84rem", color: "var(--text-secondary)" }}>
                      Query simulated VirusTotal, AbuseIPDB, Domain, and IPAM feeds on extracted IOCs.
                    </p>
                  </div>
                  {wb.observables.length > 0 && (
                    <button type="button" className="btn btn-cyan" onClick={runAllLookups}>
                      <ShieldCheck size={15} /> Enrich All IOCs
                    </button>
                  )}
                </div>

                {wb.observables.length === 0 ? (
                  <p style={{ color: "var(--text-secondary)" }}>No external observables extracted for this alert.</p>
                ) : (
                  <div className="ioc-list">
                    {wb.observables.map((obs) => {
                      const rep = intelReports[obs.id];
                      return (
                        <div key={obs.id} className="ioc-card">
                          <div className="ioc-header">
                            <div>
                              <span className="badge badge-neutral" style={{ marginRight: "0.5rem" }}>
                                {obs.ioc_type.toUpperCase()}
                              </span>
                              <span className="mono" style={{ fontSize: "0.86rem", wordBreak: "break-all" }}>
                                {obs.value}
                              </span>
                              <div style={{ fontSize: "0.78rem", color: "var(--text-muted)", marginTop: "0.25rem" }}>
                                {obs.context}
                              </div>
                            </div>

                            <button
                              type="button"
                              className="btn btn-cyan"
                              disabled={loadingIoc === obs.id}
                              onClick={() => runLookup(obs.id)}
                            >
                              {loadingIoc === obs.id
                                ? "Querying..."
                                : rep
                                ? "Refresh Lookup"
                                : "Run Threat Intel Lookup"}
                            </button>
                          </div>

                          {rep && (
                            <div className="intel-report">
                              <div style={{ display: "flex", justifyContent: "space-between", flexWrap: "wrap", gap: "0.5rem", marginBottom: "0.45rem" }}>
                                <strong>{rep.provider}</strong>
                                <span className="badge badge-neutral">
                                  {rep.verdict_badge} • {rep.confidence_score}
                                </span>
                              </div>
                              <p style={{ margin: "0 0 0.55rem", color: "var(--text-secondary)" }}>{rep.summary}</p>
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

            {activeTab === "cmdb" && (
              <div style={{ display: "flex", flexDirection: "column", gap: "1rem" }}>
                <div>
                  <h4 style={{ marginTop: 0, marginBottom: "0.55rem" }}>CMDB Asset Inventory</h4>
                  <div className="telemetry-grid">
                    <div className="telemetry-item">
                      <div className="telemetry-label">Hostname</div>
                      <div className="telemetry-val">{wb.asset_context.hostname}</div>
                    </div>
                    <div className="telemetry-item">
                      <div className="telemetry-label">Operating System</div>
                      <div className="telemetry-val">{wb.asset_context.os}</div>
                    </div>
                    <div className="telemetry-item">
                      <div className="telemetry-label">Criticality</div>
                      <div className="telemetry-val">{wb.asset_context.criticality}</div>
                    </div>
                    <div className="telemetry-item">
                      <div className="telemetry-label">Owner</div>
                      <div className="telemetry-val">{wb.asset_context.owner}</div>
                    </div>
                    <div className="telemetry-item">
                      <div className="telemetry-label">Asset Type</div>
                      <div className="telemetry-val">{wb.asset_context.asset_type}</div>
                    </div>
                    <div className="telemetry-item">
                      <div className="telemetry-label">Agent / Host Status</div>
                      <div className="telemetry-val">{wb.asset_context.status}</div>
                    </div>
                  </div>
                </div>

                <div>
                  <h4 style={{ marginTop: 0, marginBottom: "0.55rem" }}>Identity & Travel Context</h4>
                  <div className="telemetry-grid">
                    <div className="telemetry-item">
                      <div className="telemetry-label">Account</div>
                      <div className="telemetry-val">{wb.identity_context.username}</div>
                    </div>
                    <div className="telemetry-item">
                      <div className="telemetry-label">Department / Role</div>
                      <div className="telemetry-val">
                        {wb.identity_context.department} • {wb.identity_context.role}
                      </div>
                    </div>
                    <div className="telemetry-item">
                      <div className="telemetry-label">Account Status</div>
                      <div className="telemetry-val">{wb.identity_context.account_status}</div>
                    </div>
                    <div className="telemetry-item">
                      <div className="telemetry-label">Baseline / Travel</div>
                      <div className="telemetry-val">
                        {wb.identity_context.baseline_location} ({wb.identity_context.travel_approved})
                      </div>
                    </div>
                  </div>
                </div>

                <div>
                  <h4 style={{ marginTop: 0, marginBottom: "0.55rem" }}>Change Management & Maintenance Windows</h4>
                  <div className="ioc-card">
                    <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", gap: "0.5rem", flexWrap: "wrap", marginBottom: "0.35rem" }}>
                      <strong className="mono">Ticket: {wb.change_context.ticket_id}</strong>
                      <span className={`badge ${wb.change_context.has_active_change ? "badge-ok" : "badge-neutral"}`}>
                        {wb.change_context.window}
                      </span>
                    </div>
                    <p style={{ margin: 0, fontSize: "0.86rem", color: "var(--text-secondary)" }}>
                      {wb.change_context.summary}
                    </p>
                  </div>
                </div>
              </div>
            )}

            {activeTab === "timeline" && (
              <div>
                <h4 style={{ marginTop: 0, marginBottom: "0.75rem" }}>
                  Correlated Host & Identity Activity Timeline
                </h4>
                <div className="timeline-list">
                  {wb.timeline.map((ev, idx) => (
                    <div key={`${ev.offset}-${idx}`} className={`timeline-item ${ev.highlight ? "highlight" : ""}`}>
                      <div className="mono" style={{ fontSize: "0.8rem", color: ev.highlight ? "var(--accent-cyan)" : "var(--text-muted)", fontWeight: 700 }}>
                        {ev.offset}
                      </div>
                      <div>
                        <div style={{ display: "flex", gap: "0.6rem", alignItems: "center", flexWrap: "wrap", marginBottom: "0.25rem" }}>
                          <span className="badge badge-neutral">{ev.source}</span>
                          <span className="mono" style={{ fontSize: "0.76rem", color: "var(--text-muted)" }}>
                            {ev.timestamp}
                          </span>
                          {ev.highlight && <span className="badge badge-high">Triggering Alert</span>}
                        </div>
                        <div className="mono" style={{ fontSize: "0.83rem", color: "var(--text-primary)" }}>
                          {ev.event}
                        </div>
                      </div>
                    </div>
                  ))}
                </div>
              </div>
            )}
          </section>

          <section className="panel">
            <div style={{ display: "flex", alignItems: "center", gap: "0.5rem", marginBottom: "0.65rem" }}>
              <BookOpen size={18} color="#38bdf8" />
              <h3 style={{ margin: 0 }}>SOP Runbook & Analyst Checklist</h3>
            </div>
            <p style={{ color: "var(--text-secondary)", marginTop: 0 }}>{detail.playbook.summary}</p>
            <div style={{ display: "flex", flexDirection: "column", gap: "0.5rem", marginBottom: "0.85rem" }}>
              {detail.playbook.checklist.map((step, i) => (
                <label
                  key={step}
                  style={{
                    display: "flex",
                    alignItems: "flex-start",
                    gap: "0.55rem",
                    cursor: "pointer",
                    color: checkedSteps.has(i) ? "var(--text-muted)" : "var(--text-primary)",
                    textDecoration: checkedSteps.has(i) ? "line-through" : "none",
                    fontSize: "0.9rem",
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
            <div
              style={{
                fontSize: "0.84rem",
                color: "var(--accent-cyan)",
                background: "rgba(56, 189, 248, 0.08)",
                padding: "0.65rem 0.8rem",
                borderRadius: "8px",
              }}
            >
              <b>Escalation Criteria:</b> {detail.playbook.escalation_criteria}
            </div>
          </section>
        </div>

        <aside className="panel">
          <h3 style={{ marginTop: 0 }}>Triage Decision & Ticket</h3>

          {(evaluation || existingTicket) && (
            <div
              className={`feedback-banner ${
                (evaluation?.correct ?? existingTicket?.correct) ? "correct" : "incorrect"
              }`}
              style={{ marginBottom: "1rem" }}
            >
              <div style={{ display: "flex", alignItems: "center", gap: "0.5rem", fontWeight: 700 }}>
                {(evaluation?.correct ?? existingTicket?.correct) ? (
                  <>
                    <CheckCircle2 size={18} color="#22c55e" />
                    <span>Triage Decision Verified Correct</span>
                  </>
                ) : (
                  <>
                    <XCircle size={18} color="#ff9429" />
                    <span>Decision Mismatch — Review Recommended Action</span>
                  </>
                )}
              </div>
              <p style={{ margin: "0.5rem 0 0.35rem", fontSize: "0.88rem" }}>
                <b>Submitted Action:</b> {evaluation?.ticket.action ?? existingTicket?.action}
              </p>
              <p style={{ margin: "0 0 0.35rem", fontSize: "0.88rem" }}>
                <b>Recommended:</b>{" "}
                {(evaluation?.recommended_actions ?? existingTicket?.recommended_actions ?? []).join(
                  " or "
                )}
              </p>
              <p style={{ margin: 0, fontSize: "0.86rem", color: "var(--text-secondary)" }}>
                <b>Analyst Debrief:</b> {evaluation?.rationale ?? existingTicket?.rationale}
              </p>

              <div style={{ display: "flex", gap: "0.6rem", marginTop: "0.9rem", flexWrap: "wrap" }}>
                <button type="button" className="btn btn-cyan" onClick={goToNextOpen}>
                  Next Open Alert
                </button>
                <button type="button" className="btn btn-ghost" onClick={() => navigate("/")}>
                  Return to War Room
                </button>
              </div>
            </div>
          )}

          {existingTicket ? (
            <div style={{ display: "flex", flexDirection: "column", gap: "0.65rem" }}>
              <div className="telemetry-item">
                <div className="telemetry-label">Ticket ID</div>
                <div className="telemetry-val">{existingTicket.id}</div>
              </div>
              <div className="telemetry-item">
                <div className="telemetry-label">Handled At</div>
                <div className="telemetry-val">{existingTicket.time_handled}</div>
              </div>
              <div className="telemetry-item">
                <div className="telemetry-label">Recorded Analyst Notes</div>
                <div className="telemetry-val" style={{ fontFamily: "var(--font-sans)" }}>
                  {existingTicket.notes}
                </div>
              </div>
            </div>
          ) : (
            <form onSubmit={handleSubmit} style={{ display: "flex", flexDirection: "column", gap: "0.9rem" }}>
              <div style={{ display: "flex", flexDirection: "column", gap: "0.55rem" }}>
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
                      <div style={{ fontWeight: 600, fontSize: "0.92rem" }}>{opt.label}</div>
                      <div style={{ fontSize: "0.8rem", color: "var(--text-secondary)" }}>{opt.hint}</div>
                    </div>
                  </label>
                ))}
              </div>

              <div className="field">
                <label htmlFor="analyst-notes">Analyst Investigation Notes (required)</label>
                <textarea
                  id="analyst-notes"
                  className="textarea"
                  rows={5}
                  placeholder="Document file path/hash findings, Threat Intel results, CHG ticket checks, and justification..."
                  value={notes}
                  onChange={(e) => setNotes(e.target.value)}
                />
              </div>

              {error && (
                <div style={{ color: "var(--sev-critical)", fontSize: "0.86rem" }}>{error}</div>
              )}

              <button type="submit" className="btn btn-primary" disabled={submitting}>
                <Send size={15} />
                {submitting ? "Submitting Ticket..." : "Submit Investigation"}
              </button>
            </form>
          )}
        </aside>
      </div>
    </div>
  );
}
