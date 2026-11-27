import { useEffect, useMemo, useState } from "react";
import { useNavigate } from "react-router-dom";
import { ArrowRight, CheckCircle2, ChevronDown, ChevronUp, Search } from "lucide-react";
import { api } from "../api/client";
import { SeverityBadge } from "../components/SeverityBadge";
import type { AlertPublic } from "../types/soc";

const SEVERITIES = ["All", "Critical", "High", "Medium", "Low"];

const SEV_CLASS: Record<string, string> = {
  Critical: "sev-critical",
  High: "sev-high",
  Medium: "sev-medium",
  Low: "sev-low",
};

export function WarRoomPage() {
  const navigate = useNavigate();
  const [alerts, setAlerts] = useState<AlertPublic[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const [severity, setSeverity] = useState("All");
  const [status, setStatus] = useState<"open" | "triaged" | "all">("open");
  const [tool, setTool] = useState("All");
  const [search, setSearch] = useState("");
  const [expandedIds, setExpandedIds] = useState<Set<number>>(new Set());

  useEffect(() => {
    let active = true;
    setLoading(true);
    api
      .listAlerts({ severity, status, search, detection_tool: tool })
      .then((data) => {
        if (active) {
          setAlerts(data);
          setError(null);
        }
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
  }, [severity, status, search, tool]);

  const tools = useMemo(() => {
    const set = new Set<string>(["All"]);
    alerts.forEach((a) => {
      if (a.detection_tool) set.add(a.detection_tool);
    });
    return Array.from(set);
  }, [alerts]);

  const toggleExpand = (id: number) => {
    setExpandedIds((prev) => {
      const next = new Set(prev);
      if (next.has(id)) next.delete(id);
      else next.add(id);
      return next;
    });
  };

  return (
    <div>
      <div className="page-header">
        <div>
          <h1 className="page-title">Active Incidents | SOC-1 War Room</h1>
          <p className="page-subtitle">
            Investigate ambiguous alerts, correlate context, and submit documented triage decisions.
          </p>
        </div>
      </div>

      <div className="toolbar">
        <div className="search-box">
          <Search size={16} color="#6c7996" />
          <input
            type="search"
            placeholder="Search IP, user, asset, MITRE ID, or description..."
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            aria-label="Search alerts"
          />
        </div>

        <div className="pill-group" role="group" aria-label="Filter by severity">
          {SEVERITIES.map((sev) => (
            <button
              key={sev}
              type="button"
              className={`pill-btn ${severity === sev ? "active" : ""}`}
              onClick={() => setSeverity(sev)}
            >
              {sev}
            </button>
          ))}
        </div>

        <select
          className="select"
          value={status}
          onChange={(e) => setStatus(e.target.value as "open" | "triaged" | "all")}
          aria-label="Filter by status"
        >
          <option value="open">Active Queue (Open)</option>
          <option value="triaged">Triaged</option>
          <option value="all">All Alerts</option>
        </select>

        <select
          className="select"
          value={tool}
          onChange={(e) => setTool(e.target.value)}
          aria-label="Filter by detection tool"
        >
          {tools.map((t) => (
            <option key={t} value={t}>
              {t === "All" ? "All Tools" : t}
            </option>
          ))}
        </select>
      </div>

      {error && (
        <div className="panel" style={{ borderColor: "var(--sev-critical)", marginBottom: "1rem" }}>
          <strong style={{ color: "var(--sev-critical)" }}>Error loading alerts:</strong> {error}
        </div>
      )}

      {loading ? (
        <div className="panel">Loading telemetry queue...</div>
      ) : alerts.length === 0 ? (
        <div className="panel" style={{ textAlign: "center", padding: "2.5rem" }}>
          <CheckCircle2 size={32} color="#22c55e" style={{ marginBottom: "0.5rem" }} />
          <h3 style={{ margin: "0 0 0.4rem" }}>
            {status === "open" ? "Queue Clear — All Matching Alerts Triaged" : "No Matching Alerts"}
          </h3>
          <p style={{ color: "var(--text-secondary)", margin: 0 }}>
            Switch filters, view the Ticket Log, or import new scenarios in Scenario Studio.
          </p>
        </div>
      ) : (
        <div className="alerts-grid">
          {alerts.map((alert) => {
            const expanded = expandedIds.has(alert.id);
            return (
              <article key={alert.id} className={`alert-card ${SEV_CLASS[alert.severity] ?? ""}`}>
                <div className="alert-card-top">
                  <div style={{ display: "flex", gap: "0.45rem", alignItems: "center", flexWrap: "wrap" }}>
                    <SeverityBadge severity={alert.severity} />
                    {alert.mitre_id && <span className="badge badge-neutral">{alert.mitre_id}</span>}
                    {alert.triaged && <span className="badge badge-ok">Triaged</span>}
                  </div>
                  <span className="mono" style={{ fontSize: "0.78rem", color: "var(--text-muted)" }}>
                    {alert.timestamp}
                  </span>
                </div>

                <div>
                  <h2 className="alert-title">{alert.event_type}</h2>
                  <p className="alert-desc">{alert.description}</p>
                </div>

                <div className="meta-strip">
                  <span>
                    <b>SRC:</b> {alert.source_ip}
                  </span>
                  {alert.destination_ip && (
                    <span>
                      <b>DST:</b> {alert.destination_ip}
                    </span>
                  )}
                  {alert.asset && (
                    <span>
                      <b>ASSET:</b> {alert.asset}
                    </span>
                  )}
                  {alert.detection_tool && (
                    <span>
                      <b>TOOL:</b> {alert.detection_tool}
                    </span>
                  )}
                </div>

                {expanded && (
                  <div style={{ display: "flex", flexDirection: "column", gap: "0.6rem" }}>
                    <div className="meta-strip" style={{ borderTopStyle: "dashed" }}>
                      {alert.username && (
                        <span>
                          <b>USER:</b> {alert.username}
                        </span>
                      )}
                      {alert.location && (
                        <span>
                          <b>LOC:</b> {alert.location}
                        </span>
                      )}
                      {alert.mitre_tactic && (
                        <span>
                          <b>TACTIC:</b> {alert.mitre_tactic}
                        </span>
                      )}
                    </div>
                    {alert.raw_log && <div className="terminal-block">{alert.raw_log}</div>}
                  </div>
                )}

                <div className="card-actions">
                  <button
                    type="button"
                    className="btn btn-ghost"
                    onClick={() => toggleExpand(alert.id)}
                  >
                    {expanded ? <ChevronUp size={15} /> : <ChevronDown size={15} />}
                    {expanded ? "Hide Preview" : "Quick Preview"}
                  </button>

                  <button
                    type="button"
                    className="btn btn-primary"
                    onClick={() => navigate(`/investigate/${alert.id}`)}
                  >
                    {alert.triaged ? "Review Case" : "Investigate Incident"}
                    <ArrowRight size={15} />
                  </button>
                </div>
              </article>
            );
          })}
        </div>
      )}
    </div>
  );
}
