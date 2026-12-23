import { useEffect, useMemo, useRef, useState } from "react";
import { useNavigate } from "react-router-dom";
import {
  ArrowRight,
  CheckCircle2,
  Eye,
  LayoutGrid,
  List,
  Search,
  X,
} from "lucide-react";
import { api } from "../api/client";
import { SeverityBadge } from "../components/SeverityBadge";
import type { AlertPublic, AnalyticsSummary } from "../types/soc";

const SEVERITIES = ["All", "Critical", "High", "Medium", "Low"];

export function WarRoomPage() {
  const navigate = useNavigate();
  const searchRef = useRef<HTMLInputElement>(null);

  const [alerts, setAlerts] = useState<AlertPublic[]>([]);
  const [analytics, setAnalytics] = useState<AnalyticsSummary | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const [severity, setSeverity] = useState("All");
  const [status, setStatus] = useState<"open" | "triaged" | "all">("open");
  const [tool, setTool] = useState("All");
  const [campaign, setCampaign] = useState("All");
  const [search, setSearch] = useState("");
  const [viewMode, setViewMode] = useState<"table" | "cards">("table");
  const [previewAlert, setPreviewAlert] = useState<AlertPublic | null>(null);

  useEffect(() => {
    api.getAnalytics().then(setAnalytics).catch(() => {});
  }, []);

  useEffect(() => {
    let active = true;
    setLoading(true);
    api
      .listAlerts({ severity, status, search, detection_tool: tool, campaign_id: campaign })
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
  }, [severity, status, search, tool, campaign]);

  // Keyboard shortcuts: "/" focuses search, "Escape" closes quick-preview drawer
  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      const target = e.target as HTMLElement | null;
      const isTyping =
        target &&
        (target.tagName === "INPUT" ||
          target.tagName === "TEXTAREA" ||
          target.tagName === "SELECT");

      if (e.key === "/" && !isTyping) {
        e.preventDefault();
        searchRef.current?.focus();
      } else if (e.key === "Escape" && previewAlert) {
        setPreviewAlert(null);
      }
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [previewAlert]);

  const tools = useMemo(() => {
    const set = new Set<string>(["All"]);
    alerts.forEach((a) => {
      if (a.detection_tool) set.add(a.detection_tool);
    });
    return Array.from(set);
  }, [alerts]);

  const criticalOpen = useMemo(
    () => alerts.filter((a) => !a.triaged && a.severity === "Critical").length,
    [alerts]
  );

  return (
    <div>
      <div className="page-header">
        <div>
          <h1 className="page-title">Alert Queue</h1>
          <p className="page-subtitle">
            Triage open incidents using raw logs, threat intel lookups, and asset context. Ground truth stays hidden until submission.
          </p>
        </div>

        <div className="segmented" role="group" aria-label="View mode">
          <button
            type="button"
            className={`seg-btn ${viewMode === "table" ? "active" : ""}`}
            onClick={() => setViewMode("table")}
            title="Table view"
          >
            <List size={14} style={{ verticalAlign: "middle", marginRight: "0.3rem" }} />
            Table
          </button>
          <button
            type="button"
            className={`seg-btn ${viewMode === "cards" ? "active" : ""}`}
            onClick={() => setViewMode("cards")}
            title="Card view"
          >
            <LayoutGrid size={14} style={{ verticalAlign: "middle", marginRight: "0.3rem" }} />
            Cards
          </button>
        </div>
      </div>

      {/* Compact Unified Metric Bar */}
      <section className="metric-bar" aria-label="Shift summary metrics">
        <div className="metric-cell">
          <span className="metric-label">Open alerts</span>
          <span className="metric-value">{analytics ? analytics.remaining_count : "—"}</span>
          <span className="metric-sub tabular">{criticalOpen} critical in view</span>
        </div>
        <div className="metric-cell">
          <span className="metric-label">Triaged</span>
          <span className="metric-value">
            {analytics ? `${analytics.triaged_count} / ${analytics.total_alerts}` : "—"}
          </span>
          <span className="metric-sub">
            {analytics && analytics.total_alerts
              ? `${Math.round((analytics.triaged_count / analytics.total_alerts) * 100)}% shift complete`
              : "No shift data"}
          </span>
        </div>
        <div className="metric-cell">
          <span className="metric-label">Triage accuracy</span>
          <span className="metric-value">
            {analytics ? `${analytics.accuracy_pct}%` : "—"}
          </span>
          <span className="metric-sub tabular">
            {analytics ? `${analytics.correct_tickets} correct tickets` : "—"}
          </span>
        </div>
        <div className="metric-cell">
          <span className="metric-label">Saved IOC lookups</span>
          <span className="metric-value">{analytics ? analytics.ioc_lookups_count ?? 0 : "—"}</span>
          <span className="metric-sub">Persisted in database</span>
        </div>
      </section>

      {/* Filter Toolbar */}
      <div className="toolbar">
        <div className="search-box">
          <Search size={15} color="#6e7687" />
          <input
            ref={searchRef}
            type="search"
            placeholder="Filter by IP, user, host, MITRE ID, or summary..."
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            aria-label="Search alerts"
          />
          <span className="kbd-hint">/</span>
        </div>

        <div className="segmented" role="group" aria-label="Filter by severity">
          {SEVERITIES.map((sev) => (
            <button
              key={sev}
              type="button"
              className={`seg-btn ${severity === sev ? "active" : ""}`}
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
          <option value="open">Open</option>
          <option value="triaged">Triaged</option>
          <option value="all">All statuses</option>
        </select>

        <select
          className="select"
          value={tool}
          onChange={(e) => setTool(e.target.value)}
          aria-label="Filter by detection tool"
        >
          {tools.map((t) => (
            <option key={t} value={t}>
              {t === "All" ? "All sources" : t}
            </option>
          ))}
        </select>

        <select
          className="select"
          value={campaign}
          onChange={(e) => setCampaign(e.target.value)}
          aria-label="Filter by campaign"
        >
          <option value="All">All campaigns</option>
          <option value="CAMP-01">CAMP-01 · Midnight Invoice</option>
          <option value="CAMP-02">CAMP-02 · Perimeter Probe</option>
          <option value="standalone">Standalone alerts</option>
        </select>
      </div>

      {error && (
        <div className="panel" style={{ borderColor: "rgba(255, 69, 58, 0.4)", marginBottom: "1rem" }}>
          <strong style={{ color: "var(--sev-critical)" }}>Error loading alerts:</strong> {error}
        </div>
      )}

      {loading ? (
        <div className="panel muted">Loading alert queue…</div>
      ) : alerts.length === 0 ? (
        <div className="panel" style={{ textAlign: "center", padding: "3rem 1.5rem" }}>
          <CheckCircle2 size={28} color="var(--text-tertiary)" style={{ marginBottom: "0.5rem" }} />
          <div style={{ fontWeight: 600, fontSize: "0.95rem", marginBottom: "0.3rem" }}>
            {status === "open" ? "Queue clear" : "No matching alerts"}
          </div>
          <p className="muted" style={{ margin: 0, fontSize: "0.84rem" }}>
            Adjust your filters, inspect the Tickets log, or import scenarios in Scenarios.
          </p>
        </div>
      ) : viewMode === "table" ? (
        <div className="queue-wrap">
          <table className="queue-table">
            <thead>
              <tr>
                <th>ID</th>
                <th>Severity</th>
                <th>Alert</th>
                <th>Source → Asset</th>
                <th>Sensor</th>
                <th>MITRE</th>
                <th>Timestamp</th>
                <th style={{ textAlign: "right" }}>Actions</th>
              </tr>
            </thead>
            <tbody>
              {alerts.map((alert) => (
                <tr
                  key={alert.id}
                  className={previewAlert?.id === alert.id ? "selected-row" : ""}
                  onClick={() => navigate(`/investigate/${alert.id}`)}
                >
                  <td className="mono tabular dim" style={{ whiteSpace: "nowrap" }}>
                    #{String(alert.id).padStart(2, "0")}
                  </td>
                  <td>
                    <SeverityBadge severity={alert.severity} />
                  </td>
                  <td>
                    <div className="incident-cell-title">
                      {alert.event_type}{" "}
                      {alert.campaign_id && (
                        <span className="badge badge-neutral" style={{ marginLeft: "0.35rem" }}>
                          {alert.campaign_id} · S{alert.campaign_stage}
                        </span>
                      )}
                      {alert.triaged && (
                        <span className="badge badge-ok" style={{ marginLeft: "0.35rem" }}>
                          Triaged
                        </span>
                      )}
                    </div>
                    <div className="incident-cell-desc">{alert.description}</div>
                  </td>
                  <td className="mono" style={{ fontSize: "0.78rem", whiteSpace: "nowrap" }}>
                    <span>{alert.source_ip}</span>
                    {alert.asset && <span className="dim"> → {alert.asset}</span>}
                  </td>
                  <td className="muted" style={{ whiteSpace: "nowrap" }}>
                    {alert.detection_tool || "—"}
                  </td>
                  <td>
                    {alert.mitre_id ? (
                      <span className="badge badge-neutral">{alert.mitre_id}</span>
                    ) : (
                      <span className="dim">—</span>
                    )}
                  </td>
                  <td className="mono tabular dim" style={{ fontSize: "0.76rem", whiteSpace: "nowrap" }}>
                    {alert.timestamp}
                  </td>
                  <td
                    style={{ textAlign: "right", whiteSpace: "nowrap" }}
                    onClick={(e) => e.stopPropagation()}
                  >
                    <button
                      type="button"
                      className="btn btn-ghost btn-sm"
                      title="Quick log preview"
                      onClick={() => setPreviewAlert(alert)}
                    >
                      <Eye size={14} />
                    </button>
                    <button
                      type="button"
                      className="btn btn-secondary btn-sm"
                      style={{ marginLeft: "0.25rem" }}
                      onClick={() => navigate(`/investigate/${alert.id}`)}
                    >
                      {alert.triaged ? "Review" : "Open"}
                    </button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      ) : (
        <div className="alerts-grid">
          {alerts.map((alert) => (
            <article key={alert.id} className="alert-card">
              <div className="alert-card-top">
                <div style={{ display: "flex", gap: "0.4rem", alignItems: "center", flexWrap: "wrap" }}>
                  <SeverityBadge severity={alert.severity} />
                  {alert.mitre_id && <span className="badge badge-neutral">{alert.mitre_id}</span>}
                  {alert.triaged && <span className="badge badge-ok">Triaged</span>}
                </div>
                <span className="mono tabular dim" style={{ fontSize: "0.74rem" }}>
                  #{String(alert.id).padStart(2, "0")} · {alert.timestamp}
                </span>
              </div>

              <div>
                <h2 className="alert-title">{alert.event_type}</h2>
                <p className="alert-desc">{alert.description}</p>
              </div>

              <div className="meta-strip">
                <span>
                  <b>SRC</b> {alert.source_ip}
                </span>
                {alert.asset && (
                  <span>
                    <b>HOST</b> {alert.asset}
                  </span>
                )}
                {alert.detection_tool && (
                  <span>
                    <b>SENSOR</b> {alert.detection_tool}
                  </span>
                )}
              </div>

              <div className="card-actions">
                <button
                  type="button"
                  className="btn btn-ghost btn-sm"
                  onClick={() => setPreviewAlert(alert)}
                >
                  <Eye size={14} /> Preview
                </button>
                <button
                  type="button"
                  className="btn btn-secondary btn-sm"
                  onClick={() => navigate(`/investigate/${alert.id}`)}
                >
                  {alert.triaged ? "Review" : "Investigate"}
                  <ArrowRight size={13} />
                </button>
              </div>
            </article>
          ))}
        </div>
      )}

      {/* Slide-Over Quick Preview Drawer */}
      {previewAlert && (
        <div className="drawer-backdrop" onClick={() => setPreviewAlert(null)}>
          <aside
            className="drawer-panel"
            role="dialog"
            aria-label={`Preview incident ${previewAlert.id}`}
            onClick={(e) => e.stopPropagation()}
          >
            <div style={{ display: "flex", justifyContent: "space-between", alignItems: "flex-start", gap: "0.75rem" }}>
              <div>
                <div style={{ display: "flex", alignItems: "center", gap: "0.45rem", marginBottom: "0.45rem" }}>
                  <span className="mono dim" style={{ fontSize: "0.78rem" }}>
                    #{String(previewAlert.id).padStart(2, "0")}
                  </span>
                  <SeverityBadge severity={previewAlert.severity} />
                  {previewAlert.mitre_id && (
                    <span className="badge badge-neutral">{previewAlert.mitre_id}</span>
                  )}
                </div>
                <h2 style={{ margin: 0, fontSize: "1.12rem", fontWeight: 650 }}>
                  {previewAlert.event_type}
                </h2>
              </div>
              <button
                type="button"
                className="btn btn-ghost btn-sm"
                aria-label="Close preview"
                onClick={() => setPreviewAlert(null)}
              >
                <X size={16} />
              </button>
            </div>

            <p className="muted" style={{ margin: 0, fontSize: "0.86rem" }}>
              {previewAlert.description}
            </p>

            <div className="telemetry-grid">
              <div className="telemetry-item">
                <div className="telemetry-label">Source IP</div>
                <div className="telemetry-val">{previewAlert.source_ip || "—"}</div>
              </div>
              <div className="telemetry-item">
                <div className="telemetry-label">Destination IP</div>
                <div className="telemetry-val">{previewAlert.destination_ip || "—"}</div>
              </div>
              <div className="telemetry-item">
                <div className="telemetry-label">Asset</div>
                <div className="telemetry-val">{previewAlert.asset || "—"}</div>
              </div>
              <div className="telemetry-item">
                <div className="telemetry-label">Username</div>
                <div className="telemetry-val">{previewAlert.username || "—"}</div>
              </div>
              <div className="telemetry-item">
                <div className="telemetry-label">Location</div>
                <div className="telemetry-val">{previewAlert.location || "—"}</div>
              </div>
              <div className="telemetry-item">
                <div className="telemetry-label">Sensor</div>
                <div className="telemetry-val">{previewAlert.detection_tool || "—"}</div>
              </div>
            </div>

            <div>
              <div className="telemetry-label" style={{ marginBottom: "0.4rem" }}>
                Raw log
              </div>
              <div className="terminal-block">
                {previewAlert.raw_log || "No raw log attached."}
              </div>
            </div>

            <div style={{ marginTop: "auto", display: "flex", gap: "0.6rem" }}>
              <button
                type="button"
                className="btn btn-primary"
                style={{ flex: 1 }}
                onClick={() => navigate(`/investigate/${previewAlert.id}`)}
              >
                {previewAlert.triaged ? "Review case" : "Open full investigation"}
                <ArrowRight size={14} />
              </button>
              <button
                type="button"
                className="btn btn-secondary"
                onClick={() => setPreviewAlert(null)}
              >
                Close
              </button>
            </div>
          </aside>
        </div>
      )}
    </div>
  );
}
