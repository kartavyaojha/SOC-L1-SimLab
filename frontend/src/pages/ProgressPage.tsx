import { useEffect, useState } from "react";
import { RotateCcw } from "lucide-react";
import { api } from "../api/client";
import type { AnalyticsSummary } from "../types/soc";

export function ProgressPage() {
  const [data, setData] = useState<AnalyticsSummary | null>(null);
  const [loading, setLoading] = useState(true);
  const [includeCustom, setIncludeCustom] = useState(false);
  const [resetting, setResetting] = useState(false);

  const load = () => {
    setLoading(true);
    api
      .getAnalytics()
      .then(setData)
      .finally(() => setLoading(false));
  };

  useEffect(() => {
    load();
  }, []);

  const handleReset = async () => {
    setResetting(true);
    try {
      await api.resetShift(includeCustom);
      window.dispatchEvent(new Event("soc-shift-updated"));
      load();
    } finally {
      setResetting(false);
    }
  };

  if (loading || !data) {
    return <div className="panel muted">Loading shift analytics…</div>;
  }

  const pct = data.total_alerts > 0 ? Math.round((data.triaged_count / data.total_alerts) * 100) : 0;

  return (
    <div>
      <div className="page-header">
        <div>
          <h1 className="page-title">Analytics</h1>
          <p className="page-subtitle">
            Decision accuracy, handoff note quality, triage speed, and shift coverage persisted in SQLAlchemy.
          </p>
        </div>

        <div style={{ display: "flex", alignItems: "center", gap: "0.75rem", flexWrap: "wrap" }}>
          <label style={{ display: "flex", alignItems: "center", gap: "0.4rem", fontSize: "0.82rem", color: "var(--text-secondary)" }}>
            <input
              type="checkbox"
              checked={includeCustom}
              onChange={(e) => setIncludeCustom(e.target.checked)}
            />
            Remove custom alerts
          </label>
          <button type="button" className="btn btn-danger btn-sm" onClick={handleReset} disabled={resetting}>
            <RotateCcw size={14} />
            {resetting ? "Resetting…" : "Reset shift"}
          </button>
        </div>
      </div>

      <div className="kpi-grid">
        <div className="kpi-card">
          <div className="kpi-label">Triaged alerts</div>
          <div className="kpi-value">
            {data.triaged_count} / {data.total_alerts}
          </div>
        </div>
        <div className="kpi-card">
          <div className="kpi-label">Decision accuracy</div>
          <div className="kpi-value">{data.accuracy_pct}%</div>
        </div>
        <div className="kpi-card">
          <div className="kpi-label">Avg note quality</div>
          <div className="kpi-value">{data.avg_note_score ?? 0}<span className="dim" style={{ fontSize: "0.95rem" }}>/100</span></div>
        </div>
        <div className="kpi-card">
          <div className="kpi-label">Avg triage time</div>
          <div className="kpi-value">{data.avg_elapsed_seconds ? `${Math.round(data.avg_elapsed_seconds)}s` : "—"}</div>
        </div>
        <div className="kpi-card">
          <div className="kpi-label">Saved IOC lookups</div>
          <div className="kpi-value">{data.ioc_lookups_count ?? 0}</div>
        </div>
        <div className="kpi-card">
          <div className="kpi-label">Indexed SIEM logs</div>
          <div className="kpi-value">{data.total_logs_count ?? 0}</div>
        </div>
      </div>

      <section className="panel" style={{ marginBottom: "1.1rem" }}>
        <div style={{ display: "flex", justifyContent: "space-between", marginBottom: "0.45rem", fontSize: "0.84rem" }}>
          <strong>Overall shift completion</strong>
          <span className="mono">{pct}%</span>
        </div>
        <div className="progress-track">
          <div className="progress-fill" style={{ width: `${pct}%` }} />
        </div>
      </section>

      <div className="inv-layout">
        <section className="panel">
          <h3 style={{ marginTop: 0, fontSize: "0.95rem" }}>Accuracy by severity</h3>
          <div style={{ display: "flex", flexDirection: "column", gap: "0.8rem" }}>
            {data.by_severity.map((item) => (
              <div key={item.label}>
                <div style={{ display: "flex", justifyContent: "space-between", fontSize: "0.82rem" }}>
                  <span>{item.label}</span>
                  <span className="mono muted">
                    {item.triaged}/{item.total} triaged · {item.accuracy_pct}% acc
                  </span>
                </div>
                <div className="progress-track" style={{ marginTop: "0.35rem" }}>
                  <div
                    className="progress-fill"
                    style={{ width: `${item.total ? (item.triaged / item.total) * 100 : 0}%` }}
                  />
                </div>
              </div>
            ))}
          </div>
        </section>

        <section className="panel">
          <h3 style={{ marginTop: 0, fontSize: "0.95rem" }}>Coverage by event type</h3>
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>Event type</th>
                  <th>Triaged</th>
                  <th>Accuracy</th>
                </tr>
              </thead>
              <tbody>
                {data.by_event_type.map((item) => (
                  <tr key={item.label}>
                    <td>{item.label}</td>
                    <td className="mono">{item.triaged}/{item.total}</td>
                    <td className="mono">{item.triaged ? `${item.accuracy_pct}%` : "—"}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </section>
      </div>
    </div>
  );
}
