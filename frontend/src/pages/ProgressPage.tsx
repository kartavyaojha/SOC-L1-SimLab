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
    return <div className="panel">Loading shift analytics...</div>;
  }

  const pct = data.total_alerts > 0 ? Math.round((data.triaged_count / data.total_alerts) * 100) : 0;

  return (
    <div>
      <div className="page-header">
        <div>
          <h1 className="page-title">Progress & Shift Analytics</h1>
          <p className="page-subtitle">
            Persistent triage metrics stored in SQLite across sessions and page reloads.
          </p>
        </div>

        <div style={{ display: "flex", alignItems: "center", gap: "0.75rem", flexWrap: "wrap" }}>
          <label style={{ display: "flex", alignItems: "center", gap: "0.4rem", fontSize: "0.84rem" }}>
            <input
              type="checkbox"
              checked={includeCustom}
              onChange={(e) => setIncludeCustom(e.target.checked)}
            />
            Also remove custom alerts
          </label>
          <button type="button" className="btn btn-danger" onClick={handleReset} disabled={resetting}>
            <RotateCcw size={15} />
            {resetting ? "Resetting..." : "Reset Shift"}
          </button>
        </div>
      </div>

      <div className="kpi-grid">
        <div className="kpi-card">
          <div className="kpi-label">Triaged Alerts</div>
          <div className="kpi-value">
            {data.triaged_count} / {data.total_alerts}
          </div>
        </div>
        <div className="kpi-card">
          <div className="kpi-label">Triage Accuracy</div>
          <div className="kpi-value" style={{ color: "var(--accent-cyan)" }}>
            {data.accuracy_pct}%
          </div>
        </div>
        <div className="kpi-card">
          <div className="kpi-label">Escalated</div>
          <div className="kpi-value" style={{ color: "var(--sev-high)" }}>
            {data.escalated_count}
          </div>
        </div>
        <div className="kpi-card">
          <div className="kpi-label">Closed as FP</div>
          <div className="kpi-value" style={{ color: "var(--accent-green)" }}>
            {data.closed_fp_count}
          </div>
        </div>
      </div>

      <section className="panel" style={{ marginBottom: "1.25rem" }}>
        <div style={{ display: "flex", justifyContent: "space-between", marginBottom: "0.5rem" }}>
          <strong>Overall Shift Completion</strong>
          <span className="mono">{pct}%</span>
        </div>
        <div className="progress-track" style={{ height: "11px" }}>
          <div className="progress-fill" style={{ width: `${pct}%` }} />
        </div>
      </section>

      <div className="inv-layout">
        <section className="panel">
          <h3 style={{ marginTop: 0 }}>Accuracy by Severity</h3>
          <div style={{ display: "flex", flexDirection: "column", gap: "0.8rem" }}>
            {data.by_severity.map((item) => (
              <div key={item.label}>
                <div style={{ display: "flex", justifyContent: "space-between", fontSize: "0.86rem" }}>
                  <span>{item.label}</span>
                  <span className="mono">
                    {item.triaged}/{item.total} triaged • {item.accuracy_pct}% acc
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
          <h3 style={{ marginTop: 0 }}>Coverage by Event Type</h3>
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>Event Type</th>
                  <th>Triaged</th>
                  <th>Accuracy</th>
                </tr>
              </thead>
              <tbody>
                {data.by_event_type.map((item) => (
                  <tr key={item.label}>
                    <td>{item.label}</td>
                    <td className="mono">
                      {item.triaged}/{item.total}
                    </td>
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
