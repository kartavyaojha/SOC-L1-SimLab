import { useEffect, useState } from "react";
import { NavLink, Outlet } from "react-router-dom";
import {
  Activity,
  BarChart3,
  FilePlus2,
  ListChecks,
  ShieldAlert,
  Terminal,
} from "lucide-react";
import { api } from "../api/client";
import type { AnalyticsSummary } from "../types/soc";

export function Layout() {
  const [analytics, setAnalytics] = useState<AnalyticsSummary | null>(null);

  const refreshAnalytics = () => {
    api
      .getAnalytics()
      .then(setAnalytics)
      .catch(() => {
        /* ignore transient sidebar poll error */
      });
  };

  useEffect(() => {
    refreshAnalytics();
    const onShiftUpdate = () => refreshAnalytics();
    window.addEventListener("soc-shift-updated", onShiftUpdate);
    return () => window.removeEventListener("soc-shift-updated", onShiftUpdate);
  }, []);

  const pct =
    analytics && analytics.total_alerts > 0
      ? Math.round((analytics.triaged_count / analytics.total_alerts) * 100)
      : 0;

  return (
    <div className="app-shell">
      <aside className="sidebar">
        <div className="brand">
          <div className="brand-icon">
            <ShieldAlert size={20} />
          </div>
          <div>
            <div className="brand-title">SOC-L1 SimLab</div>
            <div className="brand-sub">Blue Team Triage v2.0</div>
          </div>
        </div>

        <nav className="nav-list" aria-label="Primary Navigation">
          <NavLink to="/" end className={({ isActive }) => `nav-link ${isActive ? "active" : ""}`}>
            <Activity size={17} />
            War Room Queue
          </NavLink>
          <NavLink to="/progress" className={({ isActive }) => `nav-link ${isActive ? "active" : ""}`}>
            <BarChart3 size={17} />
            Progress & Analytics
          </NavLink>
          <NavLink to="/tickets" className={({ isActive }) => `nav-link ${isActive ? "active" : ""}`}>
            <ListChecks size={17} />
            Ticket Log
          </NavLink>
          <NavLink to="/scenarios" className={({ isActive }) => `nav-link ${isActive ? "active" : ""}`}>
            <FilePlus2 size={17} />
            Scenario Studio
          </NavLink>
          <NavLink to="/about" className={({ isActive }) => `nav-link ${isActive ? "active" : ""}`}>
            <Terminal size={17} />
            About & Bio
          </NavLink>
        </nav>

        <div className="shift-widget">
          <div className="shift-widget-header">
            <span>Shift Progress</span>
            <span className="mono">
              {analytics ? `${analytics.triaged_count}/${analytics.total_alerts}` : "—"}
            </span>
          </div>
          <div className="progress-track">
            <div className="progress-fill" style={{ width: `${pct}%` }} />
          </div>
          <div
            style={{
              display: "flex",
              justifyContent: "space-between",
              marginTop: "0.55rem",
              fontSize: "0.76rem",
              color: "var(--text-muted)",
            }}
          >
            <span>Accuracy</span>
            <span className="mono" style={{ color: "var(--accent-cyan)" }}>
              {analytics ? `${analytics.accuracy_pct}%` : "0%"}
            </span>
          </div>
        </div>
      </aside>

      <main className="main-content">
        <Outlet />
      </main>
    </div>
  );
}
