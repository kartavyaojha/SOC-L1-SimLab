import { useEffect, useState } from "react";
import { NavLink, Outlet, useNavigate } from "react-router-dom";
import { ArrowRight, Shield } from "lucide-react";
import { api } from "../api/client";
import type { AnalyticsSummary } from "../types/soc";

const NAV_ITEMS = [
  { to: "/", label: "Queue", end: true },
  { to: "/logs", label: "Logs", end: false },
  { to: "/tools", label: "Decoders", end: false },
  { to: "/tickets", label: "Tickets", end: false },
  { to: "/progress", label: "Analytics", end: false },
  { to: "/scenarios", label: "Scenarios", end: false },
  { to: "/about", label: "About", end: false },
];

export function Layout() {
  const navigate = useNavigate();
  const [analytics, setAnalytics] = useState<AnalyticsSummary | null>(null);

  const refreshAnalytics = () => {
    api
      .getAnalytics()
      .then(setAnalytics)
      .catch(() => {
        /* ignore transient poll error */
      });
  };

  useEffect(() => {
    refreshAnalytics();
    const onShiftUpdate = () => refreshAnalytics();
    window.addEventListener("soc-shift-updated", onShiftUpdate);
    return () => window.removeEventListener("soc-shift-updated", onShiftUpdate);
  }, []);

  const openNextAlert = async () => {
    try {
      const open = await api.listAlerts({ status: "open" });
      if (open.length > 0) {
        navigate(`/investigate/${open[0].id}`);
      } else {
        navigate("/");
      }
    } catch {
      navigate("/");
    }
  };

  return (
    <div className="app-shell">
      <header className="topbar">
        <div className="topbar-inner">
          <div className="topbar-left">
            <NavLink to="/" className="brand">
              <span className="brand-mark">
                <Shield size={14} />
              </span>
              <span>SOC-L1 SimLab</span>
              <span className="brand-ver">v3.0</span>
            </NavLink>

            <nav className="topnav" aria-label="Primary navigation">
              {NAV_ITEMS.map((item) => (
                <NavLink
                  key={item.to}
                  to={item.to}
                  end={item.end}
                  className={({ isActive }) => `topnav-link ${isActive ? "active" : ""}`}
                >
                  {item.label}
                </NavLink>
              ))}
            </nav>
          </div>

          <div className="topbar-right">
            <div className="shift-readout" title="Shift progress and accuracy">
              <span>
                <strong>{analytics ? `${analytics.triaged_count}/${analytics.total_alerts}` : "—"}</strong> triaged
              </span>
              <span className="dim">·</span>
              <span>
                <strong>{analytics ? `${analytics.accuracy_pct}%` : "0%"}</strong> acc
              </span>
            </div>

            <button type="button" className="btn btn-primary btn-sm" onClick={openNextAlert}>
              Next open
              <ArrowRight size={13} />
            </button>
          </div>
        </div>
      </header>

      <main className="main-content">
        <Outlet />
      </main>
    </div>
  );
}
