import { useEffect, useMemo, useState } from "react";
import { useNavigate } from "react-router-dom";
import { Download, Search } from "lucide-react";
import { api } from "../api/client";
import { SeverityBadge } from "../components/SeverityBadge";
import type { TicketRecord } from "../types/soc";

export function TicketLogPage() {
  const navigate = useNavigate();
  const [tickets, setTickets] = useState<TicketRecord[]>([]);
  const [loading, setLoading] = useState(true);
  const [search, setSearch] = useState("");
  const [resultFilter, setResultFilter] = useState<"all" | "correct" | "incorrect">("all");

  useEffect(() => {
    api
      .listTickets()
      .then(setTickets)
      .finally(() => setLoading(false));
  }, []);

  const filtered = useMemo(() => {
    return tickets.filter((t) => {
      if (resultFilter === "correct" && !t.correct) return false;
      if (resultFilter === "incorrect" && t.correct) return false;
      if (search.trim()) {
        const q = search.trim().toLowerCase();
        const hay = `${t.event_type} ${t.action} ${t.notes} ${t.source_ip} ${t.asset} ${t.username}`.toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });
  }, [tickets, search, resultFilter]);

  return (
    <div>
      <div className="page-header">
        <div>
          <h1 className="page-title">Ticket Log & Case Audit</h1>
          <p className="page-subtitle">
            Review past analyst decisions, rationale debriefs, and export shift history.
          </p>
        </div>

        <a className="btn btn-cyan" href="/api/tickets/export" download="soc_l1_tickets.csv">
          <Download size={15} /> Export CSV
        </a>
      </div>

      <div className="toolbar">
        <div className="search-box">
          <Search size={16} color="#6c7996" />
          <input
            type="search"
            placeholder="Filter by event type, notes, IP, asset, or user..."
            value={search}
            onChange={(e) => setSearch(e.target.value)}
          />
        </div>

        <select
          className="select"
          value={resultFilter}
          onChange={(e) => setResultFilter(e.target.value as "all" | "correct" | "incorrect")}
        >
          <option value="all">All Results</option>
          <option value="correct">Correct Only</option>
          <option value="incorrect">Needs Review</option>
        </select>
      </div>

      {loading ? (
        <div className="panel">Loading ticket history...</div>
      ) : filtered.length === 0 ? (
        <div className="panel">No tickets recorded yet. Triage an incident from the War Room first.</div>
      ) : (
        <div className="table-wrap">
          <table>
            <thead>
              <tr>
                <th>Handled (UTC)</th>
                <th>Severity</th>
                <th>Event Type</th>
                <th>Action</th>
                <th>Outcome</th>
                <th>Notes & Debrief</th>
                <th>Case</th>
              </tr>
            </thead>
            <tbody>
              {filtered.map((t) => (
                <tr key={t.id}>
                  <td className="mono" style={{ whiteSpace: "nowrap", fontSize: "0.8rem" }}>
                    {t.time_handled}
                  </td>
                  <td>
                    <SeverityBadge severity={t.severity} />
                  </td>
                  <td>
                    <strong>{t.event_type}</strong>
                    <div className="mono" style={{ fontSize: "0.76rem", color: "var(--text-muted)" }}>
                      {t.source_ip} {t.asset ? `• ${t.asset}` : ""}
                    </div>
                  </td>
                  <td>
                    <span className="badge badge-neutral">{t.action}</span>
                  </td>
                  <td>
                    {t.correct ? (
                      <span className="badge badge-ok">Correct</span>
                    ) : (
                      <span className="badge badge-high">Review</span>
                    )}
                  </td>
                  <td style={{ maxWidth: "420px" }}>
                    <div>{t.notes}</div>
                    {t.rationale && (
                      <div style={{ fontSize: "0.78rem", color: "var(--text-secondary)", marginTop: "0.3rem" }}>
                        <b>Debrief:</b> {t.rationale}
                      </div>
                    )}
                  </td>
                  <td>
                    <button
                      type="button"
                      className="btn btn-ghost"
                      onClick={() => navigate(`/investigate/${t.alert_id}`)}
                    >
                      Inspect
                    </button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
}
