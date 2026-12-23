import { useEffect, useMemo, useState } from "react";
import { useNavigate } from "react-router-dom";
import { Download, RotateCcw, Search } from "lucide-react";
import { api } from "../api/client";
import { SeverityBadge } from "../components/SeverityBadge";
import type { TicketRecord } from "../types/soc";

export function TicketLogPage() {
  const navigate = useNavigate();
  const [tickets, setTickets] = useState<TicketRecord[]>([]);
  const [loading, setLoading] = useState(true);
  const [search, setSearch] = useState("");
  const [resultFilter, setResultFilter] = useState<"all" | "correct" | "incorrect">("all");

  const loadTickets = () => {
    setLoading(true);
    api
      .listTickets()
      .then(setTickets)
      .finally(() => setLoading(false));
  };

  useEffect(() => {
    loadTickets();
  }, []);

  const handleReopen = async (ticketId: string) => {
    await api.reopenTicket(ticketId);
    window.dispatchEvent(new Event("soc-shift-updated"));
    loadTickets();
  };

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
          <h1 className="page-title">Tickets</h1>
          <p className="page-subtitle">
            Review past decisions, handoff note scores, reopen cases to practice again, or export CSV.
          </p>
        </div>

        <a className="btn btn-secondary btn-sm" href="/api/tickets/export" download="soc_l1_tickets.csv">
          <Download size={14} /> Export CSV
        </a>
      </div>

      <div className="toolbar">
        <div className="search-box">
          <Search size={15} color="#6e7687" />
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
          <option value="all">All results</option>
          <option value="correct">Correct only</option>
          <option value="incorrect">Needs review</option>
        </select>
      </div>

      {loading ? (
        <div className="panel muted">Loading ticket history…</div>
      ) : filtered.length === 0 ? (
        <div className="panel muted">No tickets recorded yet. Triage an alert from the Queue first.</div>
      ) : (
        <div className="table-wrap">
          <table>
            <thead>
              <tr>
                <th>Handled (UTC)</th>
                <th>Severity</th>
                <th>Event</th>
                <th>Action</th>
                <th>Result</th>
                <th>Notes score</th>
                <th>Notes &amp; debrief</th>
                <th style={{ textAlign: "right" }}>Case</th>
              </tr>
            </thead>
            <tbody>
              {filtered.map((t) => (
                <tr key={t.id}>
                  <td className="mono dim" style={{ whiteSpace: "nowrap", fontSize: "0.76rem" }}>
                    {t.time_handled}
                  </td>
                  <td>
                    <SeverityBadge severity={t.severity} />
                  </td>
                  <td>
                    <strong>{t.event_type}</strong>
                    <div className="mono dim" style={{ fontSize: "0.74rem" }}>
                      {t.source_ip} {t.asset ? `· ${t.asset}` : ""}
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
                  <td className="mono tabular" style={{ whiteSpace: "nowrap" }}>
                    {t.note_score}/100
                  </td>
                  <td style={{ maxWidth: "380px" }}>
                    <div style={{ fontSize: "0.82rem" }}>{t.notes}</div>
                    {t.rationale && (
                      <div className="dim" style={{ fontSize: "0.75rem", marginTop: "0.28rem" }}>
                        <b>Debrief:</b> {t.rationale}
                      </div>
                    )}
                  </td>
                  <td style={{ textAlign: "right", whiteSpace: "nowrap" }}>
                    <button
                      type="button"
                      className="btn btn-ghost btn-sm"
                      title="Reopen alert"
                      onClick={() => handleReopen(t.id)}
                    >
                      <RotateCcw size={13} />
                    </button>
                    <button
                      type="button"
                      className="btn btn-secondary btn-sm"
                      style={{ marginLeft: "0.25rem" }}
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
