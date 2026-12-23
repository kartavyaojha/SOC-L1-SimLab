import { useEffect, useState } from "react";
import { useNavigate, useSearchParams } from "react-router-dom";
import { ArrowUpRight, Copy, Search } from "lucide-react";
import { api } from "../api/client";
import type { SensorLogRecord } from "../types/soc";

const EXAMPLE_QUERIES = [
  { label: "Windows 4625/4624", q: "source:WindowsSecurity" },
  { label: "Sysmon LSASS (10)", q: "event_id:10" },
  { label: "CHG windows", q: "CHG-" },
  { label: "CAMP-01 host", q: "host:fin-ws-04" },
  { label: "Web edge", q: "host:web-edge-01" },
  { label: "Email auth", q: "source:EmailGateway" },
];

const SOURCES = ["All", "WindowsSecurity", "Sysmon", "Firewall", "EmailGateway", "WebProxy", "DNSMonitor", "EDR", "WAF", "IDS", "VPN", "ChangeMgmt", "CloudTrail"];
const LEVELS = ["All", "CRITICAL", "HIGH", "WARN", "INFO"];

function levelBadgeClass(level: string): string {
  const up = level.toUpperCase();
  if (up === "CRITICAL") return "badge badge-critical";
  if (up === "HIGH") return "badge badge-high";
  if (up === "WARN") return "badge badge-medium";
  return "badge badge-neutral";
}

export function LogExplorerPage() {
  const navigate = useNavigate();
  const [searchParams, setSearchParams] = useSearchParams();

  const [query, setQuery] = useState(searchParams.get("q") ?? "");
  const [source, setSource] = useState(searchParams.get("source") ?? "All");
  const [level, setLevel] = useState(searchParams.get("level") ?? "All");
  const [logs, setLogs] = useState<SensorLogRecord[]>([]);
  const [loading, setLoading] = useState(true);
  const [expandedId, setExpandedId] = useState<number | null>(null);
  const [copiedId, setCopiedId] = useState<number | null>(null);

  const runSearch = (qVal: string, srcVal: string, lvlVal: string) => {
    setLoading(true);
    api
      .listLogs({ q: qVal, source: srcVal, level: lvlVal, limit: 250 })
      .then(setLogs)
      .finally(() => setLoading(false));
  };

  useEffect(() => {
    runSearch(query, source, level);
  }, [source, level]); // eslint-disable-line react-hooks/exhaustive-deps

  const handleSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    const next: Record<string, string> = {};
    if (query.trim()) next.q = query.trim();
    if (source !== "All") next.source = source;
    if (level !== "All") next.level = level;
    setSearchParams(next, { replace: true });
    runSearch(query, source, level);
  };

  const applyExample = (qVal: string) => {
    setQuery(qVal);
    setSource("All");
    setLevel("All");
    setSearchParams({ q: qVal }, { replace: true });
    runSearch(qVal, "All", "All");
  };

  const copyRaw = async (row: SensorLogRecord) => {
    await navigator.clipboard.writeText(row.raw_event || row.message);
    setCopiedId(row.id);
    setTimeout(() => setCopiedId(null), 1400);
  };

  return (
    <div>
      <div className="page-header">
        <div>
          <h1 className="page-title">Log Explorer</h1>
          <p className="page-subtitle">
            Search correlated multi-sensor telemetry and background corporate noise using field filters (
            <code>host:</code>, <code>user:</code>, <code>ip:</code>, <code>source:</code>, <code>event_id:</code>).
          </p>
        </div>
        <span className="mono dim" style={{ fontSize: "0.8rem" }}>
          {logs.length} event{logs.length === 1 ? "" : "s"} returned
        </span>
      </div>

      <form onSubmit={handleSubmit} className="toolbar" style={{ marginBottom: "0.65rem" }}>
        <div className="search-box">
          <Search size={15} color="#6e7687" />
          <input
            type="search"
            className="mono"
            style={{ fontSize: "0.82rem" }}
            placeholder="e.g. host:fin-ws-04 source:Sysmon event_id:10"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            aria-label="SIEM log query"
          />
        </div>

        <select className="select" value={source} onChange={(e) => setSource(e.target.value)} aria-label="Filter by source">
          {SOURCES.map((s) => (
            <option key={s} value={s}>
              {s === "All" ? "All sources" : s}
            </option>
          ))}
        </select>

        <select className="select" value={level} onChange={(e) => setLevel(e.target.value)} aria-label="Filter by level">
          {LEVELS.map((l) => (
            <option key={l} value={l}>
              {l === "All" ? "All levels" : l}
            </option>
          ))}
        </select>

        <button type="submit" className="btn btn-primary btn-sm">
          Run query
        </button>
      </form>

      <div style={{ display: "flex", flexWrap: "wrap", gap: "0.4rem", marginBottom: "1rem", alignItems: "center" }}>
        <span className="dim" style={{ fontSize: "0.76rem", marginRight: "0.2rem" }}>
          Quick pivots:
        </span>
        {EXAMPLE_QUERIES.map((ex) => (
          <button
            key={ex.label}
            type="button"
            className="btn btn-secondary btn-sm mono"
            style={{ fontSize: "0.73rem", padding: "0.2rem 0.52rem" }}
            onClick={() => applyExample(ex.q)}
          >
            {ex.label}
          </button>
        ))}
        {query && (
          <button
            type="button"
            className="btn btn-ghost btn-sm"
            onClick={() => {
              setQuery("");
              setSearchParams({}, { replace: true });
              runSearch("", source, level);
            }}
          >
            Clear
          </button>
        )}
      </div>

      {loading ? (
        <div className="panel muted">Querying sensor logs…</div>
      ) : logs.length === 0 ? (
        <div className="panel muted">No logs matched this query. Try broadening your filter or removing a field token.</div>
      ) : (
        <div className="queue-wrap">
          <table className="queue-table">
            <thead>
              <tr>
                <th>Timestamp</th>
                <th>Level</th>
                <th>Source / Event ID</th>
                <th>Host / User</th>
                <th>Message</th>
                <th style={{ textAlign: "right" }}>Pivot</th>
              </tr>
            </thead>
            <tbody>
              {logs.map((row) => {
                const isExpanded = expandedId === row.id;
                return (
                  <>
                    <tr key={row.id} onClick={() => setExpandedId(isExpanded ? null : row.id)}>
                      <td className="mono tabular dim" style={{ fontSize: "0.75rem", whiteSpace: "nowrap" }}>
                        {row.timestamp}
                      </td>
                      <td>
                        <span className={levelBadgeClass(row.level)}>{row.level}</span>
                      </td>
                      <td style={{ whiteSpace: "nowrap" }}>
                        <div style={{ fontWeight: 500, fontSize: "0.81rem" }}>{row.source}</div>
                        <div className="mono dim" style={{ fontSize: "0.72rem" }}>{row.event_id}</div>
                      </td>
                      <td className="mono" style={{ fontSize: "0.76rem", whiteSpace: "nowrap" }}>
                        <div>{row.host || "—"}</div>
                        <div className="dim">{row.username || "—"}</div>
                      </td>
                      <td className="mono" style={{ fontSize: "0.78rem", maxWidth: "520px", wordBreak: "break-word" }}>
                        {row.message}
                      </td>
                      <td style={{ textAlign: "right", whiteSpace: "nowrap" }} onClick={(e) => e.stopPropagation()}>
                        {row.alert_id ? (
                          <button
                            type="button"
                            className="btn btn-secondary btn-sm"
                            onClick={() => navigate(`/investigate/${row.alert_id}`)}
                          >
                            Alert #{row.alert_id} <ArrowUpRight size={13} />
                          </button>
                        ) : (
                          <span className="dim" style={{ fontSize: "0.74rem" }}>Background</span>
                        )}
                      </td>
                    </tr>
                    {isExpanded && (
                      <tr key={`${row.id}-raw`} style={{ background: "var(--bg-inset)", cursor: "default" }}>
                        <td colSpan={6} style={{ padding: "0.75rem 1rem" }}>
                          <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: "0.4rem" }}>
                            <span className="telemetry-label">Structured JSON Event</span>
                            <button type="button" className="btn btn-ghost btn-sm" onClick={() => copyRaw(row)}>
                              <Copy size={13} /> {copiedId === row.id ? "Copied" : "Copy JSON"}
                            </button>
                          </div>
                          <div className="terminal-block" style={{ fontSize: "0.75rem" }}>
                            {row.raw_event || row.message}
                          </div>
                        </td>
                      </tr>
                    )}
                  </>
                );
              })}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
}
