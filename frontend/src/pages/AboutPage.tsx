import { ArrowRight } from "lucide-react";
import { useNavigate } from "react-router-dom";

export function AboutPage() {
  const navigate = useNavigate();

  return (
    <div style={{ display: "flex", flexDirection: "column", gap: "1.1rem" }}>
      <div className="page-header">
        <div>
          <h1 className="page-title">About SOC-L1 SimLab</h1>
          <p className="page-subtitle">
            Open-source Tier 1 alert triage simulator built for practicing realistic investigation workflows without answer spoilers.
          </p>
        </div>
        <button type="button" className="btn btn-primary" onClick={() => navigate("/")}>
          Open alert queue
          <ArrowRight size={14} />
        </button>
      </div>

      <div className="about-bento">
        <section className="panel">
          <div className="telemetry-label" style={{ marginBottom: "0.45rem" }}>
            Maintainer
          </div>
          <p style={{ margin: 0, fontSize: "0.9rem", color: "var(--text-primary)" }}>
            <strong>Kartavya Ojha</strong>
          </p>
          <p className="muted" style={{ margin: "0.35rem 0 0", fontSize: "0.84rem" }}>
            Security enthusiast and Python / full-stack builder focused on hands-on blue-team tooling.
          </p>
        </section>

        <section className="panel">
          <div className="telemetry-label" style={{ marginBottom: "0.45rem" }}>
            Stack (v3.0)
          </div>
          <div className="terminal-block">{`Backend   FastAPI + Pydantic v2
Database  SQLAlchemy 2.0 + Alembic (SQLite / Postgres via DATABASE_URL)
Frontend  React 19 + TypeScript + Vite
Tests     pytest + httpx TestClient`}</div>
        </section>
      </div>

      <section className="panel">
        <div className="telemetry-label" style={{ marginBottom: "0.5rem" }}>
          Architecture notes
        </div>
        <div className="terminal-block">{`Core design principles:
- Zero-spoiler API: public alert endpoints never return is_false_positive or rationale until a ticket is committed.
- Persistent investigations: Threat Intel lookups (ioc_lookups) and triage tickets are persisted via SQLAlchemy 2.0 + Alembic migrations.
- Forgiving scenario authoring: bulk CSV import normalizes header casing/aliases and supports single-scenario creation.`}</div>
      </section>

      <section className="panel">
        <div className="telemetry-label" style={{ marginBottom: "0.5rem" }}>
          Links
        </div>
        <div style={{ display: "flex", gap: "1.25rem", flexWrap: "wrap", fontSize: "0.86rem" }}>
          <a href="https://github.com/kartavyaojha/SOC-L1-SimLab" target="_blank" rel="noreferrer">
            GitHub Repository
          </a>
          <a href="https://github.com/kartavyaojha" target="_blank" rel="noreferrer">
            github.com/kartavyaojha
          </a>
          <a href="https://www.linkedin.com/in/kartavya-ojha" target="_blank" rel="noreferrer">
            LinkedIn
          </a>
          <a href="mailto:kartavya9977@gmail.com">kartavya9977@gmail.com</a>
        </div>
      </section>
    </div>
  );
}
