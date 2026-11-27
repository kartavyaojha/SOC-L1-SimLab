export function AboutPage() {
  return (
    <div>
      <div className="page-header">
        <div>
          <h1 className="page-title">About SOC-L1 SimLab</h1>
          <p className="page-subtitle">From learners, for learners — built for real blue-team instincts.</p>
        </div>
      </div>

      <div style={{ display: "flex", flexDirection: "column", gap: "1rem" }}>
        <section className="panel">
          <div className="mono" style={{ color: "var(--accent-terminal)", marginBottom: "0.5rem" }}>
            $ whoami
          </div>
          <div className="terminal-block">
            Kartavya Ojha — Security enthusiast, Python & full-stack builder, and proud member of
            the global SOC learner tribe.
          </div>
        </section>

        <section className="panel">
          <div className="mono" style={{ color: "var(--accent-terminal)", marginBottom: "0.5rem" }}>
            $ cat philosophy.txt
          </div>
          <div className="terminal-block">
            {`> "From brute-forcing the basics to building blue team platforms—this is for all digital explorers who believe you learn by doing. No flashy badges, no spoilers—just pure analyst growth."

Why v2.0?
- Real SOC work requires reading raw logs, checking context, and documenting decisions.
- Ground truth and rationale stay hidden until you commit to a ticket.
- FastAPI + SQLite + React keeps your shift progress, audit log, and custom AI-generated scenarios persistent across sessions.`}
          </div>
        </section>

        <section className="panel">
          <div className="mono" style={{ color: "var(--accent-terminal)", marginBottom: "0.5rem" }}>
            $ cat links.txt
          </div>
          <div style={{ display: "flex", gap: "1rem", flexWrap: "wrap", fontFamily: "var(--font-mono)" }}>
            <a href="https://github.com/kartavyaojha/SOC-L1-SimLab" target="_blank" rel="noreferrer">
              GitHub Repo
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
    </div>
  );
}
