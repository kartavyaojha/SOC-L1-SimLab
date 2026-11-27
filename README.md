# SOC-L1 SimLab v2.0 — Next-Gen Blue Team Triage Platform

> _From learners, for learners. Simulate true-to-life Security Operations alert investigation, documentation, and decision-making in a modern full-stack workbench._

## 🚀 Quick Start (Single-Command Launch)

```bash
git clone https://github.com/kartavyaojha/SOC-L1-SimLab.git
cd SOC-L1-SimLab

# 1. Backend setup
python -m venv .venv
# Windows: .venv\Scripts\activate  |  macOS/Linux: source .venv/bin/activate
pip install -r requirements.txt

# 2. Frontend build (one-time, served directly by FastAPI)
cd frontend
npm install
npm run build
cd ..

# 3. Start the platform
uvicorn backend.main:app --host 127.0.0.1 --port 8000
```

Open **http://127.0.0.1:8000** in your browser.

### Development Mode (Hot Reload)

Run FastAPI and Vite in separate terminals:

```bash
# Terminal 1 — FastAPI API
uvicorn backend.main:app --reload --port 8000

# Terminal 2 — React + Vite UI (proxies /api -> :8000)
cd frontend && npm run dev
```

Open **http://localhost:5173**.

---

## ✨ What's New in v2.0

- **Full-Stack Architecture:** Migrated from Streamlit to **FastAPI + SQLite + React (Vite + TypeScript)** for real client-side routing, clean HTML/CSS, and persistent storage.
- **SOC-1 War Room Queue:** Filter alerts by severity, status (`Open`, `Triaged`, `All`), detection tool, and live keyword search across IPs, users, assets, and MITRE ATT&CK IDs.
- **4-Panel Investigation Workbench:** Dedicated `/investigate/:id` workspace featuring **Forensics & Artifacts** (process trees, file paths, SHA-256 hashes, signers, mail auth headers), **Interactive Threat Intel Lookup** (`POST /api/alerts/{id}/lookup`), **CMDB, Identity & Change Windows (`CHG-xxxx`)**, and a **Correlated Activity Timeline**, alongside actionable SOP Runbook checklists and spoiler-free post-submission debrief feedback.
- **Persistent Progress & Analytics:** Track shift completion, triage accuracy, and breakdowns by severity and event type across sessions, with one-click shift resets.
- **Audit Ticket Log & CSV Export:** Inspect past triage decisions and export shift tickets (`GET /api/tickets/export`).
- **Scenario Studio & AI CSV Importer:** Copy a 1-click **AI Prompt Template** to generate fresh training packs, upload CSVs with forgiving header/alias normalization (`src_ip`, `dst_ip`, `user`, `host`, `log`, `fp`, mixed booleans), or craft single scenarios directly in the UI.

---

## 📁 Project Structure

```text
SOC-L1-SimLab/
├── backend/
│   ├── main.py          # FastAPI app, REST routes, SPA static serving
│   ├── database.py      # SQLite schema, seeding, forgiving CSV importer, analytics
│   ├── enrichment.py    # Deterministic forensics, IOC Threat Intel, CMDB/change context & timelines
│   ├── playbooks.py     # SOC L1 SOP checklists & triage evaluator
│   └── schemas.py       # Pydantic v2 models (spoiler-free public alert schema)
├── frontend/
│   ├── src/
│   │   ├── api/         # Typed REST client
│   │   ├── components/  # Layout shell & severity badges
│   │   ├── pages/       # WarRoom, Investigation, Progress, TicketLog, Scenarios, About
│   │   ├── styles/      # Dark SOC theme CSS
│   │   └── types/       # TypeScript domain interfaces
│   └── vite.config.ts
├── data/
│   └── alerts.csv       # Curated 25-scenario seed dataset (SQLite DB generated at runtime)
├── tests/
│   └── test_api.py      # Pytest suite covering API, persistence, and CSV import
└── requirements.txt
```

---

## 🧪 Running Automated Tests

```bash
pytest -v
cd frontend && npm run build
```

---

## 📄 Custom Alert CSV Schema

`data/alerts.csv` and Scenario Studio CSV uploads support:

```text
timestamp,source_ip,destination_ip,username,event_type,severity,description,is_false_positive,asset,location,detection_tool,raw_log,mitre_id,mitre_tactic,rationale
```

The importer (`POST /api/alerts/import`) automatically normalizes header whitespace/casing, maps common AI-generated aliases (`src_ip`, `dst_ip`, `user`, `host`/`hostname`, `log`, `fp`/`false_positive`), parses mixed booleans (`true`/`false`/`1`/`0`/`yes`/`no`), and safely defaults missing optional fields.

---

## 👨‍💻 Builder

- **Kartavya Ojha** — [GitHub](https://github.com/kartavyaojha) | [LinkedIn](https://www.linkedin.com/in/kartavya-ojha) | kartavya9977@gmail.com
- MIT License — always free, for learning and for learners.
