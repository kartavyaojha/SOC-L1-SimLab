# SOC-L1 SimLab v3.0 — Hands-On Blue Team Triage Lab

> _From learners, for learners. Practice real Tier 1 alert triage, SIEM log pivoting, PowerShell/email artifact decoding, multi-stage campaign correlation, and graded escalation notes without answer spoilers._

![SOC-L1 SimLab v3.0 Banner](assets/social-preview.png)

## Screenshots

| Alert Queue | Investigation Workbench |
| :---: | :---: |
| ![Alert Queue](assets/screenshots/alert-queue.png) | ![Investigation Workbench](assets/screenshots/investigation-workbench.png) |

| SIEM Log Explorer | Scenario Studio |
| :---: | :---: |
| ![SIEM Log Explorer](assets/screenshots/log-explorer.png) | ![Scenario Studio](assets/screenshots/scenario-studio.png) |

## Quick Start

```bash
git clone https://github.com/kartavyaojha/SOC-L1-SimLab.git
cd SOC-L1-SimLab

# 1. Backend setup
python -m venv .venv
# Windows: .venv\Scripts\activate  |  macOS/Linux: source .venv/bin/activate
pip install -r requirements.txt

# 2. Apply database migrations (SQLite default; set DATABASE_URL for PostgreSQL)
alembic upgrade head

# 3. Frontend build (served directly by FastAPI)
cd frontend
npm install
npm run build
cd ..

# 4. Launch platform
uvicorn backend.main:app --host 127.0.0.1 --port 8000
```

Open **http://127.0.0.1:8000** in your browser.

### Development Mode (Hot Reload)

```bash
# Terminal 1 — FastAPI API
uvicorn backend.main:app --reload --port 8000

# Terminal 2 — React + Vite UI (proxies /api -> :8000)
cd frontend && npm run dev
```

Open **http://localhost:5173**.

---

## What's New in v3.0

- **SQLAlchemy 2.0 + Alembic Migrations:** Upgraded from raw `sqlite3` to SQLAlchemy 2.0 ORM with versioned Alembic migrations (`0001_v3_initial_schema`, `0002_v3_hands_on_lab`). Defaults to zero-setup SQLite (`data/simlab.db`) and switches to PostgreSQL via `DATABASE_URL`.
- **Clean High-Density Workbench UI:** Redesigned around a single sticky top bar, scannable Alert Queue **Table** (with **Cards** toggle), `/` search shortcut, slide-over raw log preview drawer (`Esc` to close), and underline evidence tabs.
- **SIEM Log Explorer (`/logs`):** **120+ indexed multi-sensor logs** (correlated alert events + benign background noise across Windows Security `4624/4625/4688/4672`, Sysmon `1/3/10/11/13`, Firewall, EmailGateway, WebProxy, DNSMonitor, ChangeMgmt `CHG-xxxx`, and CloudTrail). Supports `host:`, `user:`, `ip:`, `src:`, `dst:`, `source:`, `event_id:`, `level:`, and free-text search.
- **Interactive Artifact Decoders (`/tools` & Investigation tab):** Offline **Base64 / PowerShell `-EncodedCommand` decoder** (UTF-16LE & UTF-8), **Raw SMTP Email Header Analyzer** (SPF/DKIM/DMARC & `From`/`Return-Path`/`Reply-To` alignment checks), and **IOC Extractor & Defang / Refang utility**.
- **2 Multi-Stage Attack Campaigns:**
  - `CAMP-01: Operation Midnight Invoice` (5 linked stages: spoofed invoice email → encoded PowerShell → LSASS dump → SMB/WinRM lateral movement → HTTPS exfiltration).
  - `CAMP-02: Quiet Perimeter Probe` (4 linked stages including an authorized Nessus `CHG-2025-114` false-positive trap).
- **Non-Spoiler Alerts & Realistic Threat Intel:** Rewrote alert descriptions to neutral SIEM summaries, fixed RFC 5737 TEST-NET lab IPs (`198.51.100.*`, `203.0.113.*`) so they resolve as external AbuseIPDB IPs rather than `Internal RFC1918`, and added deterministic varied VT/AbuseIPDB/Domain scores with gray-area heuristics.
- **Graded Escalation Notes (0–100 Rubric) & Ticket Reopen:** Evaluates submitted analyst notes on Asset, Key IOC, Supporting Evidence, Next Step, and Enrichment Depth—returning coaching tips, an example Tier-2 handoff note, and elapsed triage time. Tickets can be reopened (`DELETE /api/tickets/{id}`), drafts/checklists autosave locally, and IOC lookups persist across reloads (`ioc_lookups`).
- **v3.0 Scenario Studio (`/scenarios`):** Updated 18-column AI Prompt Template supporting campaigns and decoder-ready artifacts, 1-click **Sample CSV** download, forgiving header/alias CSV importer, and single-scenario creation.

---

## Project Structure

```text
SOC-L1-SimLab/
├── alembic/
│   ├── env.py
│   └── versions/
│       ├── 0001_v3_initial_schema.py
│       └── 0002_v3_hands_on_lab.py
├── backend/
│   ├── main.py           # FastAPI app, REST API routes, SPA static serving
│   ├── models.py         # SQLAlchemy 2.0 ORM (alerts, tickets, ioc_lookups, sensor_logs)
│   ├── database.py       # ORM persistence, SIEM query engine, CSV importer, analytics
│   ├── enrichment.py     # Forensics, IOC extraction, RFC 5737-aware Threat Intel, headers
│   ├── log_generator.py  # Correlated multi-sensor logs & background corporate noise
│   ├── playbooks.py      # SOC L1 SOP checklists & triage evaluator
│   ├── rubric.py         # 0–100 escalation note rubric & coaching feedback
│   └── schemas.py        # Pydantic v2 schemas (zero-spoiler public alert models)
├── frontend/
│   └── src/
│       ├── api/          # Typed REST client
│       ├── components/   # Layout shell & severity badges
│       ├── pages/        # Queue, Investigation, LogExplorer, Toolkit, Tickets, Analytics, Scenarios, About
│       ├── styles/       # High-clarity dark workbench CSS
│       ├── types/        # TypeScript domain interfaces
│       └── utils/        # Offline Base64/PowerShell, SMTP header & IOC decoders
├── data/
│   └── alerts.csv        # 34 curated neutral alerts (25 standalone + 2 linked campaigns)
├── tests/
│   └── test_api.py       # Pytest suite (API, migrations, logs, campaigns, rubric, CSV import)
├── alembic.ini
└── requirements.txt
```

---

## Running Tests

```bash
python -m pytest -v
cd frontend && npm run build
```

---

## Custom Alert CSV Schema (v3.0)

```csv
timestamp,source_ip,destination_ip,username,event_type,severity,description,is_false_positive,asset,location,detection_tool,raw_log,mitre_id,mitre_tactic,rationale,campaign_id,campaign_name,campaign_stage
```

The importer (`POST /api/alerts/import`) automatically normalizes header whitespace/casing, maps aliases (`src_ip`, `dst_ip`, `user`, `host`/`hostname`, `log`, `fp`/`false_positive`), parses mixed booleans (`true`/`false`/`1`/`0`/`yes`/`no`), and generates correlated `sensor_logs` for every imported alert.

---

## Builder

- **Kartavya Ojha** — [GitHub](https://github.com/kartavyaojha) | [LinkedIn](https://www.linkedin.com/in/kartavya-ojha) | kartavya9977@gmail.com
- MIT License — always free, for learning and for learners.
