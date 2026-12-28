# Cyber Threat News Dashboard

An enterprise-grade, full-stack cybersecurity threat intelligence platform built by **Naresh Kumar M** (B.E. Computer Science & Engineering).

It aggregates **18 live public cybersecurity RSS feeds** in parallel (with automatic offline JSON fallback), classifies alerts with an **explainable rule-based engine**, extracts **IOCs** (CVEs, IPs, domains, hashes), secures private per-user watchlists with **JWT Authentication (`bcrypt`)**, supports both **PostgreSQL** and local **SQLite**, enforces **API rate limiting**, and ships with a full **Docker Compose** deployment stack.

> **Safe & Compliant:** Performs passive aggregation of public cybersecurity RSS feeds or local sample data only. Zero active scanning, zero exploitation, zero hardcoded production secrets.

---

## Key Features

- **18 Live Cybersecurity RSS Feeds (Parallel Sync):** Pulls real-time intelligence from The Hacker News, BleepingComputer, SecurityWeek, Krebs on Security, Dark Reading, SANS ISC, Graham Cluley, Help Net Security, Infosecurity Magazine, Schneier on Security, ESET WeLiveSecurity, Malwarebytes Labs, CSO Online, Unit 42, Microsoft Security, GBHackers, ZDNet Security, and Security Affairs — auto-syncing every 3 minutes.
- **Zero-Crash Offline Resilience:** Automatically falls back to a curated local sample dataset when offline, clearly indicated by the header status pill (`Live Feeds` / `Offline Sample Mode`).
- **Explainable Threat Classifier:** Automatically tags each alert with a **Threat Type** (`Ransomware`, `Zero-Day`, `Phishing`, `Malware`, `CVE`, `Data Breach`) and **Severity** (`High`, `Medium`, `Low`) plus the matched keyword and reasoning.
- **Automated IOC Extractor:** Parses live alerts inside the **Threat Detail Drawer** to surface copyable **CVE IDs**, **IPv4 addresses**, **domains**, and **MD5/SHA-256 hashes**.
- **Enterprise SOC UI:**
  - Deep slate/navy Dark Mode (default) + crisp Light Mode toggle
  - `Space Grotesk` + `Plus Jakarta Sans` + `JetBrains Mono` typography
  - Live scrolling **Threat Ticker**, **UTC Mission Telemetry Strip** (`Focus Mode`), **Threat Posture Gauge (0–100 Index)**, **Live Signal Radar**, **Threat Type × Severity Correlation Heatmap**, **Source Health Strip**, and **Trending Threat Vectors Cloud**
  - Interactive **Recharts** visualizations, **Table / Card Grid** toggle with smooth Load More pagination, **`Ctrl+K` Command Palette**, `/` search shortcut, and `Esc` drawer close
- **Enterprise Backend Security & Scale:**
  - **JWT Auth (`bcrypt`) + Per-User Bookmarks:** Isolated private watchlists with graceful `401` session expiry handling.
  - **PostgreSQL / SQLite Dual Engine:** Automatic PostgreSQL pooling via `DATABASE_URL`; zero-config local SQLite fallback for Windows dev.
  - **JWT Secret Fail-Safe:** Enforces explicit `SECRET_KEY` when running against PostgreSQL.
  - **API Rate Limiting (`slowapi`):** Protects `/api/sync`, `/api/auth/*`, and `/api/export/csv` using real client IP headers (`X-Forwarded-For` / `X-Real-IP`) forwarded by Nginx.
  - **Docker Ready:** Multi-stage Nginx + React build, non-root FastAPI container, PostgreSQL 16 service, healthchecks, and `.env.example`.

---

## Architecture

```text
cyber-threat-news-dashboard/
├── backend/
│   ├── app/
│   │   ├── main.py              # FastAPI app, CORS, SlowAPI rate limiter, live startup sync
│   │   ├── config.py            # Env config, PG/SQLite URL normalization, SECRET_KEY fail-safe
│   │   ├── security.py          # bcrypt hashing, JWT tokens, auth dependencies
│   │   ├── limiter.py           # Real-IP-aware SlowAPI limiter
│   │   ├── database.py          # SQLAlchemy engine (PostgreSQL pool / SQLite fallback)
│   │   ├── models.py            # User, ThreatAlert, UserBookmark, SyncState
│   │   ├── schemas.py           # Pydantic request/response models
│   │   ├── routers/
│   │   │   ├── auth.py          # /api/auth/register, /login, /me
│   │   │   ├── feeds.py         # /api/threats, /sources, /status, /sync
│   │   │   ├── bookmarks.py     # JWT-protected per-user /api/bookmarks
│   │   │   ├── analytics.py     # /api/analytics KPIs & chart series
│   │   │   └── export.py        # /api/export/csv Threat Brief stream
│   │   └── services/
│   │       ├── classifier.py    # Explainable keyword classification engine
│   │       └── rss_parser.py    # 18-feed parallel RSS ingestion + offline fallback
│   ├── Dockerfile
│   └── requirements.txt
├── frontend/
│   ├── src/
│   │   ├── components/          # Sidebar, Header, ThreatTicker, LiveTelemetryBar, ThreatPostureBar,
│   │   │                        # KpiCards, Charts, SocRadarWidget, ThreatHeatmap, SourceHealthStrip,
│   │   │                        # TrendingVectors, FilterBar, ThreatTable, ThreatDrawer, CommandPalette, AuthModal
│   │   ├── pages/               # AnalyticsPage, AboutPage
│   │   ├── services/api.ts      # Typed REST client with JWT + graceful 401 handler
│   │   ├── utils/iocExtractor.ts
│   │   └── types/threat.ts
│   ├── Dockerfile
│   └── nginx.conf               # SPA routing + /api proxy with X-Real-IP / X-Forwarded-For
├── docker-compose.yml           # PostgreSQL 16 + FastAPI + Nginx stack
├── .env.example
├── .gitignore
└── README.md
```

---

## Quick Start — Option A: Local Windows (SQLite, Zero Extra Setup)

### Terminal 1 — Backend (FastAPI)
```powershell
cd backend
python -m venv venv
.\venv\Scripts\Activate.ps1
pip install -r requirements.txt
uvicorn app.main:app --reload --host 127.0.0.1 --port 8000
```
- API Docs: `http://127.0.0.1:8000/docs`
- Uses local `cyber_threats.db` automatically when `DATABASE_URL` is unset.

### Terminal 2 — Frontend (Vite)
```powershell
cd frontend
npm.cmd install
npm.cmd run dev
```
- Dashboard: `http://localhost:5173`

*(Use `npm install` / `npm run dev` directly if PowerShell script execution is enabled on your machine.)*

---

## Quick Start — Option B: Production Docker Compose (PostgreSQL 16)

1. Copy the environment template and set a strong `SECRET_KEY` and `POSTGRES_PASSWORD`:
   ```powershell
   copy .env.example .env
   python -c "import secrets; print(secrets.token_urlsafe(48))"
   ```
2. Launch the full stack (**PostgreSQL + FastAPI + Nginx**):
   ```powershell
   docker compose up --build -d
   ```
3. Open `http://localhost` (API available at `http://localhost/api/health`).
4. Stop cleanly:
   ```powershell
   docker compose down
   ```

---

## Key API Endpoints

| Method | Endpoint | Auth | Rate Limit | Description |
| :--- | :--- | :--- | :--- | :--- |
| `GET` | `/api/health` | Public | Default | Health check & active DB engine |
| `POST` | `/api/auth/register` | Public | `10/min` | Create analyst account, returns JWT |
| `POST` | `/api/auth/login` | Public | `10/min` | Sign in, returns JWT |
| `GET` | `/api/auth/me` | Bearer JWT | Default | Current user profile |
| `GET` | `/api/threats` | Optional JWT | Default | Search, filter, sort live alerts |
| `POST` | `/api/sync` | Public | `5/min` | Sync 18 live public RSS feeds |
| `GET` | `/api/bookmarks` | Bearer JWT | Default | Current user's private bookmarks |
| `POST` | `/api/bookmarks/{id}/toggle` | Bearer JWT | Default | Toggle private bookmark |
| `GET` | `/api/analytics` | Optional JWT | Default | KPIs, distributions, 7-day trend |
| `GET` | `/api/export/csv` | Optional JWT | `15/min` | Export filtered CSV Threat Brief |

---

## Author

**Naresh Kumar M** — B.E. Computer Science & Engineering
