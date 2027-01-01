# Cyber Threat News Dashboard (`ThreatWatch`)

[![Live Demo](https://img.shields.io/badge/Live%20Demo-cyber--threat--news--dashboard.vercel.app-2563eb?logo=vercel&logoColor=white)](https://cyber-threat-news-dashboard.vercel.app)
[![CI](https://github.com/M-Nareshkumar-tech/cyber-threat-news-dashboard/actions/workflows/ci.yml/badge.svg)](https://github.com/M-Nareshkumar-tech/cyber-threat-news-dashboard/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Python 3.12+](https://img.shields.io/badge/Python-3.12+-3776AB?logo=python&logoColor=white)](https://www.python.org/)
[![FastAPI](https://img.shields.io/badge/FastAPI-0.115+-009688?logo=fastapi&logoColor=white)](https://fastapi.tiangolo.com/)
[![React 18](https://img.shields.io/badge/React-18-61DAFB?logo=react&logoColor=black)](https://react.dev/)
[![TypeScript](https://img.shields.io/badge/TypeScript-5-3178C6?logo=typescript&logoColor=white)](https://www.typescriptlang.org/)
[![STIX 2.1](https://img.shields.io/badge/CTI-STIX%202.1-0f172a)](https://oasis-open.github.io/cti-documentation/)
[![OWASP Top 10](https://img.shields.io/badge/Security-OWASP%20Top%2010-16a34a)](https://owasp.org/www-project-top-ten/)

An enterprise-grade, full-stack **SOC Threat Intelligence Platform** built by **Naresh Kumar M** (B.E. Computer Science & Engineering).

It aggregates **52 verified official cybersecurity RSS feeds** in parallel (`1,290+` live alerts), enriches CVEs live against **CISA KEV** & **FIRST.org EPSS**, correlates duplicate stories across sources, tracks **23 major threat actor campaigns**, maps alerts to **MITRE ATT&CK**, exports **OASIS STIX 2.1** bundles, enforces **OWASP Top 10** security hardening, and includes a multimodal **Gemini AI Threat Copilot**.

> **Live Demo:** [https://cyber-threat-news-dashboard.vercel.app](https://cyber-threat-news-dashboard.vercel.app) *(first load may take ~30s while the free-tier Render backend wakes up)*
>
> **Safe & Compliant:** Performs passive aggregation of public cybersecurity RSS feeds and official vulnerability catalogs only. Zero active scanning, zero exploitation, and zero hardcoded secrets.

---

## System Architecture

```mermaid
flowchart LR
    A["52 Official RSS Feeds<br/>(CERTs, Labs & News)"] -->|Parallel HTTPX + Feedparser| B["FastAPI Ingestion Engine"]
    K["CISA KEV & FIRST.org EPSS<br/>Public APIs"] -->|TTL Cached Enrichment| B
    B --> C["Context-Aware Classifier<br/>(3.5× Headline · Historical Discount)"]
    C --> D[("SQLite / PostgreSQL 16<br/>+ Security Audit Log")]
    D --> E["REST API + GZip + SlowAPI<br/>JWT Auth · SSRF-Safe Webhooks"]
    E --> F["React + TypeScript + Vite<br/>(Mobile & Desktop SOC UI)"]
    E --> G["Gemini AI Copilot<br/>(Vision, Voice & MITRE/Sigma)"]
    E --> H["Exports<br/>CSV · Markdown/PDF · STIX 2.1"]
```

---

## Key Capabilities

### Threat Intelligence & Correlation
- **52 Verified Live Sources:** National CERTs (`NCSC UK`, `CERT-EU`, `CERT-Bund Germany`, `Canadian Cyber Centre`, `JPCERT/CC`), Big-Tech/Cloud (`Google Threat Intel`, `Google Project Zero`, `Microsoft Security`, `AWS Security`, `GitHub Security`, `Cloudflare`), elite research labs (`Zero Day Initiative`, `Elastic Security Labs`, `Wiz Research`, `Unit 42`, `Cisco Talos`, `Check Point`, `CrowdStrike`, `SentinelOne`, `Rapid7`, `Tenable`, `Huntress`, `Qualys`, `Sysdig`, `Binarly`, `Trail of Bits`, `Red Canary`, `FortiGuard`, `Proofpoint`, `Sekoia`), and trusted security news (`The Hacker News`, `BleepingComputer`, `SecurityWeek`, `Krebs on Security`, `Dark Reading`, `The Record`, `CyberScoop`, `Wired Security`, `Ars Technica`, and more).
- **Zero-Crash Offline Resilience:** Automatically falls back to a curated local sample JSON dataset when offline (`Live` / `Sample` status pill).
- **Context-Aware Classification Engine:** Weights headlines `3.5×` above active summary text, discounts historical references (`0.15×`), separates `Informational` / `Spyware` / active threats, and generates transparent *"Why This Alert Was Flagged"* explanations plus category-specific triage steps.
- **Live Multi-Source Story Clustering:** Automatically collapses duplicate reports sharing exact CVE IDs or high headline similarity into single expandable incident clusters (`N sources · M reports`).
- **Live CISA KEV + FIRST.org EPSS Enrichment:** Checks CVEs inside the `Threat Drawer` against CISA's real **Known Exploited Vulnerabilities** catalog and displays **EPSS 30-day exploit probability %**, vendor remediation deadline, and ransomware campaign status.
- **Threat Actors & Campaigns Tracker:** Automatically correlates **23 major APTs, ransomware gangs, and malware families** (`LockBit`, `Akira`, `Cl0p`, `Lazarus Group`, `APT28`, `APT29`, `Volt Typhoon`, `Scattered Spider`, `Lumma Stealer`, etc.) into live dossiers with confidence scores.
- **Interactive MITRE ATT&CK Heatmap Matrix:** Maps real alerts across **8 Enterprise tactics × 32 techniques** with `All` / `High Only` filtering and inline incident inspection.
- **`My Stack` Exposure Matcher:** Word-boundary regex matcher highlighting alerts affecting your configured technologies (persisted per-user in DB, `localStorage` fallback for guests).
- **Incident Watchlist & SSRF-Safe Alert Rules:** Automated keyword/CVE/stack rules evaluated on every live sync with **In-App**, **Discord/Slack/JSON Webhook**, and **Email Digest Queue** channels.
- **Automated IOC Explorer:** Extracts copyable CVEs, IPv4s, domains, and MD5/SHA-256 hashes across all alerts.

### AI Threat Copilot & Detection Engineering
- **Multimodal Threat Copilot:** Supports **Google Gemini (`gemini-3.5-flash-lite`)** with grounded local SQLite fallback, **multi-image upload** (up to 3 images, drag/drop & paste), **live voice input (`EN` / `TA` / `HI`)**, Read Aloud, and `Concise` / `Detailed` / `Executive` modes.
- **One-Click `Map to MITRE & Sigma`:** Generates structured **MITRE ATT&CK** tactics/techniques, draft **Sigma YAML** detection rules, and **KQL** hunting queries.

### Executive UI & Performance
- **Calm `90/7/3` Steel Blue Design System:** Dark Mode (default) + Light Mode toggle, `Space Grotesk` + `Plus Jakarta Sans` + `JetBrains Mono` (`tabular-nums`).
- **Fully Mobile-Responsive:** Single-line mobile app bar, `2×2` KPI & action grids, auto-`Cards` view on phones, `100dvh` keyboard-safe drawers, safe-area inset support.
- **Fast & Smooth:** Backend **GZip compression** (compressing `1.61 MB` `/api/threats` JSON), Vite `manualChunks` vendor splitting (`73%` smaller app bundle), and `useMemo`-optimized filtering.
- **CTI Exports:** **CSV Threat Brief** (formula-injection safe), **Executive Brief** (Markdown/PDF), and **OASIS STIX 2.1 JSON Bundle**.

---

## Security Controls (OWASP Top 10 Aligned)

| Control | Implementation |
|---|---|
| **Auth & Passwords** | `bcrypt` (12 rounds) + JWT Bearer (`HS256`, expiry + `401` auto-logout) |
| **Secret Fail-Safe** | Server refuses PostgreSQL startup without explicit `SECRET_KEY` |
| **Access Control** | Per-user JWT isolation on Bookmarks, `My Stack`, `Alert Rules`, & `Notifications` |
| **Rate Limiting** | `SlowAPI` (`Auth 10/m`, `Sync 5/m`, `Export 15/m`, `AI 20/m`) with Nginx real-IP forwarding |
| **SSRF Protection** | Blocks `localhost`, loopback, private/link-local IPs, DNS-resolved private hosts, & redirects |
| **Injection & XSS** | SQLAlchemy ORM, CSV formula prefix neutralization, HTML tag stripping, React escaping |
| **Security Headers** | `X-Content-Type-Options`, `X-Frame-Options: DENY`, `Referrer-Policy`, `Permissions-Policy`, `CSP`, `HSTS` |
| **Audit Logging** | Durable `security_events` table logging `login_failed`, `login_success`, `user_registered`, & `429` hits |
| **CI Testing** | Automated GitHub Actions running `pytest` + `tsc -b && vite build` on every push & PR |

---

## Screenshots

> Add your latest **Dark Mode Overview**, **MITRE ATT&CK Heatmap**, **Campaigns Dossier**, and **Mobile View** captures in `docs/screenshots/` and link them here!

---

## Quick Start

### Option A — Local Windows (SQLite, Zero Extra Setup)

**Terminal 1 — Backend (FastAPI):**
```powershell
cd backend
python -m venv venv
.\venv\Scripts\Activate.ps1
pip install -r requirements.txt
uvicorn app.main:app --reload --host 127.0.0.1 --port 8000
```
- API Docs: `http://127.0.0.1:8000/docs`
- Optional Gemini AI: copy `.env.example` to `backend/.env` and set `GEMINI_API_KEY`.

**Terminal 2 — Frontend (Vite, Desktop + Wi-Fi Mobile):**
```powershell
cd frontend
npm.cmd install
npm.cmd run dev -- --host
```
- Desktop: `http://localhost:5173`
- Mobile (same Wi-Fi): open the **Network** URL shown in Vite (`http://<your-ip>:5173`).

### Option B — Production Docker Compose (PostgreSQL 16 + Nginx)

```powershell
copy .env.example .env
python -c "import secrets; print(secrets.token_urlsafe(48))"
# Set SECRET_KEY and POSTGRES_PASSWORD in .env, then:
docker compose up --build -d
```
- App: `http://localhost` · API Health: `http://localhost/api/health`

### Run Automated Tests
```powershell
cd backend
.\venv\Scripts\pytest.exe -v
```

---

## License

Released under the [MIT License](LICENSE) © 2026 **Naresh Kumar M**.
