<div align="center">
  <img src="https://img.shields.io/badge/VulneraX-v2.3.1-f43f5e?style=for-the-badge&logo=shield&logoColor=white" alt="VulneraX v2.3.1" />
  <h1>VulneraX</h1>
  <p><b>AI-Powered Web Application Security Scanner &amp; Desktop Assessment Platform</b></p>

  <p>
    <img src="https://img.shields.io/badge/React-19-61DAFB?logo=react&logoColor=black" alt="React 19" />
    <img src="https://img.shields.io/badge/Vite-8-646CFF?logo=vite&logoColor=white" alt="Vite 8" />
    <img src="https://img.shields.io/badge/Tailwind_CSS-4-06B6D4?logo=tailwindcss&logoColor=white" alt="Tailwind CSS 4" />
    <img src="https://img.shields.io/badge/FastAPI-0.115+-009688?logo=fastapi&logoColor=white" alt="FastAPI" />
    <img src="https://img.shields.io/badge/Python-3.11+-3776AB?logo=python&logoColor=white" alt="Python 3.11+" />
    <img src="https://img.shields.io/badge/Gemini_AI-2.5_Flash-8E75B2?logo=googlegemini&logoColor=white" alt="Gemini 2.5 Flash" />
    <img src="https://img.shields.io/badge/Windows_Desktop-PyWebView-0078D6?logo=windows&logoColor=white" alt="Windows Desktop" />
  </p>
</div>

---

## Overview

**VulneraX v2.3.1** is a full-stack web application security assessment platform combining automated reconnaissance, a **15-module DAST vulnerability scanner engine**, real-time WebSocket telemetry, **Google Gemini AI** analysis and patch generation, interactive attack graph visualization, and native **Windows desktop packaging**.

Available both as a **local web application** (FastAPI + React 19) and as a standalone **Windows Desktop application** (PyWebView + PyInstaller + Inno Setup installer).

---

## Architecture

```mermaid
flowchart LR
    UI["React 19 SPA\n(Three.js Cyber Orb + React Flow Graph)"]
    API["FastAPI Backend (v2.3.1)\nREST + WebSockets + JWT Auth"]
    DB["SQLite (SQLAlchemy Async)\nUsers & Scan History"]
    RECON["9-Phase Recon Pipeline\nDNS, Ports, Banners, Fingerprint,\nHeaders, Cookies, SSL/TLS, Crawl"]
    DAST["15 Modular DAST Scanners\n(backend/scanners/registry.py)"]
    AI["Google Gemini AI (2.5 Flash)\nRemediation, Port & SSL Analysis"]
    REP["Report Exporter\nPDF, HTML, CSV, JSON"]
    DESK["Windows Desktop\nPyWebView + PyInstaller + Inno Setup"]

    UI <-->|"REST & WS"| API
    API <--> DB
    API --> RECON --> DAST
    API --> AI
    API --> REP
    DESK -.->|"embeds"| API
    DESK -.->|"serves"| UI
```

---

## Key Features

### 9-Phase Automated Scan Pipeline
1. **DNS Lookup & WHOIS** — IPv4/IPv6 (`A`/`AAAA`), `MX`, `NS`, `TXT`, registrar, and geolocation country lookup.
2. **Port Scanning & Banner Grabbing** — Uses Nmap (`-sT --top-ports 100`) when installed with automatic async TCP socket fallback across 100 common ports, flagging exposed high-risk services (Telnet, FTP, Redis, MongoDB, MySQL, PostgreSQL, MSSQL, RDP, VNC, SMB, Elasticsearch, Memcached, etc.).
3. **Technology Fingerprinting** — Identifies web servers, CMS platforms, backend languages, and frontend frameworks from headers, meta tags, HTML patterns, and script sources.
4. **HTTP Security Header Audit** — Evaluates `CSP`, `HSTS`, `X-Frame-Options`, `X-Content-Type-Options`, `Permissions-Policy`, and `Referrer-Policy` for presence and weak directives.
5. **Cookie Security Analysis** — Audits `Set-Cookie` headers for `HttpOnly`, `Secure`, and `SameSite` flags.
6. **SSL/TLS & X.509 Inspection** — Negotiated TLS version and cipher checks, deprecated TLS 1.0/1.1 probing, and full DER X.509 certificate decoding via `cryptography` (issuer, subject, SANs, expiry, self-signed, and hostname mismatch detection).
7. **Web & SPA Crawling** — Discovers links, forms, query params, numeric path IDs, and API routes. Uses Playwright headless Chromium (when installed) merged with the built-in `httpx` + BeautifulSoup crawler.
8. **Vulnerability Testing** — Runs all **15 modular DAST scanners** concurrently alongside sensitive file exposure probing (`.env`, `.git/HEAD`, `.git/config`, `wp-config.php`, `config.php`, `phpinfo.php`, `.htaccess`, `server-status`, `web.config`, `backup.zip`, `robots.txt`, `security.txt`).
9. **Risk Scoring** — Computes a weighted 0–100 security posture score across Critical, High, Medium, Low, and Info findings.

### 15 Modular DAST Scanners
| Group | Scanner Module | Category |
|---|---|---|
| **Injection & RCE** | `SQLiScanner` | `sqli` |
| | `CommandInjectionScanner` | `command_injection` |
| | `XSSScanner` (Reflected) | `xss` |
| | `StoredXSSScanner` | `stored_xss` |
| | `CRLFInjectionScanner` | `crlf_injection` |
| **Access Control & Traversal** | `IDORScanner` | `idor` |
| | `TraversalScanner` | `traversal` |
| | `SSRFScanner` | `ssrf` |
| **Upload, CSRF & Redirect** | `FileUploadScanner` | `file_upload` |
| | `CSRFScanner` | `csrf` |
| | `OpenRedirectScanner` | `redirect` |
| **Infrastructure & Config** | `HTTPSmugglingScanner` | `http_smuggling` |
| | `SubdomainTakeoverScanner` | `subdomain_takeover` |
| | `CORSMisconfigScanner` | `cors_misconfig` |
| **Cryptographic** | `JWTWeaknessScanner` | `jwt_weakness` |

### AI-Powered Threat Intelligence (Google Gemini `gemini-2.5-flash`)
- **AI Remediation & Patch Lab** — Generates structured root-cause analysis, step-by-step remediation instructions, patched code snippets, and verification guidance per finding.
- **AI Port Analysis** — Assesses safety, risk level, attacker exploitation paths, and hardening/firewall steps for every discovered open port.
- **AI SSL/TLS Audit** — Issues an A+ to F letter grade, executive summary, issue-by-issue exploit breakdowns, and actionable TLS hardening recommendations.
- Configure your Gemini API key via `.env` or directly in **Settings → API Keys**.

### Platform, Visualization & Desktop Capabilities
- **Real-Time Telemetry** — Authenticated WebSocket updates (`/ws/scan/{scan_id}?token=<jwt>`) with polling fallback, abort-in-flight cancellation, and **Active Scans** live progress view.
- **Authenticated Scanning** — Pass custom JSON HTTP headers and session cookies directly from the scan form.
- **Interactive Attack Graph** — Directed topology (`@xyflow/react` + `@dagrejs/dagre`) linking target, headers, SSL/TLS, open ports, and clustered vulnerabilities with clickable detail drawers.
- **3D Cyber Sentinel UI** — React 19, Tailwind CSS 4, custom GLSL Three.js mascot orb, Framer Motion, GSAP particle effects, Chart.js radar spectrum, Canvas risk gauge, and dark/light theme support.
- **One-Click Report Exports** — Download styled **PDF** (`fpdf2`), **HTML** (Jinja2 auto-escaped template), **CSV**, and **JSON** reports.
- **Auth & Security Controls** — Bcrypt password hashing, password strength enforcement, JWT auth (`HS256`, 24h / 30d remember-me), profile & password management, forgot/reset password flow (SMTP or console fallback), rate limiting (3 scans/min/IP), private/loopback IP SSRF guards, security response headers, and path-traversal-safe SPA serving.
- **Windows Desktop App** — Embedded FastAPI server + PyWebView EdgeChromium window, single-instance mutex, native file dialogs, custom right-click context menu, PyInstaller bundle, and Inno Setup installer (`VulneraX_Setup.exe`).

---

## Technology Stack

| Layer | Technologies |
|---|---|
| **Frontend** | React 19, Vite 8, React Router 7, Tailwind CSS 4, Three.js, `@react-three/fiber`, `@react-three/drei`, `@xyflow/react`, `@dagrejs/dagre`, Chart.js, Framer Motion, GSAP, Radix UI, Lucide React, Axios, React Markdown |
| **Backend** | Python 3.11+, FastAPI, Uvicorn, Pydantic v2, SQLAlchemy 2 (Async), `aiosqlite` (optional `asyncpg` / Alembic), PyJWT, `bcrypt`, `cryptography`, Celery/Redis (optional) |
| **Scanner Engine** | `httpx`, `aiohttp`, `beautifulsoup4`, `python-nmap` (with raw async socket fallback), `dnspython`, `python-whois`, Playwright (optional) |
| **AI & Reporting** | Google GenAI SDK (`google-genai`, `gemini-2.5-flash`), `fpdf2`, `Jinja2`, `Pillow` |
| **Desktop & Packaging** | PyWebView (`pywebview`), PyInstaller (`vulnerax.spec`), Inno Setup 6 (`setup.iss`) |
| **Testing & Lint** | `pytest`, `pytest-asyncio`, Vitest, React Testing Library, `oxlint` |

---

## Project Structure

```text
vulnerax/
├── backend/
│   ├── api/                 # auth.py, scan.py, ws_scan.py
│   ├── core/                # endpoint, evidence, finding, scanner_context, verifier, security, email, celery_app
│   ├── scanner/             # dns_lookup, port_scanner, banner, fingerprint, headers, cookies,
│   │                        # ssl_scan, crawler, crawler_playwright, sensitive_files, risk_score, report
│   ├── scanners/            # base.py, registry.py, and all 15 modular DAST scanners
│   ├── templates/           # Jinja2 HTML report template
│   ├── tests/               # test_benchmark.py, test_benchmark_live.py, test_api_and_features.py
│   ├── database.py          # SQLAlchemy async models & persistence helpers
│   ├── models.py            # Pydantic request/response & report schemas
│   ├── main.py              # FastAPI entrypoint (API + desktop SPA serving)
│   ├── tasks.py             # Optional Celery task wrapper
│   ├── create_user.py       # CLI user creator helper
│   ├── seed_admin.py        # CLI admin credential setter
│   ├── requirements.txt     # Backend dependencies
│   └── Dockerfile
├── frontend/
│   ├── public/              # Favicons & static icons
│   ├── src/
│   │   ├── api/             # client.js, websocket.js
│   │   ├── components/      # AttackGraph, CyberOrb3D, PortTable, HeadersPanel, CookiePanel,
│   │   │                    # SSLPanel, VulnPanel, RemediationPanel, RiskChart, RiskGauge,
│   │   │                    # ScanForm, ScanProgress, QuickInfo, Topbar, ContextMenu, ui/
│   │   ├── lib/             # AuthContext.jsx, utils.js
│   │   ├── pages/           # Landing, Dashboard, Websites, History, Settings,
│   │   │                    # Login, Register, ForgotPassword, ResetPassword
│   │   ├── test/            # Vitest setup & mocks
│   │   ├── utils/           # helpers.js
│   │   └── App.jsx          # Router & auth shell
│   ├── package.json
│   ├── vite.config.js
│   └── Dockerfile
├── build_desktop.py         # Frontend build + PyInstaller + Inno Setup orchestrator
├── main_desktop.py          # PyWebView desktop application entrypoint
├── requirements_desktop.txt # Desktop Python dependencies
├── vulnerax.spec            # PyInstaller build specification
├── setup.iss                # Portable Inno Setup 6 installer script (VulneraX_Setup.exe)
├── setup.ps1                # Windows PowerShell setup / verify / launch / installer script
├── setup.bat                # Double-click Windows launcher wrapper
├── setup.sh                 # Linux/macOS setup / verify / launch script
├── .env.example             # Environment variable template
├── vulnerax.ico             # Application icon
└── README.md
```

---

## Getting Started

### Prerequisites
- **Python 3.11+**
- **Node.js 18+** & **npm**
- **Nmap** *(optional — enables Nmap port scanning; falls back to async sockets if absent)*
- **Google Gemini API Key** *(optional — required only for AI Remediation, Port & SSL Analysis; get one from [Google AI Studio](https://aistudio.google.com/apikey))*
- **Inno Setup 6** *(optional — only needed to compile `VulneraX_Setup.exe` on Windows)*

### Quick Start (Recommended)

#### Windows (One-Click or PowerShell)
Double-click **`setup.bat`** to install dependencies and launch both servers, or use **`setup.ps1`**:
```powershell
git clone https://github.com/AryanISSEI/vulneraX.git
cd vulneraX

.\setup.ps1                 # Install backend venv + frontend packages + backend/.env
.\setup.ps1 -Run            # Launch backend (127.0.0.1:8000) & frontend (localhost:5173)
.\setup.ps1 -Verify         # Run all backend & frontend tests, lint, and build
.\setup.ps1 -Desktop        # Install PyWebView desktop dependencies
.\setup.ps1 -BuildInstaller # Build dist\VulneraX\VulneraX.exe & dist\VulneraX_Setup.exe
```

#### Linux / macOS
```bash
git clone https://github.com/AryanISSEI/vulneraX.git
cd vulneraX
chmod +x setup.sh

./setup.sh --run            # Setup & launch backend + frontend
./setup.sh --verify         # Run full test suite, lint, and build
```

> **Default Local Login:** On first run, `database.py` initializes SQLite in `%APPDATA%\VulneraX\vulnerax_v2.db` (Windows) or `~/.vulnerax/vulnerax_v2.db` (Linux/macOS) and seeds a default `admin` / `admin` account for local convenience. Register a strong account or update the password immediately in **Settings → Security**.

### Manual Setup

```bash
# Backend
cd backend
python -m venv .venv
# Windows: .venv\Scripts\activate  |  Linux/macOS: source .venv/bin/activate
pip install -r requirements.txt
uvicorn main:app --host 127.0.0.1 --port 8000 --reload

# Frontend (in a second terminal)
cd frontend
npm install
npm run dev
```

*(Optional)* Enable headless Chromium SPA crawling:
```bash
pip install playwright
playwright install chromium
```

### Desktop Mode & Windows Installer (`VulneraX_Setup.exe`)

```powershell
# Run directly from source in a PyWebView native window
pip install -r requirements_desktop.txt
cd frontend; npm run build; cd ..
python main_desktop.py

# Package standalone folder (dist\VulneraX\) + Inno Setup installer (dist\VulneraX_Setup.exe)
pip install pyinstaller
python build_desktop.py --installer
```

### Docker
```bash
# Backend
docker build -t vulnerax-backend ./backend
docker run -p 8000:8000 -e GEMINI_API_KEY="your-key" vulnerax-backend

# Frontend
docker build -t vulnerax-frontend ./frontend
docker run -p 5173:5173 vulnerax-frontend
```

---

## Configuration

Copy `.env.example` to `backend/.env` (created automatically by `setup.ps1` / `setup.sh`):

| Variable | Default | Purpose |
|---|---|---|
| `GEMINI_API_KEY` | *(unset)* | Google Gemini key for AI features (also configurable in UI under **Settings → API Keys**) |
| `JWT_SECRET` | *(auto-generated)* | HS256 signing secret (persisted in `AppData/VulneraX/jwt_secret` if unset) |
| `DATABASE_URL` | SQLite in AppData | Override database connection string (e.g., PostgreSQL with `asyncpg`) |
| `SMTP_SERVER` / `SMTP_PORT` | *(unset)* / `587` | SMTP server for password reset emails (logs link to console when unset) |
| `SMTP_USERNAME` / `SMTP_PASSWORD` | *(unset)* | SMTP authentication credentials |
| `FROM_EMAIL` / `REPLY_TO_EMAIL` | *(unset)* | Email headers for password resets |
| `VULNERAX_BASE_URL` | `http://localhost:5173` | Frontend URL used in password reset links |
| `REDIS_URL` | `redis://localhost:6379/0` | Optional Celery/Redis broker URL |

---

## Verification & Testing

```powershell
# 1. Scanner capability matrix (15 registered scanners covering V01-V10)
backend\.venv\Scripts\python.exe backend\tests\test_benchmark.py

# 2. Live in-memory DAST benchmark (10/10 vulnerability detections)
backend\.venv\Scripts\python.exe backend\tests\test_benchmark_live.py

# 3. Backend API, Auth, SSL DER parsing, Risk Score, Reports & WebSocket tests
backend\.venv\Scripts\python.exe -m pytest backend\tests\test_api_and_features.py -v

# 4. Frontend tests, linter, and production build
cd frontend
npm test
npm run lint
npm run build
```

Or run every check in one command: `.\setup.ps1 -Verify` (Windows) / `./setup.sh --verify` (Linux/macOS).

---

## Disclaimer

VulneraX is built strictly for **authorized security assessments, defensive testing, and educational use**. Only scan systems, domains, and networks for which you hold explicit written permission.
