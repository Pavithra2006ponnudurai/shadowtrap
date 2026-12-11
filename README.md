# SHADOWTRAP 2.0

A local, defensive cyber-deception and threat-monitoring platform. Simulated decoy endpoints record who touches them, a transparent rule-based detector scores each request from 0 to 100 and explains why, and the results feed a live dashboard, alerts, attacker profiles, honeytoken monitoring and forensic reports (CSV and PDF).

Python + Flask + SQLite. Runs on Windows (and anywhere Python runs). Listens on **127.0.0.1 only**.

## Quick start (Windows)

1. Install Python 3.9 or newer from python.org. Tick **Add python.exe to PATH**.
2. Double-click `run.bat`. It checks Python, creates `.venv`, installs dependencies, and starts the app.
3. Open **http://127.0.0.1:5000**.

Manual start, from this folder:

```
python -m venv .venv
.venv\Scripts\activate
pip install -r requirements.txt
python app.py
```

The database (`data/shadowtrap.db`) is created automatically on first start. Delete it to reset everything.

On first launch the dashboard is empty. Either visit some decoys (see `DEMO_GUIDE.md`) or press **Load simulated demo data**. Simulated events carry a **SIM** badge everywhere, use reserved documentation IP ranges (198.51.100.0/24, 203.0.113.0/24, 192.0.2.0/24), and can be hidden or removed at any time in Settings.

## What is in the box

| Page | What it does |
|---|---|
| Dashboard | Threat posture, totals by risk level, unique sources, honeytoken triggers, attack timeline (1h / 24h / 7d), risk distribution, top endpoints, recent suspicious events. Refreshes every 5 s from the database. |
| Honeypots | The 9 decoys, base risk, hit counts, enable/disable switch, "send test request". |
| Incidents | Search and filter (risk, type, date range, source IP, free text), pagination, CSV export of the current filter, per-incident detail with the full score breakdown. |
| Attacker profiles | One profile per source: first/last seen, request count, top endpoints, methods, suspicious count, profile risk, pseudonymous fingerprints, event history. |
| Honeytokens | Six fictional demo tokens, where each is planted, trigger counts, trigger log, "Trigger test" buttons. |
| Forensic reports | Filtered CSV, PDF summary, single-incident PDF, per-source event timeline. |
| Settings and about | Detection rules table, privacy rules, simulated data controls, database info. |

Decoys: `/admin`, `/backup`, `/config`, `/api/v1/debug`, `/private`, `/.env`, `/wp-admin`, `/database`, `/server-status` (plus sub-paths such as `/backup/restore_notes.txt`). Any other unknown path is recorded as a low-risk "path probe".

## How detection works (it is not AI)

Detection is a fixed set of rules in `detector.py`. Each rule adds points; the sum is capped at 100:

| Level | Score |
|---|---|
| LOW | 0 to 24 |
| MEDIUM | 25 to 49 |
| HIGH | 50 to 74 |
| CRITICAL | 75 to 100 |

| Signal | Points |
|---|---|
| Decoy endpoint accessed | 10 to 30 (per decoy) |
| Unmapped path | 3 |
| Unusual HTTP method | OPTIONS 8, PUT/PATCH/DELETE 15, non-standard 20, TRACE/CONNECT 25 |
| Burst of requests | 10 / 20 / 30 at 5 / 15 / 30 requests in 60 s |
| Brute-force-like logins | 20 / 30 / 40 at 3 / 6 / 10 login submissions in 5 min |
| Repeated hits on one decoy | 10 (3+ in 10 min) |
| Sweep across decoys | 15 / 25 at 3 / 5 different decoys in 10 min |
| Scanner User-Agent | 20 (sqlmap, nikto, nmap, ...) |
| Scripted or missing User-Agent | 5 / 10 |
| Browser headers missing | 5 |
| Attack pattern in path/query/body | 20 (traversal, SQLi, script, command, JNDI patterns) |
| Oversized body (10 KB+) | 10 |
| Honeytoken presented | 60, and the event score is raised to at least 85 |

Every stored event keeps its full signal list, so the incident page and PDF show exactly which rule added how many points and why.

**Limitations.** Thresholds are hand-chosen, not learned. A slow, low-volume attacker can stay under them. Sources are identified by IP only, so shared or rotating addresses are not linked. The fingerprint (truncated SHA-256 of User-Agent, Accept, Accept-Language, Accept-Encoding) groups similar clients; it is a clue, not an identity. The tool only observes traffic sent to it and performs no scanning, exploitation or outbound calls.

Profile risk = highest event score for that source, plus 1 point per suspicious event (max +10), capped at 100.

## Alerts

Created automatically for: honeytoken triggers, CRITICAL events, HIGH events, and repeated suspicious requests (5+ events scoring 25 or more from one source within 5 minutes, at most one alert per source per 10 minutes). They appear in the bell menu (with unread count and toast notifications) and the dashboard shows a banner when a honeytoken fired in the last 24 hours.

## Security and privacy design

- Binds to `127.0.0.1` only (hard-coded in `config.py`; `debug` is off).
- Passwords are **never stored**. Only form field names and value lengths are kept. A username is kept only if it is a generic name (admin, root, test, ...); otherwise it is `[redacted]`.
- Honeytokens are fictional values (`stk_demo_...`, etc.). Only the token ID is stored when one is triggered, not the submitted value.
- All SQL uses parameter binding. Filters are validated against whitelists; LIKE wildcards are escaped.
- Attacker-controlled text is escaped in HTML (Jinja autoescape, `textContent` in JavaScript), in PDFs (markup escaped), and in CSV (formula-leading characters neutralised).
- Response headers: Content-Security-Policy (scripts and styles from `self` only), X-Content-Type-Options, X-Frame-Options, Referrer-Policy, Permissions-Policy, Cross-Origin policies, `Cache-Control: no-store` on UI and API.
- Management actions require a per-session CSRF token; management pages answer only to `127.0.0.1` / `localhost` Host headers (DNS-rebinding defence).
- No external requests: no CDN scripts, fonts, or APIs. Charts are drawn with built-in SVG code.
- Request bodies are capped at 64 KB.
- Decoy pages carry a small footer and an `X-ShadowTrap-Decoy: simulated` header so nobody mistakes the demo for a real system. Set `DECOY_DISCLOSURE = False` in `config.py` to turn that off.

**Do not expose this app to a network or the internet.** It is a local learning and monitoring tool.

## Project layout

```
app.py            Flask app: pages, JSON API, exports, security headers
config.py         Decoys, honeytokens, thresholds, ports
database.py       SQLite + versioned migrations (schema_version table)
detector.py       Rule-based scoring and explanations
profiler.py       Fingerprints and per-source profiles
honeytoken.py     Token matching and monitoring queries
alerts.py         Alert creation and acknowledgement
reports.py        CSV and PDF generation
modules/          honeypot.py, threat_engine.py, incident_manager.py, demo_data.py
templates/        Jinja templates (7 main pages + detail pages)
static/           CSS and JavaScript (no external dependencies)
tests/            Automated test suite
data/             shadowtrap.db is created here
```

Schema changes: add a new `(version, description, [SQL])` entry to `MIGRATIONS` in `database.py`. Existing databases upgrade on next start; nothing is dropped.

## Tests

```
python -m unittest discover -s tests -v
```

46 tests cover database creation and re-initialisation, every page, every decoy route, event recording, scoring and levels, brute-force escalation, honeytoken triggers, privacy (no stored passwords), search and filters (including hostile input), XSS escaping, alerts and CSRF, demo data, and CSV/PDF exports.

## Troubleshooting

- **Port 5000 already in use:** set `SHADOWTRAP_PORT=5050` before starting (the host stays 127.0.0.1).
- **`python` not found:** reinstall Python with "Add python.exe to PATH", or run `py -3 -m venv .venv`.
- **pip fails:** check internet access for the first install; later runs are offline.
