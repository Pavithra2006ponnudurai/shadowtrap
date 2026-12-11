"""SHADOWTRAP 2.0 configuration.

Everything here is local and static. No secrets are read from, or sent to,
any external service.
"""
import os
import secrets
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent
DATA_DIR = BASE_DIR / "data"
DB_PATH = Path(os.environ.get("SHADOWTRAP_DB", DATA_DIR / "shadowtrap.db"))

APP_NAME = "SHADOWTRAP"
VERSION = "2.0.0"

# The listener is intentionally hard-wired to loopback. Do not change this.
HOST = "127.0.0.1"
PORT = int(os.environ.get("SHADOWTRAP_PORT", "5000"))
ALLOWED_UI_HOSTNAMES = {"127.0.0.1", "localhost", "[::1]"}

MAX_CONTENT_LENGTH = 64 * 1024          # hard cap on any request body
BODY_OVERSIZE_BYTES = 10 * 1024         # body size that counts as abnormal

# When True, decoy responses carry an "X-ShadowTrap-Decoy: simulated" header and
# a visible footer so nobody mistakes the demo for a real system.
DECOY_DISCLOSURE = True

# Risk bands (score is 0-100). First match wins.
RISK_THRESHOLDS = [(75, "CRITICAL"), (50, "HIGH"), (25, "MEDIUM"), (0, "LOW")]
SUSPICIOUS_MIN_SCORE = 25               # MEDIUM and above count as "suspicious"

# Detection windows and thresholds (see detector.py for how they are used).
DETECTION = {
    "burst_window_s": 60,
    "burst_tiers": [(30, 30), (15, 20), (5, 10)],        # (requests, points)
    "login_window_s": 300,
    "login_tiers": [(10, 40), (6, 30), (3, 20)],         # (attempts, points)
    "repeat_window_s": 600,
    "repeat_same_path": 3,
    "sweep_tiers": [(5, 25), (3, 15)],                   # (distinct decoys, points)
    "honeytoken_points": 60,
    "honeytoken_floor": 85,
    "alert_repeat_count": 5,
    "alert_repeat_window_s": 300,
    "alert_repeat_cooldown_s": 600,
}

# Simulated decoy resources. "weight" is the base risk contribution of touching it.
HONEYPOTS = [
    {"path": "/admin", "name": "Admin console", "kind": "login_admin", "weight": 15, "login": True,
     "description": "Fake administration login. Every submitted form is logged; credentials are never stored."},
    {"path": "/backup", "name": "Backup directory", "kind": "backup", "weight": 25, "login": False,
     "description": "Fake directory listing of database dumps and restore notes."},
    {"path": "/config", "name": "Configuration file", "kind": "config", "weight": 25, "login": False,
     "description": "Fake application configuration that contains a demo honeytoken."},
    {"path": "/api/v1/debug", "name": "Debug API", "kind": "debug", "weight": 20, "login": False,
     "description": "Fake JSON debug endpoint that advertises a demo bearer token."},
    {"path": "/private", "name": "Private area", "kind": "private", "weight": 20, "login": False,
     "description": "Fake restricted area (403) linking to an internal wiki with a demo token."},
    {"path": "/.env", "name": "Environment file", "kind": "env", "weight": 30, "login": False,
     "description": "Fake .env file with fictional keys. A classic scanner target."},
    {"path": "/wp-admin", "name": "CMS admin login", "kind": "login_wp", "weight": 15, "login": True,
     "description": "Fake CMS login page. Bots love it; submissions are logged without secrets."},
    {"path": "/database", "name": "Database console", "kind": "login_db", "weight": 25, "login": True,
     "description": "Fake database console with a demo connection string."},
    {"path": "/server-status", "name": "Server status", "kind": "status", "weight": 10, "login": False,
     "description": "Fake web-server status page with invented counters."},
]

# Fictional demo honeytokens. These are NOT real credentials and grant access to nothing.
HONEYTOKENS = [
    {"id": "HT-001", "label": "Fake API key", "kind": "api_key",
     "value": "stk_demo_live_8f3a91c2d7e45b60", "planted_in": "/.env",
     "description": "Planted as API_KEY in the decoy .env file."},
    {"id": "HT-002", "label": "Fake database password", "kind": "password",
     "value": "Dm0-Passw0rd-NotReal-4471", "planted_in": "/config",
     "description": "Planted as db_password in the decoy configuration."},
    {"id": "HT-003", "label": "Fake bearer token", "kind": "bearer",
     "value": "stk_demo_bearer_c41d9e02ab77f358", "planted_in": "/api/v1/debug",
     "description": "Returned by the decoy debug endpoint as an auth token."},
    {"id": "HT-004", "label": "Fake service login", "kind": "credential",
     "value": "svc-demo-admin:Zx9-NotReal-0042", "planted_in": "/backup",
     "description": "Written into the decoy restore_notes.txt file."},
    {"id": "HT-005", "label": "Fake cloud access key", "kind": "cloud_key",
     "value": "AKDEMO-FAKE-5521-NOTREAL", "planted_in": "/database",
     "description": "Embedded in the decoy database connection string."},
    {"id": "HT-006", "label": "Fake wiki access token", "kind": "link_token",
     "value": "stk_demo_wiki_7b20e915dd04", "planted_in": "/private",
     "description": "Embedded in a link on the decoy private page."},
]


def load_secret_key() -> bytes:
    """Per-install random key for session cookies (used only for CSRF on the UI)."""
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    key_file = DATA_DIR / "secret.key"
    if key_file.exists():
        data = key_file.read_bytes()
        if len(data) >= 32:
            return data
    data = secrets.token_bytes(48)
    key_file.write_bytes(data)
    return data
