"""SQLite access and safe, versioned schema initialisation.

All queries elsewhere in the project use parameter binding (?), never string
formatting of user-controlled values.
"""
import sqlite3
from datetime import datetime, timezone
from pathlib import Path

from flask import current_app, g

import config

# (version, description, [statements]) - applied in order, once each.
MIGRATIONS = [
    (1, "initial schema", [
        """CREATE TABLE IF NOT EXISTS events (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            ts TEXT NOT NULL,
            source_ip TEXT NOT NULL,
            event_type TEXT NOT NULL,
            endpoint TEXT NOT NULL,
            decoy_path TEXT,
            method TEXT NOT NULL,
            risk_score INTEGER NOT NULL,
            risk_level TEXT NOT NULL,
            reason TEXT NOT NULL,
            signals TEXT NOT NULL DEFAULT '[]',
            fingerprint TEXT NOT NULL,
            user_agent TEXT NOT NULL DEFAULT '',
            query_string TEXT NOT NULL DEFAULT '',
            body_summary TEXT NOT NULL DEFAULT '',
            honeytoken_id TEXT,
            is_login INTEGER NOT NULL DEFAULT 0,
            is_simulated INTEGER NOT NULL DEFAULT 0
        )""",
        """CREATE TABLE IF NOT EXISTS alerts (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            ts TEXT NOT NULL,
            event_id INTEGER,
            source_ip TEXT NOT NULL,
            alert_type TEXT NOT NULL,
            severity TEXT NOT NULL,
            message TEXT NOT NULL,
            acknowledged INTEGER NOT NULL DEFAULT 0,
            is_simulated INTEGER NOT NULL DEFAULT 0
        )""",
        """CREATE TABLE IF NOT EXISTS honeypots (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            path TEXT NOT NULL UNIQUE,
            name TEXT NOT NULL,
            description TEXT NOT NULL,
            weight INTEGER NOT NULL,
            login INTEGER NOT NULL DEFAULT 0,
            enabled INTEGER NOT NULL DEFAULT 1
        )""",
        """CREATE TABLE IF NOT EXISTS honeytokens (
            id TEXT PRIMARY KEY,
            label TEXT NOT NULL,
            kind TEXT NOT NULL,
            value TEXT NOT NULL,
            planted_in TEXT NOT NULL,
            description TEXT NOT NULL
        )""",
        """CREATE TABLE IF NOT EXISTS settings (
            key TEXT PRIMARY KEY,
            value TEXT NOT NULL
        )""",
    ]),
    (2, "query indexes", [
        "CREATE INDEX IF NOT EXISTS idx_events_ts ON events(ts)",
        "CREATE INDEX IF NOT EXISTS idx_events_ip_ts ON events(source_ip, ts)",
        "CREATE INDEX IF NOT EXISTS idx_events_level ON events(risk_level)",
        "CREATE INDEX IF NOT EXISTS idx_events_decoy ON events(decoy_path)",
        "CREATE INDEX IF NOT EXISTS idx_alerts_ack ON alerts(acknowledged, id)",
    ]),
]

DEFAULT_SETTINGS = {"show_simulated": "1"}


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def connect(db_path=None) -> sqlite3.Connection:
    path = Path(db_path or config.DB_PATH)
    path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(path), timeout=10)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA synchronous=NORMAL")
    return conn


def init_db(db_path=None) -> None:
    """Create the database if needed and apply any pending migrations."""
    conn = connect(db_path)
    try:
        conn.execute("CREATE TABLE IF NOT EXISTS schema_version ("
                     "version INTEGER PRIMARY KEY, description TEXT, applied_at TEXT)")
        row = conn.execute("SELECT COALESCE(MAX(version), 0) AS v FROM schema_version").fetchone()
        current = row["v"]
        for version, description, statements in MIGRATIONS:
            if version <= current:
                continue
            for stmt in statements:
                conn.execute(stmt)
            conn.execute("INSERT INTO schema_version(version, description, applied_at) VALUES (?,?,?)",
                         (version, description, utc_now_iso()))
        _seed(conn)
        conn.commit()
    finally:
        conn.close()


def _seed(conn: sqlite3.Connection) -> None:
    for hp in config.HONEYPOTS:
        conn.execute(
            """INSERT INTO honeypots(path, name, description, weight, login, enabled)
               VALUES (?,?,?,?,?,1)
               ON CONFLICT(path) DO UPDATE SET name=excluded.name,
                 description=excluded.description, weight=excluded.weight, login=excluded.login""",
            (hp["path"], hp["name"], hp["description"], hp["weight"], 1 if hp["login"] else 0))
    for ht in config.HONEYTOKENS:
        conn.execute(
            """INSERT INTO honeytokens(id, label, kind, value, planted_in, description)
               VALUES (?,?,?,?,?,?)
               ON CONFLICT(id) DO UPDATE SET label=excluded.label, kind=excluded.kind,
                 value=excluded.value, planted_in=excluded.planted_in,
                 description=excluded.description""",
            (ht["id"], ht["label"], ht["kind"], ht["value"], ht["planted_in"], ht["description"]))
    for key, value in DEFAULT_SETTINGS.items():
        conn.execute("INSERT OR IGNORE INTO settings(key, value) VALUES (?,?)", (key, value))


def schema_version(db) -> int:
    return db.execute("SELECT COALESCE(MAX(version),0) AS v FROM schema_version").fetchone()["v"]


def get_db() -> sqlite3.Connection:
    if "db" not in g:
        g.db = connect(current_app.config["DB_PATH"])
    return g.db


def close_db(_exc=None) -> None:
    db = g.pop("db", None)
    if db is not None:
        db.close()


def get_setting(db, key, default=None):
    row = db.execute("SELECT value FROM settings WHERE key = ?", (key,)).fetchone()
    return row["value"] if row else default


def set_setting(db, key, value) -> None:
    db.execute("INSERT INTO settings(key, value) VALUES (?,?) "
               "ON CONFLICT(key) DO UPDATE SET value=excluded.value", (key, str(value)))
    db.commit()
