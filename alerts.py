"""Alert system: turns scored events into dashboard notifications.

Alert types:
  honeytoken          a demo honeytoken was presented
  critical_risk       an event scored CRITICAL
  high_risk           an event scored HIGH
  repeated_suspicious one source produced several suspicious events in a short window
"""
from datetime import datetime, timedelta, timezone

import config

D = config.DETECTION


def _shift(iso_ts: str, seconds: int) -> str:
    dt = datetime.strptime(iso_ts, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
    return (dt + timedelta(seconds=seconds)).strftime("%Y-%m-%dT%H:%M:%SZ")


def _insert(db, ev, alert_type, severity, message):
    cur = db.execute(
        "INSERT INTO alerts(ts, event_id, source_ip, alert_type, severity, message, is_simulated) "
        "VALUES (?,?,?,?,?,?,?)",
        (ev["ts"], ev["id"], ev["source_ip"], alert_type, severity, message, ev["is_simulated"]))
    return cur.lastrowid


def create_alerts_for_event(db, ev: dict) -> list:
    """Create zero or more alerts for an already-inserted event."""
    created = []
    where = f"{ev['method']} {ev['endpoint']}"
    if ev.get("honeytoken_id"):
        created.append(_insert(db, ev, "honeytoken", "critical",
                               f"Honeytoken {ev['honeytoken_id']} triggered via {where} from {ev['source_ip']}"))
    elif ev["risk_level"] == "CRITICAL":
        created.append(_insert(db, ev, "critical_risk", "critical",
                               f"Critical-risk activity ({ev['risk_score']}) on {where} from {ev['source_ip']}"))
    elif ev["risk_level"] == "HIGH":
        created.append(_insert(db, ev, "high_risk", "high",
                               f"High-risk activity ({ev['risk_score']}) on {where} from {ev['source_ip']}"))

    # Repeated suspicious requests from the same source.
    since = _shift(ev["ts"], -D["alert_repeat_window_s"])
    n = db.execute("SELECT COUNT(*) FROM events WHERE source_ip=? AND risk_score>=? AND ts>? AND ts<=?",
                   (ev["source_ip"], config.SUSPICIOUS_MIN_SCORE, since, ev["ts"])).fetchone()[0]
    if n >= D["alert_repeat_count"]:
        cooldown = _shift(ev["ts"], -D["alert_repeat_cooldown_s"])
        recent = db.execute(
            "SELECT 1 FROM alerts WHERE alert_type='repeated_suspicious' AND source_ip=? AND ts>? LIMIT 1",
            (ev["source_ip"], cooldown)).fetchone()
        if not recent:
            created.append(_insert(db, ev, "repeated_suspicious", "medium",
                                   f"{n} suspicious requests from {ev['source_ip']} in "
                                   f"{D['alert_repeat_window_s'] // 60} minutes"))
    return created


def list_alerts(db, include_sim=True, unread_only=False, limit=30):
    clauses, params = [], []
    if not include_sim:
        clauses.append("is_simulated = 0")
    if unread_only:
        clauses.append("acknowledged = 0")
    where = ("WHERE " + " AND ".join(clauses)) if clauses else ""
    rows = db.execute(f"SELECT * FROM alerts {where} ORDER BY id DESC LIMIT ?", params + [limit])
    return [dict(r) for r in rows]


def unread_count(db, include_sim=True) -> int:
    sim = "" if include_sim else " AND is_simulated = 0"
    return db.execute(f"SELECT COUNT(*) FROM alerts WHERE acknowledged = 0{sim}").fetchone()[0]


def acknowledge(db, alert_id: int) -> bool:
    cur = db.execute("UPDATE alerts SET acknowledged = 1 WHERE id = ?", (alert_id,))
    db.commit()
    return cur.rowcount > 0


def acknowledge_all(db) -> int:
    cur = db.execute("UPDATE alerts SET acknowledged = 1 WHERE acknowledged = 0")
    db.commit()
    return cur.rowcount
