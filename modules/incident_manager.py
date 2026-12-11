"""Incident queries: validated filters, search, dashboard statistics."""
import json
import re
from datetime import datetime, timedelta, timezone

import config

LEVELS = ["LOW", "MEDIUM", "HIGH", "CRITICAL"]
EVENT_TYPES = {
    "honeypot_access": "Decoy access",
    "login_attempt": "Login attempt",
    "honeytoken_trigger": "Honeytoken trigger",
    "unusual_method": "Unusual method",
    "path_probe": "Path probe",
}
_IP_RE = re.compile(r"^[0-9a-fA-F:.]{1,45}$")
_DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")
RANGES = {"1h": (3600, 300), "24h": (86400, 3600), "7d": (7 * 86400, 6 * 3600)}


def like_escape(text: str) -> str:
    return text.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


def parse_filters(args) -> dict:
    """Validate request arguments against whitelists; invalid values are dropped."""
    f = {"q": (args.get("q") or "").strip()[:100], "risk": "", "type": "", "ip": "",
         "date_from": "", "date_to": ""}
    risk = (args.get("risk") or "").upper()
    if risk in LEVELS:
        f["risk"] = risk
    if (args.get("type") or "") in EVENT_TYPES:
        f["type"] = args.get("type")
    ip = (args.get("ip") or "").strip()
    if ip and _IP_RE.match(ip):
        f["ip"] = ip
    for key in ("date_from", "date_to"):
        val = (args.get(key) or "").strip()
        if _DATE_RE.match(val):
            try:
                datetime.strptime(val, "%Y-%m-%d")
                f[key] = val
            except ValueError:
                pass
    return f


def build_where(f: dict, include_sim=True):
    clauses, params = [], []
    if not include_sim:
        clauses.append("is_simulated = 0")
    if f.get("risk"):
        clauses.append("risk_level = ?")
        params.append(f["risk"])
    if f.get("type"):
        clauses.append("event_type = ?")
        params.append(f["type"])
    if f.get("ip"):
        clauses.append("source_ip LIKE ? ESCAPE '\\'")
        params.append(like_escape(f["ip"]) + "%")
    if f.get("date_from"):
        clauses.append("ts >= ?")
        params.append(f["date_from"] + "T00:00:00Z")
    if f.get("date_to"):
        clauses.append("ts <= ?")
        params.append(f["date_to"] + "T23:59:59Z")
    q = f.get("q")
    if q:
        like = "%" + like_escape(q) + "%"
        sub = ["endpoint LIKE ? ESCAPE '\\'", "source_ip LIKE ? ESCAPE '\\'", "reason LIKE ? ESCAPE '\\'",
               "fingerprint LIKE ? ESCAPE '\\'", "event_type LIKE ? ESCAPE '\\'",
               "method LIKE ? ESCAPE '\\'", "COALESCE(honeytoken_id,'') LIKE ? ESCAPE '\\'"]
        params += [like] * len(sub)
        m = re.match(r"^(?:evt-?)?0*(\d{1,9})$", q, re.I)
        if m:
            sub.append("id = ?")
            params.append(int(m.group(1)))
        clauses.append("(" + " OR ".join(sub) + ")")
    return (" WHERE " + " AND ".join(clauses)) if clauses else "", params


def search_events(db, f, include_sim=True, page=1, per_page=25, unlimited=False):
    where, params = build_where(f, include_sim)
    total = db.execute(f"SELECT COUNT(*) FROM events{where}", params).fetchone()[0]
    sql = f"SELECT * FROM events{where} ORDER BY id DESC"
    if not unlimited:
        sql += " LIMIT ? OFFSET ?"
        params = params + [per_page, (max(page, 1) - 1) * per_page]
    return [dict(r) for r in db.execute(sql, params)], total


def get_event(db, event_id):
    row = db.execute("SELECT * FROM events WHERE id = ?", (event_id,)).fetchone()
    if not row:
        return None
    ev = dict(row)
    try:
        ev["signal_list"] = json.loads(ev["signals"])
    except ValueError:
        ev["signal_list"] = []
    return ev


def related_events(db, ev, limit=15):
    rows = db.execute(
        "SELECT * FROM events WHERE source_ip = ? AND id != ? ORDER BY ABS(id - ?) LIMIT ?",
        (ev["source_ip"], ev["id"], ev["id"], limit))
    return sorted((dict(r) for r in rows), key=lambda r: r["id"])


def _sim(include_sim):
    return "" if include_sim else " AND is_simulated = 0"


def get_stats(db, include_sim=True):
    sim = _sim(include_sim)
    counts = {lvl: 0 for lvl in LEVELS}
    for r in db.execute(f"SELECT risk_level, COUNT(*) c FROM events WHERE 1=1{sim} GROUP BY risk_level"):
        counts[r["risk_level"]] = r["c"]
    total = sum(counts.values())
    row = db.execute(f"SELECT COUNT(DISTINCT source_ip) u, ROUND(AVG(risk_score),1) a, "
                     f"SUM(CASE WHEN honeytoken_id IS NOT NULL THEN 1 ELSE 0 END) h FROM events WHERE 1=1{sim}").fetchone()
    day_ago = _ago(86400)
    last24 = db.execute(f"SELECT COUNT(*) FROM events WHERE ts >= ?{sim}", (day_ago,)).fetchone()[0]
    hour_ago = _ago(3600)
    hr = db.execute(f"SELECT COUNT(*) c, MAX(risk_score) m, COUNT(DISTINCT source_ip) s, "
                    f"SUM(CASE WHEN risk_level='CRITICAL' THEN 1 ELSE 0 END) crit "
                    f"FROM events WHERE ts >= ?{sim}", (hour_ago,)).fetchone()
    return {
        "total": total, "critical": counts["CRITICAL"], "high": counts["HIGH"],
        "medium": counts["MEDIUM"], "low": counts["LOW"],
        "unique_ips": row["u"] or 0, "avg_score": row["a"] or 0, "honeytokens": row["h"] or 0,
        "last_24h": last24, "posture": _posture(hr["c"], hr["m"] or 0, hr["s"], hr["crit"] or 0),
        "types": type_breakdown(db, include_sim),
        "token_alerts_24h": db.execute(
            f"SELECT COUNT(*) FROM events WHERE honeytoken_id IS NOT NULL AND ts >= ?{sim}",
            (day_ago,)).fetchone()[0],
    }


def _posture(count, max_score, sources, critical):
    if count == 0:
        return {"label": "Quiet", "level": "low",
                "text": "No events in the last hour."}
    level = ("critical" if max_score >= 75 else "high" if max_score >= 50
             else "medium" if max_score >= 25 else "low")
    label = {"critical": "Critical", "high": "Elevated", "medium": "Watchful", "low": "Calm"}[level]
    text = (f"{count} event{'s' if count != 1 else ''} from {sources} source{'s' if sources != 1 else ''} "
            f"in the last hour; highest risk score {max_score}.")
    return {"label": label, "level": level, "text": text}


def _ago(seconds):
    return (datetime.now(timezone.utc) - timedelta(seconds=seconds)).strftime("%Y-%m-%dT%H:%M:%SZ")


def type_breakdown(db, include_sim=True):
    rows = db.execute(f"SELECT event_type, COUNT(*) c FROM events WHERE 1=1{_sim(include_sim)} "
                      "GROUP BY event_type ORDER BY c DESC")
    return [{"type": r["event_type"], "label": EVENT_TYPES.get(r["event_type"], r["event_type"]),
             "count": r["c"]} for r in rows]


def timeline(db, range_key="24h", include_sim=True):
    span, bucket = RANGES.get(range_key, RANGES["24h"])
    n = span // bucket
    last_start = int(datetime.now(timezone.utc).timestamp() // bucket * bucket)
    first_start = last_start - (n - 1) * bucket
    fmt = "%Y-%m-%dT%H:%M:%SZ"
    labels = [datetime.fromtimestamp(first_start + i * bucket, timezone.utc).strftime(fmt) for i in range(n)]
    total, severe = [0] * n, [0] * n
    since = datetime.fromtimestamp(first_start, timezone.utc).strftime(fmt)
    for r in db.execute(f"SELECT ts, risk_score FROM events WHERE ts >= ?{_sim(include_sim)}", (since,)):
        t = datetime.strptime(r["ts"], fmt).replace(tzinfo=timezone.utc).timestamp()
        idx = int((t - first_start) // bucket)
        if 0 <= idx < n:
            total[idx] += 1
            if r["risk_score"] >= 50:
                severe[idx] += 1
    return {"range": range_key, "bucket_seconds": bucket, "labels": labels,
            "total": total, "severe": severe}


def top_endpoints(db, include_sim=True, limit=8):
    return [dict(r) for r in db.execute(
        f"SELECT endpoint, COUNT(*) AS count FROM events WHERE 1=1{_sim(include_sim)} "
        "GROUP BY endpoint ORDER BY count DESC LIMIT ?", (limit,))]


def recent_events(db, include_sim=True, limit=10, suspicious_only=False):
    extra = f" AND risk_score >= {int(config.SUSPICIOUS_MIN_SCORE)}" if suspicious_only else ""
    return [dict(r) for r in db.execute(
        f"SELECT * FROM events WHERE 1=1{_sim(include_sim)}{extra} ORDER BY id DESC LIMIT ?", (limit,))]


def top_sources(db, include_sim=True, limit=10):
    return [dict(r) for r in db.execute(
        f"SELECT source_ip, COUNT(*) AS events, MAX(risk_score) AS max_score FROM events "
        f"WHERE 1=1{_sim(include_sim)} GROUP BY source_ip ORDER BY max_score DESC, events DESC LIMIT ?",
        (limit,))]
