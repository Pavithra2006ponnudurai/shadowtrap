"""Turns an HTTP request (or a simulated one) into a stored, scored event.

Pipeline: request -> build_info -> gather_history -> detector.evaluate
          -> INSERT event -> alerts.create_alerts_for_event
"""
import json
import re
from datetime import datetime, timedelta, timezone
from urllib.parse import unquote

from werkzeug.exceptions import RequestEntityTooLarge

import alerts
import config
import detector
import honeytoken
import profiler
from database import utc_now_iso

D = config.DETECTION

# Patterns that suggest an attack payload in the path, query string or body.
PAYLOAD_PATTERNS = [
    ("path traversal", re.compile(r"(\.\./|\.\.\\|%2e%2e)", re.I)),
    ("SQL injection pattern", re.compile(
        r"(union\s+select|'\s*or\s*'?1'?\s*=\s*'?1|;\s*drop\s+table|sleep\(\d+\))", re.I)),
    ("script injection pattern", re.compile(r"(<script|javascript:|onerror\s*=)", re.I)),
    ("command injection pattern", re.compile(
        r"((;|\|\||&&)\s*(cat|ls|wget|curl|nc|bash|sh)\b|/etc/passwd|cmd\.exe)", re.I)),
    ("template/JNDI injection pattern", re.compile(r"(\$\{jndi:|\{\{.*\}\})", re.I)),
]

USER_FIELDS = {"username", "user", "log", "login", "email", "uname", "usr"}
PASS_FIELDS = {"password", "pass", "pwd", "passwd", "secret"}
# Only these generic usernames are ever stored; anything else is redacted.
GENERIC_USERNAMES = {"admin", "administrator", "root", "test", "user", "guest", "demo",
                     "postgres", "mysql", "sa", "oracle", "ubuntu", "support", "info"}

_CTRL = re.compile(r"[\x00-\x1f\x7f]")


def clean_text(value, maxlen=300) -> str:
    """Strip control characters and truncate attacker-controlled text."""
    return _CTRL.sub("", str(value or ""))[:maxlen]


def _safe_name(name) -> str:
    return re.sub(r"[^A-Za-z0-9_.\-]", "", str(name))[:30]


def _iso_shift(iso_ts: str, seconds: int) -> str:
    dt = datetime.strptime(iso_ts, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
    return (dt + timedelta(seconds=seconds)).strftime("%Y-%m-%dT%H:%M:%SZ")


def summarize_fields(fields: dict):
    """Describe submitted form fields WITHOUT keeping their values.

    Returns (summary_text, is_login_like). Passwords are never stored. A
    username is kept only if it is one of a few generic names.
    """
    parts, login_like = [], False
    for name, value in list(fields.items())[:10]:
        lname = str(name).lower()
        v = "" if value is None else str(value)
        if lname in PASS_FIELDS:
            login_like = True
            parts.append(f"{_safe_name(name)}=[not stored, {len(v)} chars]")
        elif lname in USER_FIELDS:
            shown = v.lower() if v.lower() in GENERIC_USERNAMES else "[redacted]"
            parts.append(f"{_safe_name(name)}={shown}")
        else:
            parts.append(f"{_safe_name(name)}=[{len(v)} chars]")
    return "fields: " + ", ".join(parts) if parts else "", login_like


def build_info(*, ip, method, endpoint, query="", user_agent="", fingerprint="",
               blob="", payload_text="", body_size=0, fields=None, decoy=None,
               headers_missing=False, oversize=False, tokens=None, force_login=False):
    """Assemble the facts about one request (shared by live traffic and the demo seeder)."""
    summary, login_like = summarize_fields(fields or {})
    is_login = (method == "POST") and (login_like or force_login)
    scan_text = payload_text or (endpoint + "?" + query)
    matches = [name for name, rx in PAYLOAD_PATTERNS if rx.search(scan_text)]
    hits = honeytoken.find_triggered(tokens or [], blob)
    return {
        "ip": clean_text(ip, 64), "method": clean_text(method, 16).upper(),
        "endpoint": clean_text(endpoint, 300), "query": clean_text(query, 500),
        "user_agent": clean_text(user_agent, 300), "fingerprint": fingerprint,
        "body_summary": clean_text(summary, 400), "body_size": body_size, "oversize": oversize,
        "decoy": decoy, "decoy_path": decoy["path"] if decoy else None,
        "headers_missing": headers_missing, "payload_matches": matches,
        "tokens_hit": hits, "is_login": is_login,
    }


def build_request_info(req, decoy, tokens):
    """Build the info dict from a live Flask request."""
    oversize, raw = False, b""
    try:
        raw = req.get_data(cache=True)[: config.MAX_CONTENT_LENGTH]
    except RequestEntityTooLarge:
        oversize = True
    body_text = raw.decode("utf-8", "ignore")
    fields = {}
    try:
        if req.mimetype == "application/json" and raw:
            parsed = json.loads(body_text)
            if isinstance(parsed, dict):
                fields = {k: ("" if v is None else v) for k, v in parsed.items()}
        elif raw:
            fields = req.form.to_dict()
    except (ValueError, RequestEntityTooLarge):
        fields = {}
    query = unquote(req.query_string.decode("utf-8", "ignore"))
    headers_blob = " ".join(v for _k, v in req.headers.items())
    blob = " ".join([unquote(req.path), query, headers_blob, body_text])
    ua = req.headers.get("User-Agent", "")
    fp = profiler.make_fingerprint(ua, req.headers.get("Accept-Language", ""),
                                   req.headers.get("Accept", ""), req.headers.get("Accept-Encoding", ""))
    return build_info(
        ip=req.remote_addr or "0.0.0.0", method=req.method, endpoint=unquote(req.path), query=query,
        user_agent=ua, fingerprint=fp, blob=blob,
        payload_text=" ".join([unquote(req.path), query, body_text]),
        body_size=req.content_length or len(raw), fields=fields, decoy=decoy,
        headers_missing=not (req.headers.get("Accept-Language") or req.headers.get("Accept")),
        oversize=oversize, tokens=tokens, force_login=bool(decoy and decoy.get("login")))


def gather_history(db, info, now_ts):
    """Counters that include the current request (hence the +1)."""
    ip = info["ip"]
    t60 = _iso_shift(now_ts, -D["burst_window_s"])
    t300 = _iso_shift(now_ts, -D["login_window_s"])
    t600 = _iso_shift(now_ts, -D["repeat_window_s"])
    recent_60 = db.execute("SELECT COUNT(*) FROM events WHERE source_ip=? AND ts>? AND ts<=?",
                           (ip, t60, now_ts)).fetchone()[0] + 1
    logins_300 = db.execute(
        "SELECT COUNT(*) FROM events WHERE source_ip=? AND is_login=1 AND ts>? AND ts<=?",
        (ip, t300, now_ts)).fetchone()[0] + (1 if info["is_login"] else 0)
    same_path = distinct = 1
    if info["decoy_path"]:
        same_path = db.execute(
            "SELECT COUNT(*) FROM events WHERE source_ip=? AND decoy_path=? AND ts>? AND ts<=?",
            (ip, info["decoy_path"], t600, now_ts)).fetchone()[0] + 1
        seen = {r[0] for r in db.execute(
            "SELECT DISTINCT decoy_path FROM events WHERE source_ip=? AND decoy_path IS NOT NULL "
            "AND ts>? AND ts<=?", (ip, t600, now_ts))}
        seen.add(info["decoy_path"])
        distinct = len(seen)
    return {"recent_60": recent_60, "logins_300": logins_300,
            "same_path_600": same_path, "distinct_decoys_600": distinct}


def process_event(db, info, simulated=False, ts=None):
    """Score, store and alert on one request. Returns the stored event as a dict."""
    ts = ts or utc_now_iso()
    result = detector.evaluate({**info, **gather_history(db, info, ts)})
    token_ids = [t["id"] for t in info["tokens_hit"]]
    cur = db.execute(
        """INSERT INTO events(ts, source_ip, event_type, endpoint, decoy_path, method, risk_score,
               risk_level, reason, signals, fingerprint, user_agent, query_string, body_summary,
               honeytoken_id, is_login, is_simulated)
           VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
        (ts, info["ip"], result["event_type"], info["endpoint"], info["decoy_path"], info["method"],
         result["score"], result["level"], result["reason"], json.dumps(result["signals"]),
         info["fingerprint"], info["user_agent"], info["query"], info["body_summary"],
         ",".join(token_ids) or None, 1 if info["is_login"] else 0, 1 if simulated else 0))
    event = {"id": cur.lastrowid, "ts": ts, "source_ip": info["ip"], "method": info["method"],
             "endpoint": info["endpoint"], "risk_score": result["score"], "risk_level": result["level"],
             "honeytoken_id": ",".join(token_ids) or None, "is_simulated": 1 if simulated else 0,
             "event_type": result["event_type"], "reason": result["reason"]}
    alerts.create_alerts_for_event(db, event)
    db.commit()
    return event
