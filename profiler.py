"""Per-source behaviour profiles built from recorded events."""
import hashlib
from collections import Counter

import config
from detector import risk_level


def make_fingerprint(user_agent: str, accept_language: str = "", accept: str = "",
                     accept_encoding: str = "") -> str:
    """Pseudonymous request-agent fingerprint.

    A truncated SHA-256 over a few stable request headers. It identifies "the
    same kind of client" without storing the raw header combination, and cannot
    be reversed to a person. Two different machines with identical software
    will share a fingerprint, so it is a clue, not an identity.
    """
    raw = "\x1f".join([user_agent or "", accept_language or "", accept or "", accept_encoding or ""])
    return "fp_" + hashlib.sha256(raw.encode("utf-8", "ignore")).hexdigest()[:16]


def profile_score(max_score: int, suspicious: int) -> int:
    """Profile risk = highest single-event score, plus 1 point per suspicious
    event (capped at +10) to reward persistence. Capped at 100."""
    return min(100, int(max_score) + min(10, int(suspicious)))


def _sim(include_sim, prefix=""):
    return "" if include_sim else f" AND {prefix}is_simulated = 0"


def list_profiles(db, include_sim=True, q="", limit=200):
    params = [config.SUSPICIOUS_MIN_SCORE]
    where = "WHERE 1=1" + _sim(include_sim)
    if q:
        where += " AND source_ip LIKE ? ESCAPE '\\'"
        params.append(q.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%")
    rows = db.execute(
        f"""SELECT source_ip, MIN(ts) AS first_seen, MAX(ts) AS last_seen, COUNT(*) AS total,
                   SUM(CASE WHEN risk_score >= ? THEN 1 ELSE 0 END) AS suspicious,
                   MAX(risk_score) AS max_score, ROUND(AVG(risk_score), 1) AS avg_score,
                   SUM(is_simulated) AS sim_count, COUNT(DISTINCT fingerprint) AS fingerprints,
                   SUM(CASE WHEN honeytoken_id IS NOT NULL THEN 1 ELSE 0 END) AS token_hits,
                   GROUP_CONCAT(DISTINCT method) AS methods
            FROM events {where}
            GROUP BY source_ip ORDER BY max_score DESC, last_seen DESC LIMIT ?""",
        params + [limit]).fetchall()
    profiles = []
    for r in rows:
        p = dict(r)
        p["methods"] = sorted((p["methods"] or "").split(","))
        p["risk_score"] = profile_score(p["max_score"], p["suspicious"])
        p["risk_level"] = risk_level(p["risk_score"])
        p["simulated"] = bool(p["sim_count"]) and p["sim_count"] == p["total"]
        profiles.append(p)
    # Most-requested endpoint per source (one query, grouped in Python).
    if profiles:
        ips = [p["source_ip"] for p in profiles]
        marks = ",".join("?" * len(ips))
        top = {}
        for r in db.execute(
                f"""SELECT source_ip, endpoint, COUNT(*) AS c FROM events
                    WHERE source_ip IN ({marks}){_sim(include_sim)}
                    GROUP BY source_ip, endpoint ORDER BY c DESC""", ips):
            top.setdefault(r["source_ip"], r["endpoint"])
        for p in profiles:
            p["top_endpoint"] = top.get(p["source_ip"], "-")
    return profiles


def get_profile(db, ip, include_sim=True):
    found = [p for p in list_profiles(db, include_sim, limit=100000) if p["source_ip"] == ip]
    if not found:
        return None
    p = found[0]
    sim = _sim(include_sim)
    p["endpoints"] = [dict(r) for r in db.execute(
        f"SELECT endpoint, COUNT(*) AS count FROM events WHERE source_ip=?{sim} "
        "GROUP BY endpoint ORDER BY count DESC LIMIT 10", (ip,))]
    p["method_counts"] = [dict(r) for r in db.execute(
        f"SELECT method, COUNT(*) AS count FROM events WHERE source_ip=?{sim} "
        "GROUP BY method ORDER BY count DESC", (ip,))]
    p["fingerprint_list"] = [dict(r) for r in db.execute(
        f"SELECT fingerprint, MAX(user_agent) AS user_agent, COUNT(*) AS count FROM events "
        f"WHERE source_ip=?{sim} GROUP BY fingerprint ORDER BY count DESC", (ip,))]
    p["type_counts"] = [dict(r) for r in db.execute(
        f"SELECT event_type, COUNT(*) AS count FROM events WHERE source_ip=?{sim} "
        "GROUP BY event_type ORDER BY count DESC", (ip,))]
    p["history"] = [dict(r) for r in db.execute(
        f"SELECT * FROM events WHERE source_ip=?{sim} ORDER BY id DESC LIMIT 100", (ip,))]
    return p
