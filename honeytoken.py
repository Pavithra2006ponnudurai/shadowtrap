"""Demo honeytokens: fictional values planted inside decoys.

A honeytoken has no legitimate use. If its value ever appears in a request, the
sender must have read it out of a decoy and tried to use it. Token values are
invented (see config.HONEYTOKENS); no real credential is ever stored or checked.
"""


def load_tokens(db):
    return [dict(r) for r in db.execute(
        "SELECT id, label, kind, value, planted_in, description FROM honeytokens ORDER BY id")]


def find_triggered(tokens, blob: str):
    """Return the tokens whose value occurs in `blob` (the request text).

    The matched value itself is never stored, only the token id.
    """
    if not blob:
        return []
    return [{"id": t["id"], "label": t["label"], "planted_in": t["planted_in"]}
            for t in tokens if t["value"] in blob]


def token_overview(db, include_sim=True):
    sim = "" if include_sim else " AND e.is_simulated = 0"
    rows = db.execute(
        f"""SELECT h.id, h.label, h.kind, h.value, h.planted_in, h.description,
                   COUNT(e.id) AS triggers, MAX(e.ts) AS last_triggered,
                   COUNT(DISTINCT e.source_ip) AS sources
            FROM honeytokens h
            LEFT JOIN events e ON (',' || e.honeytoken_id || ',') LIKE ('%,' || h.id || ',%'){sim}
            GROUP BY h.id ORDER BY h.id""")
    return [dict(r) for r in rows]


def trigger_log(db, include_sim=True, limit=50):
    sim = " AND is_simulated = 0" if not include_sim else ""
    rows = db.execute(
        f"""SELECT id, ts, source_ip, endpoint, method, honeytoken_id, risk_score, risk_level,
                   fingerprint, is_simulated
            FROM events WHERE honeytoken_id IS NOT NULL{sim}
            ORDER BY id DESC LIMIT ?""", (limit,))
    return [dict(r) for r in rows]
