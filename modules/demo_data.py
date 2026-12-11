"""Simulated demo traffic.

Every row is flagged is_simulated=1 and shown with a SIM badge in the UI.
Source addresses come from the RFC 5737 documentation ranges, which are
reserved and never route to real hosts. Events run through the real detector.
"""
import random
from datetime import datetime, timedelta, timezone

import config
import honeytoken
import profiler
from modules import threat_engine

BROWSER = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0 Safari/537.36"
DECOYS = {h["path"]: h for h in config.HONEYPOTS}


def _scenarios(rng):
    now = datetime.now(timezone.utc)
    ev = []  # (when, ip, method, path, query, ua, fields, force_login, token_value, headers_missing)

    def add(mins_ago, ip, method, path, ua=BROWSER, query="", fields=None, token=None, nohdr=False):
        ev.append((now - timedelta(minutes=mins_ago), ip, method, path, query, ua, fields or {}, token, nohdr))

    # 1. Scanner sweeping every decoy
    t = 360
    for p in list(DECOYS) + ["/phpmyadmin", "/.git/config", "/login.php", "/robots.txt"]:
        add(t, "203.0.113.45", "GET", p, ua="Mozilla/5.0 (compatible; Nmap Scripting Engine)", nohdr=True)
        t -= 0.15
    # 2. Brute force against /admin
    t = 150
    for i in range(14):
        add(t, "198.51.100.23", "POST", "/admin", ua="python-requests/2.31", nohdr=True,
            fields={"username": rng.choice(["admin", "root", "administrator", "jsmith"]),
                    "password": "x" * rng.randint(6, 12)})
        t -= 0.2
    # 3. Honeytoken reuse after reading decoys
    add(80, "198.51.100.77", "GET", "/.env", ua="curl/8.4.0", nohdr=True)
    add(78, "198.51.100.77", "GET", "/api/v1/debug", ua="curl/8.4.0", nohdr=True,
        token=_val("HT-003"))
    add(26, "198.51.100.77", "GET", "/api/v1/debug", ua="curl/8.4.0", nohdr=True, token=_val("HT-001"))
    # 4. CMS login bot
    t = 540
    for i in range(6):
        add(t, "192.0.2.88", "POST", "/wp-admin", ua="Mozilla/5.0 (X11; Linux x86_64)", nohdr=True,
            fields={"log": "admin", "pwd": "y" * rng.randint(5, 9)})
        t -= 0.4
    # 5. Casual recon with a normal browser
    add(190, "203.0.113.9", "GET", "/admin")
    add(170, "203.0.113.9", "GET", "/server-status")
    add(150, "203.0.113.9", "GET", "/server-status")
    # 6. Payload prober with odd methods
    add(50, "198.51.100.140", "GET", "/config", query="file=../../etc/passwd", ua="curl/8.4.0")
    add(49, "198.51.100.140", "GET", "/database", query="id=1' OR '1'='1", ua="curl/8.4.0")
    add(48, "198.51.100.140", "DELETE", "/backup", ua="curl/8.4.0")
    add(47, "198.51.100.140", "PUT", "/private", ua="curl/8.4.0")
    add(46, "198.51.100.140", "TRACE", "/admin", ua="curl/8.4.0")
    # 7. Background noise
    for _ in range(14):
        add(rng.uniform(5, 1300), f"192.0.2.{rng.randint(100, 140)}", "GET",
            rng.choice(["/robots.txt", "/sitemap.xml", "/ads.txt", "/login", "/api", "/.git/HEAD"]))
    ev.sort(key=lambda r: r[0])
    return ev


def _val(token_id):
    return next(t["value"] for t in config.HONEYTOKENS if t["id"] == token_id)


def load(db):
    """Insert the simulated scenarios. Returns the number of events created."""
    rng = random.Random(2026)
    tokens = honeytoken.load_tokens(db)
    count = 0
    for when, ip, method, path, query, ua, fields, token, nohdr in _scenarios(rng):
        decoy_cfg = DECOYS.get(path)
        decoy = dict(decoy_cfg) if decoy_cfg else None
        fp = profiler.make_fingerprint(ua, "" if nohdr else "en-US,en;q=0.9", "" if nohdr else "text/html")
        blob = f"{path} {query} {token or ''}"
        info = threat_engine.build_info(
            ip=ip, method=method, endpoint=path, query=query, user_agent=ua, fingerprint=fp,
            blob=blob, payload_text=f"{path}?{query}", fields=fields, decoy=decoy,
            headers_missing=nohdr, tokens=tokens, force_login=bool(decoy and decoy["login"]))
        threat_engine.process_event(db, info, simulated=True, ts=when.strftime("%Y-%m-%dT%H:%M:%SZ"))
        count += 1
    return count


def clear(db):
    n = db.execute("SELECT COUNT(*) FROM events WHERE is_simulated=1").fetchone()[0]
    db.execute("DELETE FROM events WHERE is_simulated = 1")
    db.execute("DELETE FROM alerts WHERE is_simulated = 1")
    db.commit()
    return n
