"""Transparent, rule-based multi-signal detector.

This is NOT machine learning and does not claim to be. Each signal is a plain
rule that adds a fixed number of points; the points are summed, capped at 100,
and mapped to a risk level. Every point added is recorded together with the
reason, so any score can be audited by reading the `signals` list.

Limitations: rules only see traffic that reaches this app, thresholds are
hand-picked rather than learned, and a determined attacker who stays below the
thresholds (slow and low) will score lower. Source identity is the IP address,
so attackers behind shared NAT or rotating proxies are not correlated.
"""
import config

D = config.DETECTION

STANDARD_METHODS = {"GET", "HEAD", "POST"}
METHOD_POINTS = {
    "PUT": 15, "PATCH": 15, "DELETE": 15,
    "OPTIONS": 8,
    "TRACE": 25, "CONNECT": 25,
}
NONSTANDARD_METHOD_POINTS = 20

SCANNER_AGENTS = ("sqlmap", "nikto", "nmap", "masscan", "dirbuster", "gobuster", "wfuzz",
                  "hydra", "zgrab", "nuclei", "acunetix", "nessus", "openvas", "feroxbuster")
AUTOMATION_AGENTS = ("python-requests", "python-urllib", "curl/", "wget/", "go-http-client",
                     "libwww-perl", "okhttp", "httpclient", "aiohttp", "scrapy")


def risk_level(score: int) -> str:
    for floor, name in config.RISK_THRESHOLDS:
        if score >= floor:
            return name
    return "LOW"


def _tier(value, tiers):
    """Return the points of the highest tier whose threshold `value` reaches."""
    for threshold, points in tiers:
        if value >= threshold:
            return threshold, points
    return None, 0


def classify_event(info: dict) -> str:
    if info.get("tokens_hit"):
        return "honeytoken_trigger"
    if info.get("is_login"):
        return "login_attempt"
    if info["method"] not in STANDARD_METHODS:
        return "unusual_method"
    if info.get("decoy"):
        return "honeypot_access"
    return "path_probe"


def evaluate(info: dict) -> dict:
    """Score one request.

    `info` carries the request facts plus history counters supplied by the
    threat engine (all counters already include the current request):
      recent_60, logins_300, same_path_600, distinct_decoys_600
    """
    signals = []

    def add(sid, label, points, detail):
        if points > 0:
            signals.append({"id": sid, "label": label, "points": points, "detail": detail})

    decoy = info.get("decoy")
    path = info.get("endpoint", "")

    # 1. Decoy / probe access
    if decoy:
        add("decoy_access", "Decoy endpoint accessed", decoy["weight"],
            f"{decoy['path']} ({decoy['name']}) is a decoy; no legitimate user has a reason to request it.")
    else:
        add("unmapped_probe", "Unmapped path requested", 3,
            f"{path} does not exist on this host; probing for hidden resources.")

    # 2. HTTP method
    method = info["method"]
    if method in METHOD_POINTS:
        add("unusual_method", "Unusual HTTP method", METHOD_POINTS[method],
            f"{method} is rarely used by browsers against a page like this.")
    elif method not in STANDARD_METHODS:
        add("unusual_method", "Non-standard HTTP method", NONSTANDARD_METHOD_POINTS,
            f"{method} is not a method normal clients use.")

    # 3. Repeated requests (burst)
    threshold, pts = _tier(info.get("recent_60", 1), D["burst_tiers"])
    if pts:
        add("burst", "Repeated requests (burst)", pts,
            f"{info['recent_60']} requests from this source in {D['burst_window_s']}s (threshold {threshold}).")

    # 4. Brute-force-like login attempts
    if info.get("is_login"):
        threshold, pts = _tier(info.get("logins_300", 1), D["login_tiers"])
        if pts:
            add("brute_force", "Brute-force-like login attempts", pts,
                f"{info['logins_300']} login submissions in {D['login_window_s'] // 60} min (threshold {threshold}).")

    # 5. Repeated access to sensitive decoys and decoy sweeping
    if decoy and info.get("same_path_600", 1) >= D["repeat_same_path"]:
        add("repeat_sensitive", "Repeated access to the same decoy", 10,
            f"{info['same_path_600']} hits on {decoy['path']} within {D['repeat_window_s'] // 60} min.")
    if decoy:
        threshold, pts = _tier(info.get("distinct_decoys_600", 1), D["sweep_tiers"])
        if pts:
            add("decoy_sweep", "Sweep across several decoys", pts,
                f"{info['distinct_decoys_600']} different decoys touched within "
                f"{D['repeat_window_s'] // 60} min (threshold {threshold}).")

    # 6. Abnormal request patterns
    ua = (info.get("user_agent") or "").lower()
    if not ua:
        add("no_user_agent", "Missing User-Agent", 10, "Real browsers always send a User-Agent header.")
    elif any(s in ua for s in SCANNER_AGENTS):
        add("scanner_agent", "Known scanner User-Agent", 20, "User-Agent names a security scanning tool.")
    elif any(s in ua for s in AUTOMATION_AGENTS):
        add("automation_agent", "Scripted-client User-Agent", 5, "User-Agent looks like a script or command-line client.")
    if info.get("headers_missing"):
        add("odd_headers", "Browser headers missing", 5, "No Accept-Language or Accept header, unusual for a browser.")
    if info.get("payload_matches"):
        add("payload", "Attack pattern in request", 20,
            "Matched: " + ", ".join(info["payload_matches"]) + ".")
    if info.get("body_size", 0) >= config.BODY_OVERSIZE_BYTES or info.get("oversize"):
        add("oversize", "Unusually large request body", 10,
            f"Body of {info.get('body_size', 0)} bytes exceeds {config.BODY_OVERSIZE_BYTES}.")

    # 7. Honeytokens (the strongest signal: only an intruder holds these values)
    tokens = info.get("tokens_hit") or []
    if tokens:
        names = ", ".join(f"{t['id']} ({t['label']})" for t in tokens)
        add("honeytoken", "Honeytoken presented", D["honeytoken_points"],
            f"Request carried planted demo token(s): {names}. These only exist inside decoys.")

    score = min(100, sum(s["points"] for s in signals))
    if tokens:
        floor = D["honeytoken_floor"]
        if score < floor:
            add("honeytoken_floor", "Honeytoken minimum score", floor - score,
                f"Any honeytoken trigger is raised to at least {floor}.")
            score = floor
    level = risk_level(score)
    reason = "; ".join(f"{s['label']} (+{s['points']})" for s in signals) or "No suspicious signals"
    reason = f"{reason}. Total {score} = {level}."
    return {"score": score, "level": level, "signals": signals, "reason": reason,
            "event_type": classify_event(info)}
