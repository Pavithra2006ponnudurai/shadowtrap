"""SHADOWTRAP 2.0 - local cyber-deception and threat-monitoring platform.

Run with:  python app.py   ->  http://127.0.0.1:5000
"""
import json
import re
import secrets
from datetime import datetime, timezone
from functools import wraps
from urllib.parse import urlsplit

from flask import (Flask, Response, abort, g, jsonify, redirect, render_template, request,
                   session, url_for)
from werkzeug.exceptions import HTTPException

import alerts
import config
import database
import honeytoken
import profiler
import reports
from database import get_db, get_setting, set_setting
from modules import demo_data, honeypot, incident_manager as im, threat_engine

NAV = [
    ("dashboard", "Dashboard", "/", "grid"),
    ("honeypots", "Honeypots", "/honeypots", "target"),
    ("incidents", "Incidents", "/incidents", "list"),
    ("profiles", "Attacker profiles", "/profiles", "user"),
    ("honeytokens", "Honeytokens", "/honeytokens", "key"),
    ("reports", "Forensic reports", "/reports", "file"),
    ("settings", "Settings and about", "/settings", "sliders"),
]
UI_ENDPOINTS = set()  # filled in below: endpoints that belong to the management UI


def create_app(db_path=None):
    app = Flask(__name__)
    app.config.update(
        DB_PATH=str(db_path or config.DB_PATH),
        SECRET_KEY=config.load_secret_key() if not db_path else secrets.token_bytes(32),
        MAX_CONTENT_LENGTH=config.MAX_CONTENT_LENGTH,
        SESSION_COOKIE_HTTPONLY=True, SESSION_COOKIE_SAMESITE="Strict",
        JSON_SORT_KEYS=False,
    )
    database.init_db(app.config["DB_PATH"])
    app.teardown_appcontext(database.close_db)

    # ---------- helpers ----------
    def include_sim():
        if "include_sim" not in g:
            g.include_sim = get_setting(get_db(), "show_simulated", "1") == "1"
        return g.include_sim

    def ui(f):
        """Mark a view as management UI: loopback Host check applies."""
        UI_ENDPOINTS.add(f.__name__)
        return f

    def csrf_protect(f):
        @wraps(f)
        def wrapper(*a, **kw):
            sent = request.headers.get("X-CSRF-Token", "")
            good = session.get("csrf", "")
            if not good or not secrets.compare_digest(sent, good):
                return jsonify(error="Missing or invalid CSRF token"), 403
            return f(*a, **kw)
        return wrapper

    def pager(total, page, per_page):
        pages = max(1, -(-total // per_page))
        return {"page": page, "pages": pages, "total": total, "per_page": per_page}

    def int_arg(name, default, lo, hi):
        try:
            return max(lo, min(hi, int(request.args.get(name, default))))
        except (TypeError, ValueError):
            return default

    # ---------- request hooks ----------
    @app.before_request
    def guard_ui_hosts():
        # Defence against DNS rebinding: UI pages only answer to loopback host names.
        if request.endpoint in UI_ENDPOINTS or (request.endpoint or "").startswith("api_"):
            host = urlsplit("//" + (request.host or "")).hostname or ""
            host = "[::1]" if host == "::1" else host
            if host not in config.ALLOWED_UI_HOSTNAMES:
                abort(400)

    @app.after_request
    def secure_headers(resp):
        resp.headers["X-Content-Type-Options"] = "nosniff"
        resp.headers["X-Frame-Options"] = "DENY"
        resp.headers["Referrer-Policy"] = "no-referrer"
        resp.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=(), payment=()"
        resp.headers["Cross-Origin-Opener-Policy"] = "same-origin"
        resp.headers["Cross-Origin-Resource-Policy"] = "same-origin"
        resp.headers["Content-Security-Policy"] = (
            "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; "
            "connect-src 'self'; object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'")
        if request.path.startswith("/api/") or request.endpoint in UI_ENDPOINTS:
            resp.headers["Cache-Control"] = "no-store"
        if config.DECOY_DISCLOSURE and (request.endpoint or "").startswith("decoy_"):
            resp.headers["X-ShadowTrap-Decoy"] = "simulated"
        return resp

    @app.context_processor
    def inject():
        if "csrf" not in session:
            session["csrf"] = secrets.token_urlsafe(32)
        return {"nav": NAV, "app_name": config.APP_NAME, "version": config.VERSION,
                "csrf_token": session["csrf"], "include_sim": include_sim(),
                "unread_alerts": alerts.unread_count(get_db(), include_sim()),
                "events_types": im.EVENT_TYPES, "levels": im.LEVELS}

    @app.template_filter("ts")
    def fmt_ts(value):
        try:
            return datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ").strftime("%Y-%m-%d %H:%M:%S")
        except (TypeError, ValueError):
            return value or "-"

    app.add_template_filter(reports.event_id, "evt")

    @app.template_filter("tojson_attr")
    def tojson_attr(value):
        return json.dumps(value)

    # ---------- pages ----------
    @app.get("/")
    @ui
    def dashboard():
        return render_template("dashboard.html", page="dashboard", title="Dashboard")

    @app.get("/honeypots")
    @ui
    def honeypots_page():
        sim = "" if include_sim() else " AND is_simulated = 0"
        rows = get_db().execute(
            f"""SELECT h.*, (SELECT COUNT(*) FROM events e WHERE e.decoy_path = h.path{sim}) AS hits,
                       (SELECT MAX(ts) FROM events e WHERE e.decoy_path = h.path{sim}) AS last_hit
                FROM honeypots h ORDER BY h.id""").fetchall()
        return render_template("honeypots.html", page="honeypots", title="Honeypot management",
                               honeypots=[dict(r) for r in rows])

    @app.get("/incidents")
    @ui
    def incidents_page():
        f = im.parse_filters(request.args)
        page = int_arg("page", 1, 1, 100000)
        events, total = im.search_events(get_db(), f, include_sim(), page, 25)
        qs = {k: v for k, v in f.items() if v}
        return render_template("incidents.html", page="incidents", title="Incident explorer",
                               events=events, f=f, pg=pager(total, page, 25), qs=qs)

    @app.get("/incidents/<int:event_id>")
    @ui
    def incident_detail(event_id):
        db = get_db()
        ev = im.get_event(db, event_id)
        if not ev:
            abort(404)
        return render_template("incident_detail.html", page="incidents", title=reports.event_id(event_id),
                               ev=ev, related=im.related_events(db, ev))

    @app.get("/profiles")
    @ui
    def profiles_page():
        q = (request.args.get("q") or "").strip()[:45]
        q = q if re.match(r"^[0-9a-fA-F:.]*$", q) else ""
        return render_template("attacker_profiles.html", page="profiles", title="Attacker profiles",
                               profiles=profiler.list_profiles(get_db(), include_sim(), q), q=q)

    @app.get("/profiles/<ip>")
    @ui
    def profile_detail(ip):
        if not re.match(r"^[0-9a-fA-F:.]{1,45}$", ip):
            abort(404)
        p = profiler.get_profile(get_db(), ip, include_sim())
        if not p:
            abort(404)
        return render_template("profile_detail.html", page="profiles", title=ip, p=p)

    @app.get("/honeytokens")
    @ui
    def honeytokens_page():
        db = get_db()
        return render_template("honeytokens.html", page="honeytokens", title="Honeytoken monitor",
                               tokens=honeytoken.token_overview(db, include_sim()),
                               log=honeytoken.trigger_log(db, include_sim()))

    @app.get("/reports")
    @ui
    def reports_page():
        db = get_db()
        f = im.parse_filters(request.args)
        tl_ip = f["ip"]
        events, _ = im.search_events(db, {"ip": tl_ip} if tl_ip else {}, include_sim(), 1, 40)
        recent, _ = im.search_events(db, {}, include_sim(), 1, 8)
        return render_template("reports.html", page="reports", title="Forensic reports", f=f,
                               timeline=events, tl_ip=tl_ip, recent=recent)

    @app.get("/settings")
    @ui
    def settings_page():
        db = get_db()
        import os
        size = os.path.getsize(app.config["DB_PATH"]) if os.path.exists(app.config["DB_PATH"]) else 0
        counts = db.execute("SELECT COUNT(*) AS total, SUM(is_simulated) AS sim FROM events").fetchone()
        return render_template("settings.html", page="settings", title="Settings and about",
                               db_path=app.config["DB_PATH"], db_size=size, schema=database.schema_version(db),
                               total=counts["total"], sim=counts["sim"] or 0, cfg=config)

    # ---------- exports ----------
    def _filtered(unlimited=True):
        f = im.parse_filters(request.args)
        events, total = im.search_events(get_db(), f, include_sim(), unlimited=unlimited)
        return f, events

    @app.get("/reports/csv")
    @ui
    def export_csv():
        _f, events = _filtered()
        stamp = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S")
        return Response(reports.events_to_csv(events), mimetype="text/csv",
                        headers={"Content-Disposition": f'attachment; filename="shadowtrap-events-{stamp}.csv"'})

    @app.get("/reports/pdf/summary")
    @ui
    def export_pdf_summary():
        db = get_db()
        f = im.parse_filters(request.args)
        events, _ = im.search_events(db, f, include_sim(), 1, 20)
        stats = im.get_stats(db, include_sim())
        scope = ", ".join(f"{k}={v}" for k, v in f.items() if v) or "All recorded events"
        pdf = reports.summary_pdf(stats, im.top_sources(db, include_sim()),
                                  im.top_endpoints(db, include_sim()), events, scope)
        return Response(pdf, mimetype="application/pdf",
                        headers={"Content-Disposition": 'attachment; filename="shadowtrap-summary.pdf"'})

    @app.get("/reports/pdf/incident")
    @ui
    def export_pdf_lookup():
        m = re.match(r"^(?:evt-?)?0*(\d{1,9})$", (request.args.get("event_id") or "").strip(), re.I)
        if not m:
            abort(400)
        return redirect(url_for("export_pdf_incident", event_id=int(m.group(1))))

    @app.get("/reports/pdf/incident/<int:event_id>")
    @ui
    def export_pdf_incident(event_id):
        db = get_db()
        ev = im.get_event(db, event_id)
        if not ev:
            abort(404)
        profile = profiler.get_profile(db, ev["source_ip"], True)
        pdf = reports.incident_pdf(ev, im.related_events(db, ev), profile)
        return Response(pdf, mimetype="application/pdf", headers={
            "Content-Disposition": f'attachment; filename="{reports.event_id(event_id)}.pdf"'})

    # ---------- JSON API (read) ----------
    def api(f):
        f.__name__ = "api_" + f.__name__
        return f

    @app.get("/api/stats")
    @api
    def stats():
        return jsonify(im.get_stats(get_db(), include_sim()))

    @app.get("/api/timeline")
    @api
    def timeline():
        return jsonify(im.timeline(get_db(), request.args.get("range", "24h"), include_sim()))

    @app.get("/api/top-endpoints")
    @api
    def top_endpoints():
        return jsonify(im.top_endpoints(get_db(), include_sim()))

    @app.get("/api/recent")
    @api
    def recent():
        rows = im.recent_events(get_db(), include_sim(), int_arg("limit", 8, 1, 50),
                                suspicious_only=request.args.get("suspicious") == "1")
        keys = ("id", "ts", "source_ip", "event_type", "endpoint", "method", "risk_level",
                "risk_score", "reason", "is_simulated", "honeytoken_id")
        return jsonify([{k: r[k] for k in keys} for r in rows])

    @app.get("/api/alerts")
    @api
    def alerts_list():
        db = get_db()
        return jsonify(alerts=alerts.list_alerts(db, include_sim(), limit=20),
                       unread=alerts.unread_count(db, include_sim()))

    # ---------- JSON API (write; CSRF protected) ----------
    @app.post("/api/alerts/<int:alert_id>/ack")
    @api
    @csrf_protect
    def ack_alert(alert_id):
        return jsonify(ok=alerts.acknowledge(get_db(), alert_id))

    @app.post("/api/alerts/ack-all")
    @api
    @csrf_protect
    def ack_all():
        return jsonify(ok=True, count=alerts.acknowledge_all(get_db()))

    @app.post("/api/honeypots/<int:hp_id>/toggle")
    @api
    @csrf_protect
    def toggle_honeypot(hp_id):
        db = get_db()
        row = db.execute("SELECT enabled FROM honeypots WHERE id = ?", (hp_id,)).fetchone()
        if not row:
            return jsonify(error="Unknown honeypot"), 404
        new = 0 if row["enabled"] else 1
        db.execute("UPDATE honeypots SET enabled = ? WHERE id = ?", (new, hp_id))
        db.commit()
        return jsonify(ok=True, enabled=bool(new))

    @app.post("/api/settings")
    @api
    @csrf_protect
    def update_settings():
        data = request.get_json(silent=True) or {}
        if "show_simulated" in data:
            set_setting(get_db(), "show_simulated", "1" if data["show_simulated"] is True else "0")
        return jsonify(ok=True)

    @app.post("/api/demo/load")
    @api
    @csrf_protect
    def load_demo():
        db = get_db()
        demo_data.clear(db)
        set_setting(db, "show_simulated", "1")
        return jsonify(ok=True, created=demo_data.load(db))

    @app.post("/api/demo/clear")
    @api
    @csrf_protect
    def clear_demo():
        return jsonify(ok=True, removed=demo_data.clear(get_db()))

    @app.post("/api/events/clear")
    @api
    @csrf_protect
    def clear_events():
        data = request.get_json(silent=True) or {}
        if data.get("confirm") != "DELETE":
            return jsonify(error="Confirmation text did not match"), 400
        db = get_db()
        n = db.execute("SELECT COUNT(*) FROM events").fetchone()[0]
        db.execute("DELETE FROM events")
        db.execute("DELETE FROM alerts")
        db.commit()
        return jsonify(ok=True, removed=n)

    # ---------- decoys, errors, catch-all ----------
    honeypot.register(app)

    @app.route("/favicon.ico")
    def favicon():
        return Response(status=204)

    @app.route("/<path:subpath>", methods=honeypot.ALL_METHODS, provide_automatic_options=False)
    def unmapped(subpath):
        return honeypot.catch_all(subpath)

    @app.errorhandler(405)
    def method_not_allowed(err):
        # Unusual methods are evidence too: record them, then answer 405.
        try:
            db = get_db()
            path = request.path.rstrip("/") or "/"
            cfg = next((h for h in config.HONEYPOTS
                        if path == h["path"] or path.startswith(h["path"] + "/")), None)
            decoy = dict(cfg) if cfg else None
            info = threat_engine.build_request_info(request, decoy, honeytoken.load_tokens(db))
            threat_engine.process_event(db, info)
        except Exception:  # never let logging break the response
            pass
        return honeypot._page("405 Method Not Allowed", "<p>This method is not supported.</p>", 405)

    @app.errorhandler(HTTPException)
    def http_error(err):
        if request.endpoint in UI_ENDPOINTS or (request.endpoint or "").startswith("api_"):
            if request.path.startswith("/api/"):
                return jsonify(error=err.name), err.code
            return render_template("error.html", page="", title=err.name, code=err.code,
                                   message=err.description), err.code
        return honeypot._page(f"{err.code} {err.name}", "<p>Request could not be completed.</p>", err.code)

    return app


app = create_app()

# Stop the development server from advertising Werkzeug/Python versions.
from werkzeug.serving import WSGIRequestHandler  # noqa: E402
WSGIRequestHandler.server_version = "shadowtrap"
WSGIRequestHandler.sys_version = ""

if __name__ == "__main__":
    print(f"\n  {config.APP_NAME} {config.VERSION}\n  Local URL: http://{config.HOST}:{config.PORT}\n"
          "  Listening on loopback only. Press Ctrl+C to stop.\n")
    app.run(host=config.HOST, port=config.PORT, debug=False, threaded=True)
