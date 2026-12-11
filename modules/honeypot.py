"""Simulated decoy endpoints.

Everything served here is invented. No real files, credentials or systems are
involved, and no submitted password is ever stored.
"""
import html

from flask import Response, request

import config
import honeytoken
from database import get_db
from modules import threat_engine

ALL_METHODS = ["GET", "POST", "PUT", "DELETE", "PATCH", "OPTIONS", "HEAD", "TRACE", "CONNECT",
               "PROPFIND", "PROPPATCH", "MKCOL", "COPY", "MOVE", "LOCK", "UNLOCK", "PURGE", "DEBUG"]
TOKEN = {t["id"]: t["value"] for t in config.HONEYTOKENS}


def _page(title, body, status=200):
    foot = ('<p class="decoy-note">Simulated decoy resource served by SHADOWTRAP (demo). Not a real system.</p>'
            if config.DECOY_DISCLOSURE else "")
    doc = (f'<!doctype html><html lang="en"><head><meta charset="utf-8"><title>{html.escape(title)}</title>'
           '<meta name="viewport" content="width=device-width, initial-scale=1">'
           '<link rel="stylesheet" href="/static/css/decoy.css"></head>'
           f'<body><main class="box"><h1>{html.escape(title)}</h1>{body}{foot}</main></body></html>')
    return Response(doc, status=status, mimetype="text/html")


def _login_form(action, user_field, pass_field, button, message=""):
    note = f'<p class="err">{html.escape(message)}</p>' if message else ""
    return (f'{note}<form method="post" action="{action}">'
            f'<label>Username<input name="{user_field}" autocomplete="off"></label>'
            f'<label>Password<input name="{pass_field}" type="password" autocomplete="off"></label>'
            f'<button type="submit">{html.escape(button)}</button></form>')


def _text(body, status=200):
    return Response(body, status=status, mimetype="text/plain")


def render_decoy(decoy, sub, method):
    kind, path = decoy["kind"], decoy["path"]
    if method == "OPTIONS":
        return Response(status=204, headers={"Allow": "GET, POST, HEAD, OPTIONS"})
    if method in ("PUT", "DELETE", "PATCH", "PROPPATCH", "MKCOL", "COPY", "MOVE", "LOCK", "UNLOCK", "PURGE"):
        return _page("403 Forbidden", "<p>You do not have permission to modify this resource.</p>", 403)
    if method not in ("GET", "HEAD", "POST"):
        return _page("405 Method Not Allowed", "<p>This method is not supported.</p>", 405)

    if kind == "login_admin":
        if method == "POST":
            return _page("Administration console", _login_form(
                "/admin", "username", "password", "Sign in", "Invalid username or password."), 401)
        return _page("Administration console", _login_form("/admin", "username", "password", "Sign in"))
    if kind == "login_wp":
        if method == "POST":
            return _page("Site login", _login_form(
                "/wp-admin", "log", "pwd", "Log in", "The username or password is incorrect."), 401)
        return _page("Site login", _login_form("/wp-admin", "log", "pwd", "Log in"))
    if kind == "login_db":
        info = (f'<p class="meta">Connection: postgres://svc_demo:{html.escape(TOKEN["HT-005"])}'
                '@db.internal.example:5432/appdata</p>')
        if method == "POST":
            return _page("Database console", info + _login_form(
                "/database", "user", "pass", "Connect", "Authentication failed."), 401)
        return _page("Database console", info + _login_form("/database", "user", "pass", "Connect"))
    if kind == "backup":
        if sub == "restore_notes.txt":
            return _text("Restore notes (demo)\n--------------------\n"
                         "Restore from db_dump_2024-11-02.sql.gz, then rotate the service login below.\n"
                         f"service login: {TOKEN['HT-004']}\n")
        if sub:
            return _page("403 Forbidden", "<p>Access to this file is denied.</p>", 403)
        rows = ("<tr><td><a href=\"/backup/db_dump_2024-11-02.sql.gz\">db_dump_2024-11-02.sql.gz</a></td><td>48 MB</td></tr>"
                "<tr><td><a href=\"/backup/site_files.tar.gz\">site_files.tar.gz</a></td><td>212 MB</td></tr>"
                "<tr><td><a href=\"/backup/restore_notes.txt\">restore_notes.txt</a></td><td>1 KB</td></tr>")
        return _page("Index of /backup", f'<table class="listing"><tr><th>Name</th><th>Size</th></tr>{rows}</table>')
    if kind == "config":
        return _text("# application config (demo)\napp:\n  env: staging\n  debug: true\ndatabase:\n"
                     "  host: db.internal.example\n  user: app_demo\n"
                     f"  db_password: {TOKEN['HT-002']}\n")
    if kind == "debug":
        body = ('{\n  "status": "debug",\n  "build": "demo-0.0.1",\n  "env": "staging",\n'
                f'  "auth": {{"bearer": "{TOKEN["HT-003"]}"}},\n  "note": "simulated response"\n}}\n')
        return Response(body, mimetype="application/json")
    if kind == "private":
        if sub:
            return _page("403 Forbidden", "<p>Restricted area.</p>", 403)
        link = f'/private/wiki?access={html.escape(TOKEN["HT-006"])}'
        return _page("403 Restricted", f'<p>This area is limited to staff.</p><p><a href="{link}">Internal wiki</a></p>', 403)
    if kind == "env":
        return _text("APP_ENV=staging\nAPP_DEBUG=true\nDB_HOST=db.internal.example\nDB_USER=app_demo\n"
                     f"API_KEY={TOKEN['HT-001']}\n")
    if kind == "status":
        return _text("Server uptime: 12 days 4 hours\nTotal accesses: 48211\nRequests/sec: 0.45\n"
                     "Workers: 8 busy, 24 idle\n")
    return _page("404 Not Found", "<p>The requested resource was not found.</p>", 404)


def unmapped_response():
    return _page("404 Not Found", "<p>The requested resource was not found.</p>", 404)


def handle(decoy_path, sub=None):
    """View for a decoy route (and its sub-paths). Records the event first."""
    db = get_db()
    row = db.execute("SELECT * FROM honeypots WHERE path = ?", (decoy_path,)).fetchone()
    cfg = next((h for h in config.HONEYPOTS if h["path"] == decoy_path), None)
    enabled = bool(row and row["enabled"] and cfg)
    decoy = {**cfg, "weight": row["weight"]} if enabled else None
    info = threat_engine.build_request_info(request, decoy, honeytoken.load_tokens(db))
    threat_engine.process_event(db, info)
    return render_decoy(cfg, sub, request.method) if enabled else unmapped_response()


def register(app):
    """Attach one route (plus sub-path route) per configured decoy."""
    for i, hp in enumerate(config.HONEYPOTS):
        path = hp["path"]

        def view(sub=None, _p=path):
            return handle(_p, sub)

        app.add_url_rule(path, endpoint=f"decoy_{i}", view_func=view, methods=ALL_METHODS,
                         provide_automatic_options=False)
        app.add_url_rule(path + "/<path:sub>", endpoint=f"decoy_{i}_sub", view_func=view,
                         methods=ALL_METHODS, provide_automatic_options=False)


def catch_all(subpath=""):
    """Any other path is recorded as a low-risk probe."""
    db = get_db()
    info = threat_engine.build_request_info(request, None, honeytoken.load_tokens(db))
    threat_engine.process_event(db, info)
    return unmapped_response()
