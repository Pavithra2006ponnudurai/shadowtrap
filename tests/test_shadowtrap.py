"""SHADOWTRAP 2.0 test suite.  Run:  python -m unittest discover -s tests -v"""
import os
import re
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import config  # noqa: E402
from app import create_app  # noqa: E402
from database import connect  # noqa: E402

TOKENS = {t["id"]: t["value"] for t in config.HONEYTOKENS}
PAGES = ["/", "/honeypots", "/incidents", "/profiles", "/honeytokens", "/reports", "/settings"]
DECOYS = [h["path"] for h in config.HONEYPOTS]
BROWSER = {"User-Agent": "Mozilla/5.0 Chrome/124", "Accept": "text/html", "Accept-Language": "en-US"}


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.db_path = os.path.join(self.tmp.name, "t.db")
        self.app = create_app(self.db_path)
        self.c = self.app.test_client()

    def tearDown(self):
        self.tmp.cleanup()

    def rows(self, sql="SELECT * FROM events ORDER BY id", args=()):
        db = connect(self.db_path)
        try:
            return [dict(r) for r in db.execute(sql, args)]
        finally:
            db.close()

    def csrf(self):
        html = self.c.get("/").get_data(as_text=True)
        return re.search(r'name="csrf-token" content="([^"]+)"', html).group(1)

    def post(self, url, body=None):
        return self.c.post(url, json=body or {}, headers={"X-CSRF-Token": self.csrf()})


class TestDatabase(Base):
    def test_created_and_seeded(self):
        self.assertTrue(os.path.exists(self.db_path))
        self.assertEqual(len(self.rows("SELECT * FROM honeypots")), 9)
        self.assertEqual(len(self.rows("SELECT * FROM honeytokens")), 6)
        self.assertEqual(self.rows("SELECT MAX(version) v FROM schema_version")[0]["v"], 2)

    def test_reinit_is_safe(self):
        self.c.get("/admin")
        create_app(self.db_path)  # second init must not wipe or fail
        self.assertEqual(len(self.rows()), 1)


class TestPages(Base):
    def test_every_page_renders(self):
        for p in PAGES:
            r = self.c.get(p)
            self.assertEqual(r.status_code, 200, p)

    def test_detail_pages_and_404(self):
        self.c.get("/admin")
        self.assertEqual(self.c.get("/incidents/1").status_code, 200)
        self.assertEqual(self.c.get("/profiles/127.0.0.1").status_code, 200)
        self.assertEqual(self.c.get("/incidents/9999").status_code, 404)
        self.assertEqual(self.c.get("/profiles/not-an-ip").status_code, 404)

    def test_security_headers(self):
        r = self.c.get("/")
        for h in ("Content-Security-Policy", "X-Content-Type-Options", "X-Frame-Options", "Referrer-Policy"):
            self.assertIn(h, r.headers)
        self.assertIn("script-src 'self'", r.headers["Content-Security-Policy"])

    def test_foreign_host_rejected_for_ui_but_not_decoys(self):
        self.assertEqual(self.c.get("/", headers={"Host": "evil.example"}).status_code, 400)
        self.assertEqual(self.c.get("/admin", headers={"Host": "evil.example"}).status_code, 200)

    def test_no_external_resources_in_ui(self):
        for p in PAGES:
            html = self.c.get(p).get_data(as_text=True)
            self.assertIsNone(re.search(r'(src|href)="https?://', html), p)

    def test_bind_address_is_loopback(self):
        self.assertEqual(config.HOST, "127.0.0.1")


class TestHoneypots(Base):
    def test_every_decoy_records_event(self):
        for i, path in enumerate(DECOYS, 1):
            r = self.c.get(path, headers=BROWSER)
            self.assertIn(r.status_code, (200, 403), path)
            ev = self.rows()[-1]
            self.assertEqual(ev["endpoint"], path)
            self.assertEqual(ev["decoy_path"], path)
            self.assertEqual(len(self.rows()), i)

    def test_subpath_and_unmapped(self):
        self.c.get("/backup/db_dump_2024-11-02.sql.gz", headers=BROWSER)
        self.c.get("/phpmyadmin", headers=BROWSER)
        a, b = self.rows()
        self.assertEqual(a["decoy_path"], "/backup")
        self.assertIsNone(b["decoy_path"])
        self.assertEqual(b["event_type"], "path_probe")
        self.assertEqual(b["risk_level"], "LOW")

    def test_unusual_and_nonstandard_methods(self):
        self.c.open("/admin", method="DELETE", headers=BROWSER)
        self.c.open("/config", method="PROPFIND", headers=BROWSER)
        self.c.open("/admin", method="TRACE", headers=BROWSER)
        evs = self.rows()
        self.assertEqual([e["event_type"] for e in evs], ["unusual_method"] * 3)
        self.assertTrue(all("Unusual" in e["reason"] or "Non-standard" in e["reason"] for e in evs))

    def test_fully_unknown_method_recorded_via_405(self):
        self.c.open("/admin", method="FOOBAR", headers=BROWSER)
        self.assertEqual(self.rows()[-1]["method"], "FOOBAR")

    def test_disabled_decoy_is_404_probe(self):
        hp = self.rows("SELECT id FROM honeypots WHERE path='/server-status'")[0]["id"]
        self.assertTrue(self.post(f"/api/honeypots/{hp}/toggle").get_json()["ok"])
        r = self.c.get("/server-status", headers=BROWSER)
        self.assertEqual(r.status_code, 404)
        self.assertEqual(self.rows()[-1]["event_type"], "path_probe")

    def test_decoy_disclosure_header(self):
        self.assertEqual(self.c.get("/.env").headers.get("X-ShadowTrap-Decoy"), "simulated")

    def test_oversized_body_does_not_crash(self):
        r = self.c.post("/admin", data=b"a=" + b"x" * 200000, headers={"Content-Type": "application/x-www-form-urlencoded"})
        self.assertIn(r.status_code, (200, 401, 413))


class TestScoring(Base):
    def test_single_browser_hit_is_low_with_reason(self):
        self.c.get("/admin", headers=BROWSER)
        ev = self.rows()[0]
        self.assertEqual((ev["risk_score"], ev["risk_level"]), (15, "LOW"))
        self.assertIn("Decoy endpoint accessed (+15)", ev["reason"])

    def test_sensitive_decoy_scores_higher(self):
        self.c.get("/.env", headers=BROWSER)
        self.assertEqual(self.rows()[0]["risk_level"], "MEDIUM")

    def test_brute_force_escalates(self):
        for _ in range(7):
            self.c.post("/admin", data={"username": "admin", "password": "secret-pass-123"}, headers=BROWSER)
        evs = self.rows()
        self.assertEqual(evs[0]["event_type"], "login_attempt")
        self.assertGreater(evs[-1]["risk_score"], evs[0]["risk_score"])
        self.assertIn("Brute-force", evs[-1]["reason"])
        self.assertIn(evs[-1]["risk_level"], ("HIGH", "CRITICAL"))

    def test_burst_and_sweep(self):
        for p in DECOYS:
            self.c.get(p, headers=BROWSER)
        last = self.rows()[-1]
        self.assertIn("Sweep across several decoys", last["reason"])
        self.assertIn("Repeated requests", last["reason"])

    def test_payload_and_scanner_agent(self):
        self.c.get("/config?file=../../etc/passwd", headers={"User-Agent": "sqlmap/1.7"})
        ev = self.rows()[0]
        self.assertIn("Attack pattern", ev["reason"])
        self.assertIn("scanner", ev["reason"].lower())

    def test_score_bounds_and_levels(self):
        for _ in range(12):
            self.c.post("/admin?x=../../etc/passwd", data={"username": "root", "password": "p"},
                        headers={"User-Agent": "nikto"})
        for ev in self.rows():
            self.assertTrue(0 <= ev["risk_score"] <= 100)
            self.assertIn(ev["risk_level"], ("LOW", "MEDIUM", "HIGH", "CRITICAL"))

    def test_levels_function(self):
        from detector import risk_level
        self.assertEqual([risk_level(s) for s in (0, 24, 25, 49, 50, 74, 75, 100)],
                         ["LOW", "LOW", "MEDIUM", "MEDIUM", "HIGH", "HIGH", "CRITICAL", "CRITICAL"])


class TestHoneytokens(Base):
    def test_header_trigger(self):
        self.c.get("/api/v1/debug", headers={**BROWSER, "Authorization": "Bearer " + TOKENS["HT-003"]})
        ev = self.rows()[0]
        self.assertEqual(ev["event_type"], "honeytoken_trigger")
        self.assertEqual(ev["honeytoken_id"], "HT-003")
        self.assertGreaterEqual(ev["risk_score"], 85)
        self.assertEqual(ev["risk_level"], "CRITICAL")
        self.assertNotIn(TOKENS["HT-003"], str(ev))        # token value never stored
        alerts = self.rows("SELECT * FROM alerts")
        self.assertEqual(alerts[0]["alert_type"], "honeytoken")

    def test_body_query_and_unmapped_triggers(self):
        self.c.post("/admin", data={"username": "x", "password": TOKENS["HT-002"]}, headers=BROWSER)
        self.c.get("/private/wiki?access=" + TOKENS["HT-006"], headers=BROWSER)
        self.c.get("/nowhere", headers={**BROWSER, "X-Api-Key": TOKENS["HT-001"]})
        self.assertEqual([e["honeytoken_id"] for e in self.rows()], ["HT-002", "HT-006", "HT-001"])

    def test_normal_request_does_not_trigger(self):
        self.c.get("/.env", headers=BROWSER)
        self.assertIsNone(self.rows()[0]["honeytoken_id"])

    def test_decoys_actually_plant_tokens(self):
        self.assertIn(TOKENS["HT-001"], self.c.get("/.env").get_data(as_text=True))
        self.assertIn(TOKENS["HT-002"], self.c.get("/config").get_data(as_text=True))
        self.assertIn(TOKENS["HT-003"], self.c.get("/api/v1/debug").get_data(as_text=True))
        self.assertIn(TOKENS["HT-004"], self.c.get("/backup/restore_notes.txt").get_data(as_text=True))
        self.assertIn(TOKENS["HT-005"], self.c.get("/database").get_data(as_text=True))
        self.assertIn(TOKENS["HT-006"], self.c.get("/private").get_data(as_text=True))

    def test_monitor_page_shows_trigger(self):
        self.c.get("/api/v1/debug", headers={"Authorization": TOKENS["HT-003"]})
        html = self.c.get("/honeytokens").get_data(as_text=True)
        self.assertIn("EVT-000001", html)


class TestPrivacy(Base):
    def test_password_never_stored(self):
        self.c.post("/admin", data={"username": "alice.smith", "password": "Hunter2-very-secret"}, headers=BROWSER)
        self.c.post("/wp-admin", data={"log": "root", "pwd": "AnotherSecret99"}, headers=BROWSER)
        db = connect(self.db_path)
        dump = "\n".join(db.iterdump())
        db.close()
        self.assertNotIn("Hunter2-very-secret", dump)
        self.assertNotIn("AnotherSecret99", dump)
        self.assertNotIn("alice.smith", dump)        # non-generic usernames are redacted
        evs = self.rows()
        self.assertIn("username=[redacted]", evs[0]["body_summary"])
        self.assertIn("log=root", evs[1]["body_summary"])


class TestIncidentsAndProfiles(Base):
    def setUp(self):
        super().setUp()
        self.c.get("/.env", headers=BROWSER, environ_overrides={"REMOTE_ADDR": "10.0.0.5"})
        self.c.get("/admin", headers=BROWSER, environ_overrides={"REMOTE_ADDR": "10.0.0.6"})
        self.c.get("/config", headers={"User-Agent": "sqlmap"}, environ_overrides={"REMOTE_ADDR": "10.0.0.6"})

    def test_filters(self):
        self.assertIn("EVT-000001", self.c.get("/incidents?ip=10.0.0.5").get_data(as_text=True))
        self.assertNotIn("EVT-000002", self.c.get("/incidents?ip=10.0.0.5").get_data(as_text=True))
        self.assertIn("EVT-000001", self.c.get("/incidents?risk=MEDIUM").get_data(as_text=True))
        self.assertNotIn("EVT-000003", self.c.get("/incidents?risk=MEDIUM").get_data(as_text=True))
        self.assertIn("EVT-000003", self.c.get("/incidents?risk=HIGH").get_data(as_text=True))
        self.assertIn("2 incidents", self.c.get("/incidents?type=honeypot_access&ip=10.0.0.6").get_data(as_text=True))
        self.assertIn("0 incidents", self.c.get("/incidents?date_from=2001-01-01&date_to=2001-01-02").get_data(as_text=True))
        self.assertIn("3 incidents", self.c.get("/incidents?date_from=2001-01-01").get_data(as_text=True))

    def test_search(self):
        self.assertIn("1 incident", self.c.get("/incidents?q=/config").get_data(as_text=True))
        self.assertIn("1 incident", self.c.get("/incidents?q=EVT-000002").get_data(as_text=True))
        self.assertIn("Known scanner", self.c.get("/incidents?q=scanner").get_data(as_text=True))

    def test_hostile_filter_input(self):
        for q in ("' OR 1=1 --", "%", "_", "\\", "<script>alert(1)</script>", "x" * 500):
            r = self.c.get("/incidents", query_string={"q": q, "risk": "'; DROP TABLE events;--", "ip": "zz;"})
            self.assertEqual(r.status_code, 200)
        self.assertEqual(len(self.rows()), 3)
        self.assertNotIn("<script>alert(1)</script>", self.c.get("/incidents", query_string={"q": "<script>alert(1)</script>"}).get_data(as_text=True))

    def test_profiles(self):
        html = self.c.get("/profiles").get_data(as_text=True)
        self.assertIn("10.0.0.5", html)
        self.assertIn("10.0.0.6", html)
        p = self.c.get("/profiles/10.0.0.6").get_data(as_text=True)
        self.assertIn("/config", p)
        self.assertIn("fp_", p)
        self.assertIn("10.0.0.5", self.c.get("/profiles?q=10.0.0.5").get_data(as_text=True))

    def test_xss_in_stored_data_is_escaped(self):
        self.c.get("/x?q=<img src=x onerror=alert(1)>", headers={"User-Agent": "<script>alert(2)</script>"})
        for url in ("/incidents", "/incidents/4", "/profiles/127.0.0.1", "/reports"):
            html = self.c.get(url).get_data(as_text=True)
            self.assertNotIn("<script>alert(2)</script>", html, url)
            self.assertNotIn("<img src=x", html, url)


class TestApiAndAlerts(Base):
    def test_stats_come_from_db(self):
        self.assertEqual(self.c.get("/api/stats").get_json()["total"], 0)
        self.c.get("/.env", headers=BROWSER)
        self.c.get("/api/v1/debug", headers={"Authorization": TOKENS["HT-003"]})
        s = self.c.get("/api/stats").get_json()
        self.assertEqual(s["total"], 2)
        self.assertEqual(s["honeytokens"], 1)
        self.assertEqual(s["critical"], 1)
        self.assertEqual(s["unique_ips"], 1)
        self.assertEqual(s["token_alerts_24h"], 1)

    def test_timeline_toprecent(self):
        self.c.get("/.env", headers=BROWSER)
        for rng, n in (("1h", 12), ("24h", 24), ("7d", 28)):
            t = self.c.get("/api/timeline?range=" + rng).get_json()
            self.assertEqual(len(t["labels"]), n)
            self.assertEqual(sum(t["total"]), 1)
        self.assertEqual(self.c.get("/api/top-endpoints").get_json()[0]["endpoint"], "/.env")
        self.assertEqual(len(self.c.get("/api/recent").get_json()), 1)

    def test_alert_lifecycle(self):
        self.c.get("/api/v1/debug", headers={"Authorization": TOKENS["HT-003"]})
        d = self.c.get("/api/alerts").get_json()
        self.assertEqual(d["unread"], 1)
        aid = d["alerts"][0]["id"]
        self.assertEqual(self.c.post(f"/api/alerts/{aid}/ack").status_code, 403)   # no CSRF token
        self.assertTrue(self.post(f"/api/alerts/{aid}/ack").get_json()["ok"])
        self.assertEqual(self.c.get("/api/alerts").get_json()["unread"], 0)

    def test_high_and_repeated_alerts(self):
        for _ in range(8):
            self.c.post("/admin", data={"username": "admin", "password": "p"}, headers={"User-Agent": "python-requests/2"})
        types = {a["alert_type"] for a in self.rows("SELECT * FROM alerts")}
        self.assertTrue(types & {"high_risk", "critical_risk"})
        self.assertIn("repeated_suspicious", types)
        self.post("/api/alerts/ack-all")
        self.assertEqual(self.c.get("/api/alerts").get_json()["unread"], 0)

    def test_csrf_required_on_all_writes(self):
        for url in ("/api/alerts/ack-all", "/api/demo/load", "/api/demo/clear", "/api/events/clear", "/api/settings"):
            self.assertEqual(self.c.post(url, json={}).status_code, 403, url)


class TestDemoData(Base):
    def test_load_clear_and_toggle(self):
        n = self.post("/api/demo/load").get_json()["created"]
        self.assertGreater(n, 50)
        evs = self.rows()
        self.assertTrue(all(e["is_simulated"] == 1 for e in evs))
        self.assertTrue(any(e["risk_level"] == "CRITICAL" for e in evs))
        self.assertTrue(any(e["honeytoken_id"] for e in evs))
        self.assertGreater(self.c.get("/api/stats").get_json()["total"], 50)
        self.post("/api/settings", {"show_simulated": False})
        self.assertEqual(self.c.get("/api/stats").get_json()["total"], 0)
        for p in PAGES:
            self.assertEqual(self.c.get(p).status_code, 200)
        self.post("/api/settings", {"show_simulated": True})
        self.c.get("/.env", headers=BROWSER)
        removed = self.post("/api/demo/clear").get_json()["removed"]
        self.assertEqual(removed, n)
        self.assertEqual(len(self.rows()), 1)
        self.assertEqual(len(self.rows("SELECT * FROM alerts WHERE is_simulated=1")), 0)

    def test_pages_with_demo_data(self):
        self.post("/api/demo/load")
        for p in PAGES + ["/incidents?risk=CRITICAL", "/profiles/203.0.113.45", "/incidents/1"]:
            self.assertEqual(self.c.get(p).status_code, 200, p)
        self.assertIn("SIM", self.c.get("/incidents").get_data(as_text=True))

    def test_clear_all_requires_confirmation(self):
        self.c.get("/.env")
        self.assertEqual(self.post("/api/events/clear", {"confirm": "no"}).status_code, 400)
        self.assertEqual(len(self.rows()), 1)
        self.assertEqual(self.post("/api/events/clear", {"confirm": "DELETE"}).get_json()["removed"], 1)


class TestExports(Base):
    def setUp(self):
        super().setUp()
        self.c.get("/.env", headers=BROWSER)
        self.c.get("/api/v1/debug", headers={**BROWSER, "Authorization": TOKENS["HT-003"]})
        self.c.get("/=cmd|calc!A1", headers={"User-Agent": "=HYPERLINK(\"http://x\")"})

    def test_csv(self):
        r = self.c.get("/reports/csv")
        self.assertEqual(r.status_code, 200)
        self.assertTrue(r.mimetype.startswith("text/csv"))
        text = r.get_data(as_text=True)
        self.assertTrue(text.startswith("Event ID,Timestamp (UTC),Source IP"))
        self.assertIn("EVT-000002", text)
        self.assertIn("Detection reason", text)
        self.assertIn('"\'=HYPERLINK', text)                       # formula neutralised
        only = self.c.get("/reports/csv?risk=CRITICAL").get_data(as_text=True)
        self.assertEqual(only.count("EVT-"), 1)

    def test_pdf_summary_and_incident(self):
        for url in ("/reports/pdf/summary", "/reports/pdf/summary?risk=HIGH", "/reports/pdf/incident/2",
                    "/reports/pdf/incident/3"):
            r = self.c.get(url)
            self.assertEqual(r.status_code, 200, url)
            self.assertEqual(r.mimetype, "application/pdf")
            self.assertTrue(r.data.startswith(b"%PDF"), url)
            self.assertGreater(len(r.data), 1500)

    def test_pdf_lookup_form_and_bad_ids(self):
        r = self.c.get("/reports/pdf/incident?event_id=EVT-000002")
        self.assertEqual(r.status_code, 302)
        self.assertEqual(self.c.get("/reports/pdf/incident?event_id=abc").status_code, 400)
        self.assertEqual(self.c.get("/reports/pdf/incident/9999").status_code, 404)

    def test_pdf_with_hostile_markup(self):
        self.c.get("/x", headers={"User-Agent": "<b>bold</b><font size=999>&</font> \u202e\u4e2d"})
        self.assertTrue(self.c.get("/reports/pdf/incident/4").data.startswith(b"%PDF"))

    def test_reports_page_and_timeline(self):
        html = self.c.get("/reports?ip=127.0.0.1").get_data(as_text=True)
        self.assertIn("EVT-000001", html)


if __name__ == "__main__":
    unittest.main(verbosity=2)
