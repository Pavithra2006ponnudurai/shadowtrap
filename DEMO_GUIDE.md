# SHADOWTRAP 2.0 demonstration guide

Start the app (`run.bat`) and open http://127.0.0.1:5000. Everything below is local.

## 1. Quick tour with simulated data (1 minute)

1. Dashboard, press **Load simulated demo data**. About 60 events appear with **SIM** badges.
2. Watch the posture banner, the stat strip, the timeline (try 1 hour / 24 hours / 7 days) and the risk donut.
3. Click the bell: alerts for the honeytoken uses, critical events and repeated requests.
4. Open **Attacker profiles**, then `198.51.100.23` (brute force) and `203.0.113.45` (scanner sweep).
5. Open any incident and read **Why this score**. Press **Download PDF report**.

Hide or remove it any time: Settings, "Show simulated data" / "Remove".

## 2. Generate real events yourself

Browser (each visit is recorded):

| URL | Expected |
|---|---|
| http://127.0.0.1:5000/admin | fake admin login (LOW) |
| http://127.0.0.1:5000/wp-admin | fake CMS login |
| http://127.0.0.1:5000/.env | fake env file with a demo key (MEDIUM) |
| http://127.0.0.1:5000/config | fake config file |
| http://127.0.0.1:5000/backup | fake directory listing |
| http://127.0.0.1:5000/backup/restore_notes.txt | contains a demo token |
| http://127.0.0.1:5000/api/v1/debug | fake JSON with a demo bearer token |
| http://127.0.0.1:5000/private | fake 403 with a link carrying a demo token |
| http://127.0.0.1:5000/database | fake DB console |
| http://127.0.0.1:5000/server-status | fake status text |
| http://127.0.0.1:5000/anything-else | 404, logged as a path probe |

Or use the **Send test request** buttons on the Honeypots page.

## 3. Scenarios

**Brute-force escalation.** Open `/admin`, type any fake username and password, and submit 6 or more times within 5 minutes. The score climbs as the rules fire ("Brute-force-like login attempts", then "Repeated requests"). Check that no password appears anywhere (Incidents shows `password=[not stored, N chars]`).

**Decoy sweep.** Visit five different decoys within a few minutes. "Sweep across several decoys" adds points and the source reaches HIGH.

**Honeytoken trigger.** Copy the demo bearer token from the Honeytokens page and send it (Windows 10+ has curl):

```
curl -H "Authorization: Bearer stk_demo_bearer_c41d9e02ab77f358" http://127.0.0.1:5000/api/v1/debug
```

or press **Trigger test** on the Honeytokens page. Result: CRITICAL event (at least 85), red banner on the dashboard, an alert in the bell, a row in the trigger log and in Incidents.

**Unusual methods and payloads.**

```
curl -X DELETE http://127.0.0.1:5000/backup
curl -X TRACE  http://127.0.0.1:5000/admin
curl "http://127.0.0.1:5000/config?file=../../etc/passwd"
curl -A "sqlmap/1.7" http://127.0.0.1:5000/database
```

(These only send requests to your own local demo app.)

## 4. Search, filter, export

- Incidents: search `EVT-000003`, `/config`, an IP prefix, or a word from a reason such as `scanner`; combine with Risk, Event type, dates.
- Forensic reports: choose filters and press **Download CSV** or **Download PDF summary**; enter an Event ID for a single-incident PDF; use the source IP box to see one source's timeline.
- Honeypots: switch a decoy off, then visit it. It now answers 404 and is logged as a plain probe.

## 5. Automated check

```
python -m unittest discover -s tests -v
```
