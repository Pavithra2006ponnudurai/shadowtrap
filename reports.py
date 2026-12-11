"""Forensic exports: CSV and PDF.

Attacker-controlled text is neutralised for each format:
  * CSV: values that start with = + - @ are prefixed so spreadsheets don't run them as formulas.
  * PDF: text is XML-escaped (ReportLab paragraphs parse markup) and reduced to Latin-1.
"""
import csv
import io
from datetime import datetime, timezone
from xml.sax.saxutils import escape

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import mm
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

import config

CSV_COLUMNS = ["Event ID", "Timestamp (UTC)", "Source IP", "Event type", "Endpoint", "HTTP method",
               "Risk level", "Risk score", "Detection reason", "Request fingerprint", "User agent",
               "Query string", "Body summary", "Honeytoken", "Simulated"]
LEVEL_COLORS = {"LOW": "#2f9e6b", "MEDIUM": "#c28a0a", "HIGH": "#d9661f", "CRITICAL": "#c9254b"}


def event_id(n) -> str:
    return f"EVT-{int(n):06d}"


def _csv_safe(value) -> str:
    s = "" if value is None else str(value)
    return "'" + s if s[:1] in ("=", "+", "-", "@", "\t", "\r") else s


def events_to_csv(events) -> str:
    buf = io.StringIO()
    w = csv.writer(buf, lineterminator="\r\n")
    w.writerow(CSV_COLUMNS)
    for e in events:
        w.writerow([_csv_safe(v) for v in (
            event_id(e["id"]), e["ts"], e["source_ip"], e["event_type"], e["endpoint"], e["method"],
            e["risk_level"], e["risk_score"], e["reason"], e["fingerprint"], e["user_agent"],
            e["query_string"], e["body_summary"], e["honeytoken_id"] or "",
            "yes" if e["is_simulated"] else "no")])
    return buf.getvalue()


def _t(value, limit=400) -> str:
    """PDF-safe text."""
    s = "" if value is None else str(value)[:limit]
    return escape(s.encode("latin-1", "replace").decode("latin-1"))


def _styles():
    base = getSampleStyleSheet()
    return {
        "title": ParagraphStyle("t", parent=base["Title"], fontSize=20, textColor=colors.HexColor("#0b2a4a"),
                                alignment=0, spaceAfter=4),
        "sub": ParagraphStyle("s", parent=base["Normal"], fontSize=9, textColor=colors.HexColor("#5b6b7e")),
        "h2": ParagraphStyle("h2", parent=base["Heading2"], fontSize=13, textColor=colors.HexColor("#0b2a4a"),
                             spaceBefore=12, spaceAfter=6),
        "body": ParagraphStyle("b", parent=base["Normal"], fontSize=9, leading=12),
        "cell": ParagraphStyle("c", parent=base["Normal"], fontSize=8, leading=10),
    }


def _table(rows, widths, header=True):
    t = Table(rows, colWidths=widths, repeatRows=1 if header else 0)
    style = [("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#c9d3df")),
             ("VALIGN", (0, 0), (-1, -1), "TOP"),
             ("LEFTPADDING", (0, 0), (-1, -1), 4), ("RIGHTPADDING", (0, 0), (-1, -1), 4)]
    if header:
        style += [("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#0b2a4a")),
                  ("TEXTCOLOR", (0, 0), (-1, 0), colors.white)]
    t.setStyle(TableStyle(style))
    return t


def _footer(canvas, doc):
    canvas.saveState()
    canvas.setFont("Helvetica", 7.5)
    canvas.setFillColor(colors.HexColor("#5b6b7e"))
    canvas.drawString(18 * mm, 10 * mm, f"{config.APP_NAME} {config.VERSION}  |  Local forensic report  |  "
                      "Contains no passwords or real credentials")
    canvas.drawRightString(A4[0] - 18 * mm, 10 * mm, f"Page {doc.page}")
    canvas.restoreState()


def _build(story, title):
    buf = io.BytesIO()
    doc = SimpleDocTemplate(buf, pagesize=A4, leftMargin=18 * mm, rightMargin=18 * mm,
                            topMargin=16 * mm, bottomMargin=18 * mm, title=title, author=config.APP_NAME)
    doc.build(story, onFirstPage=_footer, onLaterPages=_footer)
    return buf.getvalue()


def _now():
    return datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")


def incident_pdf(ev, related, profile) -> bytes:
    st = _styles()
    c = st["cell"]
    lvl = ev["risk_level"]
    story = [Paragraph(f"Incident report {event_id(ev['id'])}", st["title"]),
             Paragraph(f"Generated {_now()}" + ("  |  SIMULATED DEMO EVENT" if ev["is_simulated"] else ""), st["sub"]),
             Spacer(1, 8)]
    rows = [[Paragraph(f"<b>{k}</b>", c), Paragraph(_t(v), c)] for k, v in [
        ("Timestamp (UTC)", ev["ts"]), ("Source IP", ev["source_ip"]), ("Event type", ev["event_type"]),
        ("Endpoint", ev["endpoint"]), ("HTTP method", ev["method"]),
        ("Request fingerprint", ev["fingerprint"]), ("User agent", ev["user_agent"] or "(none)"),
        ("Query string", ev["query_string"] or "(none)"), ("Body summary", ev["body_summary"] or "(none)"),
        ("Honeytoken", ev["honeytoken_id"] or "none")]]
    rows.insert(6, [Paragraph("<b>Risk</b>", c),
                    Paragraph(f'<font color="{LEVEL_COLORS[lvl]}"><b>{lvl}</b></font> '
                              f'(score {ev["risk_score"]}/100)', c)])
    story += [_table(rows, [38 * mm, 136 * mm], header=False), Paragraph("Detection reasoning", st["h2"]),
              Paragraph(_t(ev["reason"], 1200), st["body"]), Spacer(1, 6)]
    sig = [[Paragraph("<b>Signal</b>", c), Paragraph("<b>Points</b>", c), Paragraph("<b>Why</b>", c)]]
    for s in ev.get("signal_list", []):
        sig.append([Paragraph(_t(s["label"]), c), Paragraph(f"+{int(s['points'])}", c), Paragraph(_t(s["detail"]), c)])
    t = _table(sig, [50 * mm, 16 * mm, 108 * mm])
    t.setStyle(TableStyle([("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#dfe7f0"))]))
    story += [t]
    if profile:
        story += [Paragraph("Source profile", st["h2"]),
                  Paragraph(_t(f"{profile['source_ip']}: {profile['total']} requests, first seen {profile['first_seen']}, "
                               f"last seen {profile['last_seen']}, {profile['suspicious']} suspicious, "
                               f"profile risk {profile['risk_score']} ({profile['risk_level']})."), st["body"])]
    if related:
        story.append(Paragraph("Nearby activity from the same source", st["h2"]))
        rel = [[Paragraph(f"<b>{h}</b>", c) for h in ("Event", "Time (UTC)", "Request", "Risk")]]
        for r in related:
            rel.append([Paragraph(event_id(r["id"]), c), Paragraph(_t(r["ts"]), c),
                        Paragraph(_t(f"{r['method']} {r['endpoint']}", 120), c),
                        Paragraph(f"{r['risk_level']} ({r['risk_score']})", c)])
        story.append(_table(rel, [24 * mm, 38 * mm, 80 * mm, 32 * mm]))
    return _build(story, f"Incident report {event_id(ev['id'])}")


def summary_pdf(stats, sources, endpoints, events, filters_text="All recorded events") -> bytes:
    st = _styles()
    c = st["cell"]
    story = [Paragraph("SHADOWTRAP forensic summary", st["title"]),
             Paragraph(f"Generated {_now()}  |  Scope: {_t(filters_text)}", st["sub"]), Spacer(1, 8),
             Paragraph("Overview", st["h2"])]
    story.append(_table([[Paragraph(f"<b>{h}</b>", c) for h in
                          ("Total", "Critical", "High", "Medium", "Low", "Sources", "Honeytokens")],
                         [str(stats[k]) for k in ("total", "critical", "high", "medium", "low",
                                                  "unique_ips", "honeytokens")]], [25 * mm] * 7))
    story.append(Paragraph("Top sources by risk", st["h2"]))
    rows = [[Paragraph(f"<b>{h}</b>", c) for h in ("Source IP", "Events", "Highest score")]]
    rows += [[Paragraph(_t(s["source_ip"]), c), str(s["events"]), str(s["max_score"])] for s in sources] or [["-", "-", "-"]]
    story.append(_table(rows, [70 * mm, 30 * mm, 40 * mm]))
    story.append(Paragraph("Most requested endpoints", st["h2"]))
    rows = [[Paragraph(f"<b>{h}</b>", c) for h in ("Endpoint", "Requests")]]
    rows += [[Paragraph(_t(e["endpoint"], 120), c), str(e["count"])] for e in endpoints] or [["-", "-"]]
    story.append(_table(rows, [120 * mm, 30 * mm]))
    story.append(Paragraph("Most recent incidents", st["h2"]))
    rows = [[Paragraph(f"<b>{h}</b>", c) for h in ("Event", "Time (UTC)", "Source", "Request", "Risk")]]
    for e in events:
        rows.append([Paragraph(event_id(e["id"]), c), Paragraph(_t(e["ts"]), c), Paragraph(_t(e["source_ip"]), c),
                     Paragraph(_t(f"{e['method']} {e['endpoint']}", 80), c),
                     Paragraph(f"{e['risk_level']} ({e['risk_score']})", c)])
        rows.append([Paragraph("Reason", c), Paragraph(_t(e["reason"], 500), c), "", "", ""])
    t = _table(rows if len(rows) > 1 else rows + [["-"] * 5], [22 * mm, 32 * mm, 30 * mm, 60 * mm, 30 * mm])
    for i in range(2, len(rows), 2):
        t.setStyle(TableStyle([("SPAN", (1, i), (4, i)), ("BACKGROUND", (0, i), (-1, i), colors.HexColor("#f2f5f9"))]))
    story.append(t)
    return _build(story, "SHADOWTRAP forensic summary")
