"""Reports in PDF, CSV, JSON and HTML. Every report names its sources, method and limits."""

import csv
import io
import json
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any
from xml.sax.saxutils import escape

from jinja2 import Environment
from reportlab.lib import colors
from reportlab.lib.pagesizes import A4, landscape
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import mm
from reportlab.platypus import LongTable, Paragraph, SimpleDocTemplate, Spacer, TableStyle
from sqlalchemy import select
from sqlalchemy.orm import Session

from . import queries as q
from .models import Category, IntelEvent, Provider, ThreatIndicator

MAX_ROWS = 1000


@dataclass
class Section:
    heading: str
    columns: list[str] = field(default_factory=list)
    rows: list[list[Any]] = field(default_factory=list)
    text: str = ""


@dataclass
class Report:
    title: str
    period: str
    sections: list[Section]
    methodology: list[str]
    sources: list[dict[str, str]] = field(default_factory=list)
    limitations: list[str] = field(default_factory=list)
    generated_at: datetime = field(default_factory=lambda: datetime.now(UTC))


def cell(value: Any) -> str:
    if value is None or value == "":
        return "-"
    if isinstance(value, datetime):
        return value.astimezone(UTC).strftime("%Y-%m-%d %H:%M UTC")
    if isinstance(value, bool):
        return "yes" if value else "no"
    if isinstance(value, float):
        return f"{value:,.2f}"
    return str(value)


def words(value: Any) -> str:
    return str(value).replace("_", " ")


BASE_METHOD = [
    "Records come from the sources listed in this report and are stored with their original identifiers. All times are UTC.",
    "Each event keeps the kind of statement its source made: confirmed, provider reported, detected anomaly, indicator or unverified.",
    "Severity is set by fixed platform rules, or by the CVSS score of the source. It is not a provider verdict unless stated.",
]


def _sources(db: Session, ids: set[str]) -> tuple[list[dict[str, str]], list[str]]:
    health: dict[str, datetime] = {}
    for h in q.health_rows(db):
        if h["last_success_at"]:
            health[h["provider"]] = max(health.get(h["provider"], h["last_success_at"]), h["last_success_at"])
    rows = db.scalars(select(Provider).where(Provider.id.in_(ids)).order_by(Provider.name)).all()
    return (
        [
            {
                "name": p.name,
                "attribution": p.attribution,
                "homepage": p.homepage,
                "last_success": cell(health.get(p.id)),
            }
            for p in rows
        ],
        [f"{p.name}: {p.limitations}" for p in rows],
    )


def _finish(db: Session, report: Report, ids: set[str]) -> Report:
    report.sources, limits = _sources(db, ids)
    report.limitations = [
        *limits,
        "The data shows what these sources saw. Absence of an event here is not evidence that nothing happened.",
    ]
    return report


def _event_rows(events: list[IntelEvent]) -> Section:
    return Section(
        "Events",
        ["Started", "Title", "Category", "Statement", "Severity", "Countries", "Networks", "Source", "Source ID"],
        [
            [e.started_at, e.title, words(e.category), words(e.assertion), e.severity,
             ", ".join(f"{x.country_code} ({words(x.role)})" for x in e.locations[:6]),
             ", ".join(f"AS{a.asn}" for a in e.asns[:6]), e.provider.name, e.external_id]
            for e in events
        ],
    )  # fmt: skip


def _counts(heading: str, label: str, counts: dict[str, int]) -> Section:
    return Section(
        heading, [label, "Events"], [[words(k), n] for k, n in sorted(counts.items(), key=lambda x: -x[1])]
    )


def _events_report(
    db: Session, title: str, days: int, categories: list[Category], extra: list[Section]
) -> Report:
    f = q.EventFilter(days=days, category=categories)
    events, total = q.list_events(db, f, MAX_ROWS)
    parts = [
        _counts("By category", "Category", q.count_by(db, IntelEvent.category, f)),
        _counts("By kind of statement", "Statement", q.count_by(db, IntelEvent.assertion, f)),
        _counts("By severity", "Severity", q.count_by(db, IntelEvent.severity, f)),
        Section(
            "By country",
            ["Country", "Events", "Affected", "Origin infrastructure", "Targeted"],
            [
                [c["name"], c["events"], c["affected"], c["origin_infrastructure"], c["targeted"]]
                for c in q.by_country(db, f)[:25]
            ],
        ),
        *extra,
        _event_rows(events),
    ]
    if total > len(events):
        parts[-1].text = f"Showing the newest {len(events):,} of {total:,} events."
    used = set(q.count_by(db, IntelEvent.provider_id, f))
    return _finish(db, Report(title, f"Last {days} days, {total:,} events", parts, list(BASE_METHOD)), used)


def summary(db: Session, days: int) -> Report:
    return _events_report(db, "Global intelligence summary", days, [], [])


def bgp(db: Session, days: int) -> Report:
    report = _events_report(db, "BGP and routing report", days, list(q.ROUTING), [])
    report.methodology.append(
        "Hijack and leak reports are detections by Cloudflare Radar. Origin changes are detected by this platform from RIS Live "
        "when at least three peers see an unexpected origin, and are checked against RPKI. Ordinary updates are not events."
    )
    return report


def outages(db: Session, days: int) -> Report:
    report = _events_report(db, "Internet outage report", days, [Category.OUTAGE], [])
    events, _ = q.list_events(db, q.EventFilter(days=days, category=[Category.OUTAGE]), MAX_ROWS)
    report.sections.insert(
        -1,
        Section(
            "Causes and duration",
            ["Outage", "Cause given by source", "Type", "Scope", "Started", "Ended"],
            [[e.title, words(e.outage.cause).lower(), e.outage.outage_type.lower(), e.outage.scope, e.started_at,
              e.ended_at or "ongoing"] for e in events if e.outage],
        ),
    )  # fmt: skip
    report.methodology.append(
        "An outage is not a cyberattack unless its source names an attack as the cause."
    )
    return report


def attacks(db: Session, days: int) -> Report:
    parts = []
    for layer, name in (("layer3", "Network layer"), ("layer7", "Application layer")):
        dims = {
            "layer3": ("protocol", "vector", "bitrate", "duration"),
            "layer7": ("http_method", "mitigation_product"),
        }[layer]
        wanted = [(d, "") for d in dims] + [("location", "origin"), ("location", "target")]
        for dim, direction in wanted:
            if b := q.latest_breakdown(db, layer, dim, direction, 25):
                label = f"{direction} location" if direction else words(dim)
                window = f"{cell(b['window_start'])} to {cell(b['window_end'])}"
                parts.append(
                    Section(
                        f"{name}: {label}",
                        [label.capitalize(), "Share (%)"],
                        [[r["label"], r["value"]] for r in b["rows"]],
                        window,
                    )
                )
    if not parts:
        parts = [
            Section(
                "No data",
                text="No attack data has been collected. Cloudflare Radar needs CLOUDFLARE_API_TOKEN.",
            )
        ]
    method = [
        "Values are shares of attack activity seen by Cloudflare in the stated window. They are not counts of attacks.",
        "Origin locations are where attack traffic entered from, by source address. They do not identify the people behind it.",
        *BASE_METHOD[:1],
    ]
    return _finish(
        db, Report("Attack trend report", "Latest collected windows", parts, method), {"cloudflare_radar"}
    )


def indicators(db: Session, days: int) -> Report:
    f = q.IndicatorFilter(days=days)
    rows = db.scalars(
        q.apply_indicators(select(ThreatIndicator), f)
        .order_by(ThreatIndicator.confidence.desc(), ThreatIndicator.last_observed.desc())
        .limit(MAX_ROWS)
    ).all()
    section = Section(
        "Indicators",
        ["Type", "Value", "Assessment", "Confidence", "Sources", "Country", "ASN", "First observed", "Last observed"],
        [[i.type, defang(i.type, i.value), i.assessment, i.confidence, i.source_count, i.country_code, i.asn and f"AS{i.asn}",
          i.first_observed, i.last_observed] for i in rows],
        f"The {len(rows):,} indicators with the highest confidence. Addresses and links are written so they cannot be clicked.",
    )  # fmt: skip
    method = [
        *BASE_METHOD[:1],
        "Confidence comes from who reported an indicator and how many independent sources did. The weights are set by hand.",
        "'Reported' means one source. 'Corroborated' means two or more independent sources. Neither is a verdict.",
    ]
    ids = {p for p, c in q.provider_counts(db).items() if c["indicators"]}
    return _finish(
        db, Report("Threat indicator report", f"Observed in the last {days} days", [section], method), ids
    )


def defang(kind: str, value: str) -> str:
    if kind in ("ipv4", "domain", "url"):
        return (
            value.replace("http", "hxxp", 1).replace(".", "[.]")
            if kind == "url"
            else value.replace(".", "[.]")
        )
    return value


def event_report(db: Session, d: dict[str, Any]) -> Report:
    facts = [
        ["Event identifier", d["external_id"]],
        ["Platform identifier", d["id"]],
        ["Category", words(d["category"])],
        ["Statement", f"{words(d['assertion'])}. {d['verification']}"],
        ["Severity", f"{d['severity']}. {d['severity_basis']}"],
        [
            "Confidence",
            f"{d['confidence']}%. {d['confidence_basis']}" if d["confidence"] is not None else "Not given",
        ],
        ["Started", d["started_at"]],
        ["Ended", d["ended_at"] or ("Ongoing" if d["is_ongoing"] else "Not applicable")],
        ["First observed here", d["first_observed_at"]],
        ["Last observed here", d["last_observed_at"]],
        ["Source", d["provider_name"]],
    ]
    a = d["analysis"]
    parts = [
        Section("Source information", ["Field", "Value"], facts, d["description"]),
        Section("Places", ["Country", "Role", "How it is known", "Confidence"],
                [[x["name"], words(x["role"]), x["method"], x["confidence"]] for x in d["locations"]]),
        Section("Networks", ["ASN", "Name", "Role"], [[f"AS{x['asn']}", x["name"], words(x["role"])] for x in d["asns"]]),
        Section("Indicators", ["Type", "Value", "Assessment", "Confidence"],
                [[i["type"], defang(i["type"], i["value"]), i["assessment"], i["confidence"]] for i in d["indicators"]]),
        Section("Observations", ["Observed", "Change", "SHA-256 of stored source"],
                [[o["observed_at"], ", ".join(map(words, o["changes"])) or "first seen or details revised",
                  (o["raw"] or {}).get("sha256", "expired or not stored")] for o in d["observations"]]),
        Section("Platform analysis: related events", ["Event", "Reason", "Confidence"],
                [[c["event"]["title"], c["reason"], c["confidence"]] for c in a["correlations"]]),
        Section("Platform analysis: statistics", ["Time", "Finding"], [[x["at"], x["explanation"]] for x in a["findings"]]),
        Section("Investigation", ["Status", "Marked for review", "Changed by"],
                [[d["investigation"]["status"], d["investigation"]["needs_review"], d["investigation"]["updated_by"]]]),
        Section("Analyst notes", ["Time", "Author", "Note"], [[n["created_at"], n["author"], n["body"]] for n in d["notes"]]),
        Section("References", ["Link"], [[r] for r in d["references"]]),
    ]  # fmt: skip
    parts = [p for p in parts if p.rows]
    return _finish(
        db,
        Report(f"Event investigation: {d['title']}", cell(d["started_at"]), parts, list(BASE_METHOD)),
        {d["provider"]},
    )


KINDS: dict[str, tuple[str, Callable[[Session, int], Report]]] = {
    "summary": ("Global intelligence summary", summary),
    "attacks": ("Attack trend report", attacks),
    "bgp": ("BGP and routing report", bgp),
    "outages": ("Internet outage report", outages),
    "indicators": ("Threat indicator report", indicators),
}


# --- Output formats ----------------------------------------------------------


def to_json(r: Report) -> bytes:
    body = {
        "title": r.title,
        "period": r.period,
        "generated_at": r.generated_at.isoformat(),
        "sections": [
            {
                "heading": s.heading,
                "text": s.text,
                "rows": [dict(zip(s.columns, row, strict=True)) for row in s.rows],
            }
            for s in r.sections
        ],
        "methodology": r.methodology,
        "sources": r.sources,
        "limitations": r.limitations,
    }
    return json.dumps(
        body,
        indent=2,
        default=lambda v: v.isoformat() if isinstance(v, datetime) else str(v),
        ensure_ascii=False,
    ).encode()


def safe_csv(value: Any) -> str:
    """Spreadsheets run cells that start with these characters as formulas."""
    text = cell(value)
    return "'" + text if text[0] in "=+-@\t\r" and text != "-" else text


def to_csv(r: Report) -> bytes:
    out = io.StringIO()
    w = csv.writer(out)
    w.writerow([safe_csv(r.title)])
    w.writerow(["Period", r.period])
    w.writerow(["Generated", cell(r.generated_at)])
    for s in r.sections:
        w.writerow([])
        w.writerow([safe_csv(s.heading)])
        if s.text:
            w.writerow([safe_csv(s.text)])
        w.writerow(s.columns)
        w.writerows([[safe_csv(v) for v in row] for row in s.rows])
    for heading, lines in (("Methodology", r.methodology), ("Limitations", r.limitations)):
        w.writerow([])
        w.writerow([heading])
        w.writerows([[safe_csv(x)] for x in lines])
    w.writerow([])
    w.writerow(["Sources", "Attribution", "Last successful collection"])
    w.writerows([[x["name"], x["attribution"], x["last_success"]] for x in r.sources])
    return ("\ufeff" + out.getvalue()).encode()  # the mark makes Excel read UTF-8


_HTML = Environment(autoescape=True).from_string(
    """<!doctype html><html lang="en"><head><meta charset="utf-8"><title>{{ r.title }}</title>
<style>body{font:14px/1.5 system-ui,sans-serif;color:#16202e;max-width:1100px;margin:32px auto;padding:0 20px}
h1{font-size:24px;margin:0}h2{font-size:17px;margin:28px 0 8px}.meta{color:#56657a}
.wrap{overflow-x:auto}table{border-collapse:collapse;width:100%;font-size:13px}
th,td{text-align:left;padding:6px 8px;border-bottom:1px solid #d8dfe8;vertical-align:top;overflow-wrap:anywhere}
th{background:#eef2f7;white-space:nowrap}</style></head><body>
<p class="meta">GLOBAL CYBER THREAT RADAR</p><h1>{{ r.title }}</h1>
<p class="meta">{{ r.period }}. Generated {{ cell(r.generated_at) }}</p>
{% for s in r.sections %}<h2>{{ s.heading }}</h2>{% if s.text %}<p>{{ s.text }}</p>{% endif %}
{% if s.rows %}<div class="wrap"><table><thead><tr>{% for c in s.columns %}<th>{{ c }}</th>{% endfor %}</tr></thead><tbody>
{% for row in s.rows %}<tr>{% for v in row %}<td>{{ cell(v) }}</td>{% endfor %}</tr>{% endfor %}</tbody></table></div>
{% elif s.columns %}<p class="meta">No records.</p>{% endif %}{% endfor %}
<h2>Sources</h2><ul>{% for x in r.sources %}<li><strong>{{ x.name }}</strong>: {{ x.attribution }}. Last successful collection: {{ x.last_success }}</li>{% endfor %}</ul>
<h2>Methodology</h2><ul>{% for x in r.methodology %}<li>{{ x }}</li>{% endfor %}</ul>
<h2>Limitations</h2><ul>{% for x in r.limitations %}<li>{{ x }}</li>{% endfor %}</ul></body></html>"""
)


def to_html(r: Report) -> bytes:
    return _HTML.render(r=r, cell=cell).encode()


def _pdf_text(value: str) -> str:
    # The built-in PDF fonts cover Latin text only. Replace the rest visibly instead of failing.
    return escape(value.encode("cp1252", "replace").decode("cp1252"))


def to_pdf(r: Report) -> bytes:
    base = getSampleStyleSheet()["Normal"]
    small = ParagraphStyle("small", base, fontSize=7.5, leading=9.5, wordWrap="CJK")
    head = ParagraphStyle("head", small, textColor=colors.white, fontName="Helvetica-Bold", wordWrap=None)
    body = ParagraphStyle("body", base, fontSize=9, leading=12, spaceAfter=3)
    title = ParagraphStyle("title", base, fontSize=17, leading=21, fontName="Helvetica-Bold", spaceAfter=4)
    heading = ParagraphStyle(
        "heading", base, fontSize=11.5, leading=15, fontName="Helvetica-Bold", spaceBefore=12, spaceAfter=4
    )
    buffer = io.BytesIO()
    doc = SimpleDocTemplate(buffer, pagesize=landscape(A4), title=r.title, author="Global Cyber Threat Radar",
                            leftMargin=14 * mm, rightMargin=14 * mm, topMargin=14 * mm, bottomMargin=14 * mm)  # fmt: skip
    flow: list[Any] = [
        Paragraph("GLOBAL CYBER THREAT RADAR", small),
        Paragraph(_pdf_text(r.title), title),
        Paragraph(_pdf_text(f"{r.period}. Generated {cell(r.generated_at)}"), body),
    ]
    for s in r.sections:
        flow.append(Paragraph(_pdf_text(s.heading), heading))
        if s.text:
            flow.append(Paragraph(_pdf_text(s.text[:4000]), body))
        if s.rows:
            # Give wide text columns more room, based on typical cell length.
            sizes = [
                max(len(c), min(60, sum(len(cell(row[i])) for row in s.rows[:50]) // min(len(s.rows), 50)), 6)
                for i, c in enumerate(s.columns)
            ]
            widths = [doc.width * n / sum(sizes) for n in sizes]
            data = [[Paragraph(_pdf_text(c), head) for c in s.columns]]
            data += [[Paragraph(_pdf_text(cell(v)[:1500]), small) for v in row] for row in s.rows]
            table = LongTable(data, colWidths=widths, repeatRows=1)
            table.setStyle(
                TableStyle(
                    [
                        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1b2a41")),
                        ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#f4f6f9")]),
                        ("VALIGN", (0, 0), (-1, -1), "TOP"),
                        ("LINEBELOW", (0, 0), (-1, -1), 0.25, colors.HexColor("#d0d7e2")),
                        ("LEFTPADDING", (0, 0), (-1, -1), 4),
                        ("RIGHTPADDING", (0, 0), (-1, -1), 4),
                    ]
                )
            )
            flow += [table, Spacer(1, 4)]
        elif s.columns:
            flow.append(Paragraph("No records.", body))
    sources = [
        f"{x['name']}: {x['attribution']}. Last successful collection: {x['last_success']}" for x in r.sources
    ]
    for name, lines in (("Sources", sources), ("Methodology", r.methodology), ("Limitations", r.limitations)):
        flow.append(Paragraph(name, heading))
        flow += [Paragraph("- " + _pdf_text(x), body) for x in lines]

    def footer(canvas: Any, d: Any) -> None:
        canvas.setFont("Helvetica", 7)
        canvas.drawRightString(d.pagesize[0] - 14 * mm, 8 * mm, f"Page {d.page}")

    doc.build(flow, onFirstPage=footer, onLaterPages=footer)
    return buffer.getvalue()


FORMATS: dict[str, tuple[str, Callable[[Report], bytes]]] = {
    "pdf": ("application/pdf", to_pdf),
    "csv": ("text/csv; charset=utf-8", to_csv),
    "json": ("application/json", to_json),
    "html": ("text/html; charset=utf-8", to_html),
}
