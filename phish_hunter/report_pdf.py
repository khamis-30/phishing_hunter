"""The PDF report. Needs reportlab: pip install 'phish-hunter[pdf]'."""
from __future__ import annotations

import io
from html import escape
from pathlib import Path

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle
from reportlab.lib.units import mm
from reportlab.pdfbase import pdfmetrics
from reportlab.pdfbase.ttfonts import TTFont
from reportlab.platypus import KeepTogether, Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

from .report import LEVELS, LIMITATIONS, _shown, level_counts, methodology, recommend, summary, technical_facts, when

_FONTS = Path(__file__).parent / "fonts"
INK, DIM, LINE, NAVY = (colors.HexColor(c) for c in ("#16202e", "#566273", "#dfe4ea", "#0f1a2b"))
TONE = {"high": "#b42318", "medium": "#93600a", "low": "#2f6b4a"}


def _style(name: str, size: float, **kw) -> ParagraphStyle:
    return ParagraphStyle(name, **{"fontName": "Body", "fontSize": size, "leading": size * 1.45,
                                   "textColor": INK, "splitLongWords": True, **kw})


def render_pdf(data: dict, organisation: str = "", brand: str = "", detail_limit: int = 60) -> bytes:
    # DejaVu is bundled because the built-in PDF fonts cannot show Cyrillic or Greek lookalikes.
    if "Body" not in pdfmetrics.getRegisteredFontNames():
        pdfmetrics.registerFont(TTFont("Body", str(_FONTS / "DejaVuSans.ttf")))
        pdfmetrics.registerFont(TTFont("Bold", str(_FONTS / "DejaVuSans-Bold.ttf")))
        pdfmetrics.registerFontFamily("Body", normal="Body", bold="Bold", italic="Body", boldItalic="Bold")
    body, small = _style("body", 9), _style("small", 7.5)
    dim = _style("dim", 7.5, textColor=DIM)
    h1 = _style("h1", 13, fontName="Bold", spaceBefore=14, spaceAfter=5, keepWithNext=1)
    h2 = _style("h2", 9.5, fontName="Bold", spaceBefore=6, spaceAfter=3)
    title = _style("title", 19, fontName="Bold", spaceAfter=2)

    def p(text, style=body):
        return Paragraph(escape(str(text)), style)

    def table(rows, widths, head=True):
        t = Table(rows, colWidths=[w * mm for w in widths], repeatRows=1 if head else 0)
        t.setStyle(TableStyle([("LINEBELOW", (0, 0), (-1, -1), .4, LINE), ("VALIGN", (0, 0), (-1, -1), "TOP"),
                               ("LEFTPADDING", (0, 0), (-1, -1), 0), ("TOPPADDING", (0, 0), (-1, -1), 3),
                               ("BOTTOMPADDING", (0, 0), (-1, -1), 3)]))
        return t

    counts, found = level_counts(data), data["findings"]
    flow = [p(f"Lookalike domain report for {brand or data['target']}", title),
            p(" · ".join(x for x in (organisation, data["target"], when(data["scanned_at"])) if x), dim)]
    if data.get("demo"):
        flow += [Spacer(1, 6), p("DEMONSTRATION DATA. Every name and site in this report is fictional.",
                                 _style("demo", 9, fontName="Bold", textColor=colors.HexColor("#93600a")))]
    flow.append(p("Executive summary", h1))
    flow += [p(line) for line in summary(data)]
    flow += [Spacer(1, 6), table([[Paragraph(f'<font color="{TONE[lvl]}" size="17"><b>{counts[lvl]}</b></font><br/>{lvl} risk',
                                             _style("count", 9, leading=19)) for lvl in LEVELS]
                                  + [Paragraph(f'<font size="17"><b>{data["names_checked"]}</b></font><br/>names checked',
                                               _style("count2", 9, leading=19))]], [44] * 4, False)]
    flow.append(p("Scope and method", h1))
    if data.get("owned"):
        flow.append(p(f"Left out as owned by the organisation: {', '.join(data['owned'])}."))
    flow += [p(f"• {line}") for line in methodology(data)]
    if data.get("sources"):
        flow += [p("Source availability", h1), table(
            [[p(h, dim) for h in ("Source", "Status", "Requests", "Failures", "Note")]] + [
                [p(s["label"], small), p(s["status"], small), p(s["requests"], small), p(s["failures"], small),
                 p(s["skipped"] or s["last_error"] or "", small)] for s in data["sources"]], [62, 24, 18, 18, 54])]
    flow += [p(f"Note: {w}", small) for w in data["warnings"]]
    flow.append(p("Domains in use", h1))
    if not found:
        flow.append(p("No live lookalikes found."))
    else:
        flow.append(table([[p(h, dim) for h in ("Score", "Domain", "Technique", "Registered", "Confidence")]] + [
            [Paragraph(f'<font color="{TONE[f["level"]]}"><b>{f["score"]} {f["level"]}</b></font>', small),
             p(_shown(f["domain"]), small), p(f["technique"], small),
             p("unknown" if f["registered_days_ago"] is None else f"{f['registered_days_ago']} days ago", small),
             p(f["confidence"], small)] for f in found], [24, 74, 34, 26, 18]))
        flow.append(p("Technical analysis", h1))
        for f in found[:detail_limit]:
            head = Paragraph(f'{escape(_shown(f["domain"]))} &nbsp; <font color="{TONE[f["level"]]}">'
                             f'{f["score"]} {f["level"]}</font>', h2)
            points = table([[p(f"{c['points']:+d}", small), p(c["label"], small), p(c["explanation"], dim),
                             p(c["kind"], dim)] for c in f["contributions"]], [12, 58, 88, 18], False)
            facts = table([[p(k, dim), p(v, small)] for k, v in technical_facts(f)], [36, 140], False)
            flow += [KeepTogether([head, points]), Spacer(1, 3), facts,
                     p(f"Confidence: {f['confidence']} ({f['confidence_value']}% of the evidence was available).", small)]
            flow += [p(f"• {s}", small) for s in recommend(f)] + [Spacer(1, 8)]
        if len(found) > detail_limit:
            flow.append(p(f"{len(found) - detail_limit} lower-scoring names are detailed in the HTML or JSON report."))
    flow += [p("Limitations", h1)] + [p(f"• {line}") for line in LIMITATIONS]

    def frame(canvas, doc):
        canvas.saveState()
        canvas.setFillColor(NAVY)
        canvas.rect(0, A4[1] - 13 * mm, A4[0], 13 * mm, stroke=0, fill=1)
        canvas.setFillColor(colors.white)
        canvas.setFont("Bold", 8.5)
        canvas.drawString(17 * mm, A4[1] - 8.2 * mm, "PHISH-HUNTER")
        canvas.setFillColor(DIM)
        canvas.setFont("Body", 7)
        canvas.drawString(17 * mm, 9 * mm, "A score is a lead to investigate, not proof of phishing.")
        canvas.drawRightString(A4[0] - 17 * mm, 9 * mm, f"Page {doc.page}")
        canvas.restoreState()

    buffer = io.BytesIO()
    SimpleDocTemplate(buffer, pagesize=A4, leftMargin=17 * mm - 6, rightMargin=17 * mm - 6, topMargin=21 * mm,
                      bottomMargin=17 * mm, title=f"Lookalike report: {data['target']}",
                      author="Phish-Hunter").build(flow, onFirstPage=frame, onLaterPages=frame)
    return buffer.getvalue()
