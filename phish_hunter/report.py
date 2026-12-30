"""Console, JSON and HTML output. Risky links are defanged so nobody clicks them."""
from __future__ import annotations

import json
from datetime import datetime, timezone
from html import escape

from .domains import to_unicode
from .scan import Result


def defang(domain: str) -> str:
    return domain.replace(".", "[.]")


def _shown(domain: str) -> str:
    pretty = to_unicode(domain)
    return defang(domain) + (f" (shows as {defang(pretty)})" if pretty != domain else "")


def as_dict(result: Result) -> dict:
    return {
        "target": result.domain,
        "scanned_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "names_checked": result.checked,
        "warnings": result.warnings,
        "findings": [{
            "domain": f.domain, "displayed_as": to_unicode(f.domain), "score": f.score,
            "level": f.level, "technique": f.technique, "source": f.source, "ips": f.ips,
            "accepts_mail": f.mail, "registered_days_ago": f.age_days,
            "page_title": f.page.title if f.page else None, "page_error": f.page_error or None,
            "page_match": f.match, "reasons": f.reasons, "new": f.new,
        } for f in result.findings],
    }


def mark_new(result: Result, previous: dict) -> int:
    seen = {f["domain"] for f in previous.get("findings", [])}
    for f in result.findings:
        f.new = f.domain not in seen
    return sum(f.new for f in result.findings)


def as_text(result: Result, top: int = 20) -> str:
    lines = [f"{result.domain}: {result.checked} names checked, {len(result.findings)} live", ""]
    for f in result.findings[:top]:
        lines.append(f"{f.score:>3} {f.level.upper():<6} {_shown(f.domain)}{'  NEW' if f.new else ''}")
        lines += [f"           {reason}" for reason in f.reasons]
    if len(result.findings) > top:
        lines.append(f"... and {len(result.findings) - top} more in the full report")
    lines += [f"WARNING: {w}" for w in result.warnings]
    return "\n".join(lines)


def as_json(result: Result) -> str:
    return json.dumps(as_dict(result), indent=2, ensure_ascii=False)


_CSS = """
:root{--bg:#fff;--fg:#1c2430;--dim:#5b6675;--line:#dde2e8;--high:#b3261e;--medium:#8a5a00;--low:#3d6b4f}
@media(prefers-color-scheme:dark){:root{--bg:#12161c;--fg:#e6eaf0;--dim:#9aa5b4;--line:#2b333e;--high:#ff8a80;--medium:#f2bd5c;--low:#8fc9a3}}
body{background:var(--bg);color:var(--fg);font:16px/1.5 system-ui,sans-serif;max-width:960px;margin:40px auto;padding:0 16px}
p,li{color:var(--dim)}article{border-top:1px solid var(--line);padding:16px 0}
h2{font:600 17px ui-monospace,monospace;margin:0;overflow-wrap:anywhere}
.high{color:var(--high)}.medium{color:var(--medium)}.low{color:var(--low)}
ul{margin:8px 0 0;padding-left:20px}.warn{border:1px solid var(--medium);padding:8px 12px}
"""


def as_html(result: Result) -> str:
    counts = {lvl: sum(f.level == lvl for f in result.findings) for lvl in ("high", "medium", "low")}
    items = []
    for f in result.findings:
        reasons = "".join(f"<li>{escape(r)}</li>" for r in f.reasons)
        title = f"Page title: {escape(f.page.title or 'none')}" if f.page else (
            f"No page read. {escape(f.page_error)}")
        items.append(
            f'<article><h2><span class="{f.level}">{f.score} {f.level}</span> '
            f'{escape(_shown(f.domain))}{" · new" if f.new else ""}</h2>'
            f"<p>{title}</p><ul>{reasons}</ul></article>")
    warnings = "".join(f'<p class="warn">{escape(w)}</p>' for w in result.warnings)
    stamp = datetime.now(timezone.utc).strftime("%d %B %Y, %H:%M UTC")
    return (
        '<!doctype html><html lang="en"><meta charset="utf-8">'
        '<meta name="viewport" content="width=device-width,initial-scale=1">'
        f"<title>Lookalike report: {escape(result.domain)}</title><style>{_CSS}</style>"
        f"<h1>Lookalike sites for {escape(result.domain)}</h1>"
        f"<p>{result.checked} names checked, {len(result.findings)} live: {counts['high']} high, "
        f"{counts['medium']} medium, {counts['low']} low. {stamp}</p>{warnings}"
        "<p>A score is a lead to investigate, not proof of phishing.</p>"
        f"{''.join(items) or '<p>No live lookalikes found.</p>'}</html>")
