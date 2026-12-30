"""Console, JSON and HTML output. Risky links are defanged so nobody clicks them.

`as_dict` is the one record of a scan. The HTML and PDF reports, scan comparison and the web
platform all work from it, so they can never disagree.
"""
from __future__ import annotations

import json
from dataclasses import asdict
from html import escape

from .domains import TECHNIQUES, analyse_idn, to_unicode
from .net import now_iso, parse_time
from .scan import Result
from .score import CATEGORIES, SCORING_VERSION, Finding

LEVELS = ("high", "medium", "low")
LEVEL_MEANING = {
    "high": "Several strong signs of imitation. Investigate first.",
    "medium": "Some signs of imitation. Needs a person to look at it.",
    "low": "Little evidence beyond the name, or evidence that it is harmless.",
}
LIMITATIONS = [
    "A score is a lead to investigate, not proof of phishing or of anyone's intent.",
    "The weights are set by hand and have not been measured against a labelled set of phishing sites, "
    "so no detection rate is claimed.",
    "Only front pages are read, and scripts are never run. Pages built by JavaScript, hidden from "
    "scanners or placed at another address can look empty or harmless.",
    "Generated names cover common tricks, not every possible one. Certificate logs can lag and only "
    "names that begin with the brand are searched.",
]


def defang(domain: str) -> str:
    return domain.replace(".", "[.]")


def _shown(domain: str) -> str:
    pretty = to_unicode(domain)
    return defang(domain) + (f" (shows as {defang(pretty)})" if pretty != domain else "")


def _website(f: Finding) -> dict | None:
    p = f.page
    if p is None:
        return None
    return {
        "url": p.url, "status": p.status, "title": p.title, "server": p.server,
        "content_type": p.content_type, "truncated": p.truncated, "redirects": p.redirects,
        "text_similarity": f.text_match, "structure_similarity": f.layout_match,
        "password_fields": p.password_fields or int(p.has_password),
        "asks_for_card": p.card_fields, "asks_for_code": p.code_fields,
        "forms": [asdict(form) for form in p.forms], "external_hosts": sorted(p.asset_hosts)[:60],
        "icon_url": p.icon_url, "icon_hash": p.icon_hash, "hidden_frames": p.hidden_frames,
        "refresh_url": p.refresh_url, "obfuscated_script": p.obfuscated, "noindex": p.noindex,
        "parked": p.parked, "content_hash": p.body_hash,
        "tls": asdict(p.tls) if p.tls else None,
    }


def finding_dict(f: Finding) -> dict:
    return {
        "domain": f.domain, "displayed_as": to_unicode(f.domain), "score": f.score,
        "level": f.level, "technique": f.technique, "source": f.source, "ips": f.ips,
        "accepts_mail": f.mail, "registered_days_ago": f.age_days,
        "page_title": f.page.title if f.page else None, "page_error": f.page_error or None,
        "page_match": f.match, "reasons": f.reasons, "new": f.new,
        "technique_id": f.technique_id, "technique_detail": f.technique_detail,
        "confidence": f.confidence, "confidence_value": f.confidence_value, "checks": f.checks,
        "contributions": [asdict(c) for c in f.contributions],
        "dns_status": f.dns_status, "dns": f.dns, "idn": asdict(analyse_idn(f.domain)),
        "registration": asdict(f.registration) if f.registration else None,
        "registration_error": f.registration_error or None,
        "certificate_age_days": f.cert_age_days,
        "certificates": [asdict(c) for c in f.certificates], "certificate_hosts": f.ct_hosts,
        "page_checked": f.page_checked, "website": _website(f), "reputation": f.reputation,
    }


def as_dict(result: Result) -> dict:
    return {
        "schema": 2,
        "target": result.domain,
        "scanned_at": result.finished_at or now_iso(),
        "started_at": result.started_at,
        "demo": result.demo,
        "scoring_version": SCORING_VERSION,
        "names_checked": result.checked,
        "owned": result.owned,
        "options": result.options,
        "sources": result.sources,
        "warnings": result.warnings,
        "names": result.names,
        "unchecked": result.unchecked,
        "findings": [finding_dict(f) for f in result.findings],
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


# --- wording shared by the HTML and PDF reports --------------------------------

def level_counts(data: dict) -> dict[str, int]:
    return {lvl: sum(f["level"] == lvl for f in data["findings"]) for lvl in LEVELS}


def _some(n: int, one: str, many: str = "") -> str:
    return f"{n} {one if n == 1 else many or one + 's'}"


def summary(data: dict) -> list[str]:
    """The executive summary: plain sentences worked out from the results."""
    found, counts = data["findings"], level_counts(data)
    text = [f"{_some(data['names_checked'], 'name')} resembling {data['target']} were checked. "
            f"{_some(len(found), 'name')} {'is' if len(found) == 1 else 'are'} in use: {counts['high']} "
            f"high risk, {counts['medium']} medium risk and {counts['low']} low risk."]
    risky = [f for f in found if f["level"] != "low"]
    if risky:
        asks = sum(bool((f.get("website") or {}).get("password_fields")) for f in risky)
        fresh = sum(f.get("registered_days_ago") is not None and f["registered_days_ago"] < 90 for f in risky)
        text.append(f"The most urgent is {defang(found[0]['domain'])}, scoring {found[0]['score']} out of 100. "
                    f"Of the high and medium risk names, {asks} asked for a password and {fresh} "
                    f"{'was' if fresh == 1 else 'were'} registered in the last 90 days.")
    elif found:
        text.append("Nothing found needs urgent action. Low-risk names can change, so keep monitoring them.")
    if data["warnings"]:
        text.append("Some evidence could not be collected, so this picture is incomplete. See source availability.")
    return text


def recommend(f: dict) -> list[str]:
    """Next steps for one name, based on what was seen."""
    site = f.get("website") or {}
    if any(c["key"] == "cap" and "official site" in c["label"] for c in f["contributions"]):
        return ["Confirm the organisation owns this name, then add it to the owned domains."]
    steps = []
    if f["level"] == "high":
        steps += ["Have an analyst confirm the finding in an isolated browser.",
                  "If confirmed, block the domain on mail and web gateways and report it to the registrar "
                  "and hosting provider."]
        if site.get("password_fields"):
            steps.append("Check sign-in logs for users who may have entered a password there.")
    elif f["level"] == "medium":
        steps.append("Review the page and its registration data by hand before acting.")
    if f["accepts_mail"] and f["level"] != "low":
        steps.append("Search mail logs for messages to or from this domain.")
    if site.get("parked"):
        steps.append("Keep monitoring. A parked name can be put to use at any time.")
    if not site and f.get("page_checked"):
        steps.append("Check again later, because no page could be read this time.")
    return steps or ["No action needed now. Keep monitoring for changes."]


def when(stamp: str | None) -> str:
    moment = parse_time(stamp or "")
    return moment.strftime("%d %B %Y, %H:%M UTC") if moment else "unknown"


def methodology(data: dict) -> list[str]:
    o = data.get("options") or {}
    steps = [f"Lookalike names were generated with {_some(len(o.get('techniques', [])) or len(TECHNIQUES), 'technique')}."]
    steps.append("Certificate Transparency logs were searched for names that begin with the brand."
                 if o.get("certificate_logs", True) else "Certificate logs were not searched, by choice.")
    steps.append("Each name was looked up in DNS, and registration data was requested for those in use.")
    steps.append("Front pages were read with a single GET request each, without running scripts or submitting forms."
                 if o.get("page_visits", True) else "No page was visited, by choice, so page evidence is missing.")
    steps.append(f"Evidence was scored with fixed rules, version {data.get('scoring_version', '1')}. "
                 "70 and over is high and 40 to 69 is medium, unless the rules were customised.")
    return steps


_CSS = """
:root{--ink:#16202e;--dim:#566273;--line:#dfe4ea;--soft:#f5f7f9;--navy:#0f1a2b;--high:#b42318;--medium:#93600a;--low:#2f6b4a}
*{box-sizing:border-box}body{margin:0;background:#fff;color:var(--ink);font:15px/1.55 "IBM Plex Sans",system-ui,sans-serif}
header{background:var(--navy);color:#fff;padding:40px max(24px,calc(50vw - 456px))}header p{color:#b4c0d0;margin:4px 0 0}
.brand{font-weight:600;letter-spacing:.14em;font-size:13px}h1{font-size:30px;line-height:1.2;margin:20px 0 0}
main{max-width:960px;margin:0 auto;padding:8px 24px 64px}h2{font-size:20px;margin:40px 0 12px}h3{font-size:15px;margin:20px 0 6px}
table{border-collapse:collapse;width:100%;font-size:14px}th,td{text-align:left;padding:8px 12px 8px 0;border-bottom:1px solid var(--line);vertical-align:top}
th{color:var(--dim);font-weight:500}code,.mono{font-family:"IBM Plex Mono",ui-monospace,monospace;font-size:.93em;overflow-wrap:anywhere}
.counts{display:flex;gap:40px;margin:20px 0}.counts b{display:block;font-size:30px;line-height:1.1;font-variant-numeric:tabular-nums}.counts span{color:var(--dim)}
.high{color:var(--high)}.medium{color:var(--medium)}.low{color:var(--low)}.dim{color:var(--dim)}
.note{background:var(--soft);padding:12px 16px;border-radius:6px}.demo{background:#fff4dc;color:#5b3c00;padding:12px 24px;text-align:center;font-weight:500}
article{border:1px solid var(--line);border-radius:8px;padding:20px 24px;margin:16px 0;break-inside:avoid-page}
article h3:first-child{font-size:17px;margin-top:0;display:flex;gap:12px;flex-wrap:wrap;justify-content:space-between}
td.n{text-align:right;font-variant-numeric:tabular-nums;width:56px}ul{padding-left:20px;margin:8px 0}
.scroll{overflow-x:auto}@media print{header{-webkit-print-color-adjust:exact;print-color-adjust:exact}article{border-color:#bbb}}
"""


def _table(head: list[str], rows: list[list[str]]) -> str:
    """Cells must already be escaped."""
    top = "".join(f"<th>{escape(h)}</th>" for h in head)
    body = "".join("<tr>" + "".join(f"<td>{c}</td>" for c in row) + "</tr>" for row in rows)
    return f'<div class="scroll"><table><thead><tr>{top}</tr></thead><tbody>{body}</tbody></table></div>'


def technical_facts(f: dict) -> list[tuple[str, str]]:
    """What was measured, as (name, value) pairs of plain text."""
    dns, reg, site = f.get("dns") or {}, f.get("registration") or {}, f.get("website") or {}
    facts = [("Found by", f"{f['source']}: {f['technique']}"
              + (f", {f['technique_detail']}" if f.get("technique_detail") else ""))]
    if f["displayed_as"] != f["domain"]:
        facts.append(("Displays as", defang(f["displayed_as"])))
    for kind in ("A", "AAAA", "MX", "NS"):
        if dns.get(kind):
            facts.append((f"{kind} records", defang(", ".join(dns[kind][:6]))))
    if reg.get("registered"):
        facts.append(("Registered", f"{when(reg['registered'])}"
                      + (f" through {reg['registrar']}" if reg.get("registrar") else "")))
    else:
        facts.append(("Registered", f"unknown ({f.get('registration_error') or 'not published'})"))
    if f.get("certificates"):
        c = f["certificates"][0]
        facts.append(("Newest certificate", f"{c['issuer']}, valid from {when(c['not_before'])}"))
    if site:
        facts.append(("Page title", site["title"] or "none"))
        facts.append(("Final address", defang(site["url"])))
        if site["redirects"]:
            facts.append(("Redirects", str(len(site["redirects"]))))
        facts.append(("Similarity", f"wording {site['text_similarity']:.0%}, structure {site['structure_similarity']:.0%}"))
        targets = sorted({form["host"] for form in site["forms"] if form["host"]})
        if targets:
            facts.append(("Forms send to", defang(", ".join(targets[:5]))))
    else:
        facts.append(("Page", f"not read ({f.get('page_error') or 'page visits were turned off'})"))
    return facts


def render_html(data: dict, organisation: str = "", brand: str = "", detail_limit: int = 200) -> str:
    counts = level_counts(data)
    found = data["findings"]
    e = escape
    out = ['<!doctype html><html lang="en"><meta charset="utf-8">'
           '<meta name="viewport" content="width=device-width,initial-scale=1">'
           f"<title>Lookalike report: {e(data['target'])}</title><style>{_CSS}</style>"]
    if data.get("demo"):
        out.append('<div class="demo">Demonstration data. Every name and site in this report is fictional.</div>')
    out.append(f'<header><div class="brand">PHISH-HUNTER</div><h1>Lookalike domain report for {e(brand or data["target"])}</h1>'
               f'<p>{e(organisation + " · " if organisation else "")}{e(data["target"])} · {when(data["scanned_at"])}</p></header><main>')
    out.append("<h2>Executive summary</h2>" + "".join(f"<p>{e(p)}</p>" for p in summary(data)))
    out.append('<div class="counts">' + "".join(
        f'<div><b class="{lvl}">{counts[lvl]}</b><span>{lvl} risk</span></div>' for lvl in LEVELS)
        + f'<div><b>{data["names_checked"]}</b><span>names checked</span></div></div>')
    out.append('<p class="note">A score is a lead to investigate, not proof of phishing. Names are written '
               "with [.] so they cannot be opened by accident.</p>")
    out.append("<h2>Scope and method</h2>")
    if data.get("owned"):
        out.append(f"<p>Left out as owned by the organisation: {e(', '.join(data['owned']))}.</p>")
    out.append("<ul>" + "".join(f"<li>{e(s)}</li>" for s in methodology(data)) + "</ul>")
    if data.get("sources"):
        out.append("<h2>Source availability</h2>" + _table(
            ["Source", "Status", "Requests", "Failures", "Last used", "Note"],
            [[e(s["label"]), e(s["status"]), str(s["requests"]), str(s["failures"]),
              e(when(s["last_used"]) if s["last_used"] else "never"), e(s["skipped"] or s["last_error"] or "")]
             for s in data["sources"]]))
    out.append("".join(f'<p class="note medium">{e(w)}</p>' for w in data["warnings"]))
    out.append("<h2>Domains in use</h2>")
    if not found:
        out.append("<p>No live lookalikes found.</p>")
    else:
        out.append(_table(["Score", "Domain", "Technique", "Registered", "Confidence"], [[
            f'<b class="{f["level"]}">{f["score"]} {f["level"]}</b>',
            f'<code>{e(_shown(f["domain"]))}</code>{" · new" if f["new"] else ""}', e(f["technique"]),
            "unknown" if f["registered_days_ago"] is None else f'{f["registered_days_ago"]} days ago',
            e(f["confidence"])] for f in found]))
        out.append("<h2>Technical analysis</h2>")
        for f in found[:detail_limit]:
            points = "".join(
                f'<tr><td class="n">{c["points"]:+d}</td><td>{e(c["label"])}<br><span class="dim">{e(c["explanation"])}</span></td>'
                f'<td class="dim">{e(CATEGORIES[c["category"]])}</td><td class="dim">{c["kind"]}</td></tr>'
                for c in f["contributions"])
            missing = [f"{c['name']} ({c['note']})" for c in f["checks"] if not c["done"]]
            out.append(
                f'<article><h3><code>{e(_shown(f["domain"]))}</code><span class="{f["level"]}">{f["score"]} {f["level"]}</span></h3>'
                f'<div class="scroll"><table><tbody>{points}</tbody></table></div>'
                f'<p>Confidence: {f["confidence"]} ({f["confidence_value"]}% of the evidence was available).'
                + (f' Missing: {e("; ".join(missing))}.' if missing else "") + "</p>"
                + "<h3>Observed</h3>" + _table(["Item", "Value"], [[e(k), f'<span class="mono">{e(v)}</span>']
                                                                  for k, v in technical_facts(f)])
                + "<h3>Recommended</h3><ul>" + "".join(f"<li>{e(s)}</li>" for s in recommend(f)) + "</ul></article>")
        if len(found) > detail_limit:
            out.append(f"<p>{len(found) - detail_limit} lower-scoring names are detailed in the JSON export only.</p>")
    out.append("<h2>How to read the levels</h2>" + _table(["Level", "Meaning"], [
        [f'<span class="{k}">{k}</span>', e(v)] for k, v in LEVEL_MEANING.items()]))
    out.append("<h2>Limitations</h2><ul>" + "".join(f"<li>{e(s)}</li>" for s in LIMITATIONS) + "</ul></main></html>")
    return "".join(out)


def as_html(result: Result) -> str:
    return render_html(as_dict(result))
