"""CISA: Known Exploited Vulnerabilities, CSAF advisories and alerts.

KEV is read from cisa.gov, then from CISA's own GitHub mirror (cisagov/kev-data) if that fails.
Advisories come from CISA's machine-readable CSAF repository. Alerts come from the official RSS feed.
"""

import csv
import io
import re
import xml.etree.ElementTree as ET
from collections.abc import Iterator
from email.utils import parsedate_to_datetime
from html import unescape
from typing import Any

from pydantic import ValidationError
from sqlalchemy import select

from ..config import get_settings
from ..db import session_scope
from ..models import Assertion, Category, IntelEvent, Severity
from ..records import Batch, EventRecord, IndicatorRecord, RawPayload, normalize_indicator, to_utc, web_url
from .base import Dataset, Limit, ProviderClient, ProviderError, ProviderSpec, expect

ID = "cisa"
SITE = "https://www.cisa.gov"
MIRROR = "https://raw.githubusercontent.com/cisagov"
LIMITS = (Limit(300, 60),)


def site() -> ProviderClient:
    return ProviderClient(ID, SITE, limits=LIMITS, attempts=2)


def mirror() -> ProviderClient:
    return ProviderClient(ID, MIRROR, limits=LIMITS)


def cve_indicator(cve: str, event_id: str, first: Any, last: Any, **context: Any) -> IndicatorRecord | None:
    if not (known := normalize_indicator("cve", cve)):
        return None
    return IndicatorRecord(
        type="cve", value=known[1], external_ref=event_id, event_external_id=event_id,
        first_seen=first, last_seen=last, context=context,
    )  # fmt: skip


# --- Known Exploited Vulnerabilities -----------------------------------------


def kev_event(v: dict[str, Any]) -> EventRecord:
    ransomware = v.get("knownRansomwareCampaignUse") == "Known"
    links = [web_url(part) for part in (v.get("notes") or "").split(" ; ")]
    links = [u for u in links if u and "nvd.nist.gov" not in u]
    return EventRecord(
        external_id=v["cveID"],
        category=Category.EXPLOITED_VULNERABILITY,
        assertion=Assertion.CONFIRMED,
        verification="CISA lists a vulnerability here only with reliable evidence of active exploitation",
        title=f"{v['cveID']}: {v['vulnerabilityName']}",
        description=v["shortDescription"],
        severity=Severity.CRITICAL if ransomware else Severity.HIGH,
        severity_basis="Platform rule: known exploitation is high, known use by ransomware is critical",
        confidence=95,
        confidence_basis="Platform value for entries of the CISA catalog",
        started_at=v["dateAdded"],
        source_url=f"{SITE}/known-exploited-vulnerabilities-catalog?search_api_fulltext={v['cveID']}",
        references=[f"https://nvd.nist.gov/vuln/detail/{v['cveID']}", *links],
        attributes={
            "cves": [v["cveID"]],
            "vendor": v.get("vendorProject"),
            "product": v.get("product"),
            "required_action": v.get("requiredAction"),
            "due_date": v.get("dueDate"),
            "ransomware_use": v.get("knownRansomwareCampaignUse"),
            "cwes": v.get("cwes") or [],
            "start_date_meaning": "Date CISA added the entry. Exploitation began earlier",
        },
    )


def collect_kev() -> Iterator[Batch]:
    warning = ""
    try:
        path = "sites/default/files/feeds/known_exploited_vulnerabilities.json"
        payload, url = site().get_json(path), f"{SITE}/{path}"
    except ProviderError as exc:
        path = "kev-data/develop/known_exploited_vulnerabilities.json"
        payload, url = mirror().get_json(path), f"{MIRROR}/{path}"
        warning = f"Read from CISA's GitHub mirror because cisa.gov failed: {exc}"
    items = expect(payload, "vulnerabilities")
    events, indicators, bad = [], [], 0
    for item in items:
        try:
            event = kev_event(item)
        except (KeyError, TypeError, ValueError, ValidationError):
            bad += 1
            continue
        events.append(event)
        if ind := cve_indicator(
            item["cveID"], event.external_id, event.started_at, event.started_at, catalog="KEV"
        ):
            indicators.append(ind)
    if items and not events:
        raise ProviderError("invalid_response", "No catalog entry matched the expected format")
    yield Batch(
        raw=[RawPayload(url=url, payload=payload)],
        events=events,
        indicators=indicators,
        rejected=bad,
        data_as_of=to_utc(payload["dateReleased"]) if payload.get("dateReleased") else None,
        warning=warning,
    )


# --- CSAF advisories ---------------------------------------------------------

_LEVELS = {
    "CRITICAL": Severity.CRITICAL,
    "HIGH": Severity.HIGH,
    "MEDIUM": Severity.MEDIUM,
    "LOW": Severity.LOW,
}


def advisory_event(d: dict[str, Any]) -> EventRecord:
    doc = d["document"]
    tracking, vulns = doc["tracking"], d.get("vulnerabilities") or []
    scores = [
        (float(body["baseScore"]), str(body.get("baseSeverity", "")).upper())
        for v in vulns
        for s in v.get("scores") or []
        for name, body in s.items()
        if name.startswith("cvss_v") and isinstance(body, dict) and "baseScore" in body
    ]
    top = max(scores, default=None)
    notes = doc.get("notes") or []
    summary = next((n["text"] for n in notes if n.get("category") == "summary"), "")
    note = {str(n.get("title", "")).casefold(): n.get("text") for n in notes}
    ident = tracking["id"]
    page = next(
        (r["url"] for r in doc.get("references") or [] if "cisa.gov/news-events" in r.get("url", "")),
        next((r["url"] for r in doc.get("references") or [] if r.get("category") == "self"), ""),
    )
    return EventRecord(
        external_id=ident,
        category=Category.ADVISORY,
        assertion=Assertion.PROVIDER_REPORTED,
        verification="Published by CISA. A vulnerability notice, not a report of an attack",
        title=f"{ident}: {doc['title']}",
        description=summary.strip(),
        severity=_LEVELS.get(top[1], Severity.INFO) if top else Severity.INFO,
        severity_basis=f"Highest CVSS base score in the advisory: {top[0]}" if top else "No CVSS score given",
        started_at=tracking["initial_release_date"],
        source_url=page,
        attributes={
            "cves": [v["cve"] for v in vulns if v.get("cve")],
            "revised_at": tracking.get("current_release_date"),
            "version": tracking.get("version"),
            "sectors": note.get("critical infrastructure sectors"),
            "countries_deployed": note.get("countries/areas deployed")
            or note.get("countries and areas deployed"),
            "cvss_max": top[0] if top else None,
        },
    )


def collect_advisories() -> Iterator[Batch]:
    """Fetch only advisories whose revision date is newer than what is stored."""
    with session_scope() as db:
        rows = db.execute(
            select(IntelEvent.external_id, IntelEvent.attributes["listed_at"].astext).where(
                IntelEvent.provider_id == ID, IntelEvent.dataset == "advisories"
            )
        ).all()
    stored = {ident.lower(): to_utc(listed) for ident, listed in rows if listed}
    for family in ("OT", "IT"):
        folder = f"CSAF/develop/csaf_files/{family}/white"
        listing = list(csv.reader(io.StringIO(mirror().get(f"{folder}/changes.csv").text)))
        entries = sorted(((to_utc(r[1]), r[0]) for r in listing if len(r) == 2), reverse=True)
        for changed, name in entries[: get_settings().cisa_advisory_backfill]:
            if not re.fullmatch(r"\d{4}/[a-z0-9-]+\.json", name):
                continue
            known = stored.get(name.split("/")[1].removesuffix(".json"))
            if known and known >= changed:
                continue
            url = f"{folder}/{name}"
            try:
                payload = mirror().get_json(url)
                event = advisory_event(payload)
            except (ProviderError, KeyError, TypeError, ValueError, ValidationError) as exc:
                if isinstance(exc, ProviderError) and exc.kind == "rate_limited":
                    raise
                yield Batch(rejected=1, warning=f"{name} could not be read")
                continue
            event.attributes["listed_at"] = changed.isoformat()
            indicators = [
                i
                for c in event.attributes["cves"]
                if (
                    i := cve_indicator(
                        c, event.external_id, event.started_at, changed, advisory=event.external_id
                    )
                )
            ]
            yield Batch(
                raw=[RawPayload(url=f"{MIRROR}/{url}", payload=payload)],
                events=[event],
                indicators=indicators,
            )
        if entries:
            yield Batch(data_as_of=entries[0][0])


# --- Alerts (RSS) ------------------------------------------------------------


def parse_alerts(xml: str) -> tuple[list[EventRecord], int]:
    if "<!DOCTYPE" in xml or "<!ENTITY" in xml:
        raise ProviderError("invalid_response", "Feed contains a document type, which is not accepted")
    try:
        root = ET.fromstring(xml)  # noqa: S314 - entity declarations are rejected above
    except ET.ParseError:
        raise ProviderError("invalid_response", "Feed is not valid XML") from None
    events, bad = [], 0
    for item in root.iter("item"):
        link, title = (item.findtext("link") or "").strip(), (item.findtext("title") or "").strip()
        # ICS advisories already arrive in full through CSAF.
        if "/ics-advisories/" in link or "/ics-medical-advisories/" in link:
            continue
        text = re.sub(
            r"\s+", " ", unescape(re.sub(r"<[^>]+>", " ", item.findtext("description") or ""))
        ).strip()
        try:
            events.append(
                EventRecord(
                    external_id=(link or title)[-200:],
                    category=Category.ADVISORY,
                    assertion=Assertion.PROVIDER_REPORTED,
                    verification="Published by CISA",
                    title=title,
                    description=text[:4000],
                    severity=Severity.INFO,
                    severity_basis="CISA alerts carry no severity rating",
                    started_at=parsedate_to_datetime(item.findtext("pubDate") or ""),
                    source_url=link,
                    attributes={
                        "cves": sorted(set(re.findall(r"CVE-\d{4}-\d{4,}", f"{title} {text}"))),
                        "kind": "alert",
                    },
                )
            )
        except (TypeError, ValueError):
            bad += 1
    return events, bad


def collect_alerts() -> Iterator[Batch]:
    path = "cybersecurity-advisories/all.xml"
    events, bad = parse_alerts(site().get(path).text)
    indicators = [
        i
        for e in events
        for c in e.attributes["cves"]
        if (i := cve_indicator(c, e.external_id, e.started_at, e.started_at, alert=e.title))
    ]
    yield Batch(events=events, indicators=indicators, rejected=bad)


SPEC = ProviderSpec(
    id=ID,
    name="CISA",
    description="Known Exploited Vulnerabilities, security advisories and alerts from the US cybersecurity agency.",
    homepage="https://www.cisa.gov/",
    attribution="Cybersecurity and Infrastructure Security Agency (cisa.gov), public domain",
    limitations=(
        "Describes vulnerabilities, not individual attacks. Entries have no map position, because CISA does not "
        "report where exploitation happened."
    ),
    enabled=lambda: get_settings().cisa_enabled,
    datasets=(
        Dataset("kev", "Known Exploited Vulnerabilities", 3600, "periodic", collect_kev),
        Dataset("advisories", "Security advisories (CSAF)", 7200, "periodic", collect_advisories),
        Dataset("alerts", "Cybersecurity alerts", 3600, "periodic", collect_alerts),
    ),
)
