"""AlienVault OTX (LevelBlue). Pulses the account subscribes to, and on-demand indicator lookups."""

from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from typing import Any
from urllib.parse import quote

from pydantic import ValidationError
from sqlalchemy import func, select

from ..config import get_settings
from ..db import session_scope
from ..models import Assertion, Category, IntelEvent, LocationRole, Severity
from ..records import (
    Batch,
    EventRecord,
    IndicatorRecord,
    Location,
    RawPayload,
    country_code,
    normalize_indicator,
    to_utc,
)
from .base import Dataset, Limit, ProviderClient, ProviderError, ProviderSpec, expect

ID = "otx"
BASE = "https://otx.alienvault.com/api/v1"
TYPES = {
    "IPv4": "ip", "IPv6": "ip", "CIDR": "prefix", "domain": "domain", "hostname": "domain",
    "URL": "url", "URI": "url", "CVE": "cve",
    "FileHash-MD5": "hash", "FileHash-SHA1": "hash", "FileHash-SHA256": "hash",
}  # fmt: skip
MAX_INDICATORS_PER_PULSE = 2000


def client() -> ProviderClient:
    key = get_settings().otx_api_key.get_secret_value()
    # OTX allows 10,000 requests an hour with a key and 1,000 without one.
    return ProviderClient(ID, BASE, {"X-OTX-API-KEY": key} if key else {}, (Limit(600, 3600),), timeout=60)


def pulse(p: dict[str, Any]) -> tuple[EventRecord, list[IndicatorRecord], int]:
    created, modified = to_utc(p["created"]), to_utc(p.get("modified") or p["created"])
    countries = dict.fromkeys(c for x in p.get("targeted_countries") or [] if (c := country_code(x)))
    families = [
        m.get("display_name") or m.get("id") if isinstance(m, dict) else m
        for m in p.get("malware_families") or []
    ]
    attack = [a.get("id") if isinstance(a, dict) else a for a in p.get("attack_ids") or []]
    author = p.get("author_name") or (p.get("author") or {}).get("username") or ""
    indicators, skipped = [], 0
    for i in (p.get("indicators") or [])[:MAX_INDICATORS_PER_PULSE]:
        known = normalize_indicator(TYPES.get(i.get("type", ""), ""), i.get("indicator") or "")
        if not known:
            skipped += 1
            continue
        indicators.append(
            IndicatorRecord(
                type=known[0],  # type: ignore[arg-type]
                value=known[1],
                external_ref=p["id"],
                event_external_id=p["id"],
                first_seen=i.get("created") or created,
                last_seen=max(modified, to_utc(i.get("created") or created)),
                context={
                    "pulse": p["name"],
                    "author": author,
                    "title": i.get("title") or "",
                    "role": i.get("role") or "",
                },
            )
        )
    event = EventRecord(
        external_id=p["id"],
        category=Category.THREAT_REPORT,
        assertion=Assertion.INDICATOR,
        verification=f"Shared by OTX user {author or 'unknown'}. Community content, not checked by this platform",
        title=p["name"],
        description=p.get("description") or "",
        severity=Severity.MEDIUM if p.get("adversary") or families else Severity.LOW,
        severity_basis="Platform rule: a report that names an adversary or malware family is medium, others are low",
        started_at=created,
        source_url=f"https://otx.alienvault.com/pulse/{p['id']}",
        references=[r for r in p.get("references") or [] if isinstance(r, str) and r.startswith(("http://", "https://"))][:50],
        attributes={
            "author": author,
            "adversary": p.get("adversary") or None,
            "malware_families": families,
            "attack_ids": attack,
            "industries": p.get("industries") or [],
            "tags": (p.get("tags") or [])[:50],
            "tlp": p.get("tlp") or p.get("TLP"),
            "modified_at": p.get("modified"),
            "indicator_count": len(p.get("indicators") or []),
            "cves": sorted({i.value for i in indicators if i.type == "cve"}),
        },
        locations=[
            Location(
                country=c, role=LocationRole.TARGETED,
                method="Country the report's author lists as targeted", confidence="low",
            )
            for c in countries
        ],
    )  # fmt: skip
    return event, indicators, skipped


def collect_pulses() -> Iterator[Batch]:
    with session_scope() as db:
        newest = db.scalar(
            select(func.max(IntelEvent.attributes["modified_at"].astext)).where(IntelEvent.provider_id == ID)
        )
    since = (
        to_utc(newest) - timedelta(hours=1)
        if newest
        else datetime.now(UTC) - timedelta(days=get_settings().otx_initial_days)
    )
    for page in range(1, 51):
        payload = client().get_json(
            "pulses/subscribed", {"modified_since": f"{since:%Y-%m-%dT%H:%M:%S}", "limit": 20, "page": page}
        )
        batch = Batch()
        items = expect(payload, "results")
        for p in items:
            try:
                event, indicators, skipped = pulse(p)
            except (KeyError, TypeError, ValueError, ValidationError):
                batch.rejected += 1
                continue
            batch.raw.append(
                RawPayload(
                    url=f"{BASE}/pulses/{p['id']}",
                    payload={**p, "indicators": (p.get("indicators") or [])[:50]},
                )
            )
            batch.events.append(event)
            batch.indicators += indicators
            batch.rejected += skipped
        if items and not batch.events:
            raise ProviderError("invalid_response", "No pulse matched the expected format")
        yield batch
        if not payload.get("next"):
            return


def lookup(kind: str, value: str) -> dict[str, Any]:
    """General OTX record of one indicator. Works without a key at a lower rate."""
    section = {
        "ipv4": "IPv4",
        "ipv6": "IPv6",
        "domain": "domain",
        "cve": "cve",
        "hash": "file",
        "url": "url",
    }[kind]
    data = client().get_json(f"indicators/{section}/{quote(value, safe='')}/general")
    info = expect(data, "pulse_info")
    return {
        "pulse_count": int(info.get("count") or 0),
        "pulses": [
            {"id": p.get("id"), "name": p.get("name"), "modified": p.get("modified")}
            for p in (info.get("pulses") or [])[:10]
        ],
        "country": country_code(data.get("country_code")),
        "asn": data.get("asn"),
        "validation": [v.get("message") for v in data.get("validation") or [] if isinstance(v, dict)],
    }


SPEC = ProviderSpec(
    id=ID,
    name="AlienVault OTX",
    description="Community threat reports (pulses) with their addresses, domains, URLs and file hashes.",
    homepage="https://otx.alienvault.com/",
    attribution="AlienVault Open Threat Exchange, LevelBlue (otx.alienvault.com)",
    limitations=(
        "Anyone can publish a pulse, and some list harmless addresses. An indicator from one pulse is a lead, not a verdict."
    ),
    credential_env="OTX_API_KEY",
    enabled=lambda: get_settings().otx_enabled,
    configured=lambda: bool(get_settings().otx_api_key.get_secret_value()),
    datasets=(Dataset("pulses", "Threat pulses and indicators", 1800, "near_real_time", collect_pulses),),
)
