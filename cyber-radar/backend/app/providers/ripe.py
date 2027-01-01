"""RIPE NCC Routing Information Service, through the RIPEstat Data API (stat.ripe.net/docs/data-api).

RIPE asks for at most 8 parallel requests and for registration above 1,000 requests a day.
Requests here are sequential, and the schedule keeps a default install below that daily number.
"""

import ipaddress
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy import select

from ..config import get_settings
from ..db import session_scope
from ..models import Watch
from ..records import AsnRef, Batch, PrefixRecord, RawPayload, SeriesRecord, country_reference, to_utc
from .base import Dataset, Limit, ProviderClient, ProviderError, ProviderSpec, expect

ID = "ripe_ris"
LIVE_ID = "ripe_ris_live"
BASE = "https://stat.ripe.net/data"

# Well-known public infrastructure, followed by default so the routing pages have real data.
DEFAULT_WATCHES = [
    ("prefix", "193.0.0.0/21", "RIPE NCC"),
    ("prefix", "1.1.1.0/24", "Cloudflare public DNS"),
    ("prefix", "8.8.8.0/24", "Google public DNS"),
    ("prefix", "9.9.9.0/24", "Quad9 public DNS"),
    ("prefix", "198.41.0.0/24", "A root server"),
    ("prefix", "193.0.14.0/24", "K root server"),
    ("prefix", "2001:7fd::/48", "K root server, IPv6"),
    ("prefix", "208.67.222.0/24", "OpenDNS"),
]


def client() -> ProviderClient:
    return ProviderClient(ID, BASE, limits=(Limit(120, 60), Limit(5000, 86400, "day")), timeout=45)


def call(name: str, **params: Any) -> tuple[dict[str, Any], RawPayload]:
    params["sourceapp"] = get_settings().ripestat_sourceapp
    payload = client().get_json(f"{name}/data.json", params)
    if expect(payload, "status") != "ok":
        raise ProviderError("unavailable", f"RIPEstat answered with status {str(payload['status'])[:40]}")
    return expect(payload, "data"), RawPayload(
        url=f"{BASE}/{name}/data.json?resource={params['resource']}", payload=payload["data"]
    )


def parse_asn(value: Any) -> int:
    return int(str(value).upper().removeprefix("AS"))


def watches(kind: str | None = None) -> list[tuple[str, str, str]]:
    with session_scope() as db:
        rows = db.scalars(select(Watch).order_by(Watch.id)).all()
        return [(w.kind, w.value, w.label) for w in rows if kind in (None, w.kind)]


def _each(items: list[Any], step: Any) -> Iterator[Batch]:
    """One request per item. Gives up after several failures in a row, because then the service is down."""
    failures = 0
    for item in items:
        try:
            yield step(item)
            failures = 0
        except (ProviderError, KeyError, TypeError, ValueError, IndexError) as exc:
            failures += 1
            error = (
                exc
                if isinstance(exc, ProviderError)
                else ProviderError("invalid_response", "Unexpected format")
            )
            if error.kind in ("rate_limited", "auth") or failures >= 5 or len(items) == failures:
                raise error from None
            yield Batch(rejected=1, warning=f"{item[1] if isinstance(item, tuple) else item}: {error}")


# --- Watched resources -------------------------------------------------------


def activity(watch: tuple[str, str, str]) -> Batch:
    kind, value, label = watch
    end = datetime.now(UTC).replace(minute=0, second=0, microsecond=0)
    start = end - timedelta(days=14)
    data, raw = call(
        "bgp-update-activity", resource=value, starttime=f"{start:%Y-%m-%dT%H:%M}", endtime=f"{end:%Y-%m-%dT%H:%M}",
        max_samples=0, min_sampling_period=3600, hide_empty_samples="false",
    )  # fmt: skip
    interval = int(expect(data, "sampling_period"))
    rows = [(to_utc(r["starttime"]), r) for r in expect(data, "updates")]
    series = []
    for field in ("announcements", "withdrawals"):
        points = [(t, float(r[field])) for t, r in rows if r.get(field) is not None]
        if points:
            series.append(
                SeriesRecord(
                    key=f"ripe.updates.{value}.{field}",
                    title=f"BGP {field} for {label + ' ' if label else ''}{value}",
                    unit=f"{field} per {data.get('sampling_period_human') or 'sample'}",
                    interval_seconds=interval,
                    asn=parse_asn(value) if kind == "asn" else None,
                    prefix=value if kind == "prefix" else None,
                    source_url=f"https://stat.ripe.net/{value}",
                    points=points,
                )
            )
    return Batch(raw=[raw], series=series, data_as_of=rows[-1][0] if rows else None)


def collect_activity() -> Iterator[Batch]:
    return _each(watches(), activity)


def origin(watch: tuple[str, str, str]) -> Batch:
    value = str(ipaddress.ip_network(watch[1]))
    data, raw = call("prefix-overview", resource=value)
    holders = [
        AsnRef(asn=int(a["asn"]), role="origin", name=a.get("holder") or "") for a in expect(data, "asns")
    ]
    if not holders:
        return Batch(raw=[raw], prefixes=[PrefixRecord(prefix=value)])
    return Batch(
        raw=[raw],
        prefixes=[
            PrefixRecord(prefix=value, origins=holders, rpki_status=rpki_status(holders[0].asn, value))
        ],
    )


def rpki_status(asn: int, prefix: str) -> str:
    data, _ = call("rpki-validation", resource=asn, prefix=prefix)
    status = str(expect(data, "status"))
    return status if status in ("valid", "invalid_asn", "invalid_length", "unknown") else "unknown"


def collect_origins() -> Iterator[Batch]:
    return _each(watches("prefix"), origin)


# --- Country visibility ------------------------------------------------------


def country(code: str) -> Batch:
    start = (datetime.now(UTC) - timedelta(days=14)).replace(minute=0, second=0, microsecond=0)
    data, raw = call(
        "country-resource-stats", resource=code.lower(), starttime=f"{start:%Y-%m-%dT%H:%M}", resolution="1h"
    )
    points = [
        (to_utc(s["timeline"][0]["starttime"]), float(s["v4_prefixes_ris"]))
        for s in expect(data, "stats")
        if s.get("v4_prefixes_ris") is not None
    ]
    name = country_reference()[code]["name"]
    return Batch(
        raw=[raw] if code == "US" else [],  # one sample is enough for audit; 230 copies a run are not
        series=[
            SeriesRecord(
                key=f"ripe.country.{code}.v4_prefixes",
                title=f"IPv4 prefixes of {name} visible in global routing",
                unit="Prefixes seen by RIS",
                interval_seconds=3600,
                country=code,
                source_url=f"https://stat.ripe.net/{code.lower()}",
                points=points,
            )
        ]
        if points
        else [],
        data_as_of=points[-1][0] if points else None,
    )


def collect_countries() -> Iterator[Batch]:
    return _each([c for c, v in country_reference().items() if v["lat"] is not None], country)


# --- On-demand lookups for investigation pages -------------------------------


def network_info(ip: str) -> tuple[int | None, str | None]:
    data, _ = call("network-info", resource=ip)
    asns = data.get("asns") or []
    return (parse_asn(asns[0]) if asns else None), data.get("prefix")


def as_overview(asn: int) -> dict[str, Any]:
    data, _ = call("as-overview", resource=f"AS{asn}")
    return {"holder": data.get("holder") or "", "announced": bool(data.get("announced"))}


def routing_status(resource: str) -> dict[str, Any]:
    data, raw = call("routing-status", resource=resource)
    keep = ("first_seen", "last_seen", "visibility", "announced_space", "observed_neighbours", "origins")
    return {k: data[k] for k in keep if k in data} | {
        "query_time": data.get("query_time"),
        "source_url": raw.url,
    }


SPEC = ProviderSpec(
    id=ID,
    name="RIPE RIS",
    description="Routing history, route visibility, origins and RPKI state from RIPE's route collectors.",
    homepage="https://ris.ripe.net/",
    attribution="RIPE NCC Routing Information Service, through RIPEstat (stat.ripe.net)",
    limitations=(
        "RIS sees routing from its own collectors and peers, so a local change may be missed. "
        "Country figures group address space by registration, which is not always where it is used."
    ),
    enabled=lambda: get_settings().ripestat_enabled,
    datasets=(
        Dataset(
            "update_activity", "BGP update activity of watched networks", 10800, "periodic", collect_activity
        ),
        Dataset("origins", "Origin and RPKI state of watched prefixes", 21600, "periodic", collect_origins),
        Dataset("country_visibility", "Country routing visibility", 43200, "periodic", collect_countries),
    ),
)

LIVE_SPEC = ProviderSpec(
    id=LIVE_ID,
    name="RIPE RIS Live",
    description="Streaming BGP announcements and withdrawals for the networks on the watch list.",
    homepage="https://ris-live.ripe.net/",
    attribution="RIPE NCC RIS Live (ris-live.ripe.net)",
    limitations="Follows only networks on the watch list. A quiet stream means no updates were seen for them.",
    enabled=lambda: get_settings().ris_live_enabled,
    datasets=(Dataset("stream", "Live BGP updates of watched networks", 120, "live", None),),
)
