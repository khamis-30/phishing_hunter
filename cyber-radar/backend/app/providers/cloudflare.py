"""Cloudflare Radar. Endpoints and fields follow the official API schema (api.cloudflare.com/client/v4/radar).

Traffic and attack series come scaled to the maximum of the window (MIN0_MAX). They show shape,
not volume, so the platform never presents them as attack counts.
"""

from collections.abc import Callable, Iterator
from functools import partial
from typing import Any

from pydantic import ValidationError

from ..config import get_settings
from ..models import Assertion, Category, LocationRole, Severity
from ..records import (
    AsnRef,
    AttackRecord,
    Batch,
    BgpDetail,
    EventRecord,
    Location,
    OutageDetail,
    RawPayload,
    SeriesRecord,
    country_code,
    digest,
    to_utc,
    web_url,
)
from .base import Dataset, Limit, ProviderClient, ProviderError, ProviderSpec, expect

ID = "cloudflare_radar"
BASE = "https://api.cloudflare.com/client/v4/radar"
RADAR = "https://radar.cloudflare.com"
REGISTERED = "Country where the network (ASN) is registered. Its equipment may be elsewhere"
REPORTED = "Country reported by Cloudflare Radar"
INTERVALS = {"FIFTEEN_MINUTES": 900, "ONE_HOUR": 3600, "ONE_DAY": 86400, "ONE_WEEK": 604800}
INTERVALS |= {"15m": 900, "1h": 3600, "1d": 86400, "1w": 604800}


def client() -> ProviderClient:
    token = get_settings().cloudflare_api_token.get_secret_value()
    # Cloudflare allows 1,200 API requests per five minutes per user. Stay far below it.
    return ProviderClient(ID, BASE, {"Authorization": f"Bearer {token}"}, (Limit(200, 300),))


def fetch(path: str, **params: Any) -> tuple[dict[str, Any], RawPayload]:
    payload = client().get_json(path, {"format": "JSON", **params})
    if not isinstance(payload, dict) or payload.get("success") is not True:
        raise ProviderError("invalid_response", "Cloudflare reported an unsuccessful request")
    return expect(payload, "result"), RawPayload(url=f"{BASE}/{path}", payload=payload["result"])


def each(items: Any, convert: Callable[[dict[str, Any]], EventRecord]) -> tuple[list[EventRecord], int]:
    """Convert a list one by one, so a malformed item is rejected without losing the rest."""
    if not isinstance(items, list):
        raise ProviderError("invalid_response", "Expected a list of events")
    good, bad = [], 0
    for item in items:
        try:
            good.append(convert(item))
        except (KeyError, TypeError, ValueError, ValidationError, AttributeError):
            bad += 1
    if items and not good:
        raise ProviderError("invalid_response", "No event matched the expected format")
    return good, bad


# --- Traffic anomalies and outages -------------------------------------------


def asn_ref(detail: dict[str, Any], role: str = "affected") -> AsnRef:
    location = detail.get("location") or {}
    return AsnRef(
        asn=int(str(detail["asn"]).upper().removeprefix("AS")),
        role=role,
        name=detail.get("name") or "",
        country=country_code(location.get("code")),
    )


def traffic_anomaly(a: dict[str, Any]) -> EventRecord:
    kind, verified = a["type"], a["status"] == "VERIFIED"
    locations, asns, subject = [], [], "an unnamed network"
    if loc := a.get("locationDetails"):
        subject = loc["name"]
        if code := country_code(loc["code"]):
            locations.append(
                Location(country=code, role=LocationRole.AFFECTED, method=REPORTED, confidence="high")
            )
    if detail := a.get("asnDetails"):
        ref = asn_ref(detail)
        asns.append(ref)
        subject = f"AS{ref.asn} {ref.name}".strip()
        if ref.country and not locations:
            locations.append(
                Location(country=ref.country, role=LocationRole.AFFECTED, method=REGISTERED, confidence="low")
            )
    if origin := a.get("originDetails"):
        subject = origin.get("name") or origin["origin"]
    severity = {"LOCATION": Severity.MEDIUM, "AS": Severity.LOW}.get(kind, Severity.INFO)
    return EventRecord(
        external_id=a["uuid"],
        category=Category.TRAFFIC_ANOMALY,
        assertion=Assertion.PROVIDER_REPORTED if verified else Assertion.UNVERIFIED,
        verification="Verified by Cloudflare" if verified else "Detected by Cloudflare, not verified",
        title=f"Traffic anomaly in {subject}",
        description=(
            "Cloudflare Radar saw traffic move away from the expected pattern. An anomaly is a change in traffic. "
            "It may come from an outage, a holiday, a routing change or a measurement effect, and is not by itself an attack."
        ),
        severity=severity,
        severity_basis=f"Platform rule: scope of the anomaly is {kind.lower()}",
        started_at=a["startDate"],
        ended_at=a.get("endDate"),
        is_ongoing=not a.get("endDate"),
        source_url=f"{RADAR}/outage-center",
        attributes={
            "anomaly_type": kind,
            "visible_in_data_sources": a.get("visibleInDataSources") or [],
            "outage_id": a.get("outageId") or None,
            "origin": a.get("originDetails"),
        },
        locations=locations,
        asns=asns,
    )


def outage(a: dict[str, Any]) -> EventRecord:
    detail = a.get("outage") or {}
    cause, kind = detail.get("outageCause") or "UNKNOWN", detail.get("outageType") or ""
    places = [p for p in a.get("locationsDetails") or [] if p]
    places = places or [{"code": c, "name": c} for c in a.get("locations") or []]
    asns = [asn_ref(d) for d in a.get("asnsDetails") or []]
    names = [p["name"] for p in places] or [f"AS{x.asn} {x.name}".strip() for x in asns]
    names = names or [o.get("name") or o["origin"] for o in a.get("originsDetails") or []]
    readable = cause.replace("_", " ").lower()
    codes = dict.fromkeys(c for p in places if (c := country_code(p["code"])))
    return EventRecord(
        external_id=str(a.get("id") or digest([a["startDate"], a.get("locations"), a.get("asns")])),
        category=Category.OUTAGE,
        assertion=Assertion.PROVIDER_REPORTED,
        verification="Published by Cloudflare Radar in its outage center",
        title=f"Internet outage in {', '.join(names[:3]) or 'an unnamed location'}",
        description=a.get("description")
        or f"Outage reported by Cloudflare Radar. Reported cause: {readable}.",
        severity={"NATIONWIDE": Severity.HIGH, "REGIONAL": Severity.MEDIUM}.get(kind, Severity.LOW),
        severity_basis=f"Platform rule: outage type is {kind.lower() or 'not given'}",
        started_at=a["startDate"],
        ended_at=a.get("endDate"),
        is_ongoing=not a.get("endDate"),
        source_url=web_url(a.get("linkedUrl")) or f"{RADAR}/outage-center",
        attributes={"data_source": a.get("dataSource"), "origins": a.get("originsDetails") or []},
        locations=[
            Location(country=c, role=LocationRole.AFFECTED, method=REPORTED, confidence="high") for c in codes
        ],
        asns=asns,
        outage=OutageDetail(cause=cause, outage_type=kind, scope=a.get("scope") or ""),
    )


def collect_anomalies() -> Iterator[Batch]:
    result, raw = fetch("traffic_anomalies", dateRange="28d", limit=500)
    events, bad = each(expect(result, "trafficAnomalies"), traffic_anomaly)
    yield Batch(raw=[raw], events=events, rejected=bad)


def collect_outages() -> Iterator[Batch]:
    result, raw = fetch("annotations/outages", dateRange="52w", limit=500)
    events, bad = each(expect(result, "annotations"), outage)
    yield Batch(raw=[raw], events=events, rejected=bad)


# --- BGP hijacks and leaks ---------------------------------------------------


def _networks(result: dict[str, Any]) -> dict[int, dict[str, Any]]:
    return {n["asn"]: n for n in result.get("asn_info") or [] if isinstance(n, dict) and "asn" in n}


def _network(info: dict[int, dict[str, Any]], asn: int, role: str) -> AsnRef:
    n = info.get(asn, {})
    return AsnRef(
        asn=asn, role=role, name=n.get("org_name") or "", country=country_code(n.get("country_code"))
    )


def _registered(codes: list[Any], role: LocationRole) -> list[Location]:
    known = dict.fromkeys(c for x in codes if (c := country_code(x)))
    return [Location(country=c, role=role, method=REGISTERED, confidence="low") for c in known]


def hijack(e: dict[str, Any], info: dict[int, dict[str, Any]]) -> EventRecord:
    score, prefixes, hijacker = int(e["confidence_score"]), e["prefixes"], e["hijacker_asn"]
    level = "high" if score >= 8 else "medium" if score >= 4 else "low"
    victims = [v for v in e["victim_asns"] if v]
    target = prefixes[0] if len(prefixes) == 1 else f"{len(prefixes)} prefixes"
    return EventRecord(
        external_id=str(e["id"]),
        category=Category.BGP_HIJACK,
        assertion=Assertion.PROVIDER_REPORTED if level != "low" else Assertion.UNVERIFIED,
        verification=f"Detected by Cloudflare Radar with {level} confidence. A possible hijack, not proven intent",
        title=f"Possible origin hijack of {target} by AS{hijacker}",
        description=(
            f"Cloudflare Radar saw AS{hijacker} originate address space normally originated by "
            f"{', '.join(f'AS{v}' for v in victims) or 'another network'}. Misconfiguration and planned changes can look the same."
        ),
        severity={"high": Severity.HIGH, "medium": Severity.MEDIUM, "low": Severity.LOW}[level],
        severity_basis=f"Platform rule: follows Cloudflare's {level} detection confidence",
        confidence=max(0, min(score, 10)) * 10,
        confidence_basis=f"Cloudflare confidence score {score}, shown on a 0 to 100 scale",
        started_at=e["min_hijack_ts"],
        ended_at=e["max_hijack_ts"] if not e["on_going_count"] else None,
        is_ongoing=bool(e["on_going_count"]) and not e["is_stale"],
        source_url=f"{RADAR}/routing",
        attributes={
            "tags": e.get("tags") or [],
            "duration_seconds": e.get("duration"),
            "is_stale": e["is_stale"],
        },
        locations=_registered([e.get("hijacker_country")], LocationRole.ORIGIN_INFRASTRUCTURE)
        + _registered(e.get("victim_countries") or [], LocationRole.AFFECTED),
        asns=[
            _network(info, hijacker, "detected_origin"),
            *(_network(info, v, "expected_origin") for v in victims),
        ],
        bgp=BgpDetail(
            kind="origin_hijack",
            prefixes=prefixes,
            expected_origins=victims,
            observed_origins=[hijacker],
            peer_count=len(e.get("peer_asns") or []),
            message_count=e.get("hijack_msgs_count"),
            prefix_count=len(prefixes),
            rpki={"provider_tags": [t["name"] for t in e.get("tags") or [] if "rpki" in t["name"].lower()]},
        ),
    )


def leak(e: dict[str, Any], info: dict[int, dict[str, Any]]) -> EventRecord:
    leaker, prefixes = e["leak_asn"], int(e["prefix_count"])
    path = [int(x) for x in e.get("leak_seg") or []]
    severity = Severity.HIGH if prefixes >= 1000 else Severity.MEDIUM if prefixes >= 100 else Severity.LOW
    return EventRecord(
        external_id=str(e["id"]),
        category=Category.BGP_LEAK,
        assertion=Assertion.PROVIDER_REPORTED,
        verification="Detected by Cloudflare Radar from routing data",
        title=f"Route leak by AS{leaker} affecting {prefixes:,} prefixes",
        description=(
            f"Cloudflare Radar saw AS{leaker} pass routes between networks in a way that breaks the usual "
            "provider and customer order. Most leaks are configuration mistakes."
        ),
        severity=severity,
        severity_basis=f"Platform rule: {prefixes:,} prefixes affected (100 is medium, 1,000 is high)",
        started_at=e["min_ts"],
        ended_at=e["max_ts"] if e["finished"] else None,
        is_ongoing=not e["finished"],
        source_url=f"{RADAR}/routing",
        attributes={
            "leak_path": path,
            "leak_type": e.get("leak_type"),
            "leak_count": e.get("leak_count"),
            "origin_count": e.get("origin_count"),
            "detected_at": e.get("detected_ts"),
        },
        locations=_registered(e.get("countries") or [], LocationRole.AFFECTED),
        asns=[
            _network(info, leaker, "leaking_network"),
            *(_network(info, a, "on_leak_path") for a in dict.fromkeys(path) if a != leaker),
        ],
        bgp=BgpDetail(kind="route_leak", peer_count=e.get("peer_count"), prefix_count=prefixes),
    )


def _paged(path: str, convert: Callable[..., EventRecord], pages: int = 5) -> Iterator[Batch]:
    for page in range(1, pages + 1):
        result, raw = fetch(path, dateRange="7d", per_page=100, page=page, sortBy="TIME", sortOrder="DESC")
        items, info = expect(result, "events"), _networks(result)
        if not items:
            return
        events, bad = each(items, partial(convert, info=info))
        yield Batch(raw=[raw], events=events, rejected=bad)
        if len(items) < 100:
            return


def collect_hijacks() -> Iterator[Batch]:
    return _paged("bgp/hijacks/events", hijack)


def collect_leaks() -> Iterator[Batch]:
    return _paged("bgp/leaks/events", leak)


# --- Aggregated measurements -------------------------------------------------


def _window(meta: dict[str, Any]) -> tuple[Any, Any]:
    ranges = expect(meta, "dateRange")
    # The schema says a list. The documentation also shows a single object.
    first = ranges[0] if isinstance(ranges, list) else ranges
    return first["startTime"], first["endTime"]


def series_from(result: dict[str, Any], key: str, title: str, unit: str, page: str) -> SeriesRecord:
    meta = expect(result, "meta")
    data = next(
        (v for k, v in result.items() if k != "meta" and isinstance(v, dict) and "timestamps" in v), None
    )
    if data is None:
        raise ProviderError("invalid_response", "Response has no time series")
    normalization = meta.get("normalization") or "RAW_VALUES"
    if normalization != "RAW_VALUES":
        unit = "Relative to the peak of this window (0 to 1)"
    return SeriesRecord(
        key=key,
        title=title,
        unit=unit,
        normalization=normalization,
        interval_seconds=INTERVALS.get(meta.get("aggInterval", ""), 3600),
        source_url=RADAR + page,
        points=[(t, float(v)) for t, v in zip(data["timestamps"], data["values"], strict=True)],
        replace=normalization != "RAW_VALUES",
    )


def summary_from(
    result: dict[str, Any], layer: str, dimension: str, direction: str = ""
) -> list[AttackRecord]:
    start, end = _window(expect(result, "meta"))
    return [
        AttackRecord(
            layer=layer, dimension=dimension, direction=direction, key=k, label=k.replace("_", " "),
            value=float(v), unit="percent", window_start=start, window_end=end,
        )
        for k, v in expect(result, "summary_0").items()
    ]  # fmt: skip


def top_from(result: dict[str, Any], layer: str, prefix: str, direction: str) -> list[AttackRecord]:
    start, end = _window(expect(result, "meta"))
    out = []
    for row in expect(result, "top_0"):
        if code := country_code(row.get(f"{prefix}CountryAlpha2")):
            out.append(
                AttackRecord(
                    layer=layer, dimension="location", direction=direction, key=code,
                    label=row.get(f"{prefix}CountryName") or code, value=float(row["value"]), unit="percent",
                    window_start=start, window_end=end,
                )
            )  # fmt: skip
    return out


Job = tuple[str, dict[str, Any], Callable[[dict[str, Any]], dict[str, Any]]]


def _run(jobs: list[Job]) -> Iterator[Batch]:
    """Run independent requests. One that fails is reported and the others still count."""
    failures: list[ProviderError] = []
    for path, params, convert in jobs:
        try:
            result, raw = fetch(path, dateRange="7d", **params)
            parts = convert(result)
            updated = (result.get("meta") or {}).get("lastUpdated")
            yield Batch(raw=[raw], data_as_of=to_utc(updated) if updated else None, **parts)
        except (ProviderError, KeyError, TypeError, ValueError, IndexError) as exc:
            error = (
                exc
                if isinstance(exc, ProviderError)
                else ProviderError("invalid_response", "Unexpected format")
            )
            if error.kind in ("auth", "rate_limited") or len(failures) + 1 == len(jobs):
                raise error from None
            failures.append(error)
            yield Batch(rejected=1, warning=f"{path}: {error}")


def _series(path: str, key: str, title: str, unit: str, page: str, **params: Any) -> Job:
    return (
        path,
        {"aggInterval": "1h", **params},
        lambda r: {"series": [series_from(r, key, title, unit, page)]},
    )


def _summary(path: str, layer: str, dimension: str) -> Job:
    return path, {"limitPerGroup": 12}, lambda r: {"attacks": summary_from(r, layer, dimension.lower())}


def _top(path: str, layer: str, prefix: str, direction: str) -> Job:
    return path, {"limit": 100}, lambda r: {"attacks": top_from(r, layer, prefix, direction)}


def collect_layer3() -> Iterator[Batch]:
    base = "attacks/layer3"
    page = "/security/network-layer"
    return _run(
        [
            _series(
                f"{base}/timeseries", "cf.layer3", "Network-layer attack activity", "Relative activity", page
            ),
            *(
                _summary(f"{base}/summary/{d}", "layer3", d)
                for d in ("PROTOCOL", "VECTOR", "BITRATE", "DURATION", "INDUSTRY")
            ),
            _top(f"{base}/top/locations/origin", "layer3", "origin", "origin"),
            _top(f"{base}/top/locations/target", "layer3", "target", "target"),
        ]
    )


def collect_layer7() -> Iterator[Batch]:
    base = "attacks/layer7"
    page = "/security/application-layer"
    return _run(
        [
            _series(
                f"{base}/timeseries",
                "cf.layer7",
                "Application-layer attack activity",
                "Relative activity",
                page,
            ),
            *(
                _summary(f"{base}/summary/{d}", "layer7", d)
                for d in ("HTTP_METHOD", "HTTP_VERSION", "MITIGATION_PRODUCT", "MANAGED_RULES", "INDUSTRY")
            ),
            _top(f"{base}/top/locations/origin", "layer7", "origin", "origin"),
            _top(f"{base}/top/locations/target", "layer7", "target", "target"),
        ]
    )


def collect_traffic() -> Iterator[Batch]:
    return _run(
        [
            _series("http/timeseries", "cf.http", "HTTP traffic", "Relative traffic", "/traffic"),
            _series("dns/timeseries", "cf.dns", "DNS queries to 1.1.1.1", "Relative queries", "/dns"),
            _series("bots/timeseries", "cf.bots", "Bot traffic", "Relative traffic", "/bots"),
            _series("bgp/timeseries", "cf.bgp", "Global BGP updates", "Updates", "/routing"),
            _summary("http/summary/BOT_CLASS", "http", "bot_class"),
            _summary("bots/summary/BOT_CATEGORY", "bots", "bot_category"),
            _summary("dns/summary/QUERY_TYPE", "dns", "query_type"),
            _summary("dns/summary/RESPONSE_CODE", "dns", "response_code"),
        ]
    )


def configured() -> bool:
    return bool(get_settings().cloudflare_api_token.get_secret_value())


SPEC = ProviderSpec(
    id=ID,
    name="Cloudflare Radar",
    description="Aggregated attack, traffic, outage and routing observations from Cloudflare's network.",
    homepage="https://radar.cloudflare.com/",
    attribution="Cloudflare Radar, radar.cloudflare.com. Data licensed CC BY-NC 4.0",
    limitations=(
        "Covers only activity visible to Cloudflare's network. It is not a complete view of attacks on the Internet. "
        "Attack and traffic series are relative to their own peak, so they show shape and not volume."
    ),
    credential_env="CLOUDFLARE_API_TOKEN",
    enabled=lambda: get_settings().cloudflare_enabled,
    configured=configured,
    datasets=(
        Dataset("traffic_anomalies", "Traffic anomalies", 600, "near_real_time", collect_anomalies),
        Dataset("outages", "Internet outages", 900, "near_real_time", collect_outages),
        Dataset("bgp_hijacks", "BGP origin hijack reports", 600, "near_real_time", collect_hijacks),
        Dataset("bgp_leaks", "BGP route leak reports", 900, "near_real_time", collect_leaks),
        Dataset("layer3_attacks", "Network-layer attacks", 1800, "near_real_time", collect_layer3),
        Dataset("layer7_attacks", "Application-layer attacks", 1800, "near_real_time", collect_layer7),
        Dataset("traffic", "HTTP, DNS, bot and BGP activity", 1800, "near_real_time", collect_traffic),
    ),
)
