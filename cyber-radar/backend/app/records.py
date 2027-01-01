"""Normalized records. Every provider payload is converted to these before it is stored."""

import hashlib
import ipaddress
import json
import re
from datetime import UTC, date, datetime
from functools import lru_cache
from pathlib import Path
from typing import Annotated, Any, Literal
from urllib.parse import urlsplit, urlunsplit

from pydantic import AfterValidator, BaseModel, BeforeValidator, Field

from .models import Assertion, Category, LocationRole, Severity


@lru_cache
def country_reference() -> dict[str, dict[str, Any]]:
    return json.loads((Path(__file__).parent / "data/countries.json").read_text(encoding="utf-8"))


@lru_cache
def _country_names() -> dict[str, str]:
    return {v["name"].casefold(): k for k, v in country_reference().items()}


def country_code(value: Any) -> str | None:
    """An ISO alpha-2 code we know, or None. Never guesses."""
    if not isinstance(value, str) or not value.strip():
        return None
    text = value.strip()
    if text.upper() in country_reference():
        return text.upper()
    return _country_names().get(text.casefold())


def to_utc(value: Any) -> datetime:
    """Parse a provider timestamp to aware UTC. Providers that omit the offset document UTC."""
    if isinstance(value, bool) or value is None:
        raise ValueError("missing timestamp")
    if isinstance(value, int | float):
        return datetime.fromtimestamp(value, UTC)
    if isinstance(value, date) and not isinstance(value, datetime):
        value = datetime(value.year, value.month, value.day)
    if isinstance(value, str):
        value = datetime.fromisoformat(value.strip().replace(" UTC", "+00:00"))
    if not isinstance(value, datetime):
        raise ValueError("bad timestamp")
    return value.replace(tzinfo=UTC) if value.tzinfo is None else value.astimezone(UTC)


def _sane(value: datetime) -> datetime:
    if not 1995 <= value.year <= datetime.now(UTC).year + 1:
        raise ValueError("timestamp out of range")
    return value


Utc = Annotated[datetime, BeforeValidator(to_utc), AfterValidator(_sane)]


def web_url(value: Any) -> str:
    """Keep only http(s) links, so a provider cannot hand the browser a script URL."""
    text = str(value or "").strip()
    try:
        parts = urlsplit(text)
    except ValueError:
        return ""
    return text[:2000] if parts.scheme in ("http", "https") and parts.netloc else ""


WebUrl = Annotated[str, BeforeValidator(web_url)]


class Location(BaseModel):
    country: str
    role: LocationRole
    method: str
    confidence: Literal["high", "medium", "low"]


class AsnRef(BaseModel):
    asn: int = Field(ge=1, le=4294967295)
    role: str = "affected"
    name: str = ""
    country: str | None = None


class BgpDetail(BaseModel):
    kind: Literal["origin_hijack", "route_leak", "origin_change"]
    prefixes: list[str] = []
    expected_origins: list[int] = []
    observed_origins: list[int] = []
    peer_count: int | None = None
    message_count: int | None = None
    prefix_count: int | None = None
    rpki: dict[str, Any] = {}


class OutageDetail(BaseModel):
    cause: str = "UNKNOWN"
    outage_type: str = ""
    scope: str = ""


class EventRecord(BaseModel):
    external_id: str = Field(min_length=1, max_length=200)
    category: Category
    assertion: Assertion
    verification: str = ""
    title: str = Field(min_length=1)
    description: str = ""
    severity: Severity
    severity_basis: str
    confidence: int | None = Field(default=None, ge=0, le=100)
    confidence_basis: str = ""
    started_at: Utc
    ended_at: Utc | None = None
    is_ongoing: bool = False
    source_url: WebUrl = ""
    references: list[str] = []
    attributes: dict[str, Any] = {}
    locations: list[Location] = []
    asns: list[AsnRef] = []
    bgp: BgpDetail | None = None
    outage: OutageDetail | None = None

    def content_hash(self) -> str:
        return digest(self.model_dump(mode="json"))


class IndicatorRecord(BaseModel):
    type: Literal["ipv4", "ipv6", "domain", "url", "cve", "hash", "prefix"]
    value: str
    external_ref: str = ""
    event_external_id: str | None = None
    first_seen: Utc
    last_seen: Utc
    score: int | None = Field(default=None, ge=0, le=100)
    country: str | None = None
    geo_method: str = ""
    context: dict[str, Any] = {}


class AttackRecord(BaseModel):
    layer: str
    dimension: str
    direction: str = ""
    key: str
    label: str = ""
    value: float = Field(ge=0)
    unit: str
    window_start: Utc
    window_end: Utc


class SeriesRecord(BaseModel):
    key: str
    title: str
    unit: str
    normalization: str = "RAW_VALUES"
    interval_seconds: int
    country: str | None = None
    asn: int | None = None
    prefix: str | None = None
    source_url: str = ""
    points: list[tuple[Utc, float]]
    # Values scaled to the window maximum change scale on every fetch, so old points must go.
    replace: bool = False


class PrefixRecord(BaseModel):
    prefix: str
    origins: list[AsnRef] = []
    rpki_status: str | None = None


class RawPayload(BaseModel):
    url: str
    payload: Any


class Batch(BaseModel):
    """What one collection step produced."""

    raw: list[RawPayload] = []
    events: list[EventRecord] = []
    indicators: list[IndicatorRecord] = []
    attacks: list[AttackRecord] = []
    series: list[SeriesRecord] = []
    prefixes: list[PrefixRecord] = []
    rejected: int = 0
    data_as_of: datetime | None = None
    warning: str = ""


def digest(value: Any) -> str:
    return hashlib.sha256(json.dumps(value, sort_keys=True, default=str).encode()).hexdigest()


_DOMAIN = re.compile(r"^(?=.{4,253}$)([a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{1,62}$")
_CVE = re.compile(r"^CVE-\d{4}-\d{4,}$")
_HASH = re.compile(r"^([a-f0-9]{32}|[a-f0-9]{40}|[a-f0-9]{64})$")


def normalize_indicator(kind: str, value: str) -> tuple[str, str] | None:
    """Canonical (type, value), or None when the value is not a usable public indicator."""
    value = value.strip()
    try:
        if kind in ("ipv4", "ipv6", "ip"):
            ip = ipaddress.ip_address(value)
            return (f"ipv{ip.version}", str(ip)) if ip.is_global else None
        if kind == "prefix":
            net = ipaddress.ip_network(value, strict=False)
            return ("prefix", str(net)) if net.is_global else None
        if kind == "domain":
            host = value.rstrip(".").lower()
            host = host.encode("idna").decode() if not host.isascii() else host
            return ("domain", host) if _DOMAIN.match(host) else None
        if kind == "url":
            parts = urlsplit(value)
            if parts.scheme.lower() not in ("http", "https") or not parts.hostname:
                return None
            return "url", urlunsplit(
                parts._replace(scheme=parts.scheme.lower(), netloc=parts.netloc.lower())
            )[:4000]
        if kind == "cve":
            return ("cve", value.upper()) if _CVE.match(value.upper()) else None
        if kind == "hash":
            return ("hash", value.lower()) if _HASH.match(value.lower()) else None
    except (ValueError, UnicodeError):
        return None
    return None
