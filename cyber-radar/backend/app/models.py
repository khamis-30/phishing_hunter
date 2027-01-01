"""Database schema.

Provider facts and platform analysis are kept apart. IntelEvent and its detail tables hold
what a provider said. Correlation, AnomalyFinding and Investigation hold what this platform
or its analysts concluded. RawRecord keeps the original payloads for audit.
"""

import enum
import uuid
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import (
    BigInteger,
    Boolean,
    CheckConstraint,
    DateTime,
    Enum,
    ForeignKey,
    Index,
    String,
    Text,
    UniqueConstraint,
)
from sqlalchemy.dialects.postgresql import ARRAY, CIDR, JSONB, UUID
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, relationship


def now() -> datetime:
    return datetime.now(UTC)


class Base(DeclarativeBase):
    type_annotation_map = {datetime: DateTime(timezone=True), dict[str, Any]: JSONB}


def enum_column(cls: type[enum.StrEnum]) -> Enum:
    return Enum(cls, native_enum=False, length=40, values_callable=lambda c: [m.value for m in c])


class Assertion(enum.StrEnum):
    """What kind of statement an event is. Shown on every event in the interface."""

    CONFIRMED = "confirmed"
    PROVIDER_REPORTED = "provider_reported"
    DETECTED_ANOMALY = "detected_anomaly"
    INDICATOR = "indicator"
    UNVERIFIED = "unverified"


class Category(enum.StrEnum):
    TRAFFIC_ANOMALY = "traffic_anomaly"
    OUTAGE = "outage"
    BGP_HIJACK = "bgp_hijack"
    BGP_LEAK = "bgp_leak"
    BGP_ORIGIN_CHANGE = "bgp_origin_change"
    STATISTICAL_ANOMALY = "statistical_anomaly"
    EXPLOITED_VULNERABILITY = "exploited_vulnerability"
    ADVISORY = "advisory"
    THREAT_REPORT = "threat_report"


class Severity(enum.StrEnum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


class Role(enum.StrEnum):
    VIEWER = "viewer"
    ANALYST = "analyst"
    ADMIN = "admin"


class LocationRole(enum.StrEnum):
    AFFECTED = "affected"
    ORIGIN_INFRASTRUCTURE = "origin_infrastructure"
    TARGETED = "targeted"


# --- Organizations and users -------------------------------------------------


class Organization(Base):
    __tablename__ = "organizations"
    id: Mapped[int] = mapped_column(primary_key=True)
    name: Mapped[str] = mapped_column(String(200), unique=True)
    created_at: Mapped[datetime] = mapped_column(default=now)


class User(Base):
    __tablename__ = "users"
    id: Mapped[int] = mapped_column(primary_key=True)
    organization_id: Mapped[int] = mapped_column(
        ForeignKey("organizations.id", ondelete="CASCADE"), index=True
    )
    email: Mapped[str] = mapped_column(String(320), unique=True)
    name: Mapped[str] = mapped_column(String(200), default="")
    password_hash: Mapped[str] = mapped_column(String(300))
    role: Mapped[Role] = mapped_column(enum_column(Role), default=Role.VIEWER)
    is_active: Mapped[bool] = mapped_column(Boolean, default=True)
    created_at: Mapped[datetime] = mapped_column(default=now)
    last_login_at: Mapped[datetime | None]
    organization: Mapped[Organization] = relationship(lazy="joined")


class UserSession(Base):
    """Server-side session. Only a SHA-256 of the cookie token is stored."""

    __tablename__ = "user_sessions"
    token_hash: Mapped[str] = mapped_column(String(64), primary_key=True)
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), index=True)
    created_at: Mapped[datetime] = mapped_column(default=now)
    expires_at: Mapped[datetime] = mapped_column(index=True)
    user: Mapped[User] = relationship(lazy="joined")


class AuditLog(Base):
    __tablename__ = "audit_logs"
    id: Mapped[int] = mapped_column(BigInteger, primary_key=True)
    at: Mapped[datetime] = mapped_column(default=now, index=True)
    organization_id: Mapped[int | None] = mapped_column(
        ForeignKey("organizations.id", ondelete="CASCADE"), index=True
    )
    user_id: Mapped[int | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"))
    actor: Mapped[str] = mapped_column(String(320), default="")
    action: Mapped[str] = mapped_column(String(80), index=True)
    target: Mapped[str] = mapped_column(String(300), default="")
    detail: Mapped[dict[str, Any]] = mapped_column(default=dict)
    ip: Mapped[str] = mapped_column(String(64), default="")


class AppSetting(Base):
    __tablename__ = "app_settings"
    key: Mapped[str] = mapped_column(String(80), primary_key=True)
    value: Mapped[dict[str, Any]]
    updated_at: Mapped[datetime] = mapped_column(default=now, onupdate=now)


# --- Providers ---------------------------------------------------------------


class Provider(Base):
    __tablename__ = "providers"
    id: Mapped[str] = mapped_column(String(40), primary_key=True)
    name: Mapped[str] = mapped_column(String(120))
    description: Mapped[str] = mapped_column(Text)
    homepage: Mapped[str] = mapped_column(String(300))
    attribution: Mapped[str] = mapped_column(Text)
    limitations: Mapped[str] = mapped_column(Text)
    credential_env: Mapped[str | None] = mapped_column(String(80))


class ProviderHealth(Base):
    """Current state of one dataset of one provider."""

    __tablename__ = "provider_health"
    provider_id: Mapped[str] = mapped_column(ForeignKey("providers.id", ondelete="CASCADE"), primary_key=True)
    dataset: Mapped[str] = mapped_column(String(60), primary_key=True)
    label: Mapped[str] = mapped_column(String(120))
    timeliness: Mapped[str] = mapped_column(String(20))  # live | near_real_time | periodic
    interval_seconds: Mapped[int]
    status: Mapped[str] = mapped_column(String(20), default="pending")
    # pending | ok | degraded | error | not_configured | disabled
    last_attempt_at: Mapped[datetime | None]
    last_success_at: Mapped[datetime | None]
    data_as_of: Mapped[datetime | None]
    consecutive_failures: Mapped[int] = mapped_column(default=0)
    last_error: Mapped[str] = mapped_column(Text, default="")
    records_last_run: Mapped[int] = mapped_column(default=0)


class CollectionRun(Base):
    __tablename__ = "collection_runs"
    __table_args__ = (Index("ix_runs_provider_started", "provider_id", "started_at"),)
    id: Mapped[int] = mapped_column(BigInteger, primary_key=True)
    provider_id: Mapped[str] = mapped_column(ForeignKey("providers.id", ondelete="CASCADE"))
    dataset: Mapped[str] = mapped_column(String(60))
    started_at: Mapped[datetime] = mapped_column(default=now, index=True)
    finished_at: Mapped[datetime | None]
    status: Mapped[str] = mapped_column(String(20), default="running")
    fetched: Mapped[int] = mapped_column(default=0)
    created: Mapped[int] = mapped_column(default=0)
    updated: Mapped[int] = mapped_column(default=0)
    rejected: Mapped[int] = mapped_column(default=0)
    error: Mapped[str] = mapped_column(Text, default="")


class RawRecord(Base):
    """Original provider payload, kept for a limited time so results can be audited."""

    __tablename__ = "raw_records"
    __table_args__ = (UniqueConstraint("provider_id", "dataset", "sha256"),)
    id: Mapped[int] = mapped_column(BigInteger, primary_key=True)
    provider_id: Mapped[str] = mapped_column(ForeignKey("providers.id", ondelete="CASCADE"))
    dataset: Mapped[str] = mapped_column(String(60))
    url: Mapped[str] = mapped_column(Text)
    sha256: Mapped[str] = mapped_column(String(64))
    fetched_at: Mapped[datetime] = mapped_column(default=now, index=True)
    payload: Mapped[Any] = mapped_column(JSONB)


# --- Reference entities ------------------------------------------------------


class Country(Base):
    __tablename__ = "countries"
    code: Mapped[str] = mapped_column(String(2), primary_key=True)
    name: Mapped[str] = mapped_column(String(120))
    lat: Mapped[float | None]
    lon: Mapped[float | None]


class Asn(Base):
    __tablename__ = "asns"
    asn: Mapped[int] = mapped_column(BigInteger, primary_key=True, autoincrement=False)
    name: Mapped[str] = mapped_column(String(300), default="")
    country_code: Mapped[str | None] = mapped_column(String(2), index=True)
    source: Mapped[str] = mapped_column(String(40), default="")
    first_seen: Mapped[datetime] = mapped_column(default=now)
    updated_at: Mapped[datetime] = mapped_column(default=now, onupdate=now)


class NetworkPrefix(Base):
    __tablename__ = "network_prefixes"
    prefix: Mapped[str] = mapped_column(CIDR, primary_key=True)
    origin_asn: Mapped[int | None] = mapped_column(BigInteger, index=True)
    # Every origin seen. Anycast and multi-homed prefixes can have several normal ones.
    origins: Mapped[list[int]] = mapped_column(ARRAY(BigInteger), default=list)
    rpki_status: Mapped[str | None] = mapped_column(String(20))
    rpki_checked_at: Mapped[datetime | None]
    first_seen: Mapped[datetime] = mapped_column(default=now)
    updated_at: Mapped[datetime] = mapped_column(default=now, onupdate=now)


# --- Intelligence events -----------------------------------------------------


class IntelEvent(Base):
    __tablename__ = "intel_events"
    __table_args__ = (
        UniqueConstraint("provider_id", "dataset", "external_id"),
        Index("ix_events_category_started", "category", "started_at"),
        Index("ix_events_search", "title", postgresql_using="gin", postgresql_ops={"title": "gin_trgm_ops"}),
        CheckConstraint("confidence IS NULL OR confidence BETWEEN 0 AND 100", name="ck_event_confidence"),
    )
    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    provider_id: Mapped[str] = mapped_column(ForeignKey("providers.id", ondelete="CASCADE"), index=True)
    dataset: Mapped[str] = mapped_column(String(60))
    external_id: Mapped[str] = mapped_column(String(200))
    category: Mapped[Category] = mapped_column(enum_column(Category))
    assertion: Mapped[Assertion] = mapped_column(enum_column(Assertion), index=True)
    verification: Mapped[str] = mapped_column(String(300), default="")
    title: Mapped[str] = mapped_column(String(500))
    description: Mapped[str] = mapped_column(Text, default="")
    severity: Mapped[Severity] = mapped_column(enum_column(Severity), index=True)
    severity_basis: Mapped[str] = mapped_column(String(300), default="")
    confidence: Mapped[int | None]
    confidence_basis: Mapped[str] = mapped_column(String(300), default="")
    started_at: Mapped[datetime] = mapped_column(index=True)
    ended_at: Mapped[datetime | None]
    # Only true when the source says the event has not ended. Advisories and reports are never ongoing.
    is_ongoing: Mapped[bool] = mapped_column(default=False, index=True)
    first_observed_at: Mapped[datetime] = mapped_column(default=now, index=True)
    last_observed_at: Mapped[datetime] = mapped_column(default=now)
    source_url: Mapped[str] = mapped_column(Text, default="")
    references: Mapped[list[Any]] = mapped_column(JSONB, default=list)
    attributes: Mapped[dict[str, Any]] = mapped_column(default=dict)
    content_hash: Mapped[str] = mapped_column(String(64))

    provider: Mapped[Provider] = relationship(lazy="joined")
    locations: Mapped[list["EventLocation"]] = relationship(
        cascade="all, delete-orphan", lazy="selectin", order_by="EventLocation.id"
    )
    asns: Mapped[list["EventAsn"]] = relationship(
        cascade="all, delete-orphan", lazy="selectin", order_by="EventAsn.id"
    )
    bgp: Mapped["BgpEvent | None"] = relationship(cascade="all, delete-orphan", lazy="selectin")
    outage: Mapped["OutageEvent | None"] = relationship(cascade="all, delete-orphan", lazy="selectin")


class EventLocation(Base):
    """A country tied to an event, with the role it plays and how we know."""

    __tablename__ = "event_locations"
    __table_args__ = (UniqueConstraint("event_id", "country_code", "role"),)
    id: Mapped[int] = mapped_column(BigInteger, primary_key=True)
    event_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("intel_events.id", ondelete="CASCADE"))
    country_code: Mapped[str] = mapped_column(ForeignKey("countries.code"), index=True)
    role: Mapped[LocationRole] = mapped_column(enum_column(LocationRole))
    method: Mapped[str] = mapped_column(String(200))
    confidence: Mapped[str] = mapped_column(String(10))  # high | medium | low
    country: Mapped[Country] = relationship(lazy="joined")


class EventAsn(Base):
    __tablename__ = "event_asns"
    __table_args__ = (UniqueConstraint("event_id", "asn", "role"),)
    id: Mapped[int] = mapped_column(BigInteger, primary_key=True)
    event_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("intel_events.id", ondelete="CASCADE"))
    asn: Mapped[int] = mapped_column(ForeignKey("asns.asn"), index=True)
    role: Mapped[str] = mapped_column(String(40))
    entity: Mapped[Asn] = relationship(lazy="joined")


class EventObservation(Base):
    """One row each time a provider's statement about an event is new or changes."""

    __tablename__ = "event_observations"
    id: Mapped[int] = mapped_column(BigInteger, primary_key=True)
    event_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("intel_events.id", ondelete="CASCADE"), index=True)
    observed_at: Mapped[datetime] = mapped_column(default=now)
    raw_record_id: Mapped[int | None] = mapped_column(
        ForeignKey("raw_records.id", ondelete="SET NULL"), index=True
    )
    content_hash: Mapped[str] = mapped_column(String(64))
    changes: Mapped[dict[str, Any]] = mapped_column(default=dict)


class BgpEvent(Base):
    __tablename__ = "bgp_events"
    event_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("intel_events.id", ondelete="CASCADE"), primary_key=True
    )
    kind: Mapped[str] = mapped_column(String(30), index=True)  # origin_hijack | route_leak | origin_change
    prefixes: Mapped[list[str]] = mapped_column(ARRAY(CIDR), default=list)
    expected_origins: Mapped[list[int]] = mapped_column(ARRAY(BigInteger), default=list)
    observed_origins: Mapped[list[int]] = mapped_column(ARRAY(BigInteger), default=list)
    peer_count: Mapped[int | None]
    message_count: Mapped[int | None]
    prefix_count: Mapped[int | None]
    rpki: Mapped[dict[str, Any]] = mapped_column(default=dict)


class OutageEvent(Base):
    __tablename__ = "outage_events"
    event_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("intel_events.id", ondelete="CASCADE"), primary_key=True
    )
    cause: Mapped[str] = mapped_column(String(60), default="UNKNOWN", index=True)
    outage_type: Mapped[str] = mapped_column(String(60), default="")
    scope: Mapped[str] = mapped_column(String(300), default="")


# --- Aggregated measurements -------------------------------------------------


class AttackObservation(Base):
    """One aggregated attack measurement over a window, such as the share of UDP in layer 3 attacks.

    These are aggregates, not individual attacks, so they are never counted as events.
    """

    __tablename__ = "attack_observations"
    __table_args__ = (
        UniqueConstraint("provider_id", "layer", "dimension", "direction", "key", "window_end"),
        Index("ix_attack_lookup", "layer", "dimension", "direction", "window_end"),
    )
    id: Mapped[int] = mapped_column(BigInteger, primary_key=True)
    provider_id: Mapped[str] = mapped_column(ForeignKey("providers.id", ondelete="CASCADE"))
    layer: Mapped[str] = mapped_column(String(20))  # layer3 | layer7 | dns | http | bots
    dimension: Mapped[str] = mapped_column(String(40))
    direction: Mapped[str] = mapped_column(String(10), default="")  # origin | target | ""
    key: Mapped[str] = mapped_column(String(120))
    label: Mapped[str] = mapped_column(String(200), default="")
    value: Mapped[float]
    unit: Mapped[str] = mapped_column(String(40))
    window_start: Mapped[datetime]
    window_end: Mapped[datetime]
    collected_at: Mapped[datetime] = mapped_column(default=now, index=True)


class Series(Base):
    __tablename__ = "series"
    id: Mapped[int] = mapped_column(primary_key=True)
    key: Mapped[str] = mapped_column(String(160), unique=True)
    provider_id: Mapped[str] = mapped_column(ForeignKey("providers.id", ondelete="CASCADE"))
    title: Mapped[str] = mapped_column(String(300))
    unit: Mapped[str] = mapped_column(String(80))
    normalization: Mapped[str] = mapped_column(String(40), default="RAW_VALUES")
    interval_seconds: Mapped[int]
    country_code: Mapped[str | None] = mapped_column(String(2), index=True)
    asn: Mapped[int | None] = mapped_column(BigInteger)
    prefix: Mapped[str | None] = mapped_column(CIDR)
    source_url: Mapped[str] = mapped_column(Text, default="")
    updated_at: Mapped[datetime] = mapped_column(default=now)


class SeriesPoint(Base):
    __tablename__ = "series_points"
    series_id: Mapped[int] = mapped_column(ForeignKey("series.id", ondelete="CASCADE"), primary_key=True)
    at: Mapped[datetime] = mapped_column(primary_key=True)
    value: Mapped[float]


# --- Streaming BGP -----------------------------------------------------------


class Watch(Base):
    """A prefix or ASN the routing module follows."""

    __tablename__ = "watches"
    __table_args__ = (UniqueConstraint("kind", "value"),)
    id: Mapped[int] = mapped_column(primary_key=True)
    kind: Mapped[str] = mapped_column(String(10))  # prefix | asn
    value: Mapped[str] = mapped_column(String(60))
    label: Mapped[str] = mapped_column(String(200), default="")
    created_at: Mapped[datetime] = mapped_column(default=now)


class BgpUpdate(Base):
    """A routing update seen on RIS Live for a watched resource. Ordinary updates are not events."""

    __tablename__ = "bgp_updates"
    __table_args__ = (
        UniqueConstraint("message_id", "prefix", "kind"),
        Index("ix_bgp_updates_prefix_at", "prefix", "at"),
    )
    id: Mapped[int] = mapped_column(BigInteger, primary_key=True)
    message_id: Mapped[str] = mapped_column(String(120))
    at: Mapped[datetime] = mapped_column(index=True)
    kind: Mapped[str] = mapped_column(String(1))  # A | W
    prefix: Mapped[str] = mapped_column(CIDR)
    origin_asn: Mapped[int | None] = mapped_column(BigInteger, index=True)
    path: Mapped[list[int]] = mapped_column(ARRAY(BigInteger), default=list)
    peer_asn: Mapped[int] = mapped_column(BigInteger)
    peer_ip: Mapped[str] = mapped_column(String(60))
    collector: Mapped[str] = mapped_column(String(60))


# --- Threat indicators -------------------------------------------------------


class ThreatIndicator(Base):
    __tablename__ = "threat_indicators"
    __table_args__ = (
        UniqueConstraint("type", "value_hash"),
        Index(
            "ix_indicator_value", "value", postgresql_using="gin", postgresql_ops={"value": "gin_trgm_ops"}
        ),
    )
    id: Mapped[int] = mapped_column(BigInteger, primary_key=True)
    type: Mapped[str] = mapped_column(String(20), index=True)
    # ipv4 | ipv6 | domain | url | asn | prefix | cve | hash
    value: Mapped[str] = mapped_column(Text)
    value_hash: Mapped[str] = mapped_column(String(64))
    first_observed: Mapped[datetime]
    last_observed: Mapped[datetime] = mapped_column(index=True)
    source_count: Mapped[int] = mapped_column(default=1, index=True)
    # reported: one source. corroborated: two or more independent sources. Never just "malicious".
    assessment: Mapped[str] = mapped_column(String(20), default="reported", index=True)
    confidence: Mapped[int] = mapped_column(default=0, index=True)
    confidence_basis: Mapped[str] = mapped_column(String(400), default="")
    country_code: Mapped[str | None] = mapped_column(ForeignKey("countries.code"), index=True)
    geo_method: Mapped[str] = mapped_column(String(200), default="")
    asn: Mapped[int | None] = mapped_column(ForeignKey("asns.asn"), index=True)
    network: Mapped[str | None] = mapped_column(CIDR)
    enriched_at: Mapped[datetime | None]
    sightings: Mapped[list["IndicatorSighting"]] = relationship(
        cascade="all, delete-orphan", order_by="IndicatorSighting.last_seen.desc()"
    )
    entity: Mapped[Asn | None] = relationship(lazy="joined")


class IndicatorSighting(Base):
    """One source's statement about an indicator."""

    __tablename__ = "indicator_sightings"
    __table_args__ = (UniqueConstraint("indicator_id", "provider_id", "external_ref"),)
    id: Mapped[int] = mapped_column(BigInteger, primary_key=True)
    indicator_id: Mapped[int] = mapped_column(
        ForeignKey("threat_indicators.id", ondelete="CASCADE"), index=True
    )
    provider_id: Mapped[str] = mapped_column(ForeignKey("providers.id", ondelete="CASCADE"), index=True)
    external_ref: Mapped[str] = mapped_column(String(200), default="")
    event_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("intel_events.id", ondelete="CASCADE"), index=True
    )
    first_seen: Mapped[datetime]
    last_seen: Mapped[datetime]
    score: Mapped[int | None]
    context: Mapped[dict[str, Any]] = mapped_column(default=dict)


# --- Platform analysis -------------------------------------------------------


class Correlation(Base):
    """An explained link between two events. Always carries a reason and the evidence behind it."""

    __tablename__ = "correlations"
    __table_args__ = (UniqueConstraint("event_a", "event_b", "rule"), CheckConstraint("event_a < event_b"))
    id: Mapped[int] = mapped_column(BigInteger, primary_key=True)
    event_a: Mapped[uuid.UUID] = mapped_column(ForeignKey("intel_events.id", ondelete="CASCADE"), index=True)
    event_b: Mapped[uuid.UUID] = mapped_column(ForeignKey("intel_events.id", ondelete="CASCADE"), index=True)
    rule: Mapped[str] = mapped_column(String(40), index=True)
    reason: Mapped[str] = mapped_column(Text)
    evidence: Mapped[dict[str, Any]] = mapped_column(default=dict)
    sources: Mapped[list[str]] = mapped_column(ARRAY(String(40)))
    confidence: Mapped[int]
    created_at: Mapped[datetime] = mapped_column(default=now)


class AnomalyFinding(Base):
    """A statistical deviation in a stored series. Not an attack claim."""

    __tablename__ = "anomaly_findings"
    __table_args__ = (UniqueConstraint("series_id", "at", "method"),)
    id: Mapped[int] = mapped_column(BigInteger, primary_key=True)
    series_id: Mapped[int] = mapped_column(ForeignKey("series.id", ondelete="CASCADE"), index=True)
    event_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("intel_events.id", ondelete="SET NULL"), index=True
    )
    at: Mapped[datetime] = mapped_column(index=True)
    method: Mapped[str] = mapped_column(String(40))
    baseline: Mapped[float]
    spread: Mapped[float]
    observed: Mapped[float]
    difference: Mapped[float]
    score: Mapped[float]
    threshold: Mapped[float]
    sample_size: Mapped[int]
    confidence: Mapped[str] = mapped_column(String(10))
    explanation: Mapped[str] = mapped_column(Text)
    created_at: Mapped[datetime] = mapped_column(default=now)
    series: Mapped[Series] = relationship(lazy="joined")


class Investigation(Base):
    """An organization's private working state for an event."""

    __tablename__ = "investigations"
    organization_id: Mapped[int] = mapped_column(
        ForeignKey("organizations.id", ondelete="CASCADE"), primary_key=True
    )
    event_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("intel_events.id", ondelete="CASCADE"), primary_key=True, index=True
    )
    status: Mapped[str] = mapped_column(String(20), default="new", index=True)
    # new | investigating | resolved | dismissed
    needs_review: Mapped[bool] = mapped_column(default=False, index=True)
    updated_at: Mapped[datetime] = mapped_column(default=now, onupdate=now)
    updated_by: Mapped[str] = mapped_column(String(320), default="")


class AnalystNote(Base):
    __tablename__ = "analyst_notes"
    __table_args__ = (
        CheckConstraint("(event_id IS NULL) <> (indicator_id IS NULL)", name="ck_note_one_subject"),
    )
    id: Mapped[int] = mapped_column(primary_key=True)
    organization_id: Mapped[int] = mapped_column(
        ForeignKey("organizations.id", ondelete="CASCADE"), index=True
    )
    event_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("intel_events.id", ondelete="CASCADE"), index=True
    )
    indicator_id: Mapped[int | None] = mapped_column(
        ForeignKey("threat_indicators.id", ondelete="CASCADE"), index=True
    )
    user_id: Mapped[int | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"))
    author: Mapped[str] = mapped_column(String(320))
    body: Mapped[str] = mapped_column(Text)
    created_at: Mapped[datetime] = mapped_column(default=now)
