"""Database models. Every tenant-owned row carries org_id, and every query filters on it."""
from __future__ import annotations

import uuid
from datetime import datetime, timezone

from sqlalchemy import (
    BigInteger,
    Boolean,
    CheckConstraint,
    DateTime,
    ForeignKey,
    ForeignKeyConstraint,
    Index,
    LargeBinary,
    MetaData,
    String,
    Text,
    UniqueConstraint,
    text,
)
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, relationship


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


class Base(DeclarativeBase):
    metadata = MetaData(naming_convention={
        "ix": "ix_%(table_name)s_%(column_0_N_name)s", "uq": "uq_%(table_name)s_%(column_0_N_name)s",
        "ck": "ck_%(table_name)s_%(constraint_name)s", "fk": "fk_%(table_name)s_%(column_0_N_name)s",
        "pk": "pk_%(table_name)s"})
    type_annotation_map = {datetime: DateTime(timezone=True), dict: JSONB, list: JSONB}


ROLES = ("viewer", "analyst", "admin")  # Each role includes the ones before it.
SCAN_ACTIVE = ("queued", "running")
SCAN_STATUSES = (*SCAN_ACTIVE, "completed", "partial", "failed", "cancelled")
CASE_STATUSES = ("new", "investigating", "monitoring", "confirmed", "dismissed", "resolved")
OPEN_CASES = ("new", "investigating")


def _in(column: str, values) -> str:
    return f"{column} IN ({', '.join(repr(v) for v in values)})"


def _id():
    return mapped_column(primary_key=True, default=uuid.uuid4)


def _org():
    return mapped_column(ForeignKey("organizations.id", ondelete="CASCADE"), index=True)


class Organization(Base):
    __tablename__ = "organizations"
    id: Mapped[uuid.UUID] = _id()
    name: Mapped[str] = mapped_column(String(120))
    # A demo organisation only ever sees the built-in fictional internet, and a real one never does.
    is_demo: Mapped[bool] = mapped_column(Boolean, default=False)
    retention_days: Mapped[int] = mapped_column(default=365)
    created_at: Mapped[datetime] = mapped_column(default=utcnow)


class User(Base):
    __tablename__ = "users"
    id: Mapped[uuid.UUID] = _id()
    email: Mapped[str] = mapped_column(String(254), unique=True)
    name: Mapped[str] = mapped_column(String(120))
    password_hash: Mapped[str] = mapped_column(String(255))
    created_at: Mapped[datetime] = mapped_column(default=utcnow)
    last_login_at: Mapped[datetime | None]


class Membership(Base):
    """A person's role in one organisation."""

    __tablename__ = "memberships"
    __table_args__ = (UniqueConstraint("org_id", "user_id"), CheckConstraint(_in("role", ROLES), name="role"))
    id: Mapped[uuid.UUID] = _id()
    org_id: Mapped[uuid.UUID] = _org()
    user_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), index=True)
    role: Mapped[str] = mapped_column(String(20))
    created_at: Mapped[datetime] = mapped_column(default=utcnow)
    user: Mapped[User] = relationship()
    org: Mapped[Organization] = relationship()


class Invitation(Base):
    __tablename__ = "invitations"
    __table_args__ = (CheckConstraint(_in("role", ROLES), name="role"),)
    id: Mapped[uuid.UUID] = _id()
    org_id: Mapped[uuid.UUID] = _org()
    email: Mapped[str] = mapped_column(String(254))
    role: Mapped[str] = mapped_column(String(20))
    token_hash: Mapped[str] = mapped_column(String(64), unique=True)
    invited_by: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"))
    expires_at: Mapped[datetime]
    accepted_at: Mapped[datetime | None]
    created_at: Mapped[datetime] = mapped_column(default=utcnow)


class LoginSession(Base):
    """Only a hash of the cookie is stored, so a leaked table cannot be used to sign in."""

    __tablename__ = "login_sessions"
    token_hash: Mapped[str] = mapped_column(String(64), primary_key=True)
    user_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), index=True)
    org_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("organizations.id", ondelete="CASCADE"))
    csrf_token: Mapped[str] = mapped_column(String(64))
    created_at: Mapped[datetime] = mapped_column(default=utcnow)
    expires_at: Mapped[datetime] = mapped_column(index=True)


class Brand(Base):
    __tablename__ = "brands"
    __table_args__ = (
        UniqueConstraint("org_id", "primary_domain"), UniqueConstraint("id", "org_id"),
        CheckConstraint("interval_hours BETWEEN 6 AND 720", name="interval"),
        Index("ix_brands_due", "next_scan_at", postgresql_where=text("monitoring")))
    id: Mapped[uuid.UUID] = _id()
    org_id: Mapped[uuid.UUID] = _org()
    name: Mapped[str] = mapped_column(String(120))
    primary_domain: Mapped[str] = mapped_column(String(253))
    description: Mapped[str] = mapped_column(Text, default="")
    keywords: Mapped[list] = mapped_column(default=list)
    monitoring: Mapped[bool] = mapped_column(default=False)
    interval_hours: Mapped[int] = mapped_column(default=24)
    next_scan_at: Mapped[datetime | None]
    use_ct: Mapped[bool] = mapped_column(default=True)
    fetch_pages: Mapped[bool] = mapped_column(default=True)
    techniques: Mapped[list | None]  # None means all of them.
    tlds: Mapped[list | None]
    created_at: Mapped[datetime] = mapped_column(default=utcnow)
    updated_at: Mapped[datetime] = mapped_column(default=utcnow, onupdate=utcnow)
    domains: Mapped[list[BrandDomain]] = relationship(cascade="all, delete-orphan", passive_deletes=True,
                                                      order_by="BrandDomain.domain")


class BrandDomain(Base):
    """A domain the organisation owns: 'official' (public-facing) or 'owned' (defensive, internal)."""

    __tablename__ = "brand_domains"
    __table_args__ = (UniqueConstraint("brand_id", "domain"),
                      CheckConstraint(_in("kind", ("official", "owned")), name="kind"))
    id: Mapped[uuid.UUID] = _id()
    brand_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("brands.id", ondelete="CASCADE"))
    domain: Mapped[str] = mapped_column(String(253))
    kind: Mapped[str] = mapped_column(String(20))


class Scan(Base):
    """A scan and its place in the queue. Workers claim rows, so no separate broker is needed."""

    __tablename__ = "scans"
    __table_args__ = (
        ForeignKeyConstraint(["brand_id", "org_id"], ["brands.id", "brands.org_id"], ondelete="CASCADE"),
        UniqueConstraint("id", "org_id"),
        CheckConstraint(_in("status", SCAN_STATUSES), name="status"),
        Index("ix_scans_queue", "queued_at", postgresql_where=text("status = 'queued'")),
        Index("ix_scans_org_queued", "org_id", "queued_at"),
        # Two workers or a double click can never start the same brand twice.
        Index("uq_scans_one_active", "brand_id", unique=True,
              postgresql_where=text("status IN ('queued', 'running')")))
    id: Mapped[uuid.UUID] = _id()
    org_id: Mapped[uuid.UUID] = _org()
    brand_id: Mapped[uuid.UUID] = mapped_column(index=True)
    status: Mapped[str] = mapped_column(String(20), default="queued")
    trigger: Mapped[str] = mapped_column(String(20), default="manual")  # manual, scheduled or retry
    requested_by: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"))
    retry_of: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("scans.id", ondelete="SET NULL"))
    options: Mapped[dict] = mapped_column(default=dict)
    stage: Mapped[str] = mapped_column(String(40), default="")
    stages: Mapped[dict] = mapped_column(default=dict)  # {stage: {done, total, started_at, finished_at}}
    attempts: Mapped[int] = mapped_column(default=0)
    cancel_requested: Mapped[bool] = mapped_column(default=False)
    worker: Mapped[str] = mapped_column(String(120), default="")
    heartbeat_at: Mapped[datetime | None]
    queued_at: Mapped[datetime] = mapped_column(default=utcnow)
    started_at: Mapped[datetime | None]
    finished_at: Mapped[datetime | None]
    error: Mapped[str] = mapped_column(Text, default="")
    warnings: Mapped[list] = mapped_column(default=list)
    sources: Mapped[list] = mapped_column(default=list)
    counts: Mapped[dict] = mapped_column(default=dict)
    brand: Mapped[Brand] = relationship(viewonly=True)
    requester: Mapped[User | None] = relationship()


class ScanReport(Base):
    """The finished files of a scan. The JSON one is also what comparisons read."""

    __tablename__ = "scan_reports"
    scan_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("scans.id", ondelete="CASCADE"), primary_key=True)
    format: Mapped[str] = mapped_column(String(10), primary_key=True)
    content: Mapped[bytes] = mapped_column(LargeBinary, deferred=True)
    created_at: Mapped[datetime] = mapped_column(default=utcnow)


class Domain(Base):
    """A discovered lookalike and its latest known state. History is in the tables below."""

    __tablename__ = "domains"
    __table_args__ = (
        ForeignKeyConstraint(["brand_id", "org_id"], ["brands.id", "brands.org_id"], ondelete="CASCADE"),
        UniqueConstraint("brand_id", "name"), UniqueConstraint("id", "org_id"),
        Index("ix_domains_org_score", "org_id", "score"), Index("ix_domains_org_first_seen", "org_id", "first_seen"))
    id: Mapped[uuid.UUID] = _id()
    org_id: Mapped[uuid.UUID] = _org()
    brand_id: Mapped[uuid.UUID]
    name: Mapped[str] = mapped_column(String(253))
    unicode_name: Mapped[str] = mapped_column(String(253))
    registrable: Mapped[str] = mapped_column(String(253))
    technique: Mapped[str] = mapped_column(String(40))
    technique_detail: Mapped[str] = mapped_column(String(200), default="")
    source: Mapped[str] = mapped_column(String(40))
    active: Mapped[bool] = mapped_column(default=True)
    dns_status: Mapped[str] = mapped_column(String(20))
    score: Mapped[int]
    level: Mapped[str] = mapped_column(String(10))
    confidence: Mapped[str] = mapped_column(String(10))
    registered_at: Mapped[datetime | None]
    certificate_at: Mapped[datetime | None]
    first_seen: Mapped[datetime]
    last_seen: Mapped[datetime]
    last_scan_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("scans.id", ondelete="SET NULL"))
    brand: Mapped[Brand] = relationship(viewonly=True)
    case: Mapped[Investigation] = relationship(back_populates="domain", cascade="all, delete-orphan",
                                               passive_deletes=True)


class Observation(Base):
    """Everything one scan saw about one domain."""

    __tablename__ = "observations"
    __table_args__ = (UniqueConstraint("domain_id", "scan_id"),
                      Index("ix_observations_domain_observed", "domain_id", "observed_at"))
    id: Mapped[uuid.UUID] = _id()
    domain_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("domains.id", ondelete="CASCADE"))
    scan_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("scans.id", ondelete="SET NULL"), index=True)
    observed_at: Mapped[datetime] = mapped_column(index=True)
    dns_status: Mapped[str] = mapped_column(String(20))
    page_checked: Mapped[bool]
    page_error: Mapped[str] = mapped_column(Text, default="")
    website: Mapped[dict | None]
    registration: Mapped[dict | None]
    registration_error: Mapped[str] = mapped_column(Text, default="")
    reputation: Mapped[dict | None]
    dns: Mapped[list[DnsObservation]] = relationship(cascade="all, delete-orphan", passive_deletes=True)
    certificates: Mapped[list[CertificateObservation]] = relationship(
        cascade="all, delete-orphan", passive_deletes=True, order_by="CertificateObservation.not_before.desc()")
    assessment: Mapped[RiskAssessment] = relationship(cascade="all, delete-orphan", passive_deletes=True)


class DnsObservation(Base):
    __tablename__ = "dns_observations"
    id: Mapped[int] = mapped_column(BigInteger, primary_key=True)
    observation_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("observations.id", ondelete="CASCADE"), index=True)
    record_type: Mapped[str] = mapped_column(String(10))
    value: Mapped[str] = mapped_column(Text)


class CertificateObservation(Base):
    __tablename__ = "certificate_observations"
    id: Mapped[int] = mapped_column(BigInteger, primary_key=True)
    observation_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("observations.id", ondelete="CASCADE"), index=True)
    source: Mapped[str] = mapped_column(String(10))  # 'log' or 'site'
    issuer: Mapped[str] = mapped_column(Text, default="")
    subject: Mapped[str] = mapped_column(Text, default="")
    serial: Mapped[str] = mapped_column(String(80), default="")
    not_before: Mapped[datetime | None]
    not_after: Mapped[datetime | None]
    names: Mapped[list] = mapped_column(default=list)
    valid: Mapped[bool | None]
    error: Mapped[str] = mapped_column(Text, default="")


class RiskAssessment(Base):
    __tablename__ = "risk_assessments"
    id: Mapped[uuid.UUID] = _id()
    observation_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("observations.id", ondelete="CASCADE"), unique=True)
    score: Mapped[int]
    level: Mapped[str] = mapped_column(String(10))
    confidence: Mapped[str] = mapped_column(String(10))
    confidence_value: Mapped[int]
    checks: Mapped[list] = mapped_column(default=list)
    scoring_version: Mapped[str] = mapped_column(String(20))
    evidence: Mapped[list[Evidence]] = relationship(cascade="all, delete-orphan", passive_deletes=True,
                                                    order_by="Evidence.position")


class Evidence(Base):
    """One line of a score, with the points it added."""

    __tablename__ = "evidence"
    __table_args__ = (CheckConstraint(_in("kind", ("observed", "inferred")), name="kind"),)
    id: Mapped[int] = mapped_column(BigInteger, primary_key=True)
    assessment_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("risk_assessments.id", ondelete="CASCADE"), index=True)
    position: Mapped[int]
    key: Mapped[str] = mapped_column(String(40))
    category: Mapped[str] = mapped_column(String(40))
    kind: Mapped[str] = mapped_column(String(10))
    points: Mapped[int]
    label: Mapped[str] = mapped_column(Text)
    explanation: Mapped[str] = mapped_column(Text)


class DomainEvent(Base):
    """The timeline: what scans saw change, and what analysts did."""

    __tablename__ = "domain_events"
    __table_args__ = (ForeignKeyConstraint(["domain_id", "org_id"], ["domains.id", "domains.org_id"],
                                           ondelete="CASCADE"),
                      Index("ix_domain_events_domain_at", "domain_id", "at"),
                      Index("ix_domain_events_org_at", "org_id", "at"))
    id: Mapped[int] = mapped_column(BigInteger, primary_key=True)
    org_id: Mapped[uuid.UUID]
    domain_id: Mapped[uuid.UUID]
    scan_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("scans.id", ondelete="SET NULL"), index=True)
    user_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"))
    kind: Mapped[str] = mapped_column(String(30))
    before: Mapped[dict | None]
    after: Mapped[dict | None]
    at: Mapped[datetime] = mapped_column(default=utcnow)
    domain: Mapped[Domain] = relationship(viewonly=True)
    user: Mapped[User | None] = relationship()


class Investigation(Base):
    __tablename__ = "investigations"
    __table_args__ = (CheckConstraint(_in("status", CASE_STATUSES), name="status"),)
    domain_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("domains.id", ondelete="CASCADE"), primary_key=True)
    status: Mapped[str] = mapped_column(String(20), default="new", index=True)
    assignee_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"))
    updated_at: Mapped[datetime] = mapped_column(default=utcnow, onupdate=utcnow)
    domain: Mapped[Domain] = relationship(back_populates="case")
    assignee: Mapped[User | None] = relationship()


class Note(Base):
    __tablename__ = "notes"
    __table_args__ = (ForeignKeyConstraint(["domain_id", "org_id"], ["domains.id", "domains.org_id"],
                                           ondelete="CASCADE"),)
    id: Mapped[uuid.UUID] = _id()
    org_id: Mapped[uuid.UUID]
    domain_id: Mapped[uuid.UUID] = mapped_column(index=True)
    author_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"))
    body: Mapped[str] = mapped_column(Text)
    created_at: Mapped[datetime] = mapped_column(default=utcnow)
    author: Mapped[User | None] = relationship()


class AuditEvent(Base):
    __tablename__ = "audit_events"
    __table_args__ = (Index("ix_audit_events_org_at", "org_id", "at"),)
    id: Mapped[int] = mapped_column(BigInteger, primary_key=True)
    org_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("organizations.id", ondelete="CASCADE"))
    user_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"))
    action: Mapped[str] = mapped_column(String(60))
    target: Mapped[str] = mapped_column(String(300), default="")
    detail: Mapped[dict] = mapped_column(default=dict)
    ip: Mapped[str] = mapped_column(String(64), default="")
    at: Mapped[datetime] = mapped_column(default=utcnow)
    user: Mapped[User | None] = relationship()


class CachedAnswer(Base):
    """Answers from public intelligence sources, shared by all organisations. Holds no tenant data."""

    __tablename__ = "cached_answers"
    key: Mapped[str] = mapped_column(String(400), primary_key=True)
    value: Mapped[dict | None] = mapped_column(JSONB)
    expires_at: Mapped[datetime] = mapped_column(index=True)


class RateCount(Base):
    __tablename__ = "rate_counts"
    key: Mapped[str] = mapped_column(String(200), primary_key=True)
    window: Mapped[int] = mapped_column(BigInteger, primary_key=True)
    count: Mapped[int] = mapped_column(default=0)
    expires_at: Mapped[datetime] = mapped_column(index=True)


class WorkerBeat(Base):
    __tablename__ = "worker_beats"
    name: Mapped[str] = mapped_column(String(120), primary_key=True)
    at: Mapped[datetime] = mapped_column(default=utcnow)
