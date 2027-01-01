"""Running one collection: lock, fetch, store, record health, then analyse what changed."""

import logging
from datetime import UTC, datetime, timedelta

from sqlalchemy import delete, select, update
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.orm import Session

from .cache import get_redis, publish
from .config import get_settings
from .db import session_scope
from .engine import anomalies, correlate
from .ingest import Stored, store_batch, upsert_asns
from .models import (
    Asn,
    AttackObservation,
    BgpUpdate,
    CollectionRun,
    Country,
    EventObservation,
    Provider,
    ProviderHealth,
    RawRecord,
    ThreatIndicator,
    UserSession,
    Watch,
)
from .providers import ripe
from .providers.base import ProviderError
from .providers.registry import PLATFORM_ID, PROVIDERS, find, readiness
from .records import AsnRef, country_reference

log = logging.getLogger(__name__)
LOCK_SECONDS = 1800


def seed(db: Session) -> None:
    """Reference rows that must match the code. Safe to run at every start."""
    for code, c in country_reference().items():
        db.merge(Country(code=code, name=c["name"], lat=c["lat"], lon=c["lon"]))
    for s in PROVIDERS.values():
        db.merge(
            Provider(id=s.id, name=s.name, description=s.description, homepage=s.homepage,
                     attribution=s.attribution, limitations=s.limitations, credential_env=s.credential_env)
        )  # fmt: skip
    db.merge(
        Provider(
            id=PLATFORM_ID,
            name="Cyber Radar analysis",
            description="Statistical findings and routing checks calculated by this platform.",
            homepage="",
            attribution="Calculated by Global Cyber Threat Radar from the source dataset named in each finding",
            limitations="Calculated, not reported by a provider. A finding can be wrong and is not evidence of an attack.",
            credential_env=None,
        )
    )
    db.flush()
    for s in PROVIDERS.values():
        for d in s.datasets:
            stmt = insert(ProviderHealth).values(
                provider_id=s.id,
                dataset=d.id,
                label=d.label,
                timeliness=d.timeliness,
                interval_seconds=d.interval_seconds,
            )
            db.execute(
                stmt.on_conflict_do_update(
                    index_elements=["provider_id", "dataset"],
                    set_={k: stmt.excluded[k] for k in ("label", "timeliness", "interval_seconds")},
                )
            )
    if not db.scalar(select(Watch.id).limit(1)):
        db.add_all(Watch(kind=k, value=v, label=label) for k, v, label in ripe.DEFAULT_WATCHES)


def refresh_readiness() -> None:
    """Show missing credentials and disabled providers as such, and wake up ones that became ready."""
    with session_scope() as db:
        for h in db.scalars(select(ProviderHealth)):
            spec = PROVIDERS.get(h.provider_id)
            state = readiness(spec) if spec else "disabled"
            if state:
                h.status = state
            elif h.status in ("disabled", "not_configured"):
                h.status = "pending"


def is_due(h: ProviderHealth, now: datetime) -> bool:
    if h.last_attempt_at is None:
        return True
    wait = h.interval_seconds
    if h.consecutive_failures:
        # Retry sooner than a long interval, but back off while a provider stays down.
        wait = min(max(wait, 3600), 300 * 2 ** min(h.consecutive_failures - 1, 6))
    return now - h.last_attempt_at >= timedelta(seconds=wait)


def due() -> list[tuple[str, str]]:
    refresh_readiness()
    now = datetime.now(UTC)
    with session_scope() as db:
        rows = db.scalars(
            select(ProviderHealth).where(ProviderHealth.status.not_in(["disabled", "not_configured"]))
        )
        return [
            (h.provider_id, h.dataset)
            for h in rows
            if is_due(h, now) and find(h.provider_id, h.dataset)[1].collect is not None
        ]


def announce(stored: Stored, provider: str, dataset: str) -> None:
    if stored.created or stored.updated or stored.new_indicators:
        publish("events", provider=provider, dataset=dataset, created=stored.created, updated=stored.updated, indicators=stored.new_indicators,
                sample=stored.new_events[:5])  # fmt: skip


def collect(provider_id: str, dataset_id: str) -> dict[str, int | str]:
    """Collect one dataset. Never raises for provider trouble, so one failure stays contained."""
    spec, dataset = find(provider_id, dataset_id)
    if readiness(spec) or dataset.collect is None:
        return {"status": "skipped"}
    lock = get_redis().lock(f"collect:{provider_id}:{dataset_id}", timeout=LOCK_SECONDS, blocking=False)
    if not lock.acquire():
        return {"status": "already running"}
    started = datetime.now(UTC)
    with session_scope() as db:
        run = CollectionRun(provider_id=provider_id, dataset=dataset_id, started_at=started)
        db.add(run)
        health = db.get_one(ProviderHealth, (provider_id, dataset_id))
        health.last_attempt_at = started
        db.flush()
        run_id = run.id
    publish("collection", provider=provider_id, dataset=dataset_id, status="running")
    total, rejected, fetched = Stored(), 0, 0
    warnings: list[str] = []
    as_of: datetime | None = None
    error = ""
    try:
        for batch in dataset.collect():
            with session_scope() as db:
                total.add(store_batch(db, provider_id, dataset_id, batch))
            rejected += batch.rejected
            fetched += len(batch.events) + len(batch.attacks) + len(batch.series) + len(batch.prefixes)
            fetched += len(batch.indicators) if not batch.events else 0
            as_of = max(filter(None, (as_of, batch.data_as_of)), default=None)
            if batch.warning:
                warnings.append(batch.warning)
    except ProviderError as exc:
        error = str(exc)
        log.warning("collection failed: %s/%s: %s", provider_id, dataset_id, error)
    except Exception:
        error = "Internal error while processing this dataset. See the worker log"
        log.exception("collection crashed: %s/%s", provider_id, dataset_id)
    finally:
        try:
            lock.release()
        except Exception:
            log.warning("lock for %s/%s expired before the run ended", provider_id, dataset_id)
    status = "error" if error else "degraded" if warnings else "ok"
    finished = datetime.now(UTC)
    with session_scope() as db:
        run = db.get_one(CollectionRun, run_id)
        run.status, run.finished_at, run.error = status, finished, error or "; ".join(warnings[:3])
        run.fetched, run.created, run.updated, run.rejected = (
            fetched,
            total.created + total.new_indicators,
            total.updated,
            rejected,
        )
        h = db.get_one(ProviderHealth, (provider_id, dataset_id))
        h.status, h.last_error, h.records_last_run = status, run.error, fetched
        if error:
            h.consecutive_failures += 1
        else:
            h.consecutive_failures, h.last_success_at = 0, finished
            h.data_as_of = as_of or finished
    announce(total, provider_id, dataset_id)
    publish("collection", provider=provider_id, dataset=dataset_id, status=status)
    if total.created or total.updated or total.new_indicators or total.series_ids:
        analyze(total.series_ids)
    return {
        "status": status,
        "fetched": fetched,
        "created": total.created,
        "updated": total.updated,
        "rejected": rejected,
    }


def analyze(series_ids: list[int]) -> None:
    """Correlation and anomaly detection, one run at a time."""
    with get_redis().lock("analyze", timeout=900, blocking_timeout=600):
        with session_scope() as db:
            rates = anomalies.refresh_event_rates(db)
            found = anomalies.run(db, [*series_ids, *rates])
        with session_scope() as db:
            links = correlate.run(db)
    announce(found, PLATFORM_ID, "anomalies")
    if links:
        publish("correlations", changed=links)


def enrich_indicators() -> int:
    """Look up the network of a limited number of addresses, newest and most reported first."""
    limit = get_settings().enrichment_batch
    if not limit or readiness(ripe.SPEC):
        return 0
    with session_scope() as db:
        rows = db.execute(
            select(ThreatIndicator.id, ThreatIndicator.value)
            .where(ThreatIndicator.type.in_(["ipv4", "ipv6"]), ThreatIndicator.enriched_at.is_(None))
            .order_by(ThreatIndicator.confidence.desc(), ThreatIndicator.last_observed.desc())
            .limit(limit)
        ).all()
    done = 0
    for ident, value in rows:
        try:
            asn, prefix = ripe.network_info(value)
        except (ProviderError, ValueError):
            break
        with session_scope() as db:
            set_network(db, ident, asn, prefix)
        done += 1
    return done


def set_network(db: Session, indicator_id: int, asn: int | None, prefix: str | None) -> None:
    if asn:
        upsert_asns(db, [AsnRef(asn=asn)], ripe.ID)
    db.execute(
        update(ThreatIndicator)
        .where(ThreatIndicator.id == indicator_id)
        .values(asn=asn, network=prefix, enriched_at=datetime.now(UTC))
    )


def name_networks(limit: int = 50) -> int:
    with session_scope() as db:
        missing = db.scalars(
            select(Asn.asn).where(Asn.name == "", Asn.source != "unnamed").limit(limit)
        ).all()
    for asn in missing:
        try:
            name = ripe.as_overview(asn)["holder"]
        except ProviderError:
            break
        with session_scope() as db:
            row = db.get_one(Asn, asn)
            row.name = name[:300]
            if not name:
                row.source = "unnamed"  # do not ask again every hour
    return len(missing)


def cleanup() -> None:
    s, now = get_settings(), datetime.now(UTC)
    with session_scope() as db:
        db.execute(delete(RawRecord).where(RawRecord.fetched_at < now - timedelta(days=s.raw_retention_days)))
        db.execute(delete(BgpUpdate).where(BgpUpdate.at < now - timedelta(days=s.bgp_update_retention_days)))
        old = now - timedelta(days=s.observation_retention_days)
        db.execute(delete(AttackObservation).where(AttackObservation.collected_at < old))
        db.execute(delete(EventObservation).where(EventObservation.observed_at < old))
        db.execute(delete(CollectionRun).where(CollectionRun.started_at < now - timedelta(days=30)))
        db.execute(delete(UserSession).where(UserSession.expires_at < now))
