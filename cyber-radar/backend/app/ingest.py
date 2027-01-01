"""Storing normalized batches: deduplication, change history, indicators, series and health."""

import uuid
from collections import defaultdict
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import delete, func, select, text
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.orm import Session

from .models import (
    Asn,
    AttackObservation,
    BgpEvent,
    EventAsn,
    EventLocation,
    EventObservation,
    IndicatorSighting,
    IntelEvent,
    NetworkPrefix,
    OutageEvent,
    RawRecord,
    Series,
    SeriesPoint,
    ThreatIndicator,
)
from .records import AsnRef, Batch, EventRecord, IndicatorRecord, PrefixRecord, SeriesRecord, digest

# Fields whose change is worth keeping in an event's history.
TRACKED = (
    "assertion",
    "verification",
    "title",
    "description",
    "severity",
    "confidence",
    "started_at",
    "ended_at",
    "is_ongoing",
)


@dataclass
class Stored:
    created: int = 0
    updated: int = 0
    new_indicators: int = 0
    new_events: list[dict[str, Any]] = field(default_factory=list)
    series_ids: list[int] = field(default_factory=list)

    def add(self, other: "Stored") -> None:
        self.created += other.created
        self.updated += other.updated
        self.new_indicators += other.new_indicators
        self.new_events += other.new_events
        self.series_ids += other.series_ids


def chunks(rows: list[Any], size: int = 1000):
    for i in range(0, len(rows), size):
        yield rows[i : i + size]


def upsert_asns(db: Session, refs: list[AsnRef], source: str) -> None:
    rows: dict[int, AsnRef] = {}
    for r in refs:
        # Prefer the reference that carries a name when a batch mentions a network twice.
        if r.asn not in rows or (r.name and not rows[r.asn].name):
            rows[r.asn] = r
    if not rows:
        return
    stmt = insert(Asn).values(
        [
            {"asn": r.asn, "name": r.name[:300], "country_code": r.country, "source": source}
            for _, r in sorted(rows.items())
        ]
    )
    db.execute(
        stmt.on_conflict_do_update(
            index_elements=["asn"],
            set_={
                "name": func.coalesce(func.nullif(stmt.excluded.name, ""), Asn.name),
                "country_code": func.coalesce(stmt.excluded.country_code, Asn.country_code),
                "updated_at": func.now(),
            },
        )
    )


def _jsonable(value: Any) -> Any:
    return value.isoformat() if isinstance(value, datetime) else value


def store_event(
    db: Session, provider: str, dataset: str, r: EventRecord, raw_id: int | None
) -> tuple[IntelEvent, str]:
    """Insert an event, or update the stored one when the provider's statement changed."""
    content = r.content_hash()
    event = db.scalar(
        select(IntelEvent)
        .where(
            IntelEvent.provider_id == provider,
            IntelEvent.dataset == dataset,
            IntelEvent.external_id == r.external_id,
        )
        .with_for_update(of=IntelEvent)
    )
    seen = datetime.now(UTC)
    if event and event.content_hash == content:
        event.last_observed_at = seen
        return event, "unchanged"
    plain = r.model_dump(exclude={"external_id", "locations", "asns", "bgp", "outage"})
    plain["title"] = plain["title"][:500]
    changes: dict[str, Any] = {}
    if event:
        for name in TRACKED:
            before, after = getattr(event, name), plain[name]
            if before != after:
                changes[name] = [_jsonable(before), _jsonable(after)]
        state = "updated"
    else:
        event = IntelEvent(
            id=uuid.uuid4(),
            provider_id=provider,
            dataset=dataset,
            external_id=r.external_id,
            first_observed_at=seen,
        )
        db.add(event)
        state = "created"
    for name, value in plain.items():
        setattr(event, name, value)
    event.content_hash, event.last_observed_at = content, seen
    if state == "updated":
        event.locations.clear()
        event.asns.clear()
        event.bgp = event.outage = None
        db.flush()  # remove the old rows before adding rows with the same keys
    event.locations = [
        EventLocation(country_code=x.country, role=x.role, method=x.method, confidence=x.confidence)
        for x in {(loc.country, loc.role): loc for loc in r.locations}.values()
    ]
    event.asns = [EventAsn(asn=a.asn, role=a.role) for a in {(a.asn, a.role): a for a in r.asns}.values()]
    if r.bgp:
        event.bgp = BgpEvent(**r.bgp.model_dump())
    if r.outage:
        event.outage = OutageEvent(**r.outage.model_dump())
    db.flush()
    db.add(
        EventObservation(
            event_id=event.id, observed_at=seen, raw_record_id=raw_id, content_hash=content, changes=changes
        )
    )
    return event, state


def store_indicators(
    db: Session, provider: str, records: list[IndicatorRecord], event_ids: dict[str, uuid.UUID]
) -> Stored:
    out = Stored()
    merged: dict[tuple[str, str], list[IndicatorRecord]] = defaultdict(list)
    for r in records:
        merged[(r.type, r.value)].append(r)
    touched: list[int] = []
    for part in chunks(sorted(merged.items())):
        rows = []
        for (kind, value), group in part:
            located = next((g for g in group if g.country), None)
            rows.append(
                {
                    "type": kind,
                    "value": value,
                    "value_hash": digest(value),
                    "first_observed": min(g.first_seen for g in group),
                    "last_observed": max(g.last_seen for g in group),
                    "country_code": located.country if located else None,
                    "geo_method": located.geo_method if located else "",
                }
            )
        stmt = insert(ThreatIndicator).values(rows)
        result = db.execute(
            stmt.on_conflict_do_update(
                index_elements=["type", "value_hash"],
                set_={
                    "first_observed": func.least(
                        ThreatIndicator.first_observed, stmt.excluded.first_observed
                    ),
                    "last_observed": func.greatest(
                        ThreatIndicator.last_observed, stmt.excluded.last_observed
                    ),
                    "country_code": func.coalesce(stmt.excluded.country_code, ThreatIndicator.country_code),
                    "geo_method": func.coalesce(
                        func.nullif(stmt.excluded.geo_method, ""), ThreatIndicator.geo_method
                    ),
                },
            ).returning(ThreatIndicator.id, ThreatIndicator.type, ThreatIndicator.value, text("(xmax = 0)"))
        ).all()
        ids = {(t, v): i for i, t, v, _ in result}
        out.new_indicators += sum(1 for row in result if row[3])
        touched += ids.values()
        sightings: dict[tuple[int, str], dict[str, Any]] = {}
        for key, group in part:
            for g in group:
                sightings[(ids[key], g.external_ref)] = {
                    "indicator_id": ids[key],
                    "provider_id": provider,
                    "external_ref": g.external_ref,
                    "event_id": event_ids.get(g.event_external_id or ""),
                    "first_seen": g.first_seen,
                    "last_seen": g.last_seen,
                    "score": g.score,
                    "context": g.context,
                }
        for sub in chunks(list(sightings.values())):
            s = insert(IndicatorSighting).values(sub)
            db.execute(
                s.on_conflict_do_update(
                    index_elements=["indicator_id", "provider_id", "external_ref"],
                    set_={
                        "first_seen": func.least(IndicatorSighting.first_seen, s.excluded.first_seen),
                        "last_seen": func.greatest(IndicatorSighting.last_seen, s.excluded.last_seen),
                        "score": s.excluded.score,
                        "context": s.excluded.context,
                        "event_id": func.coalesce(s.excluded.event_id, IndicatorSighting.event_id),
                    },
                )
            )
    for ids_part in chunks(touched, 5000):
        rescore(db, ids_part)
    return out


def rescore(db: Session, ids: list[int]) -> None:
    """Confidence that an indicator deserves attention, from who reported it.

    One source is a lead: a community report gives 30, an abuse score counts for 60% of its value.
    Each further independent provider adds 20, and each further OTX author adds 5 up to 15. The cap is 95.
    The weights are set by hand and are not calibrated against labelled data.
    """
    db.execute(
        text(
            """
            WITH s AS (
              SELECT indicator_id,
                     count(DISTINCT provider_id) AS providers,
                     count(DISTINCT context->>'author') FILTER (WHERE provider_id = 'otx') AS authors,
                     max(CASE WHEN provider_id = 'cisa' THEN 60
                              WHEN score IS NOT NULL THEN round(score * 0.6)
                              ELSE 30 END) AS base,
                     string_agg(DISTINCT provider_id, ', ' ORDER BY provider_id) AS names
              FROM indicator_sightings WHERE indicator_id = ANY(:ids) GROUP BY indicator_id)
            UPDATE threat_indicators t SET
              source_count = s.providers,
              assessment = CASE WHEN s.providers > 1 THEN 'corroborated' ELSE 'reported' END,
              confidence = least(95, s.base + 20 * (s.providers - 1) + least(15, 5 * greatest(s.authors - 1, 0))),
              confidence_basis = 'Strongest source gives ' || s.base
                || CASE WHEN s.providers > 1 THEN ', plus ' || 20 * (s.providers - 1) || ' for other independent sources' ELSE ', single source' END
                || CASE WHEN s.authors > 1 THEN ', plus ' || least(15, 5 * (s.authors - 1)) || ' for other OTX authors' ELSE '' END
                || '. Reported by ' || s.names
            FROM s WHERE t.id = s.indicator_id"""
        ),
        {"ids": ids},
    )


def store_series(db: Session, provider: str, s: SeriesRecord) -> int:
    stmt = insert(Series).values(
        key=s.key, provider_id=provider, title=s.title, unit=s.unit, normalization=s.normalization,
        interval_seconds=s.interval_seconds, country_code=s.country, asn=s.asn, prefix=s.prefix,
        source_url=s.source_url, updated_at=datetime.now(UTC),
    )  # fmt: skip
    series_id = db.scalar(
        stmt.on_conflict_do_update(
            index_elements=["key"],
            set_={
                k: stmt.excluded[k]
                for k in ("title", "unit", "normalization", "interval_seconds", "updated_at")
            },
        ).returning(Series.id)
    )
    assert series_id is not None
    if s.replace:
        db.execute(delete(SeriesPoint).where(SeriesPoint.series_id == series_id))
    rows = [{"series_id": series_id, "at": t, "value": v} for t, v in dict(s.points).items()]
    for part in chunks(rows, 5000):
        p = insert(SeriesPoint).values(part)
        db.execute(
            p.on_conflict_do_update(index_elements=["series_id", "at"], set_={"value": p.excluded.value})
        )
    return series_id


def store_prefix(db: Session, r: PrefixRecord, source: str) -> None:
    upsert_asns(db, r.origins, source)
    stmt = insert(NetworkPrefix).values(
        prefix=r.prefix,
        origin_asn=r.origins[0].asn if r.origins else None,
        origins=[o.asn for o in r.origins],
        rpki_status=r.rpki_status,
        rpki_checked_at=datetime.now(UTC) if r.rpki_status else None,
    )
    db.execute(
        stmt.on_conflict_do_update(
            index_elements=["prefix"],
            set_={k: stmt.excluded[k] for k in ("origin_asn", "origins", "rpki_status", "rpki_checked_at")}
            | {"updated_at": func.now()},
        )
    )


def store_batch(db: Session, provider: str, dataset: str, batch: Batch) -> Stored:
    out = Stored()
    raw_id = None
    for raw in batch.raw:
        stmt = insert(RawRecord).values(
            provider_id=provider,
            dataset=dataset,
            url=raw.url,
            sha256=digest(raw.payload),
            payload=raw.payload,
        )
        raw_id = db.scalar(
            stmt.on_conflict_do_update(
                index_elements=["provider_id", "dataset", "sha256"], set_={"fetched_at": func.now()}
            ).returning(RawRecord.id)
        )
    upsert_asns(db, [a for e in batch.events for a in e.asns], provider)
    event_ids: dict[str, uuid.UUID] = {}
    for record in {e.external_id: e for e in batch.events}.values():
        event, state = store_event(db, provider, dataset, record, raw_id)
        event_ids[record.external_id] = event.id
        if state == "created":
            out.created += 1
            out.new_events.append(
                {"id": str(event.id), "title": event.title, "category": event.category, "severity": event.severity,
                 "assertion": event.assertion, "started_at": event.started_at}
            )  # fmt: skip
        elif state == "updated":
            out.updated += 1
    if batch.indicators:
        out.add(store_indicators(db, provider, batch.indicators, event_ids))
    for part in chunks(batch.attacks):
        rows = {(a.layer, a.dimension, a.direction, a.key, a.window_end): a for a in part}.values()
        a_stmt = insert(AttackObservation).values([{"provider_id": provider, **a.model_dump()} for a in rows])
        db.execute(
            a_stmt.on_conflict_do_update(
                index_elements=["provider_id", "layer", "dimension", "direction", "key", "window_end"],
                set_={"value": a_stmt.excluded.value, "collected_at": func.now()},
            )
        )
    for s in batch.series:
        out.series_ids.append(store_series(db, provider, s))
    for p in batch.prefixes:
        store_prefix(db, p, provider)
    return out
