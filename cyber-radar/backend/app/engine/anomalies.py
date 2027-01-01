"""Run the statistical tests over stored series and record findings with their full arithmetic."""

from datetime import UTC, datetime, timedelta

from sqlalchemy import func, select
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.orm import Session

from ..ingest import Stored, store_event, store_series, upsert_asns
from ..models import (
    AnomalyFinding,
    Assertion,
    Category,
    IntelEvent,
    LocationRole,
    Series,
    SeriesPoint,
    Severity,
)
from ..providers.registry import PLATFORM_ID
from ..records import AsnRef, EventRecord, Location, SeriesRecord
from ..settings_store import thresholds
from .stats import Finding, Thresholds, detect

METHODS = {
    "rolling": "Rolling baseline: compared with the mean and standard deviation of the points before it",
    "seasonal": "Seasonal baseline: compared with the same hour on earlier days",
    "shift": "Level change: mean of the latest points compared with the mean before them",
}
FEWEST_UPDATES = 20
RHYTHM = ("cf.layer3", "cf.layer7", "cf.http", "cf.dns", "cf.bots")


def refresh_event_rates(db: Session) -> list[int]:
    """Daily counts of collected events, so sudden changes in reporting can be noticed."""
    today = datetime.now(UTC).replace(hour=0, minute=0, second=0, microsecond=0)
    start = today - timedelta(days=90)
    day = func.date_trunc("day", IntelEvent.started_at, "UTC")
    rows = db.execute(
        select(IntelEvent.provider_id, IntelEvent.dataset, day, func.count())
        .where(
            IntelEvent.started_at >= start,
            IntelEvent.started_at < today,
            IntelEvent.provider_id != PLATFORM_ID,
        )
        .group_by(IntelEvent.provider_id, IntelEvent.dataset, day)
    ).all()
    counts: dict[tuple[str, str], dict[datetime, int]] = {}
    for provider, dataset, at, n in rows:
        counts.setdefault((provider, dataset), {})[at] = n
    ids = []
    for (provider, dataset), by_day in counts.items():
        # Start at the first day with data. Days before a provider's window are unknown, not zero.
        first = min(by_day)
        days = [first + timedelta(days=i) for i in range((today - first).days)]
        ids.append(
            store_series(
                db,
                PLATFORM_ID,
                SeriesRecord(
                    key=f"platform.rate.{provider}.{dataset}",
                    title=f"Events per day: {dataset.replace('_', ' ')} ({provider.replace('_', ' ')})",
                    unit="Events per day",
                    interval_seconds=86400,
                    points=[(d, float(by_day.get(d, 0))) for d in days],
                    replace=True,
                ),
            )
        )
    return ids


def _group(findings: list[Finding], gap: timedelta) -> list[list[Finding]]:
    """Join neighbouring points, so one long deviation is one event."""
    groups: list[list[Finding]] = []
    for f in findings:
        if (
            groups
            and f.at - groups[-1][-1].at <= gap
            and (f.difference > 0) == (groups[-1][-1].difference > 0)
        ):
            groups[-1].append(f)
        else:
            groups.append([f])
    return groups


def explain(f: Finding, unit: str) -> str:
    change = f" ({f.difference / f.baseline:+.0%})" if f.baseline else ""
    return (
        f"Observed {f.observed:,.2f} against a baseline of {f.baseline:,.2f}{change}. That is {abs(f.score):.1f} standard "
        f"deviations {'above' if f.score > 0 else 'below'}, over the threshold of {f.threshold:g}. "
        f"{METHODS[f.method]} ({f.sample_size} samples). Unit: {unit}."
    )


def analyze_series(db: Session, series: Series, t: Thresholds) -> Stored:
    out = Stored()
    points = [
        (p.at, p.value)
        for p in db.scalars(
            select(SeriesPoint)
            .where(
                SeriesPoint.series_id == series.id, SeriesPoint.at >= datetime.now(UTC) - timedelta(days=90)
            )
            .order_by(SeriesPoint.at)
        )
    ]
    interval = timedelta(seconds=series.interval_seconds)
    # The newest sample of a live window is usually incomplete and would look like a drop.
    if points and points[-1][0] + interval > datetime.now(UTC):
        points.pop()
    recent = 7 if series.interval_seconds >= 86400 else 48
    findings = detect(points, t, series.key in RHYTHM, recent)
    if series.key.startswith("ripe.updates."):
        # A quiet prefix going from 2 updates an hour to 10 is routine, however many deviations that is.
        findings = [f for f in findings if abs(f.difference) >= FEWEST_UPDATES]
    for group in _group(findings, interval * 3):
        peak = max(group, key=lambda f: abs(f.score))
        direction = "rise" if peak.score > 0 else "drop"
        ended = bool(points) and points[-1][0] - group[-1].at > interval * 3
        places = (
            [Location(country=series.country_code, role=LocationRole.AFFECTED, confidence="low",
                      method="Country where the address space is registered. It may be used elsewhere")]
            if series.country_code
            else []
        )  # fmt: skip
        if series.asn:
            upsert_asns(db, [AsnRef(asn=series.asn)], PLATFORM_ID)
        event, state = store_event(
            db,
            PLATFORM_ID,
            "anomalies",
            EventRecord(
                external_id=f"{series.key[:150]}@{group[0].at:%Y%m%dT%H%M}",
                category=Category.STATISTICAL_ANOMALY,
                assertion=Assertion.DETECTED_ANOMALY,
                verification="Calculated by this platform. Not confirmed by any provider",
                title=f"Unusual {direction}: {series.title}",
                description=explain(peak, series.unit)
                + " A statistical anomaly is not evidence of an attack.",
                severity=Severity.MEDIUM if peak.confidence == "high" else Severity.LOW,
                severity_basis="Platform rule: statistical findings are never above medium",
                confidence={"low": 30, "medium": 50, "high": 70}[peak.confidence],
                confidence_basis=f"{peak.confidence} statistical confidence from {peak.sample_size} baseline samples",
                started_at=group[0].at,
                ended_at=group[-1].at + interval if ended else None,
                is_ongoing=not ended,
                source_url=series.source_url,
                attributes={"series_key": series.key, "method": peak.method, "points": len(group)},
                locations=places,
                asns=[AsnRef(asn=series.asn)] if series.asn else [],
            ),
            None,
        )
        if state == "created":
            out.created += 1
            out.new_events.append({"id": str(event.id), "title": event.title, "category": event.category,
                                   "severity": event.severity, "assertion": event.assertion, "started_at": event.started_at})  # fmt: skip
        elif state == "updated":
            out.updated += 1
        for f in group:
            stmt = insert(AnomalyFinding).values(
                series_id=series.id, event_id=event.id, at=f.at, method=f.method, baseline=f.baseline, spread=f.spread,
                observed=f.observed, difference=f.difference, score=f.score, threshold=f.threshold,
                sample_size=f.sample_size, confidence=f.confidence, explanation=explain(f, series.unit),
            )  # fmt: skip
            keep = ("event_id", "baseline", "spread", "observed", "difference", "score", "threshold", "sample_size",
                    "confidence", "explanation")  # fmt: skip
            db.execute(
                stmt.on_conflict_do_update(
                    index_elements=["series_id", "at", "method"], set_={k: stmt.excluded[k] for k in keep}
                )
            )
    return out


def run(db: Session, series_ids: list[int]) -> Stored:
    t = thresholds(db)
    out = Stored()
    for s in db.scalars(select(Series).where(Series.id.in_(series_ids))).all():
        out.add(analyze_series(db, s, t))
    return out
