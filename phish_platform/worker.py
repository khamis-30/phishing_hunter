"""Background worker: runs queued scans, starts scheduled ones and cleans up old data.

The queue is the scans table. Workers claim rows with SELECT ... FOR UPDATE SKIP LOCKED, so any
number of them can run side by side and a crash never loses a scan.
"""
from __future__ import annotations

import json
import logging
import os
import signal
import socket
import threading
import time
import uuid
from collections.abc import Callable
from datetime import timedelta

from sqlalchemy import and_, delete, func, or_, select, update
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from phish_hunter.demo import DemoNetwork
from phish_hunter.domains import GeneratorConfig
from phish_hunter.net import Network
from phish_hunter.report import as_dict, render_html
from phish_hunter.report_pdf import render_pdf
from phish_hunter.scan import STAGES, Cancelled, hunt
from phish_hunter.score import ScoringConfig

from .config import settings
from .db import new_session
from .models import (
    AuditEvent,
    Brand,
    CachedAnswer,
    Domain,
    DomainEvent,
    Invitation,
    LoginSession,
    Observation,
    Organization,
    RateCount,
    Scan,
    ScanReport,
    WorkerBeat,
    utcnow,
)
from .queue import enqueue
from .store import save_findings

log = logging.getLogger("phish_platform.worker")
STALE = timedelta(seconds=120)


class DbCache:
    """Remembers provider answers in Postgres, so scans and workers share them."""

    def get(self, key: str):
        with new_session() as db:
            row = db.get(CachedAnswer, key[:400])
            return row.value if row and row.expires_at > utcnow() else None

    def set(self, key: str, value, seconds: int) -> None:
        with new_session() as db:
            row = insert(CachedAnswer).values(key=key[:400], value=value,
                                              expires_at=utcnow() + timedelta(seconds=seconds))
            db.execute(row.on_conflict_do_update(index_elements=["key"], set_={
                "value": row.excluded.value, "expires_at": row.excluded.expires_at}))
            db.commit()


def live_network():
    cfg = settings()
    return Network(virustotal_key=cfg.virustotal_api_key, cache=DbCache())


class Lost(Exception):
    """Another worker took this scan over, so this one's result must be thrown away."""


class _Running:
    """One scan in progress. Progress goes to the database about once a second."""

    def __init__(self, scan_id: uuid.UUID, worker: str, stopping: threading.Event):
        self.scan_id, self.worker, self.stopping = scan_id, worker, stopping
        self.cancel = threading.Event()
        self.lost = threading.Event()
        self.deadline = time.monotonic() + settings().scan_max_minutes * 60
        self.stages: dict[str, dict] = {}
        self.stage = ""
        self._written = 0.0

    def cancelled(self) -> bool:
        if time.monotonic() > self.deadline:
            raise TimeoutError(f"the scan passed its limit of {settings().scan_max_minutes} minutes")
        return self.cancel.is_set() or self.stopping.is_set() or self.lost.is_set()

    def pause(self, seconds: float) -> None:
        """Waits that end early when the scan is cancelled."""
        end = time.monotonic() + seconds
        while (left := end - time.monotonic()) > 0:
            if self.cancelled():
                raise Cancelled
            time.sleep(min(left, 0.5))

    def progress(self, stage: str, done: int, total: int) -> None:
        now = utcnow().isoformat(timespec="milliseconds")
        fresh = stage != self.stage
        if fresh:
            if self.stage:
                self.stages[self.stage].setdefault("finished_at", now)
            self.stages[stage] = {"started_at": now}
            self.stage = stage
        entry = self.stages[stage]
        entry["done"], entry["total"] = done, total
        if done >= total and total:
            entry["finished_at"] = now
        if fresh or done >= total or time.monotonic() - self._written > 0.8:
            self._written = time.monotonic()
            with new_session() as db:
                changed = db.execute(update(Scan).where(
                    Scan.id == self.scan_id, Scan.worker == self.worker, Scan.status == "running"
                ).values(stage=stage, stages=self.stages, heartbeat_at=utcnow())).rowcount
                db.commit()
            if not changed:
                self.lost.set()


def claim(db: Session, worker: str) -> Scan | None:
    scan = db.scalar(select(Scan).where(Scan.status == "queued").order_by(Scan.queued_at)
                     .with_for_update(skip_locked=True).limit(1))
    if scan is None:
        return None
    # A new worker label for each attempt fences off an earlier one that stalled and came back.
    scan.status, scan.worker = "running", f"{worker}:{uuid.uuid4().hex[:8]}"
    scan.attempts += 1
    scan.started_at = scan.heartbeat_at = utcnow()
    scan.stages, scan.stage, scan.error = {}, "", ""
    db.commit()
    return scan


def _network(db: Session, scan: Scan, make_network: Callable) -> object:
    """The only place that chooses between the fictional and the real internet."""
    if db.get(Organization, scan.org_id).is_demo:
        earlier = db.scalar(select(func.count()).select_from(Scan).where(
            Scan.brand_id == scan.brand_id, Scan.status.in_(("completed", "partial"))))
        return DemoNetwork(phase=2 if earlier else 1)
    return make_network()


def run_scan(scan: Scan, running: _Running, make_network: Callable = live_network) -> None:
    """Run a claimed scan to its end and record how it went."""
    try:
        with new_session() as db:
            brand = db.get(Brand, scan.brand_id)
            org = db.get(Organization, scan.org_id)
            net = _network(db, scan, make_network)
            known = list(db.scalars(select(Domain.name).where(Domain.brand_id == scan.brand_id)))
            owned = tuple(d.domain for d in brand.domains)
            target, brand_name, org_name = brand.primary_domain, brand.name, org.name
        net.pause = running.pause
        opts = scan.options
        defaults = GeneratorConfig()
        generator = GeneratorConfig(
            techniques=frozenset(opts.get("techniques") or defaults.techniques),
            tlds=tuple(opts.get("tlds") or defaults.tlds),
            words=tuple(dict.fromkeys([*defaults.words, *opts.get("keywords", [])])))
        scoring = ScoringConfig.load(settings().scoring_file) if settings().scoring_file else ScoringConfig()
        result = hunt(target, net, use_ct=opts.get("use_ct", True), fetch=opts.get("fetch_pages", True),
                      owned=owned, generator=generator, scoring=scoring, known=known,
                      workers=settings().scan_threads, reputation_limit=settings().virustotal_per_scan,
                      progress=running.progress, cancelled=running.cancelled)
        running.progress("report", 0, 3)
        data = as_dict(result)
        with new_session() as db:
            mine = db.scalar(select(Scan).where(Scan.id == scan.id, Scan.worker == running.worker,
                                                Scan.status == "running").with_for_update())
            if mine is None:
                raise Lost
            if mine.cancel_requested:
                raise Cancelled
            counts = save_findings(db, mine, data)
            files = {"json": json.dumps(data, ensure_ascii=False).encode(),
                     "html": render_html(data, org_name, brand_name).encode(),
                     "pdf": render_pdf(data, org_name, brand_name)}
            db.add_all(ScanReport(scan_id=mine.id, format=k, content=v) for k, v in files.items())
            done = utcnow()
            incomplete = data["unchecked"] or any(s["status"] == "unavailable" for s in data["sources"])
            mine.status = "partial" if incomplete else "completed"
            mine.counts, mine.warnings, mine.sources = counts, data["warnings"], data["sources"]
            stages = dict(running.stages)
            stages["report"] = {**stages["report"], "done": 3, "total": 3, "finished_at": done.isoformat()}
            mine.stages, mine.finished_at = stages, done
            db.commit()
        log.info("scan finished", extra={"scan_id": str(scan.id), "counts": counts})
    except Lost:
        log.warning("scan was taken over by another worker", extra={"scan_id": str(scan.id)})
    except Cancelled:
        if running.lost.is_set():
            return
        # A worker that is shutting down puts the scan back. A person's cancel ends it.
        requeue = running.stopping.is_set() and not running.cancel.is_set()
        _finish(running, "queued" if requeue else "cancelled", "")
    except Exception as exc:
        log.exception("scan failed", extra={"scan_id": str(scan.id)})
        known_problem = isinstance(exc, (OSError, ValueError))
        _finish(running, "failed", str(exc)[:500] if known_problem else "Unexpected error. The worker log has details.")


def _finish(running: _Running, status: str, error: str) -> None:
    values = {"status": status, "error": error, "stages": running.stages,
              "finished_at": None if status == "queued" else utcnow()}
    if status == "queued":
        values |= {"worker": "", "attempts": Scan.attempts - 1}
    with new_session() as db:
        db.execute(update(Scan).where(Scan.id == running.scan_id, Scan.worker == running.worker,
                                      Scan.status == "running").values(**values))
        db.commit()


# --- upkeep --------------------------------------------------------------------

def recover_stale(db: Session) -> int:
    """Put scans of a worker that died back in the queue, up to a limit."""
    stale = db.scalars(select(Scan).where(Scan.status == "running", Scan.heartbeat_at < utcnow() - STALE)
                       .with_for_update(skip_locked=True)).all()
    for scan in stale:
        if scan.cancel_requested:
            scan.status, scan.finished_at = "cancelled", utcnow()
        elif scan.attempts >= settings().max_attempts:
            scan.status, scan.finished_at = "failed", utcnow()
            scan.error = f"The worker stopped responding {scan.attempts} times."
        else:
            scan.status, scan.worker = "queued", ""
    db.commit()
    return len(stale)


def schedule_due(db: Session) -> int:
    """Queue a scan for each monitored brand whose time has come."""
    started = 0
    due = db.scalars(select(Brand).where(Brand.monitoring, or_(Brand.next_scan_at.is_(None),
                                                               Brand.next_scan_at <= utcnow()))
                     .with_for_update(skip_locked=True).limit(50)).all()
    for brand in due:
        brand.next_scan_at = utcnow() + timedelta(hours=brand.interval_hours)
        try:
            with db.begin_nested():
                enqueue(db, brand, trigger="scheduled")
            started += 1
        except IntegrityError:
            pass  # A scan of this brand is already waiting or running.
    db.commit()
    return started


def clean_up(db: Session) -> None:
    """Apply each organisation's retention period. The latest view of a domain is always kept."""
    now = utcnow()
    for org in db.scalars(select(Organization)).all():
        cutoff = now - timedelta(days=org.retention_days)
        latest = select(Domain.last_scan_id).where(Domain.org_id == org.id, Domain.last_scan_id.is_not(None))
        old = select(Observation.id).join(Domain, Domain.id == Observation.domain_id).where(
            Domain.org_id == org.id, Observation.observed_at < cutoff,
            or_(Observation.scan_id.is_(None), Observation.scan_id != Domain.last_scan_id))
        db.execute(delete(Observation).where(Observation.id.in_(old)).execution_options(synchronize_session=False))
        db.execute(delete(Scan).where(Scan.org_id == org.id, Scan.finished_at < cutoff, Scan.id.not_in(latest))
                   .execution_options(synchronize_session=False))
        db.execute(delete(DomainEvent).where(DomainEvent.org_id == org.id, DomainEvent.at < cutoff,
                                             DomainEvent.kind != "new"))
        db.execute(delete(AuditEvent).where(AuditEvent.org_id == org.id, AuditEvent.at < cutoff))
        db.commit()
    for table in (CachedAnswer, RateCount, LoginSession, Invitation):
        db.execute(delete(table).where(table.expires_at < now))
    db.execute(delete(AuditEvent).where(AuditEvent.org_id.is_(None), AuditEvent.at < now - timedelta(days=90)))
    db.execute(delete(WorkerBeat).where(WorkerBeat.at < now - timedelta(days=1)))
    db.commit()


class Worker:
    def __init__(self, slots: int | None = None, make_network: Callable = live_network):
        self.name = f"{socket.gethostname()}-{os.getpid()}"
        self.slots = slots or settings().worker_scans
        self.make_network = make_network
        self.stopping = threading.Event()
        self.running: dict[uuid.UUID, _Running] = {}
        self._guard = threading.Lock()

    def work_once(self) -> bool:
        with new_session() as db:
            scan = claim(db, self.name)
        if scan is None:
            return False
        run = _Running(scan.id, scan.worker, self.stopping)
        with self._guard:
            self.running[scan.id] = run
        try:
            run_scan(scan, run, self.make_network)
        finally:
            with self._guard:
                self.running.pop(scan.id, None)
        return True

    def _slot(self) -> None:
        while not self.stopping.is_set():
            try:
                if self.work_once():
                    continue
            except Exception:
                log.exception("could not take a scan from the queue")
                self.stopping.wait(5)
            self.stopping.wait(1.5)

    def beat(self) -> None:
        """Show that this worker is alive, and pick up cancel requests."""
        with self._guard:
            runs = list(self.running.values())
        with new_session() as db:
            row = insert(WorkerBeat).values(name=self.name, at=utcnow())
            db.execute(row.on_conflict_do_update(index_elements=["name"], set_={"at": row.excluded.at}))
            for run in runs:
                asked = db.scalar(update(Scan).where(and_(
                    Scan.id == run.scan_id, Scan.worker == run.worker, Scan.status == "running")
                ).values(heartbeat_at=utcnow()).returning(Scan.cancel_requested))
                if asked is None:
                    run.lost.set()
                elif asked:
                    run.cancel.set()
            db.commit()

    def run(self) -> None:
        for sig in (signal.SIGTERM, signal.SIGINT):
            signal.signal(sig, lambda *_: self.stopping.set())
        threads = [threading.Thread(target=self._slot, name=f"slot-{i}") for i in range(self.slots)]
        for t in threads:
            t.start()
        log.info("worker started", extra={"worker": self.name, "slots": self.slots})
        next_upkeep = next_cleanup = 0.0
        while not self.stopping.is_set():
            try:
                self.beat()
                if time.monotonic() >= next_upkeep:
                    with new_session() as db:
                        recover_stale(db)
                        schedule_due(db)
                    next_upkeep = time.monotonic() + 20
                if time.monotonic() >= next_cleanup:
                    with new_session() as db:
                        clean_up(db)
                    next_cleanup = time.monotonic() + 3600
            except Exception:
                log.exception("upkeep failed, trying again")
            self.stopping.wait(2)
        for t in threads:
            t.join(timeout=20)
        log.info("worker stopped")


__all__ = ["STAGES", "Worker", "claim", "clean_up", "recover_stale", "run_scan", "schedule_due"]
