"""RIS Live collector: a long-running WebSocket client for the networks on the watch list.

Run with: python -m app.stream
Ordinary announcements and withdrawals are stored as updates, not events. An event is created only
when several peers see a watched prefix from an origin that is not the known one. Its wording and
confidence follow the RPKI state, and it is never called a hijack.
"""

import asyncio
import contextlib
import ipaddress
import json
import logging
import random
import signal
import tempfile
import time
from collections import defaultdict
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from urllib.parse import urlencode

import websockets
from sqlalchemy import select
from sqlalchemy.dialects.postgresql import insert

from . import pipeline
from .cache import get_redis, publish
from .config import get_settings
from .db import session_scope
from .ingest import store_event, upsert_asns
from .logs import setup_logging
from .models import Assertion, BgpUpdate, Category, NetworkPrefix, ProviderHealth, Severity, Watch
from .providers import ripe
from .providers.base import ProviderError
from .providers.registry import PLATFORM_ID, readiness
from .records import AsnRef, BgpDetail, EventRecord, to_utc

log = logging.getLogger(__name__)
URL = "wss://ris-live.ripe.net/v1/ws/"
MIN_PEERS = 3
WINDOW_SECONDS = 600
FLUSH_SECONDS = 5
RELOAD_KEY = "radar:watches-changed"


@dataclass(frozen=True)
class Update:
    message_id: str
    at: datetime
    kind: str
    prefix: str
    origin: int | None
    path: tuple[int, ...]
    peer_asn: int
    peer_ip: str
    collector: str


def parse(message: dict[str, Any]) -> list[Update]:
    """Turn a ris_message into updates, one per prefix. Anything malformed gives an empty list."""
    try:
        if message.get("type") != "ris_message":
            return []
        d = message["data"]
        if d.get("type") != "UPDATE":
            return []
        # A path can contain AS sets, which arrive as nested lists. A set has no single origin.
        raw_path = d.get("path") or []
        path = tuple(int(p) for p in raw_path if not isinstance(p, list))
        origin = int(raw_path[-1]) if raw_path and not isinstance(raw_path[-1], list) else None
        common: dict[str, Any] = {"message_id": str(d["id"])[:120], "at": to_utc(d["timestamp"]), "peer_asn": int(d["peer_asn"]),
                  "peer_ip": str(d["peer"]), "collector": str(d["host"])}  # fmt: skip
        out = [
            Update(kind="A", prefix=str(ipaddress.ip_network(p)), origin=origin, path=path, **common)
            for a in d.get("announcements") or []
            for p in a["prefixes"]
        ]
        out += [
            Update(kind="W", prefix=str(ipaddress.ip_network(p)), origin=None, path=(), **common)
            for p in d.get("withdrawals") or []
        ]
        return out
    except (KeyError, TypeError, ValueError, IndexError):
        return []


@dataclass
class OriginWatcher:
    """Counts the distinct peers that see an unexpected origin inside a time window."""

    seen: dict[tuple[str, int], dict[str, datetime]] = field(default_factory=lambda: defaultdict(dict))
    reported: dict[tuple[str, int], int] = field(default_factory=dict)

    def observe(self, u: Update, expected: list[int]) -> int | None:
        """The peer count when it is worth reporting, otherwise None."""
        if u.kind != "A" or u.origin is None or not expected or u.origin in expected:
            return None
        key = (u.prefix, u.origin)
        peers = self.seen[key]
        peers[u.peer_ip] = u.at
        for peer in [p for p, at in peers.items() if (u.at - at).total_seconds() > WINDOW_SECONDS]:
            del peers[peer]
        count = len(peers)
        if count < MIN_PEERS or count < 2 * self.reported.get(key, 0):
            return None
        self.reported[key] = count
        return count


def origin_event(u: Update, expected: list[int], peers: int, rpki: str) -> EventRecord:
    known = {
        "valid": ("RPKI authorises the new origin, so this looks like a planned change", Severity.INFO, 20),
        "invalid_asn": ("RPKI does not authorise the new origin", Severity.MEDIUM, 65),
        "invalid_length": ("RPKI does not authorise an announcement this specific", Severity.MEDIUM, 55),
    }
    note, severity, confidence = known.get(
        rpki, ("RPKI has no record for this address space, so the change cannot be checked", Severity.LOW, 35)
    )
    assert u.origin is not None
    return EventRecord(
        external_id=f"{u.prefix}@{u.origin}@{u.at:%Y%m%d}",
        category=Category.BGP_ORIGIN_CHANGE,
        assertion=Assertion.DETECTED_ANOMALY,
        verification="Detected by this platform from RIS Live. Not confirmed as a hijack",
        title=f"Origin change: {u.prefix} announced by AS{u.origin}",
        description=(
            f"{u.prefix} is normally announced by {' or '.join(f'AS{a}' for a in expected)}. At least {peers} RIS peers now see it from AS{u.origin}. {note}. "
            "Maintenance, mergers, shared anycast and mistakes can all cause this."
        ),
        severity=severity,
        severity_basis="Platform rule: follows the RPKI state of the new origin",
        confidence=min(90, confidence + 2 * min(peers, 10)),
        confidence_basis=f"Confidence that the change is irregular, from RPKI state '{rpki}' and {peers} peers",
        started_at=u.at,
        source_url=f"https://stat.ripe.net/{u.prefix}",
        attributes={"collector": u.collector, "path": list(u.path)},
        asns=[
            AsnRef(asn=u.origin, role="detected_origin"),
            *(AsnRef(asn=a, role="expected_origin") for a in expected),
        ],
        bgp=BgpDetail(
            kind="origin_change",
            prefixes=[u.prefix],
            expected_origins=expected,
            observed_origins=[u.origin],
            peer_count=peers,
            rpki={"status": rpki, "source": "RIPEstat rpki-validation"},
        ),
    )


def save(updates: list[Update]) -> None:
    rows = [
        {"message_id": u.message_id, "at": u.at, "kind": u.kind, "prefix": u.prefix, "origin_asn": u.origin,
         "path": list(u.path), "peer_asn": u.peer_asn, "peer_ip": u.peer_ip, "collector": u.collector}
        for u in updates
    ]  # fmt: skip
    with session_scope() as db:
        for i in range(0, len(rows), 1000):
            db.execute(insert(BgpUpdate).values(rows[i : i + 1000]).on_conflict_do_nothing())


def report(u: Update, expected: list[int], peers: int) -> None:
    try:
        status = ripe.rpki_status(u.origin or 0, u.prefix)
    except ProviderError:
        status = "not_checked"
    record = origin_event(u, expected, peers, status)
    with session_scope() as db:
        upsert_asns(db, record.asns, ripe.LIVE_ID)
        event, state = store_event(db, PLATFORM_ID, "origin_changes", record, None)
        ident = str(event.id)
    publish("events", provider=PLATFORM_ID, dataset="origin_changes", created=int(state == "created"), updated=int(state == "updated"),
            sample=[{"id": ident, "title": record.title, "category": record.category, "severity": record.severity,
                     "assertion": record.assertion, "started_at": record.started_at}])  # fmt: skip


def set_health(
    status: str, error: str = "", records: int = 0, success: bool = False, failed: bool = False
) -> None:
    now = datetime.now(UTC)
    with session_scope() as db:
        h = db.get_one(ProviderHealth, (ripe.LIVE_ID, "stream"))
        changed = h.status != status
        h.status, h.last_error, h.last_attempt_at, h.records_last_run = status, error, now, records
        if success:
            h.last_success_at, h.data_as_of, h.consecutive_failures = now, now, 0
        if failed:
            h.consecutive_failures += 1
    if changed:
        publish("collection", provider=ripe.LIVE_ID, dataset="stream", status=status)


@dataclass
class KnownOrigins:
    """Normal origins of watched prefixes. A more specific prefix is judged by the one that covers it."""

    table: dict[str, list[int]]

    def expected(self, prefix: str) -> list[int]:
        if prefix in self.table:
            return self.table[prefix]
        net = ipaddress.ip_network(prefix)
        covering = [
            (other.prefixlen, origins)
            for text, origins in self.table.items()
            if (other := ipaddress.ip_network(text)).version == net.version and net.subnet_of(other)  # type: ignore[arg-type]
        ]
        return max(covering, default=(0, []))[1]


@dataclass
class Followed:
    """RIS Live sends whole messages, and one message can announce networks nobody asked for."""

    networks: list[Any]
    asns: set[int]

    def wants(self, u: Update) -> bool:
        net = ipaddress.ip_network(u.prefix)
        return u.origin in self.asns or any(
            n.version == net.version and net.subnet_of(n) for n in self.networks
        )


def load_watches() -> tuple[list[dict[str, Any]], KnownOrigins, Followed]:
    with session_scope() as db:
        watches = db.scalars(select(Watch)).all()
        origins = KnownOrigins(
            {str(p.prefix): p.origins for p in db.scalars(select(NetworkPrefix)) if p.origins}
        )
    subscriptions: list[dict[str, Any]] = [
        {"prefix": w.value, "moreSpecific": True, "type": "UPDATE"}
        if w.kind == "prefix"
        else {"path": f"{ripe.parse_asn(w.value)}$", "type": "UPDATE"}
        for w in watches
    ]
    followed = Followed(
        [ipaddress.ip_network(w.value) for w in watches if w.kind == "prefix"],
        {ripe.parse_asn(w.value) for w in watches if w.kind == "asn"},
    )
    return subscriptions, origins, followed


async def session(stop: asyncio.Event) -> None:
    subscriptions, origins, followed = await asyncio.to_thread(load_watches)
    await asyncio.to_thread(get_redis().delete, RELOAD_KEY)
    if not subscriptions:
        await asyncio.to_thread(set_health, "ok", "Nothing to follow: the watch list is empty", 0, True)
        await asyncio.sleep(30)
        return
    watcher, buffer, total = OriginWatcher(), [], 0
    url = f"{URL}?{urlencode({'client': get_settings().ris_live_client})}"
    async with websockets.connect(
        url, open_timeout=20, ping_interval=20, ping_timeout=20, max_size=8 * 2**20
    ) as ws:
        for s in subscriptions:
            await ws.send(json.dumps({"type": "ris_subscribe", "data": s}))
        log.info("following %d resources on RIS Live", len(subscriptions))
        await asyncio.to_thread(set_health, "ok", "", 0, True)
        flushed = checked = time.monotonic()
        while not stop.is_set():
            try:
                message = json.loads(await asyncio.wait_for(ws.recv(), 1))
            except TimeoutError:
                message = {}
            if message.get("type") == "ris_error":
                raise RuntimeError("RIS Live refused the request")
            for u in filter(followed.wants, parse(message)):
                buffer.append(u)
                expected = origins.expected(u.prefix)
                if peers := watcher.observe(u, expected):
                    await asyncio.to_thread(report, u, expected, peers)
            now = time.monotonic()
            if buffer and (now - flushed >= FLUSH_SECONDS or len(buffer) >= 2000):
                batch, buffer, flushed = buffer, [], now
                total += len(batch)
                await asyncio.to_thread(save, batch)
                await asyncio.to_thread(publish, "bgp", updates=len(batch))
            if now - checked >= 30:
                checked = now
                await asyncio.to_thread(set_health, "ok", "", total, True)
                if await asyncio.to_thread(get_redis().get, RELOAD_KEY):
                    return
                _, origins, followed = await asyncio.to_thread(load_watches)
        if buffer:
            await asyncio.to_thread(save, buffer)


async def pause(stop: asyncio.Event, seconds: float) -> None:
    """Sleep, but wake up at once when asked to stop."""
    with contextlib.suppress(TimeoutError):
        await asyncio.wait_for(stop.wait(), seconds)


async def heartbeat(path: Path = Path(tempfile.gettempdir()) / "stream-alive") -> None:
    """A file the container health check looks at. It goes stale if this process hangs."""
    while True:
        await asyncio.to_thread(path.touch)
        await asyncio.sleep(20)


async def main() -> None:
    setup_logging()
    stop = asyncio.Event()
    alive = asyncio.create_task(heartbeat())
    for sig in (signal.SIGTERM, signal.SIGINT):
        asyncio.get_running_loop().add_signal_handler(sig, stop.set)
    failures = 0
    while not stop.is_set():
        if readiness(ripe.LIVE_SPEC):
            await asyncio.to_thread(pipeline.refresh_readiness)
            await pause(stop, 60)
            continue
        began = time.monotonic()
        try:
            await session(stop)
            failures = 0
            continue
        except Exception as exc:
            # A connection that lasted counts as healthy, so the delay starts over.
            failures = 1 if time.monotonic() - began > 300 else failures + 1
            log.warning("stream interrupted: %s", type(exc).__name__)
            try:
                await asyncio.to_thread(
                    set_health,
                    "error",
                    f"Connection lost ({type(exc).__name__}). Reconnecting",
                    0,
                    False,
                    True,
                )
            except Exception:
                log.exception("could not record stream health")
        await pause(stop, min(300, 5 * 2 ** min(failures, 6)) + random.random() * 3)  # noqa: S311
    alive.cancel()


if __name__ == "__main__":
    asyncio.run(main())
