import asyncio
import ipaddress
import json
from datetime import timedelta

import pytest
import websockets
from sqlalchemy import func, select

from app import pipeline, stream
from app.db import session_scope
from app.models import BgpUpdate, IntelEvent, ProviderHealth
from app.stream import Followed, KnownOrigins, OriginWatcher, parse
from tests.payloads import ris_message


def test_parse_announcements_and_withdrawals():
    message = ris_message("1", "192.0.2.1", 3333)
    message["data"]["withdrawals"] = ["193.0.22.0/23"]
    a, w = parse(message)
    assert (a.kind, a.prefix, a.origin, a.path[0]) == ("A", "193.0.0.0/21", 3333, 64600)
    assert (w.kind, w.origin) == ("W", None)


@pytest.mark.parametrize(
    "bad",
    [
        {},
        {"type": "pong"},
        {"type": "ris_message", "data": {"type": "UPDATE"}},
        {"type": "ris_message", "data": {"type": "OPEN"}},
    ],
)
def test_parse_ignores_what_it_cannot_read(bad):
    assert parse(bad) == []


def test_as_set_has_no_single_origin():
    (u,) = parse(ris_message("1", "192.0.2.1", 3333, path=[64600, [64601, 64602]]))
    assert u.origin is None and u.path == (64600,)


def test_more_specific_uses_covering_prefix():
    known = KnownOrigins({"193.0.0.0/16": [1], "193.0.0.0/21": [3333]})
    assert known.expected("193.0.0.0/24") == [3333]
    assert known.expected("8.8.8.0/24") == [] and known.expected("2001:db8::/32") == []


def test_only_watched_networks_are_kept():
    followed = Followed([ipaddress.ip_network("193.0.0.0/21")], {1205})

    def wants(prefix, origin=64999):
        return followed.wants(parse(ris_message("1", "192.0.2.1", origin, prefix))[0])

    assert wants("193.0.0.0/21") and wants("193.0.4.0/24") and wants("140.78.0.0/16", 1205)
    assert not wants("193.0.0.0/16") and not wants("8.8.8.0/24") and not wants("2001:db8::/32")


def test_origin_change_needs_several_peers():
    w = OriginWatcher()

    def see(peer, origin=64999, shift=0):
        (u,) = parse(ris_message(f"{peer}{shift}", peer, origin))
        return w.observe(type(u)(**{**u.__dict__, "at": u.at + timedelta(seconds=shift)}), [3333])

    assert see("192.0.2.1", 3333) is None
    assert see("192.0.2.1") is None and see("192.0.2.1") is None  # one peer repeating itself
    assert see("192.0.2.2") is None
    assert see("192.0.2.3") == 3
    assert see("192.0.2.4") is None  # already reported, and not yet twice as many


def test_old_sightings_expire():
    w = OriginWatcher()
    results = []
    for i in range(4):
        (u,) = parse(ris_message(str(i), f"192.0.2.{i}", 64999))
        results.append(w.observe(type(u)(**{**u.__dict__, "at": u.at + timedelta(minutes=11 * i)}), [3333]))
    assert results == [None] * 4


def test_stream_end_to_end(web, monkeypatch):
    """A local WebSocket server plays RIS Live. The collector must subscribe, store and report."""
    pipeline.collect("ripe_ris", "origins")
    subscribed = []

    async def server(ws):
        for _ in range(8):
            subscribed.append(json.loads(await ws.recv()))
        for i in range(3):
            await ws.send(json.dumps(ris_message(f"m{i}", f"192.0.2.{i}", 64999)))
        await ws.send(json.dumps(ris_message("m0", "192.0.2.0", 64999)))  # a repeat after reconnecting
        await ws.send(json.dumps(ris_message("m9", "192.0.2.0", 64999, "146.112.0.0/16")))  # not watched
        await ws.wait_closed()

    async def run():
        stop = asyncio.Event()
        async with websockets.serve(server, "127.0.0.1", 0) as s:
            monkeypatch.setattr(stream, "URL", f"ws://127.0.0.1:{s.sockets[0].getsockname()[1]}/")
            task = asyncio.create_task(stream.session(stop))
            await asyncio.sleep(2)
            stop.set()
            await task

    asyncio.run(run())
    assert subscribed[0]["type"] == "ris_subscribe"
    with session_scope() as db:
        assert db.scalar(select(func.count(BgpUpdate.id))) == 3
        event = db.scalars(select(IntelEvent)).one()
        assert event.category == "bgp_origin_change" and event.assertion == "detected_anomaly"
        assert event.bgp.rpki["status"] == "invalid_asn" and event.severity == "medium"
        assert "hijack" not in event.title.lower()
        assert db.get_one(ProviderHealth, ("ripe_ris_live", "stream")).status == "ok"
