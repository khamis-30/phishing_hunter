"""Real providers. Not part of the normal run: pytest -m live"""

import asyncio
import json

import pytest
import websockets

from app.providers import cisa, ripe
from app.providers.base import ProviderError

pytestmark = pytest.mark.live


@pytest.fixture(autouse=True)
def no_waiting():
    """Replaces the test-wide shortcut: real services need real pauses."""


def test_cisa_kev():
    (batch,) = cisa.collect_kev()
    assert len(batch.events) > 1500 and batch.rejected == 0


def test_cisa_alerts():
    try:
        (batch,) = cisa.collect_alerts()
    except ProviderError as exc:
        if exc.kind in ("auth", "timeout"):
            pytest.skip(f"cisa.gov refuses automated clients from here: {exc}")
        raise
    assert batch.events


def test_cisa_csaf_listing():
    text = cisa.mirror().get("CSAF/develop/csaf_files/OT/white/changes.csv").text
    assert len(text.splitlines()) > 1000


def test_ripe_origin_and_rpki():
    batch = ripe.origin(("prefix", "193.0.0.0/21", ""))
    assert batch.prefixes[0].origins[0].asn == 3333
    assert batch.prefixes[0].rpki_status == "valid"


def test_ripe_activity_and_country():
    assert ripe.activity(("prefix", "193.0.0.0/21", "RIPE NCC")).series
    points = ripe.country("NL").series[0].points
    assert len(points) > 24 and points[-1][1] > 100


def test_ripe_lookups():
    assert ripe.network_info("193.0.6.139")[0] == 3333
    assert "RIPE" in ripe.as_overview(3333)["holder"]
    assert ripe.routing_status("AS3333")["visibility"]


def test_ris_live_accepts_subscription():
    async def run():
        async with websockets.connect(
            "wss://ris-live.ripe.net/v1/ws/?client=global-cyber-threat-radar-ci"
        ) as ws:
            await ws.send(json.dumps({"type": "ris_subscribe", "data": {"type": "UPDATE", "host": "rrc00"}}))
            from app.stream import parse

            for _ in range(200):
                if parse(json.loads(await asyncio.wait_for(ws.recv(), 30))):
                    return True
        return False

    assert asyncio.run(run())
