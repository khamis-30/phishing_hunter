"""AbuseIPDB. The blacklist (5 requests a day on the free plan) and on-demand address checks."""

from collections.abc import Iterator
from typing import Any

from ..config import get_settings
from ..records import Batch, IndicatorRecord, RawPayload, country_code, normalize_indicator, to_utc
from .base import Dataset, Limit, ProviderClient, ProviderError, ProviderSpec, expect

ID = "abuseipdb"
BASE = "https://api.abuseipdb.com/api/v2"
GEO_METHOD = "IP geolocation by AbuseIPDB. Shows where the address is used, not who controls it"


def client(name: str, per_day: int) -> ProviderClient:
    key = get_settings().abuseipdb_api_key.get_secret_value()
    return ProviderClient(
        ID,
        BASE,
        {"Key": key, "Accept": "application/json"},
        (Limit(per_day, 86400, name),),
        attempts=2,
        max_wait=5,
    )


def collect_blacklist() -> Iterator[Batch]:
    payload = client("blacklist", 5).get_json(
        "blacklist", {"limit": get_settings().abuseipdb_blacklist_limit}
    )
    rows = expect(payload, "data")
    generated = to_utc(expect(payload, "meta", "generatedAt"))
    indicators, bad = [], 0
    for r in rows:
        try:
            known = normalize_indicator("ip", r["ipAddress"])
            if not known:
                raise ValueError
            seen = to_utc(r["lastReportedAt"])
            indicators.append(
                IndicatorRecord(
                    type=known[0],  # type: ignore[arg-type]
                    value=known[1],
                    external_ref="blacklist",
                    first_seen=seen,
                    last_seen=seen,
                    score=int(r["abuseConfidenceScore"]),
                    country=country_code(r.get("countryCode")),
                    geo_method=GEO_METHOD,
                    context={"list": "blacklist"},
                )
            )
        except (KeyError, TypeError, ValueError):
            bad += 1
    if rows and not indicators:
        raise ProviderError("invalid_response", "No entry matched the expected format")
    sample = {"meta": payload["meta"], "count": len(rows), "data": rows[:200]}
    yield Batch(
        raw=[RawPayload(url=f"{BASE}/blacklist", payload=sample)],
        indicators=indicators,
        rejected=bad,
        data_as_of=generated,
    )


def check(ip: str) -> dict[str, Any]:
    data = expect(client("check", 900).get_json("check", {"ipAddress": ip, "maxAgeInDays": 90}), "data")
    fields = ("abuseConfidenceScore", "countryCode", "usageType", "isp", "domain", "isTor", "isWhitelisted",
              "totalReports", "numDistinctUsers", "lastReportedAt")  # fmt: skip
    return {k: data.get(k) for k in fields}


SPEC = ProviderSpec(
    id=ID,
    name="AbuseIPDB",
    description="Reputation of IP addresses reported for abuse, with a confidence score.",
    homepage="https://www.abuseipdb.com/",
    attribution="AbuseIPDB (abuseipdb.com)",
    limitations=(
        "Built from user reports. Shared and reassigned addresses can carry someone else's history. "
        "The country is a geolocation of the address and does not identify an attacker."
    ),
    credential_env="ABUSEIPDB_API_KEY",
    enabled=lambda: get_settings().abuseipdb_enabled,
    configured=lambda: bool(get_settings().abuseipdb_api_key.get_secret_value()),
    datasets=(Dataset("blacklist", "Most reported addresses", 21600, "periodic", collect_blacklist),),
)
