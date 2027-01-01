"""Provider responses for tests. Shapes follow the official documentation and schemas.

The values are invented, with documentation addresses and private-use network numbers where the code
allows it. Nothing here is real intelligence, and none of it ships with the application.
"""

from datetime import UTC, datetime, timedelta
from math import pi, sin
from typing import Any

NOW = datetime.now(UTC).replace(minute=0, second=0, microsecond=0)


def iso(hours_ago: float) -> str:
    return (NOW - timedelta(hours=hours_ago)).strftime("%Y-%m-%dT%H:%M:%SZ")


def cf(result: dict[str, Any]) -> dict[str, Any]:
    return {"success": True, "errors": [], "result": result}


def meta(**extra: Any) -> dict[str, Any]:
    return {
        "dateRange": [{"startTime": iso(168), "endTime": iso(0)}],
        "lastUpdated": iso(1),
        "units": [],
        "confidenceInfo": {"level": 5, "annotations": []},
        "normalization": "PERCENTAGE",
        **extra,
    }


ANOMALIES = cf(
    {
        "trafficAnomalies": [
            {
                "uuid": "anom-1",
                "type": "LOCATION",
                "status": "VERIFIED",
                "startDate": iso(30),
                "endDate": iso(20),
                "locationDetails": {"code": "KE", "name": "Kenya"},
                "outageId": "out-1",
                "visibleInDataSources": ["HTTP"],
            },
            {
                "uuid": "anom-2",
                "type": "AS",
                "status": "UNVERIFIED",
                "startDate": iso(5),
                "asnDetails": {
                    "asn": "64500",
                    "name": "Example ISP",
                    "location": {"code": "BR", "name": "Brazil"},
                },
            },
            {"uuid": "broken", "type": "LOCATION"},
        ]
    }
)
OUTAGES = cf(
    {
        "annotations": [
            {
                "id": "out-1",
                "dataSource": "ALL",
                "description": None,
                "scope": "Nationwide",
                "startDate": iso(31),
                "endDate": iso(19),
                "locations": ["KE"],
                "locationsDetails": [{"code": "KE", "name": "Kenya"}],
                "asns": [],
                "asnsDetails": [],
                "origins": [],
                "originsDetails": [],
                "entities": [],
                "geoIds": [],
                "tags": [],
                "eventType": "OUTAGE",
                "linkedUrl": "https://example.org/report",
                "outage": {"outageCause": "CABLE_CUT", "outageType": "NATIONWIDE"},
            },
            {
                "id": "out-2",
                "dataSource": "ALL",
                "scope": "Two cities",
                "startDate": iso(50),
                "endDate": None,
                "locations": ["UA"],
                "locationsDetails": [{"code": "UA", "name": "Ukraine"}],
                "asns": [64501],
                "asnsDetails": [
                    {"asn": "64501", "name": "Example Telecom", "location": {"code": "UA", "name": "Ukraine"}}
                ],
                "originsDetails": [],
                "linkedUrl": "javascript:alert(1)",
                "outage": {"outageCause": "CYBERATTACK", "outageType": "REGIONAL"},
            },
        ]
    }
)
HIJACKS = cf(
    {
        "asn_info": [
            {"asn": 64510, "org_name": "Example Transit", "country_code": "DE"},
            {"asn": 64511, "org_name": "Example Bank", "country_code": "FR"},
        ],
        "events": [
            {
                "id": 9001,
                "confidence_score": 9,
                "duration": 0,
                "event_type": 0,
                "hijack_msgs_count": 120,
                "hijacker_asn": 64510,
                "hijacker_country": "DE",
                "is_stale": False,
                "max_hijack_ts": iso(3)[:-1],
                "max_msg_ts": iso(3)[:-1],
                "min_hijack_ts": iso(4)[:-1] + ".952",
                "on_going_count": 1,
                "peer_asns": [64520, 64521],
                "peer_ip_count": 2,
                "prefixes": ["198.41.0.0/24"],
                "tags": [{"name": "rpki_new_origin_invalid", "score": 4}],
                "victim_asns": [64511],
                "victim_countries": ["FR"],
            },
            {
                "id": 9002,
                "confidence_score": 2,
                "duration": 600,
                "event_type": 0,
                "hijack_msgs_count": 1,
                "hijacker_asn": 64512,
                "hijacker_country": "",
                "is_stale": False,
                "max_hijack_ts": iso(60)[:-1],
                "max_msg_ts": iso(60)[:-1],
                "min_hijack_ts": iso(61)[:-1],
                "on_going_count": 0,
                "peer_asns": [64520],
                "peer_ip_count": 1,
                "prefixes": ["8.8.4.0/24", "8.8.8.0/24"],
                "tags": [],
                "victim_asns": [64513],
                "victim_countries": [],
            },
        ],
        "total_monitors": 163,
    }
)
LEAKS = cf(
    {
        "asn_info": [],
        "events": [
            {
                "id": 70,
                "countries": ["US", "DE"],
                "detected_ts": iso(8)[:-1],
                "finished": True,
                "leak_asn": 64510,
                "leak_count": 14,
                "leak_seg": [64530, 64510, 64531],
                "leak_type": 1,
                "max_ts": iso(5)[:-1],
                "min_ts": iso(9)[:-1],
                "origin_count": 20,
                "peer_count": 11,
                "prefix_count": 1450,
            }
        ],
    }
)


def timeseries(spike: float = 1.0) -> dict[str, Any]:
    stamps = [iso(h) for h in range(168, 0, -1)]
    values = [0.5 + 0.2 * sin(2 * pi * i / 24) + 0.01 * (i % 3) for i in range(168)]
    values[-10] *= spike
    return {"timestamps": stamps, "values": [str(v) for v in values]}


def cloudflare_answer(path: str) -> dict[str, Any] | None:
    fixed = {
        "traffic_anomalies": ANOMALIES,
        "annotations/outages": OUTAGES,
        "bgp/hijacks/events": HIJACKS,
        "bgp/leaks/events": LEAKS,
    }
    if path in fixed:
        return fixed[path]
    if path == "bgp/timeseries":
        return cf(
            {
                "meta": {"aggInterval": "1h", "dateRange": meta()["dateRange"], "lastUpdated": iso(1)},
                "serie_0": {
                    "timestamps": timeseries()["timestamps"],
                    "values": [str(50_000 + (i % 7) * 900) for i in range(168)],
                },
            }
        )
    if path.endswith("/timeseries"):
        return cf(
            {
                "meta": meta(aggInterval="ONE_HOUR", normalization="MIN0_MAX"),
                "serie_0": timeseries(1.9 if "layer3" in path else 1),
            }
        )
    if "/summary/" in path:
        known = {
            "PROTOCOL": {"UDP": "71.2", "TCP": "26.1", "ICMP": "1.9", "GRE": "0.8"},
            "VECTOR": {"DNS_FLOOD": "40.0", "SYN_FLOOD": "35.5", "MIRAI": "24.5"},
        }
        return cf(
            {
                "meta": meta(),
                "summary_0": known.get(path.rsplit("/", 1)[1], {"FIRST": "60.5", "SECOND": "39.5"}),
            }
        )
    if "/top/locations/" in path:
        side = path.rsplit("/", 1)[1]
        rows = [
            ("US", "United States", "31.5"),
            ("DE", "Germany", "14.2"),
            ("BR", "Brazil", "9.1"),
            ("IN", "India", "6.0"),
            ("XX", "Unknown", "1.0"),
        ]
        return cf(
            {
                "meta": meta(),
                "top_0": [
                    {f"{side}CountryAlpha2": c, f"{side}CountryName": n, "value": v, "rank": i}
                    for i, (c, n, v) in enumerate(rows, 1)
                ],
            }
        )
    return None


def stat(data: dict[str, Any]) -> dict[str, Any]:
    return {
        "status": "ok",
        "status_code": 200,
        "data_call_status": "supported",
        "cached": False,
        "data": data,
    }


def ripe_answer(name: str, params: dict[str, str]) -> dict[str, Any]:
    resource = params["resource"]
    if name == "bgp-update-activity":
        rows = [
            {
                "starttime": iso(h)[:-1],
                "announcements": 5000 if h == 12 else 100 + h % 9,
                "withdrawals": 4 + h % 3,
            }
            for h in range(336, 0, -1)
        ]
        return stat(
            {
                "updates": rows,
                "sampling_period": 3600,
                "sampling_period_human": "1 hour",
                "resource": resource,
                "resource_type": "4",
            }
        )
    if name == "prefix-overview":
        return stat(
            {"asns": [{"asn": 3333, "holder": "RIPE-NCC-AS"}], "announced": True, "resource": resource}
        )
    if name == "rpki-validation":
        return stat(
            {
                "status": "valid" if resource == "3333" else "invalid_asn",
                "prefix": params["prefix"],
                "resource": resource,
            }
        )
    if name == "country-resource-stats":
        level = {"ke": 400, "us": 90000}.get(resource, 1000)
        rows = [
            {
                "v4_prefixes_ris": round(level * (0.3 if resource == "ke" and h <= 6 else 1)) + h % 2,
                "timeline": [{"starttime": iso(h)[:-1], "endtime": iso(h - 1)[:-1]}],
            }
            for h in range(336, 0, -1)
        ]
        return stat({"stats": rows, "resource": resource})
    if name == "network-info":
        return stat({"asns": ["64500"], "prefix": "45.155.205.0/24"})
    if name == "as-overview":
        return stat({"holder": "EXAMPLE-AS Example Network", "announced": True, "resource": resource})
    if name == "routing-status":
        seen = {"ris_peers_seeing": 320, "total_ris_peers": 330}
        return stat(
            {
                "first_seen": {"time": "2003-01-01T00:00:00", "origin": "3333", "prefix": resource},
                "last_seen": {"time": iso(8)[:-1], "origin": "3333"},
                "visibility": {"v4": seen, "v6": seen},
                "origins": [{"origin": 3333, "route_objects": ["RIPE"]}],
                "observed_neighbours": 12,
                "announced_space": {"v4": {"prefixes": 6, "ips": 4096}, "v6": {"prefixes": 3, "48s": 9}},
                "query_time": iso(8)[:-1],
            }
        )
    raise AssertionError(name)


PULSES = {
    "count": 2, "next": None, "previous": None,
    "results": [
        {"id": "pulse-a", "name": "Botnet infrastructure", "description": "Addresses seen in a botnet.", "author_name": "alice", "created": iso(40)[:-1] + ".123000", "modified": iso(20)[:-1] + ".123000", "tags": ["botnet"], "references": ["https://example.org/a", "javascript:x"], "targeted_countries": ["Germany", "Atlantis"], "malware_families": [{"id": "Mirai", "display_name": "Mirai"}], "attack_ids": [{"id": "T1498"}], "industries": [], "tlp": "white", "adversary": "",
         "indicators": [{"id": 1, "indicator": "45.155.205.10", "type": "IPv4", "created": iso(40)[:-1]}, {"id": 2, "indicator": "Bad.Example.com", "type": "hostname", "created": iso(40)[:-1]}, {"id": 3, "indicator": "http://bad.example.com/x?a=1", "type": "URL", "created": iso(40)[:-1]}, {"id": 4, "indicator": "192.168.1.1", "type": "IPv4", "created": iso(40)[:-1]}, {"id": 5, "indicator": "x@example.com", "type": "email", "created": iso(40)[:-1]}]},
        {"id": "pulse-b", "name": "Scanning hosts", "description": "", "author_name": "bob", "created": iso(30)[:-1], "modified": iso(30)[:-1], "tags": [], "references": [], "targeted_countries": [], "malware_families": [], "attack_ids": [], "industries": [], "tlp": "green", "adversary": None,
         "indicators": [{"id": 6, "indicator": "45.155.205.10", "type": "IPv4", "created": iso(30)[:-1]}, {"id": 7, "indicator": "CVE-2026-1000", "type": "CVE", "created": iso(30)[:-1]}]},
    ],
}  # fmt: skip
BLACKLIST = {
    "meta": {"generatedAt": iso(1).replace("Z", "+00:00")},
    "data": [
        {
            "ipAddress": "45.155.205.10",
            "countryCode": "NL",
            "abuseConfidenceScore": 100,
            "lastReportedAt": iso(2).replace("Z", "+00:00"),
        },
        {
            "ipAddress": "103.21.244.9",
            "countryCode": "VN",
            "abuseConfidenceScore": 90,
            "lastReportedAt": iso(3).replace("Z", "+00:00"),
        },
        {
            "ipAddress": "10.0.0.1",
            "countryCode": None,
            "abuseConfidenceScore": 100,
            "lastReportedAt": iso(3).replace("Z", "+00:00"),
        },
    ],
}


def kev(*cves: str, ransomware: str = "Unknown") -> dict[str, Any]:
    return {
        "catalogVersion": "2026.12.31",
        "dateReleased": iso(10),
        "count": len(cves),
        "vulnerabilities": [
            {
                "cveID": c,
                "vendorProject": "Example",
                "product": "Server",
                "vulnerabilityName": "Example Server Flaw",
                "dateAdded": iso(48)[:10],
                "shortDescription": "A flaw.",
                "requiredAction": "Patch.",
                "dueDate": "2027-01-20",
                "knownRansomwareCampaignUse": ransomware,
                "notes": "https://example.org/fix ; https://nvd.nist.gov/vuln/detail/x",
                "cwes": ["CWE-79"],
            }
            for c in cves
        ],
    }


def csaf(ident: str, *cves: str, score: float = 9.8, severity: str = "CRITICAL") -> dict[str, Any]:
    return {
        "document": {
            "title": "Example Controller",
            "tracking": {
                "id": ident,
                "initial_release_date": iso(72),
                "current_release_date": iso(70),
                "version": "1",
                "status": "final",
            },
            "notes": [
                {"category": "summary", "title": "Risk", "text": "Remote code execution."},
                {"category": "other", "title": "Countries/areas deployed", "text": "Worldwide"},
            ],
            "references": [
                {
                    "category": "self",
                    "url": f"https://www.cisa.gov/news-events/ics-advisories/{ident.lower()}",
                }
            ],
        },
        "vulnerabilities": [
            {
                "cve": c,
                "scores": [{"products": [], "cvss_v3": {"baseScore": score, "baseSeverity": severity}}],
            }
            for c in cves
        ],
    }


ALERTS = f"""<?xml version="1.0"?><rss version="2.0"><channel><title>CISA</title>
<item><title>CISA Adds One Known Exploited Vulnerability</title><link>https://www.cisa.gov/news-events/alerts/2026/12/30/one</link><description>&lt;p&gt;CISA added CVE-2026-1000 &amp;amp; more&lt;/p&gt;</description><pubDate>{(NOW - timedelta(hours=40)).strftime("%a, %d %b %Y %H:%M:%S")} +0000</pubDate></item>
<item><title>Example ICS</title><link>https://www.cisa.gov/news-events/ics-advisories/icsa-26-001-01</link><description>x</description><pubDate>Wed, 30 Dec 2026 12:00:00 +0000</pubDate></item></channel></rss>"""


def ris_message(
    ident: str, peer: str, origin: int, prefix: str = "193.0.0.0/21", **extra: Any
) -> dict[str, Any]:
    return {
        "type": "ris_message",
        "data": {
            "timestamp": NOW.timestamp(),
            "peer": peer,
            "peer_asn": "64600",
            "id": ident,
            "host": "rrc00.ripe.net",
            "type": "UPDATE",
            "path": [64600, 64601, origin],
            "announcements": [{"next_hop": peer, "prefixes": [prefix]}],
            "withdrawals": [],
            **extra,
        },
    }
