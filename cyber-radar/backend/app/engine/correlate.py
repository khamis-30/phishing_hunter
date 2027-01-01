"""Explainable correlation. Every link states its rule, its reason and the evidence.

Two events in the same country are never linked for that alone.
"""

from typing import Any

from sqlalchemy import text
from sqlalchemy.orm import Session

RULES = {
    "provider_link": "The provider itself says both records describe the same occurrence",
    "shared_cve": "Both records name the same vulnerability",
    "shared_indicator": "Both reports list the same address, domain, URL or file hash",
    "same_prefix": "Both routing events concern the same address block within 24 hours",
    "same_network_time": "Both events involve the same network and overlap in time",
}

# An indicator or CVE in more records than this is too common to mean anything.
COMMON = 25

_INSERT = """
INSERT INTO correlations (event_a, event_b, rule, reason, evidence, sources, confidence, created_at)
SELECT a, b, :rule, reason, evidence, ARRAY(SELECT DISTINCT unnest(ARRAY[pa, pb]::varchar[]) ORDER BY 1), confidence, now()
FROM ({query}) q
ON CONFLICT (event_a, event_b, rule) DO UPDATE
SET reason = excluded.reason, evidence = excluded.evidence, confidence = excluded.confidence
WHERE correlations.evidence IS DISTINCT FROM excluded.evidence
"""

_PROVIDER_LINK = """
SELECT least(x.id, o.id) a, greatest(x.id, o.id) b, x.provider_id pa, o.provider_id pb,
       'Cloudflare Radar links this traffic anomaly to the outage record' reason,
       jsonb_build_object('outage_id', o.external_id) evidence, 95 confidence
FROM intel_events x JOIN intel_events o
  ON o.provider_id = x.provider_id AND o.category = 'outage' AND o.external_id = x.attributes->>'outage_id'
WHERE x.category = 'traffic_anomaly'
"""

# Sightings of CVEs are left to the vulnerability rule, which words the reason better.
_SHARED = """
WITH useful AS (
  SELECT s.indicator_id FROM indicator_sightings s JOIN threat_indicators i ON i.id = s.indicator_id
  WHERE s.event_id IS NOT NULL AND (i.type = 'cve') = :cve
  GROUP BY s.indicator_id HAVING count(DISTINCT s.event_id) BETWEEN 2 AND :common),
pairs AS (
  SELECT s1.event_id a, s2.event_id b, min(s1.provider_id) pa, min(s2.provider_id) pb,
         count(DISTINCT i.id) n, (array_agg(DISTINCT i.value ORDER BY i.value))[1:10] vals,
         bool_or(s1.provider_id <> s2.provider_id) cross_source
  FROM useful u
  JOIN threat_indicators i ON i.id = u.indicator_id
  JOIN indicator_sightings s1 ON s1.indicator_id = u.indicator_id AND s1.event_id IS NOT NULL
  JOIN indicator_sightings s2 ON s2.indicator_id = u.indicator_id AND s2.event_id > s1.event_id
  GROUP BY 1, 2)
SELECT a, b, pa, pb,
  CASE WHEN :cve THEN 'Both name ' || array_to_string(vals[1:3], ', ') || CASE WHEN n > 3 THEN ' and ' || n - 3 || ' more' ELSE '' END
       ELSE 'Both list ' || n || CASE WHEN n = 1 THEN ' indicator' ELSE ' indicators' END || ', such as ' || vals[1] END reason,
  jsonb_build_object('shared', to_jsonb(vals), 'count', n) evidence,
  CASE WHEN :cve THEN 90 ELSE least(90, 40 + 10 * least(n, 4) + CASE WHEN cross_source THEN 10 ELSE 0 END) END confidence
FROM pairs
"""

_SAME_PREFIX = """
SELECT least(x.id, y.id) a, greatest(x.id, y.id) b, x.provider_id pa, y.provider_id pb,
       'Both concern ' || p.prefix || ' and began within 24 hours' reason,
       jsonb_build_object('prefix', p.prefix, 'hours_apart',
         round(abs(extract(epoch FROM x.started_at - y.started_at)) / 3600, 1)) evidence, 70 confidence
FROM intel_events x
JOIN bgp_events bx ON bx.event_id = x.id
JOIN intel_events y ON y.id > x.id AND y.started_at BETWEEN x.started_at - interval '24 hours' AND x.started_at + interval '24 hours'
JOIN bgp_events byy ON byy.event_id = y.id AND bx.prefixes && byy.prefixes
CROSS JOIN LATERAL (SELECT min(v::text) prefix FROM unnest(bx.prefixes) v WHERE v = ANY(byy.prefixes)) p
WHERE x.started_at > now() - interval '30 days'
"""

# Different kinds of event on one network close in time. Same-kind pairs are usually just repeats.
_SAME_NETWORK = """
SELECT DISTINCT ON (least(x.id, y.id), greatest(x.id, y.id))
       least(x.id, y.id) a, greatest(x.id, y.id) b, x.provider_id pa, y.provider_id pb,
       'Both involve AS' || ex.asn || ' and overlap in time. This can be coincidence' reason,
       jsonb_build_object('asn', ex.asn, 'first_start', least(x.started_at, y.started_at),
         'second_start', greatest(x.started_at, y.started_at)) evidence, 45 confidence
FROM intel_events x
JOIN event_asns ex ON ex.event_id = x.id AND ex.role <> 'on_leak_path'
JOIN event_asns ey ON ey.asn = ex.asn AND ey.role <> 'on_leak_path'
JOIN intel_events y ON y.id = ey.event_id AND y.category > x.category
WHERE x.started_at > now() - interval '30 days' AND y.started_at > now() - interval '30 days'
  AND x.started_at - interval '2 hours' <= coalesce(y.ended_at, y.started_at + interval '6 hours')
  AND y.started_at - interval '2 hours' <= coalesce(x.ended_at, x.started_at + interval '6 hours')
ORDER BY least(x.id, y.id), greatest(x.id, y.id), ex.asn
"""


def run(db: Session) -> int:
    changed = 0
    plan: list[tuple[str, str, dict[str, Any]]] = [
        ("provider_link", _PROVIDER_LINK, {}),
        ("shared_cve", _SHARED, {"cve": True, "common": COMMON}),
        ("shared_indicator", _SHARED, {"cve": False, "common": COMMON}),
        ("same_prefix", _SAME_PREFIX, {}),
        ("same_network_time", _SAME_NETWORK, {}),
    ]
    for rule, query, params in plan:
        changed += db.execute(text(_INSERT.format(query=query)), {"rule": rule, **params}).rowcount  # type: ignore[attr-defined]
    return changed
