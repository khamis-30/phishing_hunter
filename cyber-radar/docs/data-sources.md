# Data sources

| Source | Datasets | Interval | Key |
|---|---|---|---|
| Cloudflare Radar | Attacks L3 and L7, traffic, anomalies, outages, hijacks, leaks | 10 to 30 min | Free token |
| RIPE RIS (RIPEstat) | Origin and RPKI, update activity, country visibility | 3 to 12 h | None |
| RIPE RIS Live | BGP updates of watched networks | Live stream | None |
| CISA | Exploited vulnerabilities, advisories (CSAF), alerts | 1 to 2 h | None |
| AlienVault OTX | Subscribed pulses and their indicators | 30 min | Free key |
| AbuseIPDB | Blacklist, address checks | 6 h and on request | Free key |

"Near real time" and "periodic" in the interface refer to these intervals. Only RIS Live is a live stream.

## Limits of each source

- **Cloudflare Radar** sees traffic that reaches Cloudflare. Attack and traffic series are scaled to their own peak, so they show shape and not volume. Shares are percentages of what Cloudflare saw. Hijack confidence 8 and above counts as high, 4 to 7 as medium. Lower ones are labelled unverified.
- **RIPE RIS** sees routes from its own collectors. Country figures group address space by registration.
- **RIS Live** covers only the watch list. A different origin is reported after three peers see it, and is called an origin change and never a hijack.
- **CISA** describes vulnerabilities, not attacks, and gives no location. If cisa.gov refuses automated requests, the catalogue is read from CISA's own GitHub mirror and the source shows "Partly working".
- **OTX** pulses can be published by anyone and sometimes list harmless addresses.
- **AbuseIPDB** is built from user reports. Shared and reassigned addresses can carry someone else's history.

## Rate limits used here

| Source | Provider limit | This application |
|---|---|---|
| AbuseIPDB free plan | 5 blacklist and 1,000 check requests a day | 4 blacklist requests a day, checks on request |
| OTX | 10,000 requests an hour with a key | Far below |
| RIPEstat | 8 at a time. Registration above 1,000 a day | Under 1,000 a day with the default watch list, because network lookups are spread out (`ENRICHMENT_BATCH`, 15 an hour) |

If you run more than one copy, or add many networks, set your own `RIPESTAT_SOURCEAPP` and tell RIPE about it.

## Licences

- Cloudflare Radar: [CC BY-NC 4.0](https://creativecommons.org/licenses/by-nc/4.0/). Not for commercial use without permission.
- CISA: public domain in the United States.
- RIPE NCC, OTX and AbuseIPDB: see their terms of service. Attribution appears on every event and report.
- Borders: [Natural Earth](https://www.naturalearthdata.com/), public domain. Borders follow that dataset and are not a political statement.

## Add a source

1. Write `app/providers/<name>.py` with a `SPEC` like the others. It yields `Batch` objects.
2. Add it to `PROVIDERS` in `app/providers/registry.py`.
3. Add an example answer to `tests/payloads.py`. The general tests then cover collection and duplicates.
