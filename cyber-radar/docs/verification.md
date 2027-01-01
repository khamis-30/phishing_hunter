# What was tested and what was not

State on 1 January 2027.

## Tested

| What | How |
|---|---|
| Backend | 131 automated tests: every provider module, duplicates, change history, workers, API, WebSocket, roles, organization separation, correlation, anomalies, reports |
| Interface | Type check, lint and unit tests, and every page opened in a real browser at desktop and phone width. Sign-in, search, filters, notes, status, exports, watch list and settings were clicked through |
| Local Docker stack | All services start healthy |
| CISA | Real data: 1,883 exploited vulnerabilities, 240 advisories and the alert feed from cisa.gov |
| RIPE RIS | Real data: origins and RPKI state of the watched networks, their update activity, and routing visibility of 231 countries |
| RIPE RIS Live | Real updates received and stored over the live stream |
| Production stack | Started with HTTPS, using a local certificate for `localhost` |
| Backup and restore | Both commands in the deployment guide |

## Tested only against prepared answers

These need a key, which did not exist during development. The answers in the tests follow the official documentation, but the first run with a real key is still a first run.

- Cloudflare Radar
- AlienVault OTX
- AbuseIPDB

The automated job "Real providers" calls CISA, RIPEstat and RIS Live, which need no key.

## Not tested

- A public domain with a certificate from Let's Encrypt
- Load with many users
- How accurate the anomaly thresholds and indicator scores are. They are chosen by hand and not measured against labelled data
