# Architecture

```mermaid
flowchart LR
  subgraph Sources
    CF[Cloudflare Radar]
    RIS[RIPE RIS]
    LIVE[RIS Live stream]
    CISA
    OTX
    AB[AbuseIPDB]
  end
  B[Scheduler] -->|what is due| Q[(Redis queue)]
  Q --> W[Workers]
  CF & RIS & CISA & OTX & AB --> W
  LIVE --> S[Stream service]
  W & S -->|validate, normalize, store| DB[(PostgreSQL)]
  W -->|correlate, detect anomalies| DB
  W & S -->|what changed| P[(Redis pub/sub)]
  DB --> API[FastAPI]
  P --> API
  API -->|REST and WebSocket| N[nginx] --> UI[React]
```

## Services

| Service | Job |
|---|---|
| `web` | nginx. Serves the interface and passes `/api` to the backend |
| `api` | FastAPI. Reads the database, handles sign-in, notes, reports and live updates |
| `worker` | Celery. Collects datasets, then runs correlation and anomaly detection |
| `scheduler` | Celery beat. Every 15 seconds it asks the database which datasets are due |
| `stream` | Follows RIS Live for the networks on the watch list |
| `migrate` | Runs once at start. Upgrades the tables and creates the first administrator |
| `postgres`, `redis` | Storage. Queue, rate limits, locks, cache and pub/sub |

## Path of a record

1. **Collect.** A module in `app/providers` calls one source with its own key, rate limit, timeout and retries. The limit is counted in Redis, so all workers share it.
2. **Validate and normalize.** Each record becomes one of the types in `app/records.py`. Times become UTC, countries must be real ISO codes, private addresses are refused. A record that does not fit is counted as rejected and never guessed.
3. **Store.** `app/ingest.py` writes by source and source ID, so collecting twice changes nothing. If a source changes a record, the old and new values are kept. The raw answer is stored once with its SHA-256.
4. **Enrich.** Reported addresses get their network from RIPEstat.
5. **Correlate.** `app/engine/correlate.py` links events that share indicators, vulnerabilities, a provider reference, or a network and time. A shared country alone is never a link.
6. **Detect.** `app/engine/stats.py` compares each series with its own past. Findings are stored with the numbers used.
7. **Serve.** The API reads only the database. Two places call a provider on request: indicator checks and network pages. Both accept only validated values and use a fixed host.

A failure in one dataset is recorded in `provider_health` and does not stop the others.

## Anomaly detection

| Method | Baseline | Used for |
|---|---|---|
| Rolling | Mean and standard deviation of the 72 points before | Routing data |
| Seasonal | Same hour on earlier days | Traffic and attack activity |
| Level change | The latest 6 points against the 72 before them | Slow shifts |

A finding needs 4 standard deviations **and** a change of 20%. Routing series also need at least 20 more or fewer updates in an hour, because quiet networks vary a lot in percent. Both can be changed in Settings. Points already flagged are left out of later baselines.

## Confidence of indicators

Reports by independent providers raise the confidence. Several authors on the same provider add a little. The calculation is written next to each score. The weights are chosen by hand and not measured against labelled data.

## Security

- Passwords use Argon2id. Sessions are random tokens in an HttpOnly cookie. The database holds only their hash.
- Every change needs an `Origin` header of this site. The WebSocket checks it too.
- Notes, statuses, users and the audit log belong to one organization. Threat data is shared by all.
- Links from providers are kept only if they are http or https. Redirects from providers are not followed.
- CSV cells that start like a formula are escaped. Errors show a reference number and no details.
- Containers run without root rights, without Linux capabilities and, for the backend, on a read-only disk.

## Choices

- **The database decides what is due**, not the Celery schedule. A restart never skips or repeats a collection.
- **SQLAlchemy is used synchronously.** Most time goes into queries and not into waiting for many connections.
- **The base map is a local file** from Natural Earth. No map service learns what you look at.
- **Times of an event come from the source.** The time this platform first saw it is kept apart.
