# Architecture

## Parts

```mermaid
flowchart TB
  subgraph host[One server, Docker Compose]
    web[web: Nginx<br/>built interface, security headers, proxy]
    api[api: FastAPI<br/>accounts, data, reports]
    worker[worker<br/>scans, schedules, clean-up]
    db[(db: PostgreSQL)]
    migrate[migrate: runs once<br/>Alembic]
  end
  browser[Browser] -->|HTTP| web
  web -->|/api| api
  api <--> db
  worker <--> db
  migrate --> db
  worker -->|HTTPS| providers[crt.sh, RDAP, DNS over HTTPS, VirusTotal if set]
  worker -->|GET only| sites[Suspicious sites]
```

The database network has no route to the internet. Only `web` publishes a port.

| Folder | Contents |
|---|---|
| `phish_hunter/` | Detection engine and command line. Knows nothing about the platform |
| `phish_platform/` | Database models, API, worker, migrations |
| `frontend/` | React interface, component tests and browser test |
| `deploy/` | Nginx image and settings |

## Data flow

```mermaid
flowchart LR
  brand[Brand settings] --> gen[Generated names]
  brand --> ct[Names in certificate logs]
  gen --> dns{In DNS?}
  ct --> dns
  dns -->|no| gone[Dropped]
  dns -->|yes| ev[Registration, certificates, front page]
  ev --> score[Score with reasons]
  score --> snap[JSON snapshot]
  snap --> tables[(Domains, observations, evidence)]
  snap --> reports[HTML, PDF, JSON]
  tables --> cmp[Changes since the last scan]
```

One JSON snapshot per scan feeds the tables, the reports and the comparison, so they cannot disagree.

## Scan workflow

```mermaid
stateDiagram-v2
  [*] --> queued: person or schedule
  queued --> running: a worker claims it
  queued --> cancelled: cancel
  running --> completed
  running --> partial: a source failed
  running --> cancelled: cancel, at the next check
  running --> failed: error or time limit
  running --> queued: worker died, up to 3 attempts
  failed --> [*]
  partial --> [*]
  completed --> [*]
  cancelled --> [*]
```

A retry makes a new scan that points at the old one, so history is never rewritten. A running scan goes through eight stages: domain generation, Certificate Transparency discovery, DNS resolution, registration intelligence, certificate analysis, website inspection, risk scoring and report generation. Progress is counted from finished work, not estimated from time.

If a source fails, the names seen before are not marked as gone, because missing evidence is not evidence of a change.

## Database

```mermaid
erDiagram
  organizations ||--o{ memberships : has
  users ||--o{ memberships : has
  users ||--o{ login_sessions : opens
  organizations ||--o{ invitations : sends
  organizations ||--o{ audit_events : records
  organizations ||--o{ brands : protects
  brands ||--o{ brand_domains : "owns or trusts"
  brands ||--o{ scans : "is scanned by"
  scans ||--o{ scan_reports : stores
  brands ||--o{ domains : "is imitated by"
  domains ||--|| investigations : "is worked on in"
  domains ||--o{ notes : has
  domains ||--o{ domain_events : has
  domains ||--o{ observations : "is seen in"
  scans ||--o{ observations : makes
  observations ||--o{ dns_observations : has
  observations ||--o{ certificate_observations : has
  observations ||--o| risk_assessments : "is scored by"
  risk_assessments ||--o{ evidence : "is explained by"
  brands { uuid id PK
    uuid org_id FK
    text primary_domain }
  scans { uuid id PK
    uuid org_id FK
    text status
    timestamp heartbeat_at }
  domains { uuid id PK
    uuid org_id FK
    text name
    int score }
  observations { uuid id PK
    uuid domain_id FK
    uuid scan_id FK
    json website }
```

Three small tables stand alone: cached provider answers, rate counters and worker heartbeats. The schema lives in `phish_platform/models.py`, and changes go through Alembic.

`domains` holds the latest view for fast lists. `observations` and the tables under it hold what each scan saw.

## Decisions

**PostgreSQL is the queue. There is no Redis or Celery.** Scans are few and long. Workers claim them with `SELECT … FOR UPDATE SKIP LOCKED`, which gives each scan to one worker, and a scan's state and its results are saved in the same database. A broker would add a service to run and a second place for state to go wrong. If scans were ever short and numerous, this would be worth revisiting.

**Tenants are separated twice.** Every query filters on the organization of the signed-in session. Composite foreign keys also stop a scan or domain from pointing at another organization's brand.

**Demo data cannot mix with real data.** A demo organization is marked in the database, and its scans only ever use the built-in fictional source. Real organizations cannot add reserved endings such as `.example`.

**Scoring is a fixed set of rules.** The same evidence always gives the same score. Related signals share a ceiling so one fact is not counted several times. There is no machine learning, because there is no labelled data to train or test it with.
