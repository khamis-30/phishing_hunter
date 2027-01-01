# Global Cyber Threat Radar

**Global Visibility. Real-Time Intelligence. Cyber Threat Awareness.**

Cyber Radar collects public threat intelligence from six sources, puts it into one data model, links related records and shows the result on a map, in charts and in reports. Every record keeps its source, its time and a label that says how certain it is.

| | |
|---|---|
| **Backend** | Python, FastAPI, SQLAlchemy, Alembic, PostgreSQL, Redis, Celery |
| **Frontend** | React, TypeScript, Tailwind CSS, Radix UI (shadcn style), MapLibre, Recharts |
| **Sources** | Cloudflare Radar, RIPE RIS, RIPE RIS Live, CISA, AlienVault OTX, AbuseIPDB |

![Overview page with real CISA data](docs/images/overview.png)

![BGP page with real RIPE data](docs/images/bgp.png)

## Run it

You need [Docker Desktop](https://www.docker.com/products/docker-desktop/).

**Windows PowerShell**

```powershell
cd cyber-radar
copy .env.example .env
docker compose up --build -d
docker compose logs migrate
```

**macOS and Linux**

```bash
cd cyber-radar
cp .env.example .env
docker compose up --build -d
docker compose logs migrate
```

The last command prints the administrator's email and a random password. Open <http://localhost:8090> and sign in. CISA and RIPE data appears within a few minutes.

To set a new password later:

```
docker compose exec api python -m app.cli reset-password admin@example.com
```

To stop: `docker compose down`. To stop and delete all data: `docker compose down -v`.

## Add the free API keys

CISA and RIPE need no key. The other three do, and without it their pages say "Needs an API key" and stay empty. Open `.env` (`notepad .env`), fill in what you have, then run `docker compose up -d` again.

| Variable | Where to get it | What it adds |
|---|---|---|
| `CLOUDFLARE_API_TOKEN` | [API tokens](https://dash.cloudflare.com/profile/api-tokens), custom token with **Account, Radar, Read** | Attack activity, outages, traffic anomalies, BGP hijacks and leaks |
| `OTX_API_KEY` | [OTX settings](https://otx.alienvault.com/settings) | Community threat reports and indicators. Only pulses your OTX account subscribes to are collected |
| `ABUSEIPDB_API_KEY` | [AbuseIPDB API](https://www.abuseipdb.com/account/api) | Most reported IP addresses and reputation lookups |

Keys stay in the backend. The browser never receives them.

## What it does

- **Global Threat Map** with clusters, filters, country shading, a timeline and event details
- **Attack intelligence** for the network layer (L3/L4) and the application layer (L7)
- **BGP intelligence**: possible hijacks, route leaks, RPKI state, a watch list followed live, and lookups by ASN or prefix
- **Internet outages** with cause, extent and history
- **Threat intelligence**: addresses, domains, URLs, hashes and CVEs, scored by how many independent sources agree
- **Explained correlation**: every link between two events states its reason and evidence
- **Statistical anomaly detection** that shows baseline, observed value, difference and threshold
- **Investigation**: status, review flag and notes, private to each organization
- **Reports** as PDF, HTML, CSV and JSON with sources, method and limitations
- **Live updates** in the browser, roles (viewer, analyst, admin), audit log and source health

## How to read the labels

| Label | Meaning |
|---|---|
| Confirmed | The source states it as an established fact, such as CISA's list of exploited vulnerabilities |
| Provider reported | A provider published it. This platform did not check it |
| Detected anomaly | This platform calculated it from source data. It is not evidence of an attack |
| Indicator | Shared threat intelligence. A lead, not a verdict |
| Unverified | Detected automatically and not checked, or reported with low confidence |
| Historical | Ended more than 7 days ago |

The map shows countries because that is all the sources report. A marker never means an exact place, and the country of an address is not the identity of an attacker. Cloudflare attack charts show relative activity, not a number of attacks.

## Develop and test

See [docs/development.md](docs/development.md). In short, `uv run pytest` in `backend` and `npm test` in `frontend`. Tests use prepared answers and never call a provider. `uv run pytest -m live` calls the real services that need no key.

## More

- [Architecture](docs/architecture.md)
- [Data sources, limits and licences](docs/data-sources.md)
- [Production deployment](docs/deployment.md)
- [What was tested and what was not](docs/verification.md)

Cloudflare Radar data is licensed CC BY-NC 4.0, so commercial use needs Cloudflare's permission.
