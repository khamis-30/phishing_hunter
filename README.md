# Phish-Hunter

**Detect. Investigate. Protect.**

Phish-Hunter finds domains that imitate a brand, checks which are in use, and explains how risky each one is. It has two parts that share one detection engine:

- a **web platform** for teams, with brands, background scans, cases, history and reports
- a **command-line tool** for a single scan, with no database

![Overview page with counts, a chart of new domains and the latest suspicious names](docs/images/overview.png)

The screenshots show the built-in demo. Its brands and domains are fictional.

## Features

- **15 ways to imitate a name:** typos, `rn` for `m`, Cyrillic and Greek letters, added words such as `login`, other endings, bit flips and more.
- **Certificate log search,** which finds names that no generator would guess.
- **Evidence from public sources:** DNS, registration data (RDAP), certificates and the site's front page. VirusTotal is optional.
- **Scores you can check.** Every point has a reason, and is marked as observed or inferred. Missing evidence lowers the confidence, never the score.
- **Background scans** with eight measured stages, cancel, retry, schedules and comparison between scans.
- **Cases** with status, assignee, notes and a timeline of what changed.
- **Reports** as HTML, PDF and JSON, and the threat list as CSV.
- **Separate organizations** with admin, analyst and viewer roles, invitations and an audit log.
- **Demo workspace** that is kept apart from real data and uses no network.

| | |
|---|---|
| ![Threat table with the changed letters marked](docs/images/threats.png) | ![Case page listing the reasons behind a score](docs/images/case.png) |
| ![Scan page with its eight stages](docs/images/scan.png) | ![HTML report](docs/images/report.png) |

## Run the platform

You need [Docker Desktop](https://www.docker.com/products/docker-desktop/), or Docker with Compose on Linux.

**Windows (PowerShell)**

```powershell
git clone https://github.com/khamis-30/phishing_hunter
cd phishing_hunter
copy .env.example .env
docker compose up --build
```

**macOS and Linux**

```sh
git clone https://github.com/khamis-30/phishing_hunter
cd phishing_hunter
cp .env.example .env
docker compose up --build
```

Open <http://localhost:8080>, create an account, and choose **Look around with demo data**. Change `POSTGRES_PASSWORD` in `.env` before the first start if you plan to keep the data. Stop with `docker compose down`. Adding `-v` also deletes the database.

Nothing to install: on GitHub choose **Code > Codespaces**, run the macOS and Linux commands from `cp` onwards, and open port 8080 from the **Ports** tab. This route has not been tested yet.

## Use the command line

Needs Python 3.10 or newer.

**Windows (PowerShell)**

```powershell
py -m venv .venv
.venv\Scripts\pip install -e ".[pdf]"
.venv\Scripts\phish-hunter demo --html demo.html --pdf demo.pdf
```

**macOS and Linux**

```sh
python3 -m venv .venv
.venv/bin/pip install -e '.[pdf]'
.venv/bin/phish-hunter demo --html demo.html --pdf demo.pdf
```

`demo` uses no network. The other commands, written without the `.venv` path:

```sh
phish-hunter names yourbrand.com                                 # only list the lookalike names
phish-hunter scan yourbrand.com --html today.html --json today.json
phish-hunter scan yourbrand.com --own yourbrand.net --compare today.json
phish-hunter scan yourbrand.com --no-fetch                       # do not visit any site
```

`--techniques`, `--tlds`, `--words` and `--limit` narrow or widen the search, `--scoring rules.json` changes the weights, and `phish-hunter scan --help` lists the rest.

## Configuration

Settings are environment variables. With Docker they go in `.env`.

| Variable | Default | Meaning |
|---|---|---|
| `POSTGRES_PASSWORD` | required | Database password. Letters and digits only |
| `PH_PORT` | `8080` | Port on your computer |
| `PH_PUBLIC_URL` | `http://localhost:8080` | Address people use. It goes into invitation links, and `https` turns on secure cookies |
| `PH_ALLOW_REGISTRATION` | `true` | `false` means new people need an invitation |
| `PH_VIRUSTOTAL_API_KEY` | empty | Turns on VirusTotal. Everything else works without it |
| `PH_WORKER_SCANS` | `2` | Scans one worker runs at once |
| `PH_SESSION_HOURS` | `12` | How long a sign-in lasts |

The full list is in [`phish_platform/config.py`](phish_platform/config.py).

## How it is built

| Part | Technology |
|---|---|
| Engine and CLI | Python, `idna`, Public Suffix List, ReportLab for PDF |
| API and worker | FastAPI, Pydantic, SQLAlchemy, Alembic |
| Database | PostgreSQL, also used as job queue, cache and rate limiter |
| Interface | React, TypeScript, Vite, Tailwind, Radix primitives in the shadcn/ui style, Recharts, Lucide |
| Delivery | Docker Compose, Nginx, GitHub Actions |

```mermaid
flowchart LR
  B[Browser] --> N[Nginx: interface and proxy]
  N --> A[API]
  A <--> P[(PostgreSQL)]
  W[Worker] <--> P
  W --> E[Detection engine]
  C[Command line] --> E
  E --> S[Public sources and suspicious sites]
```

Only the worker reaches the internet. The API never contacts a suspicious site.

- [Architecture](docs/architecture.md): data flow, database diagram, scan workflow and design decisions
- [API guide](docs/api.md)
- [Development](docs/development.md): run without Docker, database setup, tests
- [Deployment](docs/deployment.md): HTTPS, backups, upgrades
- [Security](docs/security.md): how hostile sites and accounts are handled

## Tests

```sh
pip install -e ".[platform,dev]"
pytest tests --ignore=tests/platform     # engine, no network or database needed
```

The platform, interface and browser tests are described in the [development guide](docs/development.md#tests). GitHub Actions runs all of them on every pull request, including the engine on Windows. A separate job asks the real providers, and is allowed to fail because they are sometimes down.

## Known limitations

- **Accuracy has not been measured.** The weights are chosen by hand and there is no labelled test set behind them, so no detection rate is claimed. A score is a lead to investigate, not proof.
- Only front pages are read, and scripts never run. A clone at `/login`, a page built by JavaScript, or one that hides from scanners can look harmless.
- crt.sh is often slow or overloaded, and can lag by weeks. Reports say when a source failed. Only names that begin with the brand are searched there.
- Registration data depends on the registry. Some country endings publish no date.
- The worker's own address is visible to the sites it visits. Turn page visits off for a brand to avoid that.
- There is no outgoing email. Invitations are links you pass on yourself, forgotten passwords cannot be reset from the sign-in page, and there are no alerts by email.
- Two-factor sign-in and single sign-on are not included.
- Request limits for outside providers apply per worker. Running several workers multiplies them.
