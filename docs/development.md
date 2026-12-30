# Development

You need Python 3.10 or newer, Node 22 and Docker for the database. On Windows, use `.venv\Scripts\activate` and `$env:NAME = "value"` in PowerShell where this page shows `. .venv/bin/activate` and `export NAME=value`.

## Database

```sh
docker run -d --name phish-db -p 127.0.0.1:5432:5432 \
  -e POSTGRES_USER=phish -e POSTGRES_DB=phish -e POSTGRES_PASSWORD=phish-hunter-local-only postgres:17
docker exec phish-db createdb -U phish phish_test
```

The default settings use this name and password. Production refuses to start with them.

## Run the parts

```sh
python3 -m venv .venv && . .venv/bin/activate
pip install -e ".[platform,dev]"
phish-hunter-platform migrate
```

Then one terminal for each:

```sh
export PH_PUBLIC_URL=http://localhost:5173
phish-hunter-platform api
```
```sh
phish-hunter-platform worker
```
```sh
cd frontend && npm ci && npm run dev     # http://localhost:5173, passes /api to port 8000
```

## Tests

| What | Command |
|---|---|
| Engine | `pytest --ignore=tests/platform` |
| Platform, on a real database that it empties | `export PH_TEST_DATABASE_URL=postgresql+psycopg://phish:phish-hunter-local-only@localhost:5432/phish_test`, then `pytest tests/platform` |
| Real providers | `pytest -m live` |
| Python lint | `ruff check .` |
| Interface | in `frontend`: `npm test`, `npm run typecheck`, `npm run format:check` |
| Whole app in a browser | `docker compose up -d --build --wait`, then in `frontend`: `npx playwright install chromium` and `npm run e2e` |

Engine and platform tests use recorded or fictional provider answers. They show that the code handles those answers, not that the providers behave that way today. Only the live tests do that.

## Change the database

Edit `phish_platform/models.py`, then:

```sh
alembic -c phish_platform/alembic.ini revision --autogenerate -m "what changed"
phish-hunter-platform migrate
```

Read the generated file before you commit it.

## Change the scoring

Weights and ceilings are in `ScoringConfig` in `phish_hunter/score.py`. To try others without a code change, pass a JSON file with `--scoring` or `PH_SCORING_FILE`. If you change the rules in the code, raise `SCORING_VERSION`, which is stored with every score.

## Dependencies

The Docker image installs `requirements.lock`, which pins every package with its hash. Refresh it with:

```sh
pip install uv
uv pip compile pyproject.toml --extra platform --python-version 3.13 --generate-hashes -o requirements.lock
```
