# Development

You need Python 3.12 or newer with [uv](https://docs.astral.sh/uv/), Node 22, PostgreSQL and Redis.

Start only the databases. They need open ports, which the normal setup does not have:

```
docker run -d --name radar-pg -p 5432:5432 -e POSTGRES_USER=radar -e POSTGRES_PASSWORD=radar -e POSTGRES_DB=radar postgres:17-alpine
docker run -d --name radar-redis -p 6379:6379 redis:7-alpine
docker exec radar-pg createdb -U radar radar_test
```

Backend, each line in its own terminal inside `backend`:

```
uv sync
uv run alembic upgrade head
uv run python -m app.cli bootstrap
uv run uvicorn app.main:app --reload
uv run celery -A app.worker worker --concurrency 2
uv run celery -A app.worker beat
uv run python -m app.stream
```

On Windows add `--pool solo` to the worker, because Celery cannot fork there. The stream service needs Linux, so use Docker for it.

Frontend, inside `frontend`:

```
npm install
npm run dev
```

Open <http://localhost:5173>.

## Checks

| Inside | Command |
|---|---|
| `backend` | `uv run ruff check .`, `uv run ruff format --check .`, `uv run mypy`, `uv run pytest`, `uv run alembic check` |
| `backend` | `uv run pytest -m live` calls the real services that need no key |
| `frontend` | `npm run lint`, `npm run typecheck`, `npm test`, `npm run build` |

The tests erase the database `radar_test`. Use another with `TEST_DATABASE_URL` and `TEST_REDIS_URL`. The values in `tests/payloads.py` are invented and exist only for tests.

New migration: `uv run alembic revision --autogenerate -m "what changed"`.

Rebuild the map data: get `countries-50m.json` from the npm package `world-atlas`, then `uv run python scripts/build_geo.py countries-50m.json`.
