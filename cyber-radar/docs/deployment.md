# Production deployment

You need a server with Docker, 2 GB of memory and a domain that points to it. Ports 80 and 443 must be open.

1. Copy `.env.example` to `.env` and set:

   ```
   DOMAIN=radar.example.com
   ADMIN_EMAIL=you@example.com
   POSTGRES_PASSWORD=<long random letters and digits>
   ```

   Set `POSTGRES_PASSWORD` before the first start. PostgreSQL stores it then and ignores later changes.

2. Start:

   ```
   docker compose -f compose.yaml -f compose.prod.yaml up -d --build
   docker compose -f compose.yaml -f compose.prod.yaml logs migrate
   ```

Caddy requests the certificate by itself. In production the backend refuses to start without HTTPS and secure cookies.

## Operate

| Task | Command (add both `-f` options in production) |
|---|---|
| State of all services | `docker compose ps` |
| Logs (JSON, rotated at 3 x 10 MB) | `docker compose logs -f api worker` |
| Update | `git pull`, then `docker compose up -d --build`. Migrations run first |
| Backup | `docker compose exec -T postgres pg_dump -U radar -Fc -f /tmp/radar.dump radar`, then `docker compose cp postgres:/tmp/radar.dump .` |
| Restore | `docker compose cp radar.dump postgres:/tmp/radar.dump`, then `docker compose exec postgres pg_restore -U radar -d radar --clean --if-exists /tmp/radar.dump` |
| New organization | `docker compose exec api python -m app.cli create-organization "Name"` |
| New user there | `docker compose exec api python -m app.cli create-user a@b.com --role admin --organization "Name"` |
| Collect one dataset now | `docker compose exec worker python -m app.cli collect cisa kev` |

`/healthz` says the process runs. `/readyz` also checks PostgreSQL and Redis. Both are only reachable inside the Docker network.

## Scale

Raise `WORKER_CONCURRENCY` in `.env`, or run `docker compose up -d --scale worker=3`. Run one `scheduler` and one `stream` only. A lock stops two workers from collecting the same dataset.

## Data kept

Raw answers 14 days, single BGP updates 7 days, change history one year. Change them with `RAW_RETENTION_DAYS`, `BGP_UPDATE_RETENTION_DAYS` and `OBSERVATION_RETENTION_DAYS`. Events and indicators are kept.
