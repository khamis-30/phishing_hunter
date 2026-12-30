# Deployment

This runs everything on one Linux server with automatic HTTPS. The Compose files have been checked and the base stack is tested on every pull request. The HTTPS layer needs a public domain, so it has not been run end to end.

## First start

1. Point a domain at the server, and open ports 80 and 443.
2. Install Docker with the Compose plugin, and clone the repository.
3. Copy `.env.example` to `.env` and set:
   ```
   POSTGRES_PASSWORD=<48 random letters and digits>
   PH_DOMAIN=phish-hunter.yourcompany.com
   PH_ALLOW_REGISTRATION=false
   ```
4. Start it:
   ```sh
   docker compose -f compose.yaml -f compose.prod.yaml up -d --build --wait
   ```
5. Create the first account. It asks for a password:
   ```sh
   docker compose exec api phish-hunter-platform create-admin you@yourcompany.com --organization "Your company"
   ```

Caddy gets and renews the certificate. In production the app refuses to start with a sample password or without HTTPS.

If you already have a proxy that handles HTTPS, run only `compose.yaml` with `PH_ENV=production` and `PH_PUBLIC_URL=https://…`, and send traffic to `127.0.0.1:8080`.

## Check on it

- `https://your-domain/api/health/ready` fails if the database is down, and shows whether a worker is running.
- `docker compose ps` shows the health of each part.
- `docker compose logs -f worker` shows scans as JSON lines.

## Back up and restore

```sh
docker compose exec -T db pg_dump -U phish -Fc phish > phish-$(date +%F).dump
docker compose stop api worker
docker compose exec -T db pg_restore -U phish -d phish --clean --if-exists < phish-2026-01-31.dump
docker compose start api worker
```

Keep copies on another machine, and try a restore before you need one. All data is in the database.

## Upgrade

Back up first, then:

```sh
git pull
docker compose -f compose.yaml -f compose.prod.yaml up -d --build --wait
```

Database changes run before the new version starts. Workers get 30 seconds to stop, and an interrupted scan starts again by itself.

## Grow

Raise `PH_WORKER_SCANS`, or run more workers with `--scale worker=3`. Limits for outside providers apply per worker, so more workers send more requests to crt.sh and RDAP. Two or three is a sensible most.

History is kept for the period set under **Settings > Organization**. The latest view of each domain always stays.
