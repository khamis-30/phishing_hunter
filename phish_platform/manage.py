"""Commands to run and look after the platform."""
from __future__ import annotations

import argparse
import getpass
import os
import sys
from pathlib import Path

from .config import settings
from .logs import configure


def alembic_config():
    from alembic.config import Config

    here = Path(__file__).parent
    config = Config(str(here / "alembic.ini"))
    config.set_main_option("script_location", str(here / "migrations"))
    return config


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="phish-hunter-platform", description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("migrate", help="create or update the database tables")
    api = commands.add_parser("api", help="run the web API")
    api.add_argument("--host", default="127.0.0.1")
    api.add_argument("--port", type=int, default=8000)
    api.add_argument("--workers", type=int, default=1)
    commands.add_parser("worker", help="run background scans")
    commands.add_parser("health", help="exit 0 if a worker reported in during the last minute")
    admin = commands.add_parser("create-admin", help="create an account and its organization")
    admin.add_argument("email")
    admin.add_argument("--name", default="Administrator")
    admin.add_argument("--organization", default="My organization")
    args = parser.parse_args(argv)
    configure(settings().log_level)

    if args.command == "migrate":
        from alembic import command
        command.upgrade(alembic_config(), "head")
    elif args.command == "api":
        import uvicorn
        # Only the reverse proxy may say who the visitor is.
        uvicorn.run("phish_platform.api.app:app", host=args.host, port=args.port, workers=args.workers,
                    log_config=None, server_header=False, proxy_headers=True,
                    forwarded_allow_ips=os.environ.get("PH_TRUSTED_PROXIES", "127.0.0.1"))
    elif args.command == "worker":
        from .worker import Worker
        Worker().run()
    elif args.command == "health":
        from datetime import timedelta

        from sqlalchemy import func, select

        from .db import new_session
        from .models import WorkerBeat, utcnow
        with new_session() as db:
            last = db.scalar(select(func.max(WorkerBeat.at)))
        return 0 if last and last > utcnow() - timedelta(minutes=1) else 1
    elif args.command == "create-admin":
        from fastapi import HTTPException

        from .accounts import create_account
        from .db import new_session
        password = os.environ.get("PH_ADMIN_PASSWORD") or getpass.getpass("Password: ")
        with new_session() as db:
            try:
                create_account(db, args.email, args.name, password, args.organization)
                db.commit()
            except (HTTPException, ValueError) as exc:
                print(f"error: {getattr(exc, 'detail', exc)}", file=sys.stderr)
                return 2
        print(f"created {args.email}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
