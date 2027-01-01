"""Maintenance commands: python -m app.cli bootstrap | create-user | create-organization | collect"""

import argparse
import getpass
import secrets

from pydantic import EmailStr, TypeAdapter
from sqlalchemy import delete, select

from . import pipeline
from .config import get_settings
from .db import session_scope
from .models import Organization, Role, User, UserSession
from .security import MIN_PASSWORD, hash_password


def bootstrap() -> None:
    """Seed reference data and create the first administrator if there are no users."""
    s = get_settings()
    with session_scope() as db:
        pipeline.seed(db)
    pipeline.refresh_readiness()
    with session_scope() as db:
        if db.scalar(select(User.id).limit(1)):
            return
        email = TypeAdapter(EmailStr).validate_python(s.admin_email or "admin@example.com").lower()
        password = s.admin_password.get_secret_value()
        generated = not password
        if generated:
            password = secrets.token_urlsafe(15)
        elif len(password) < MIN_PASSWORD:
            raise SystemExit(f"ADMIN_PASSWORD needs at least {MIN_PASSWORD} characters")
        org = Organization(name=s.organization_name)
        db.add(org)
        db.flush()
        db.add(
            User(
                organization_id=org.id,
                email=email,
                name="Administrator",
                role=Role.ADMIN,
                password_hash=hash_password(password),
            )
        )
    print("=" * 60)
    print(f"  Administrator created: {email}")
    print(f"  Password: {password}" if generated else "  Password: the value of ADMIN_PASSWORD")
    print("  Change it in Settings after the first sign-in.")
    print("=" * 60, flush=True)


def create_user(email: str, role: str, organization: str) -> None:
    password = getpass.getpass("Password: ")
    if len(password) < MIN_PASSWORD:
        raise SystemExit(f"The password needs at least {MIN_PASSWORD} characters")
    with session_scope() as db:
        org = db.scalar(select(Organization).where(Organization.name == organization))
        if not org:
            raise SystemExit("No such organization")
        db.add(
            User(
                organization_id=org.id,
                email=TypeAdapter(EmailStr).validate_python(email).lower(),
                role=Role(role),
                password_hash=hash_password(password),
            )
        )


def reset_password(email: str) -> None:
    """Set a new random password and sign the user out everywhere."""
    password = secrets.token_urlsafe(15)
    with session_scope() as db:
        user = db.scalar(select(User).where(User.email == email.lower()))
        if not user:
            raise SystemExit("No user with this email")
        user.password_hash = hash_password(password)
        db.execute(delete(UserSession).where(UserSession.user_id == user.id))
    print(f"New password for {email}: {password}")


def main() -> None:
    parser = argparse.ArgumentParser(prog="python -m app.cli")
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("bootstrap")
    user = sub.add_parser("create-user")
    user.add_argument("email")
    user.add_argument("--role", choices=[r.value for r in Role], default="viewer")
    user.add_argument("--organization", default=get_settings().organization_name)
    org = sub.add_parser("create-organization")
    org.add_argument("name")
    run = sub.add_parser("collect")
    run.add_argument("provider")
    run.add_argument("dataset")
    reset = sub.add_parser("reset-password")
    reset.add_argument("email")
    a = parser.parse_args()
    if a.command == "bootstrap":
        bootstrap()
    elif a.command == "create-user":
        create_user(a.email, a.role, a.organization)
    elif a.command == "reset-password":
        reset_password(a.email)
    elif a.command == "create-organization":
        with session_scope() as db:
            db.add(Organization(name=a.name))
    else:
        print(pipeline.collect(a.provider, a.dataset))


if __name__ == "__main__":
    main()
