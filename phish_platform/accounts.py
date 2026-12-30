"""Creating accounts and organisations."""
from __future__ import annotations

from email_validator import EmailNotValidError, validate_email
from fastapi import HTTPException
from sqlalchemy import select
from sqlalchemy.orm import Session

from phish_hunter.demo import TARGETS

from .models import Brand, Membership, Organization, User
from .security import check_password_rules, hash_password


def clean_email(value: str) -> str:
    try:
        return validate_email(value, check_deliverability=False).normalized.lower()
    except EmailNotValidError as exc:
        raise HTTPException(422, {"message": "Enter a valid email address.", "fields": {"email": str(exc)}}) from exc


def create_user(db: Session, email: str, name: str, password: str) -> User:
    email = clean_email(email)
    check_password_rules(password, email)
    if db.scalar(select(User.id).where(User.email == email)):
        raise HTTPException(409, {"message": "An account with this email already exists. Sign in instead.",
                                  "fields": {"email": "Already registered."}})
    user = User(email=email, name=name.strip(), password_hash=hash_password(password))
    db.add(user)
    db.flush()
    return user


def create_organization(db: Session, user: User, name: str, *, demo: bool = False) -> Organization:
    org = Organization(name=name.strip(), is_demo=demo)
    db.add(org)
    db.flush()
    db.add(Membership(org_id=org.id, user_id=user.id, role="admin"))
    if demo:
        db.add_all(Brand(org_id=org.id, name=label, primary_domain=domain, description="Fictional brand for the demo.")
                   for domain, label in TARGETS.items())
    db.flush()
    return org


def create_account(db: Session, email: str, name: str, password: str, organization: str) -> tuple[User, Organization]:
    user = create_user(db, email, name, password)
    return user, create_organization(db, user, organization)
