from __future__ import annotations

import secrets
import uuid
from datetime import timedelta
from typing import Literal

from fastapi import APIRouter, HTTPException, Query
from pydantic import BaseModel, Field
from sqlalchemy import func, select

from .. import accounts
from ..config import settings
from ..models import AuditEvent, Invitation, LoginSession, Membership, User, utcnow
from ..queue import enqueue
from ..security import Admin, Viewer, digest, limit
from .auth import Email, Name, _me

router = APIRouter(tags=["organization"])
RoleName = Literal["viewer", "analyst", "admin"]


class OrganizationIn(BaseModel):
    name: Name


class OrganizationPatch(BaseModel):
    name: Name | None = None
    retention_days: int | None = Field(None, ge=30, le=3650)


class Invite(BaseModel):
    email: Email
    role: RoleName


class RoleIn(BaseModel):
    role: RoleName


@router.get("/organization")
def show(ctx: Viewer) -> dict:
    org = ctx.org
    return {"id": org.id, "name": org.name, "is_demo": org.is_demo, "retention_days": org.retention_days,
            "created_at": org.created_at}


@router.patch("/organization")
def update(body: OrganizationPatch, ctx: Admin) -> dict:
    changes = body.model_dump(exclude_none=True)
    for key, value in changes.items():
        setattr(ctx.org, key, value)
    ctx.audit("organization.updated", ctx.org.name, **changes)
    ctx.db.commit()
    return show(ctx)


@router.post("/organizations", status_code=201)
def create(body: OrganizationIn, ctx: Viewer) -> dict:
    """A separate organization, for example for another client. Data is never shared between them."""
    if not settings().allow_registration:
        raise HTTPException(403, "New organizations are turned off on this server.")
    limit(ctx.db, f"org:{ctx.user.id}", 10, 86400)
    org = accounts.create_organization(ctx.db, ctx.user, body.name)
    ctx.session.org_id = org.id
    ctx.db.commit()
    return _me(ctx.db, ctx.user, org.id, ctx.session.csrf_token)


@router.post("/organizations/demo", status_code=201)
def create_demo(ctx: Viewer) -> dict:
    """Open this person's demo workspace, making it the first time. It holds only fictional data."""
    existing = ctx.db.scalar(select(Membership).join(Membership.org).where(
        Membership.user_id == ctx.user.id, accounts.Organization.is_demo))
    if existing:
        org_id = existing.org_id
    else:
        limit(ctx.db, f"org:{ctx.user.id}", 10, 86400)
        org = accounts.create_organization(ctx.db, ctx.user, "Demo workspace", demo=True)
        for brand in ctx.db.scalars(select(accounts.Brand).where(accounts.Brand.org_id == org.id)).all():
            enqueue(ctx.db, brand, user_id=ctx.user.id)
        org_id = org.id
    ctx.session.org_id = org_id
    ctx.db.commit()
    return _me(ctx.db, ctx.user, org_id, ctx.session.csrf_token)


@router.delete("/organizations/demo")
def delete_demo(ctx: Admin) -> dict:
    """Delete the demo workspace that is open, and go back to another organization."""
    if not ctx.org.is_demo:
        raise HTTPException(409, "Only a demo workspace can be deleted here.")
    other = ctx.db.scalar(select(Membership).where(Membership.user_id == ctx.user.id,
                                                   Membership.org_id != ctx.org_id))
    if other is None:
        raise HTTPException(409, "Create another organization first, so you still have one to use.")
    csrf, org = ctx.session.csrf_token, ctx.org
    ctx.session.org_id = other.org_id
    ctx.db.flush()
    ctx.db.delete(org)
    ctx.db.commit()
    return _me(ctx.db, ctx.user, other.org_id, csrf)


# --- people --------------------------------------------------------------------

@router.get("/members")
def members(ctx: Viewer) -> list[dict]:
    rows = ctx.db.scalars(select(Membership).join(Membership.user).where(Membership.org_id == ctx.org_id)
                          .order_by(User.name)).all()
    return [{"user_id": m.user_id, "name": m.user.name, "role": m.role, "joined_at": m.created_at,
             **({"email": m.user.email, "last_login_at": m.user.last_login_at} if ctx.role == "admin" else {})}
            for m in rows]


def _member(ctx, user_id: uuid.UUID) -> Membership:
    # Locking every admin row stops two admins from demoting each other at the same moment.
    admins = ctx.db.scalars(select(Membership).where(Membership.org_id == ctx.org_id, Membership.role == "admin")
                            .with_for_update()).all()
    row = ctx.db.scalar(select(Membership).where(Membership.org_id == ctx.org_id, Membership.user_id == user_id))
    if row is None:
        raise HTTPException(404, "That person is not in this organization.")
    if row.role == "admin" and len(admins) == 1:
        raise HTTPException(409, "This is the only administrator. Make someone else an administrator first.")
    return row


@router.patch("/members/{user_id}")
def change_role(user_id: uuid.UUID, body: RoleIn, ctx: Admin) -> dict:
    row = _member(ctx, user_id)
    ctx.audit("member.role_changed", row.user.email, before=row.role, after=body.role)
    row.role = body.role
    ctx.db.commit()
    return {"user_id": user_id, "role": row.role}


@router.delete("/members/{user_id}", status_code=204)
def remove(user_id: uuid.UUID, ctx: Admin) -> None:
    row = _member(ctx, user_id)
    ctx.audit("member.removed", row.user.email)
    ctx.db.execute(LoginSession.__table__.delete().where(LoginSession.user_id == user_id,
                                                         LoginSession.org_id == ctx.org_id))
    ctx.db.delete(row)
    ctx.db.commit()


@router.get("/invitations")
def invitations(ctx: Admin) -> list[dict]:
    rows = ctx.db.scalars(select(Invitation).where(
        Invitation.org_id == ctx.org_id, Invitation.accepted_at.is_(None), Invitation.expires_at > utcnow())
        .order_by(Invitation.created_at.desc())).all()
    return [{"id": r.id, "email": r.email, "role": r.role, "expires_at": r.expires_at} for r in rows]


@router.post("/invitations", status_code=201)
def invite(body: Invite, ctx: Admin) -> dict:
    """Returns a link to pass on. It is shown once, because only its hash is stored."""
    limit(ctx.db, f"invites:{ctx.org_id}", 50, 86400)
    email = accounts.clean_email(body.email)
    if ctx.db.scalar(select(Membership.id).join(Membership.user).where(Membership.org_id == ctx.org_id,
                                                                       User.email == email)):
        raise HTTPException(409, {"message": "That person is already a member.",
                                  "fields": {"email": "Already a member."}})
    token = secrets.token_urlsafe(32)
    row = Invitation(org_id=ctx.org_id, email=email, role=body.role, token_hash=digest(token),
                     invited_by=ctx.user.id, expires_at=utcnow() + timedelta(days=7))
    ctx.db.add(row)
    ctx.audit("member.invited", email, role=body.role)
    ctx.db.commit()
    # After '#', so the token is never sent to a server in an address or written to its logs.
    return {"id": row.id, "email": email, "role": row.role, "expires_at": row.expires_at,
            "link": f"{settings().public_url.rstrip('/')}/invite#{token}"}


@router.delete("/invitations/{invitation_id}", status_code=204)
def revoke(invitation_id: uuid.UUID, ctx: Admin) -> None:
    row = ctx.db.scalar(select(Invitation).where(Invitation.id == invitation_id, Invitation.org_id == ctx.org_id))
    if row is None:
        raise HTTPException(404, "That invitation no longer exists.")
    ctx.audit("member.invitation_revoked", row.email)
    ctx.db.delete(row)
    ctx.db.commit()


@router.get("/audit")
def audit_log(ctx: Admin, page: int = Query(1, ge=1, le=10_000), size: int = Query(50, ge=1, le=200)) -> dict:
    mine = AuditEvent.org_id == ctx.org_id
    rows = ctx.db.scalars(select(AuditEvent).where(mine).order_by(AuditEvent.at.desc(), AuditEvent.id.desc())
                          .offset((page - 1) * size).limit(size)).all()
    return {"total": ctx.db.scalar(select(func.count()).select_from(AuditEvent).where(mine)),
            "page": page, "size": size, "items": [
                {"id": r.id, "at": r.at, "action": r.action, "target": r.target, "detail": r.detail, "ip": r.ip,
                 "user": r.user.name if r.user else None} for r in rows]}
