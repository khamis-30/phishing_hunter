from typing import Annotated, Any

from fastapi import APIRouter, HTTPException, Query, Request, Response
from pydantic import BaseModel, EmailStr, Field, SecretStr
from sqlalchemy import delete, func, select

from ..config import get_settings
from ..models import AuditLog, Role, User, UserSession, now
from ..security import (
    COOKIE,
    MIN_PASSWORD,
    Admin,
    CurrentUser,
    Db,
    audit,
    client_ip,
    create_session,
    hash_password,
    rate_limit,
    session_key,
    verify_password,
)

router = APIRouter(tags=["accounts"])
NewPassword = Annotated[SecretStr, Field(min_length=MIN_PASSWORD, max_length=200)]


def user_out(u: User) -> dict[str, Any]:
    return {
        "id": u.id,
        "email": u.email,
        "name": u.name,
        "role": u.role,
        "is_active": u.is_active,
        "organization": u.organization.name,
        "created_at": u.created_at,
        "last_login_at": u.last_login_at,
    }


class Login(BaseModel):
    email: EmailStr
    password: SecretStr = Field(max_length=200)


@router.post("/auth/login")
def login(body: Login, request: Request, response: Response, db: Db) -> dict[str, Any]:
    email = body.email.lower()
    rate_limit(f"login-ip:{client_ip(request)}", 20, 300)
    rate_limit(f"login-email:{email}", 10, 300)
    user = db.scalar(select(User).where(User.email == email))
    good = verify_password(body.password.get_secret_value(), user.password_hash if user else None)
    if not user or not good or not user.is_active:
        audit(db, request, user, "login_failed", email=email)
        db.commit()
        raise HTTPException(401, "Email or password is wrong")
    token = create_session(db, user)
    user.last_login_at = now()
    audit(db, request, user, "login")
    db.commit()
    s = get_settings()
    response.set_cookie(
        COOKIE,
        token,
        max_age=s.session_hours * 3600,
        httponly=True,
        secure=s.cookie_secure,
        samesite="lax",
        path="/",
    )
    return user_out(user)


@router.post("/auth/logout", status_code=204)
def logout(request: Request, response: Response, user: CurrentUser, db: Db) -> None:
    db.execute(delete(UserSession).where(UserSession.token_hash == session_key(request.cookies.get(COOKIE))))
    audit(db, request, user, "logout")
    db.commit()
    response.delete_cookie(COOKIE, path="/")


@router.get("/auth/me")
def me(user: CurrentUser) -> dict[str, Any]:
    return user_out(user)


class PasswordChange(BaseModel):
    current: SecretStr = Field(max_length=200)
    new: NewPassword


@router.post("/auth/password", status_code=204)
def change_password(body: PasswordChange, request: Request, user: CurrentUser, db: Db) -> None:
    rate_limit(f"password:{user.id}", 10, 300)
    if not verify_password(body.current.get_secret_value(), user.password_hash):
        raise HTTPException(400, "Current password is wrong")
    user.password_hash = hash_password(body.new.get_secret_value())
    # Every other session ends, in case the old password was known to someone else.
    keep = session_key(request.cookies.get(COOKIE))
    db.execute(delete(UserSession).where(UserSession.user_id == user.id, UserSession.token_hash != keep))
    audit(db, request, user, "password_changed")
    db.commit()


class NewUser(BaseModel):
    email: EmailStr
    name: str = Field(default="", max_length=200)
    role: Role = Role.VIEWER
    password: NewPassword


@router.get("/users")
def users(admin: Admin, db: Db) -> list[dict[str, Any]]:
    rows = db.scalars(select(User).where(User.organization_id == admin.organization_id).order_by(User.email))
    return [user_out(u) for u in rows]


@router.post("/users", status_code=201)
def create_user(body: NewUser, request: Request, admin: Admin, db: Db) -> dict[str, Any]:
    email = body.email.lower()
    if db.scalar(select(User.id).where(User.email == email)):
        raise HTTPException(409, "An account with this email already exists")
    user = User(
        organization_id=admin.organization_id,
        email=email,
        name=body.name,
        role=body.role,
        password_hash=hash_password(body.password.get_secret_value()),
    )
    db.add(user)
    audit(db, request, admin, "user_created", email, role=body.role)
    db.commit()
    db.refresh(user)
    return user_out(user)


class UserChange(BaseModel):
    role: Role | None = None
    is_active: bool | None = None


@router.patch("/users/{user_id}")
def update_user(user_id: int, body: UserChange, request: Request, admin: Admin, db: Db) -> dict[str, Any]:
    user = db.get(User, user_id)
    if not user or user.organization_id != admin.organization_id:
        raise HTTPException(404, "No such user")
    if user.id == admin.id:
        raise HTTPException(400, "Another administrator has to change your own account")
    if body.role is not None:
        user.role = body.role
    if body.is_active is not None:
        user.is_active = body.is_active
        if not body.is_active:
            db.execute(delete(UserSession).where(UserSession.user_id == user.id))
    audit(db, request, admin, "user_updated", user.email, **body.model_dump(exclude_none=True))
    db.commit()
    return user_out(user)


@router.get("/audit")
def audit_log(
    admin: Admin,
    db: Db,
    limit: Annotated[int, Query(ge=1, le=200)] = 50,
    offset: Annotated[int, Query(ge=0)] = 0,
) -> dict[str, Any]:
    mine = AuditLog.organization_id == admin.organization_id
    rows = db.scalars(select(AuditLog).where(mine).order_by(AuditLog.id.desc()).limit(limit).offset(offset))
    return {
        "total": db.scalar(select(func.count(AuditLog.id)).where(mine)),
        "items": [
            {
                "at": a.at,
                "actor": a.actor,
                "action": a.action,
                "target": a.target,
                "detail": a.detail,
                "ip": a.ip,
            }
            for a in rows
        ],
    }
