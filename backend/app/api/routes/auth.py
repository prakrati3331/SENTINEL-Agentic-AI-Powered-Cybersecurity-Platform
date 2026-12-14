from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel
from sqlalchemy import select

from app.core.auth import create_token, hash_password
from app.core.db import UserRow, get_session
from app.api.deps import current_user

router = APIRouter(tags=["auth"])


class LoginIn(BaseModel):
    username: str
    password: str


@router.post("/auth/login")
def login(body: LoginIn):
    session = get_session()
    try:
        user = session.execute(select(UserRow).where(UserRow.username == body.username)).scalar_one_or_none()
        if not user or user.password_hash != hash_password(body.password, user.salt):
            raise HTTPException(401, "invalid credentials")
        return {
            "token": create_token(user.username, user.role),
            "username": user.username,
            "role": user.role,
        }
    finally:
        session.close()


class RegisterIn(BaseModel):
    username: str
    password: str


@router.post("/auth/register")
def register(body: RegisterIn):
    username = body.username.strip()
    if len(username) < 3 or len(username) > 32 or not username.replace("_", "").replace("-", "").isalnum():
        raise HTTPException(400, "username must be 3-32 chars (letters, digits, _ or -)")
    if len(body.password) < 8:
        raise HTTPException(400, "password must be at least 8 characters")
    session = get_session()
    try:
        existing = session.execute(select(UserRow).where(UserRow.username == username)).scalar_one_or_none()
        if existing:
            raise HTTPException(409, "username already taken")
        import secrets as _secrets
        from app.core.auth import hash_password
        salt = _secrets.token_hex(16)
        session.add(UserRow(username=username, salt=salt,
                            password_hash=hash_password(body.password, salt), role="analyst"))
        session.commit()
        return {"username": username, "role": "analyst", "message": "account created — you can sign in"}
    finally:
        session.close()


@router.get("/auth/me")
def me(user: dict = Depends(current_user)):
    return user
