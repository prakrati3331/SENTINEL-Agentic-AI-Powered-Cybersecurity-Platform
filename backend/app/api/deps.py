from fastapi import Depends, HTTPException
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer

from app.core.auth import decode_token
from app.core.config import get_settings
from app.core.db import UserRow, get_session

_bearer = HTTPBearer(auto_error=False)


def current_user(creds: HTTPAuthorizationCredentials | None = Depends(_bearer)) -> dict:
    settings = get_settings()
    if not settings.auth_enabled:
        return {"sub": "dev", "role": "admin"}
    if creds is None:
        raise HTTPException(401, "authentication required")
    payload = decode_token(creds.credentials)
    if not payload:
        raise HTTPException(401, "invalid or expired token")
    return payload


def require_role(*roles: str):
    def dep(user: dict = Depends(current_user)) -> dict:
        if user.get("role") not in roles:
            raise HTTPException(403, f"requires role: {', '.join(roles)}")
        return user
    return dep
