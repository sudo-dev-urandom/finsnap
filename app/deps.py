import jwt
from fastapi import Depends, Header, HTTPException, Request, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy.orm import Session

from app import auth_service as auth
from app.config import get_settings
from app.db import get_db
from app.models import User
from app.security import decode_access_token

bearer_scheme = HTTPBearer(auto_error=False)

_UNAUTHORIZED = HTTPException(
    status_code=status.HTTP_401_UNAUTHORIZED,
    detail="Token tidak valid atau kedaluwarsa",
    headers={"WWW-Authenticate": "Bearer"},
)


def client_ip(request: Request) -> str:
    """IP asli klien.

    X-Forwarded-For hanya dipercaya kalau app memang di belakang proxy yang
    menuliskannya; jalankan uvicorn dengan --proxy-headers --forwarded-allow-ips
    supaya request.client.host sudah benar. Nilai pertama pada rantai dipakai.
    """
    forwarded = request.headers.get("x-forwarded-for")
    if forwarded:
        return forwarded.split(",")[0].strip()[:45]
    return request.client.host if request.client else "unknown"


def user_agent(x_user_agent: str = Header(default="", alias="user-agent")) -> str:
    return x_user_agent[:255]


def get_current_user(
    credentials: HTTPAuthorizationCredentials | None = Depends(bearer_scheme),
    db: Session = Depends(get_db),
) -> User:
    if credentials is None:
        raise _UNAUTHORIZED

    try:
        payload = decode_access_token(credentials.credentials)
        user_id = int(payload["sub"])
    except (jwt.PyJWTError, KeyError, ValueError) as exc:
        raise _UNAUTHORIZED from exc

    user = auth.get_user(db, user_id)
    if user is None or not user.is_active:
        raise _UNAUTHORIZED
    # token yang diterbitkan sebelum password berubah / logout-all ditolak
    if int(payload.get("tv", -1)) != user.token_version:
        raise _UNAUTHORIZED
    return user


def get_verified_user(user: User = Depends(get_current_user)) -> User:
    """Untuk aksi sensitif yang butuh email terbukti milik user."""
    if get_settings().require_email_verification and not user.is_email_verified:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Email belum diverifikasi. Cek inbox atau minta kirim ulang "
            "lewat POST /auth/resend-verification.",
        )
    return user
