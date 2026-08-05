"""Primitif kripto: hash password (scrypt), JWT, token acak + hash-nya."""

import hashlib
import hmac
import secrets
from datetime import datetime, timedelta, timezone
from typing import Any

import jwt

from app.config import get_settings

# Parameter scrypt: ~64MB memori per verifikasi (n*r*128 = 16384*8*128).
_SCRYPT_N = 2**14
_SCRYPT_R = 8
_SCRYPT_P = 1
_DKLEN = 32

# Hash yang selalu gagal, dipakai supaya login email-tidak-ada tetap memakan
# waktu yang sama dengan login email-ada (anti user enumeration lewat timing).
_DUMMY_HASH = (
    "scrypt$16384$8$1$"
    "00000000000000000000000000000000$"
    "0000000000000000000000000000000000000000000000000000000000000000"
)


def hash_password(password: str) -> str:
    salt = secrets.token_bytes(16)
    digest = hashlib.scrypt(
        password.encode(), salt=salt, n=_SCRYPT_N, r=_SCRYPT_R, p=_SCRYPT_P, dklen=_DKLEN
    )
    return f"scrypt${_SCRYPT_N}${_SCRYPT_R}${_SCRYPT_P}${salt.hex()}${digest.hex()}"


def verify_password(password: str, stored: str) -> bool:
    try:
        scheme, n, r, p, salt_hex, digest_hex = stored.split("$")
        if scheme != "scrypt":
            return False
        digest = hashlib.scrypt(
            password.encode(),
            salt=bytes.fromhex(salt_hex),
            n=int(n),
            r=int(r),
            p=int(p),
            dklen=len(bytes.fromhex(digest_hex)),
        )
    except (ValueError, TypeError):
        return False
    return hmac.compare_digest(digest.hex(), digest_hex)


def dummy_verify(password: str) -> None:
    """Bakar waktu setara satu verifikasi asli."""
    verify_password(password, _DUMMY_HASH)


# ------------------------------------------------------------------- JWT


def create_access_token(
    subject: str | int, token_version: int = 0, extra: dict[str, Any] | None = None
) -> str:
    settings = get_settings()
    now = datetime.now(timezone.utc)
    payload: dict[str, Any] = {
        "sub": str(subject),
        "tv": token_version,
        "typ": "access",
        "iat": now,
        "exp": now + timedelta(minutes=settings.access_token_expire_minutes),
        "jti": secrets.token_urlsafe(8),
        **(extra or {}),
    }
    return jwt.encode(payload, settings.jwt_secret, algorithm=settings.jwt_algorithm)


def decode_access_token(token: str) -> dict[str, Any]:
    """Raise jwt.PyJWTError kalau token invalid/expired."""
    settings = get_settings()
    payload = jwt.decode(token, settings.jwt_secret, algorithms=[settings.jwt_algorithm])
    if payload.get("typ") != "access":
        raise jwt.InvalidTokenError("Bukan access token")
    return payload


# ---------------------------------------------------- token acak (opaque)


def generate_token(nbytes: int = 32) -> str:
    """Token URL-safe untuk refresh / reset password / verifikasi email."""
    return secrets.token_urlsafe(nbytes)


def hash_token(token: str) -> str:
    """SHA-256 ber-pepper. Token sudah 256-bit acak, jadi tidak perlu KDF lambat."""
    return hashlib.sha256(f"{get_settings().jwt_secret}:{token}".encode()).hexdigest()


# --------------------------------------------------------- kode penghubung

_CODE_ALPHABET = "0123456789"


def generate_link_code(length: int = 6) -> str:
    return "".join(secrets.choice(_CODE_ALPHABET) for _ in range(length))


def hash_link_code(code: str) -> str:
    """Kode hanya 6 digit & berumur pendek; simpan hash-nya, bukan plaintext."""
    return hash_token(f"linkcode:{code}")
