"""Semua logika akun: registrasi, login, sesi, reset password, verifikasi email,
dan penghubungan nomor WhatsApp.

Prinsip yang dipegang di sini:
- Pesan error login selalu sama untuk "email tidak ada" dan "password salah",
  dan keduanya memakan waktu komputasi yang sama (lihat security.dummy_verify).
- Token rahasia (refresh, reset, verifikasi, kode WA) tidak pernah disimpan
  plaintext — hanya hash-nya.
- Setiap peristiwa penting dicatat ke AuthEvent untuk audit.
"""

import logging
from dataclasses import dataclass
from datetime import datetime, timedelta

from sqlalchemy import delete, select, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app import mailer
from app.config import get_settings
from app.models import (
    AuthEvent,
    EmailVerificationToken,
    LinkAttempt,
    LinkCode,
    PasswordResetToken,
    RefreshToken,
    User,
    utcnow,
)
from app.passwords import validate_password
from app.security import (
    create_access_token,
    dummy_verify,
    generate_link_code,
    generate_token,
    hash_link_code,
    hash_password,
    hash_token,
    verify_password,
)

logger = logging.getLogger("finsnap.auth")
settings = get_settings()

GENERIC_LOGIN_ERROR = "Email atau password salah."


class AuthError(Exception):
    pass


class AccountLockedError(AuthError):
    def __init__(self, retry_after: int) -> None:
        minutes = max(1, retry_after // 60)
        super().__init__(
            f"Akun dikunci sementara karena terlalu banyak percobaan gagal. "
            f"Coba lagi {minutes} menit lagi."
        )
        self.retry_after = retry_after


class DuplicateError(Exception):
    pass


class TokenError(Exception):
    pass


class LinkError(Exception):
    pass


@dataclass
class TokenPair:
    access_token: str
    refresh_token: str
    expires_in: int


# ------------------------------------------------------------------ audit


def log_event(
    db: Session,
    event: str,
    *,
    user: User | None = None,
    email: str | None = None,
    ip: str | None = None,
    user_agent: str | None = None,
    detail: str | None = None,
) -> None:
    db.add(
        AuthEvent(
            user_id=user.id if user else None,
            email=(email or (user.email if user else None)),
            event=event,
            ip=ip,
            user_agent=(user_agent or "")[:255] or None,
            detail=detail,
        )
    )
    db.commit()


# ------------------------------------------------------------------- akun


def normalize_email(email: str) -> str:
    return email.strip().lower()


def get_user_by_email(db: Session, email: str) -> User | None:
    return db.scalar(select(User).where(User.email == normalize_email(email)))


def get_user_by_wa_id(db: Session, wa_id: str) -> User | None:
    return db.scalar(select(User).where(User.wa_id == wa_id))


def get_user(db: Session, user_id: int) -> User | None:
    return db.get(User, user_id)


def register_user(
    db: Session,
    *,
    email: str,
    password: str,
    name: str,
    ip: str | None = None,
    user_agent: str | None = None,
) -> User:
    email = normalize_email(email)
    name = name.strip()
    password = validate_password(password, email=email, name=name)

    user = User(email=email, password_hash=hash_password(password), name=name)
    db.add(user)
    try:
        db.commit()
    except IntegrityError as exc:
        db.rollback()
        raise DuplicateError("Email sudah terdaftar.") from exc

    db.refresh(user)
    log_event(db, "register", user=user, ip=ip, user_agent=user_agent)
    send_verification_email(db, user)
    return user


def authenticate_user(
    db: Session,
    email: str,
    password: str,
    *,
    ip: str | None = None,
    user_agent: str | None = None,
) -> User:
    user = get_user_by_email(db, email)

    if user is None:
        dummy_verify(password)  # samakan waktu respons
        log_event(db, "login_failed", email=normalize_email(email), ip=ip, detail="unknown_email")
        raise AuthError(GENERIC_LOGIN_ERROR)

    if user.is_locked:
        retry = int((user.locked_until - utcnow()).total_seconds())
        log_event(db, "login_blocked", user=user, ip=ip, user_agent=user_agent, detail="locked")
        raise AccountLockedError(retry)

    if not verify_password(password, user.password_hash):
        user.failed_login_count += 1
        detail = "bad_password"
        if user.failed_login_count >= settings.lockout_threshold:
            user.locked_until = utcnow() + timedelta(minutes=settings.lockout_minutes)
            user.failed_login_count = 0
            detail = "locked_out"
        db.commit()
        log_event(db, "login_failed", user=user, ip=ip, user_agent=user_agent, detail=detail)
        if detail == "locked_out":
            raise AccountLockedError(settings.lockout_minutes * 60)
        raise AuthError(GENERIC_LOGIN_ERROR)

    if not user.is_active:
        log_event(db, "login_blocked", user=user, ip=ip, detail="inactive")
        raise AuthError("Akun nonaktif. Hubungi dukungan.")

    user.failed_login_count = 0
    user.locked_until = None
    user.last_login_at = utcnow()
    db.commit()
    log_event(db, "login", user=user, ip=ip, user_agent=user_agent)
    return user


def change_password(
    db: Session,
    user: User,
    old_password: str,
    new_password: str,
    *,
    ip: str | None = None,
) -> None:
    if not verify_password(old_password, user.password_hash):
        log_event(db, "password_change_failed", user=user, ip=ip)
        raise AuthError("Password lama salah.")

    new_password = validate_password(new_password, email=user.email, name=user.name)
    if verify_password(new_password, user.password_hash):
        raise AuthError("Password baru harus berbeda dari password lama.")

    user.password_hash = hash_password(new_password)
    user.token_version += 1  # semua access token lama langsung tidak berlaku
    db.commit()

    revoke_all_sessions(db, user)
    log_event(db, "password_changed", user=user, ip=ip)
    mailer.send_password_changed_email(user.email, user.name)


# ------------------------------------------------------------------ sesi


def issue_tokens(
    db: Session, user: User, *, ip: str | None = None, user_agent: str | None = None
) -> TokenPair:
    raw = generate_token()
    db.add(
        RefreshToken(
            user_id=user.id,
            token_hash=hash_token(raw),
            expires_at=utcnow() + timedelta(days=settings.refresh_token_expire_days),
            ip=ip,
            user_agent=(user_agent or "")[:255] or None,
        )
    )
    db.commit()

    access = create_access_token(user.id, user.token_version, {"email": user.email})
    return TokenPair(access, raw, settings.access_token_expire_minutes * 60)


def rotate_refresh_token(
    db: Session, raw_token: str, *, ip: str | None = None, user_agent: str | None = None
) -> tuple[TokenPair, User]:
    """Tukar refresh token dengan pasangan baru.

    Token yang sudah dipakai/dicabut tapi disodorkan lagi dianggap kebocoran:
    seluruh sesi user dicabut, bukan cuma token itu.
    """
    entry = db.scalar(select(RefreshToken).where(RefreshToken.token_hash == hash_token(raw_token)))
    if entry is None:
        raise TokenError("Refresh token tidak valid.")

    user = db.get(User, entry.user_id)

    if entry.revoked_at is not None:
        # Hanya token yang **sudah dirotasi** (punya pengganti) yang dianggap bocor.
        # Token yang dicabut lewat logout tidak: klien basi yang mencoba lagi bukan
        # bukti pencurian, dan mencabut semua sesi karena itu merugikan user.
        if entry.replaced_by_id is not None and user is not None:
            revoke_all_sessions(db, user)
            user.token_version += 1
            db.commit()
            log_event(db, "refresh_reuse_detected", user=user, ip=ip, user_agent=user_agent)
            raise TokenError("Sesi tidak valid. Silakan login ulang.")
        raise TokenError("Sesi sudah berakhir. Silakan login ulang.")

    if entry.expires_at <= utcnow():
        raise TokenError("Sesi kedaluwarsa. Silakan login ulang.")
    if user is None or not user.is_active:
        raise TokenError("Akun tidak aktif.")

    pair = issue_tokens(db, user, ip=ip, user_agent=user_agent)
    new_entry = db.scalar(
        select(RefreshToken).where(RefreshToken.token_hash == hash_token(pair.refresh_token))
    )
    entry.revoked_at = utcnow()
    entry.replaced_by_id = new_entry.id if new_entry else None
    db.commit()
    return pair, user


def revoke_refresh_token(db: Session, raw_token: str) -> None:
    db.execute(
        update(RefreshToken)
        .where(RefreshToken.token_hash == hash_token(raw_token), RefreshToken.revoked_at.is_(None))
        .values(revoked_at=utcnow())
    )
    db.commit()


def revoke_all_sessions(db: Session, user: User) -> None:
    db.execute(
        update(RefreshToken)
        .where(RefreshToken.user_id == user.id, RefreshToken.revoked_at.is_(None))
        .values(revoked_at=utcnow())
    )
    db.commit()


def logout_everywhere(db: Session, user: User, *, ip: str | None = None) -> None:
    user.token_version += 1
    db.commit()
    revoke_all_sessions(db, user)
    log_event(db, "logout_all", user=user, ip=ip)


def active_sessions(db: Session, user: User) -> list[RefreshToken]:
    return list(
        db.scalars(
            select(RefreshToken)
            .where(
                RefreshToken.user_id == user.id,
                RefreshToken.revoked_at.is_(None),
                RefreshToken.expires_at > utcnow(),
            )
            .order_by(RefreshToken.created_at.desc())
        )
    )


# ------------------------------------------------------- verifikasi email


def send_verification_email(db: Session, user: User) -> str:
    """Kembalikan token mentah (berguna untuk test/dev); email dikirim di sini."""
    db.execute(
        update(EmailVerificationToken)
        .where(
            EmailVerificationToken.user_id == user.id,
            EmailVerificationToken.used_at.is_(None),
        )
        .values(used_at=utcnow())
    )

    raw = generate_token()
    db.add(
        EmailVerificationToken(
            user_id=user.id,
            token_hash=hash_token(raw),
            expires_at=utcnow() + timedelta(hours=settings.email_verification_ttl_hours),
        )
    )
    db.commit()
    mailer.send_verification_email(user.email, user.name, raw)
    return raw


def verify_email(db: Session, raw_token: str, *, ip: str | None = None) -> User:
    entry = db.scalar(
        select(EmailVerificationToken).where(
            EmailVerificationToken.token_hash == hash_token(raw_token)
        )
    )
    if entry is None or entry.used_at is not None:
        raise TokenError("Tautan verifikasi tidak valid atau sudah dipakai.")
    if entry.expires_at <= utcnow():
        raise TokenError("Tautan verifikasi kedaluwarsa. Minta kirim ulang.")

    user = db.get(User, entry.user_id)
    if user is None:
        raise TokenError("Akun tidak ditemukan.")

    entry.used_at = utcnow()
    if user.email_verified_at is None:
        user.email_verified_at = utcnow()
    db.commit()
    log_event(db, "email_verified", user=user, ip=ip)
    return user


def resend_verification(db: Session, email: str) -> None:
    """Selalu sukses dari sisi pemanggil — tidak membocorkan email mana yang ada."""
    user = get_user_by_email(db, email)
    if user is not None and not user.is_email_verified:
        send_verification_email(db, user)


# --------------------------------------------------------- reset password


def request_password_reset(db: Session, email: str, *, ip: str | None = None) -> str | None:
    """Kembalikan token mentah kalau email terdaftar, None kalau tidak.

    Pemanggil (router) tetap membalas 202 apa pun hasilnya.
    """
    user = get_user_by_email(db, email)
    if user is None or not user.is_active:
        log_event(db, "password_reset_requested", email=normalize_email(email), ip=ip,
                  detail="unknown_email")
        return None

    db.execute(
        update(PasswordResetToken)
        .where(PasswordResetToken.user_id == user.id, PasswordResetToken.used_at.is_(None))
        .values(used_at=utcnow())
    )

    raw = generate_token()
    db.add(
        PasswordResetToken(
            user_id=user.id,
            token_hash=hash_token(raw),
            expires_at=utcnow() + timedelta(minutes=settings.password_reset_ttl_minutes),
            requested_ip=ip,
        )
    )
    db.commit()

    mailer.send_password_reset_email(user.email, user.name, raw)
    log_event(db, "password_reset_requested", user=user, ip=ip)
    return raw


def reset_password(
    db: Session, raw_token: str, new_password: str, *, ip: str | None = None
) -> User:
    entry = db.scalar(
        select(PasswordResetToken).where(PasswordResetToken.token_hash == hash_token(raw_token))
    )
    if entry is None or entry.used_at is not None:
        raise TokenError("Tautan reset tidak valid atau sudah dipakai.")
    if entry.expires_at <= utcnow():
        raise TokenError("Tautan reset kedaluwarsa. Minta tautan baru.")

    user = db.get(User, entry.user_id)
    if user is None or not user.is_active:
        raise TokenError("Akun tidak aktif.")

    new_password = validate_password(new_password, email=user.email, name=user.name)

    entry.used_at = utcnow()
    user.password_hash = hash_password(new_password)
    user.token_version += 1
    user.failed_login_count = 0
    user.locked_until = None
    # reset lewat email sekaligus membuktikan kepemilikan email
    if user.email_verified_at is None:
        user.email_verified_at = utcnow()
    db.commit()

    revoke_all_sessions(db, user)
    log_event(db, "password_reset", user=user, ip=ip)
    mailer.send_password_changed_email(user.email, user.name)
    return user


# --------------------------------------------------- penghubungan WhatsApp


def issue_link_code(db: Session, user: User) -> tuple[str, datetime]:
    """Buat kode baru; kode lama milik user yang belum dipakai dibatalkan."""
    db.execute(
        update(LinkCode)
        .where(LinkCode.user_id == user.id, LinkCode.used_at.is_(None))
        .values(used_at=utcnow())
    )

    code = generate_link_code()
    expires_at = utcnow() + timedelta(minutes=settings.link_code_ttl_minutes)
    db.add(LinkCode(user_id=user.id, code_hash=hash_link_code(code), expires_at=expires_at))
    db.commit()
    log_event(db, "link_code_issued", user=user)
    return code, expires_at


def count_failed_link_attempts(db: Session, wa_id: str) -> int:
    since = utcnow() - timedelta(minutes=settings.link_attempt_window_minutes)
    return len(
        list(
            db.scalars(
                select(LinkAttempt.id).where(
                    LinkAttempt.wa_id == wa_id, LinkAttempt.created_at >= since
                )
            )
        )
    )


def record_failed_link_attempt(db: Session, wa_id: str) -> None:
    db.add(LinkAttempt(wa_id=wa_id))
    db.commit()


def link_wa_id(db: Session, code: str, wa_id: str) -> User:
    """Tukar kode dengan penghubungan nomor. Raise LinkError dengan pesan siap kirim."""
    if get_user_by_wa_id(db, wa_id) is not None:
        raise LinkError("Nomor ini sudah terhubung ke sebuah akun. Kirim /akun untuk cek.")

    if count_failed_link_attempts(db, wa_id) >= settings.link_code_max_attempts:
        raise LinkError(
            f"Terlalu banyak percobaan. Coba lagi {settings.link_attempt_window_minutes} menit lagi."
        )

    entry = db.scalar(
        select(LinkCode)
        .where(LinkCode.code_hash == hash_link_code(code), LinkCode.used_at.is_(None))
        .order_by(LinkCode.id.desc())
    )
    if entry is None:
        raise LinkError("Kode tidak valid atau sudah dipakai.")
    if entry.expires_at < utcnow():
        raise LinkError("Kode sudah kedaluwarsa. Minta kode baru di aplikasi.")

    user = db.get(User, entry.user_id)
    if user is None or not user.is_active:
        raise LinkError("Akun tidak aktif.")
    if user.wa_id:
        raise LinkError(f"Akun {user.email} sudah terhubung ke nomor lain.")

    user.wa_id = wa_id
    user.linked_at = utcnow()
    entry.used_at = utcnow()
    try:
        db.commit()
    except IntegrityError as exc:
        db.rollback()
        raise LinkError("Nomor ini sudah terhubung ke sebuah akun.") from exc

    db.execute(delete(LinkAttempt).where(LinkAttempt.wa_id == wa_id))
    db.commit()
    db.refresh(user)
    log_event(db, "wa_linked", user=user, detail=wa_id)
    return user


def unlink_wa_id(db: Session, user: User) -> None:
    wa_id = user.wa_id
    user.wa_id = None
    user.linked_at = None
    db.commit()
    log_event(db, "wa_unlinked", user=user, detail=wa_id)


# ------------------------------------------------------------ housekeeping


def purge_expired_tokens(db: Session) -> dict[str, int]:
    """Buang token mati. Panggil dari cron harian."""
    now = utcnow()
    counts = {}
    for name, model, column in (
        ("refresh", RefreshToken, RefreshToken.expires_at),
        ("reset", PasswordResetToken, PasswordResetToken.expires_at),
        ("verification", EmailVerificationToken, EmailVerificationToken.expires_at),
        ("link_code", LinkCode, LinkCode.expires_at),
    ):
        result = db.execute(delete(model).where(column < now - timedelta(days=7)))
        counts[name] = result.rowcount or 0
    db.commit()
    return counts
