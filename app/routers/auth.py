"""Endpoint akun: registrasi, login, sesi, verifikasi email, reset password,
dan penghubungan nomor WhatsApp.

Pola pertahanan yang dipakai berulang di sini:
1. Rate limit per IP **dan** per identitas (email/user), dicek sebelum kerja berat.
2. CAPTCHA — selalu untuk endpoint yang bisa dipakai menyemprot email, dan untuk
   login setelah beberapa kegagalan.
3. Balasan seragam untuk alur yang menyangkut keberadaan email (forgot password,
   kirim ulang verifikasi) supaya tidak jadi alat enumerasi akun.
"""

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from app import auth_service as auth
from app import captcha, ratelimit
from app.captcha import CaptchaError
from app.config import get_settings
from app.db import get_db
from app.deps import client_ip, get_current_user, get_verified_user, user_agent
from app.models import AuthEvent, User
from app.passwords import PasswordError
from app.ratelimit import Policy, RateLimitExceeded
from app.schemas import (
    AuthConfigOut,
    AuthEventOut,
    ChangePasswordIn,
    ForgotPasswordIn,
    LinkCodeOut,
    LoginIn,
    RefreshIn,
    RegisterIn,
    ResendVerificationIn,
    ResetPasswordIn,
    SessionOut,
    SimpleMessage,
    TokenOut,
    UserOut,
    VerifyEmailIn,
)

router = APIRouter(prefix="/auth", tags=["auth"])
settings = get_settings()

# Balasan seragam: tidak membocorkan apakah email terdaftar.
GENERIC_EMAIL_RESPONSE = SimpleMessage(
    message="Kalau email tersebut terdaftar, kami sudah mengirim email. Cek inbox dan folder spam."
)


def _guard(db: Session, bucket: str, spec: str) -> None:
    try:
        ratelimit.check_and_hit(db, bucket, Policy.parse(spec))
    except RateLimitExceeded as exc:
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail=str(exc),
            headers={"Retry-After": str(exc.retry_after)},
        ) from exc


def _verify_captcha(token: str | None, ip: str) -> None:
    try:
        captcha.verify(token, ip)
    except CaptchaError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


def _token_response(pair: auth.TokenPair, user: User) -> TokenOut:
    return TokenOut(
        access_token=pair.access_token,
        refresh_token=pair.refresh_token,
        expires_in=pair.expires_in,
        email_verified=user.is_email_verified,
    )


@router.get("/config", response_model=AuthConfigOut)
def auth_config():
    """Dipakai klien untuk tahu perlu render widget captcha atau tidak."""
    return AuthConfigOut(
        captcha_provider=settings.captcha_provider,
        captcha_site_key=settings.captcha_site_key,
        min_password_length=settings.min_password_length,
        require_email_verification=settings.require_email_verification,
    )


# --------------------------------------------------------- register / login


@router.post("/register", response_model=TokenOut, status_code=201)
def register(
    payload: RegisterIn,
    request: Request,
    db: Session = Depends(get_db),
    ua: str = Depends(user_agent),
):
    ip = client_ip(request)
    _guard(db, f"register:ip:{ip}", settings.rl_register_ip)
    if captcha.is_enabled():
        _verify_captcha(payload.captcha_token, ip)

    try:
        user = auth.register_user(
            db,
            email=payload.email,
            password=payload.password,
            name=payload.name,
            ip=ip,
            user_agent=ua,
        )
    except auth.DuplicateError as exc:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=str(exc)) from exc
    except PasswordError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc

    return _token_response(auth.issue_tokens(db, user, ip=ip, user_agent=ua), user)


@router.post("/login", response_model=TokenOut)
def login(
    payload: LoginIn,
    request: Request,
    db: Session = Depends(get_db),
    ua: str = Depends(user_agent),
):
    ip = client_ip(request)
    email = auth.normalize_email(payload.email)
    ip_bucket = f"login:ip:{ip}"
    email_bucket = f"login:email:{email}"

    _guard(db, ip_bucket, settings.rl_login_ip)
    _guard(db, email_bucket, settings.rl_login_email)

    # captcha baru diminta setelah beberapa kegagalan — login normal tetap mulus
    if captcha.is_enabled():
        recent = ratelimit.count(db, f"login_failed:ip:{ip}", 3600)
        if recent >= settings.captcha_login_after_failures:
            _verify_captcha(payload.captcha_token, ip)

    try:
        user = auth.authenticate_user(db, payload.email, payload.password, ip=ip, user_agent=ua)
    except auth.AccountLockedError as exc:
        raise HTTPException(
            status_code=status.HTTP_423_LOCKED,
            detail=str(exc),
            headers={"Retry-After": str(exc.retry_after)},
        ) from exc
    except auth.AuthError as exc:
        ratelimit.hit(db, f"login_failed:ip:{ip}")
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail=str(exc),
            headers={"WWW-Authenticate": "Bearer"},
        ) from exc

    # login sukses: bebaskan kuota supaya user sah tidak terhalang percobaan sebelumnya
    ratelimit.reset(db, email_bucket)
    ratelimit.reset(db, f"login_failed:ip:{ip}")
    return _token_response(auth.issue_tokens(db, user, ip=ip, user_agent=ua), user)


@router.post("/refresh", response_model=TokenOut)
def refresh(
    payload: RefreshIn,
    request: Request,
    db: Session = Depends(get_db),
    ua: str = Depends(user_agent),
):
    ip = client_ip(request)
    _guard(db, f"refresh:ip:{ip}", settings.rl_refresh_ip)

    try:
        pair, user = auth.rotate_refresh_token(db, payload.refresh_token, ip=ip, user_agent=ua)
    except auth.TokenError as exc:
        raise HTTPException(status_code=401, detail=str(exc)) from exc

    return _token_response(pair, user)


@router.post("/logout", status_code=204)
def logout(payload: RefreshIn, db: Session = Depends(get_db)):
    """Cabut satu sesi. Idempoten — token tak dikenal tetap 204."""
    auth.revoke_refresh_token(db, payload.refresh_token)


@router.post("/logout-all", status_code=204)
def logout_all(
    request: Request,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    auth.logout_everywhere(db, user, ip=client_ip(request))


@router.get("/sessions", response_model=list[SessionOut])
def sessions(user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    return auth.active_sessions(db, user)


# ------------------------------------------------------------------ profil


@router.get("/me", response_model=UserOut)
def me(user: User = Depends(get_current_user)):
    return user


@router.post("/change-password", status_code=204)
def change_password(
    payload: ChangePasswordIn,
    request: Request,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """Semua sesi (termasuk sesi pemanggil) dicabut setelah password berubah."""
    try:
        auth.change_password(
            db, user, payload.old_password, payload.new_password, ip=client_ip(request)
        )
    except PasswordError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    except auth.AuthError as exc:
        raise HTTPException(status_code=401, detail=str(exc)) from exc


# ------------------------------------------------------- verifikasi email


@router.post("/verify-email", response_model=SimpleMessage)
def verify_email(payload: VerifyEmailIn, request: Request, db: Session = Depends(get_db)):
    try:
        auth.verify_email(db, payload.token, ip=client_ip(request))
    except auth.TokenError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return SimpleMessage(message="Email berhasil diverifikasi.")


@router.get("/verify-email", response_model=SimpleMessage)
def verify_email_link(token: str, request: Request, db: Session = Depends(get_db)):
    """Versi GET supaya tautan di email bisa langsung diklik."""
    return verify_email(VerifyEmailIn(token=token), request, db)


@router.post("/resend-verification", response_model=SimpleMessage)
def resend_verification(
    payload: ResendVerificationIn, request: Request, db: Session = Depends(get_db)
):
    ip = client_ip(request)
    _guard(db, f"verify:ip:{ip}", settings.rl_verify_email)
    _guard(db, f"verify:email:{auth.normalize_email(payload.email)}", settings.rl_verify_email)
    if captcha.is_enabled():
        _verify_captcha(payload.captcha_token, ip)

    auth.resend_verification(db, payload.email)
    return GENERIC_EMAIL_RESPONSE


# --------------------------------------------------------- reset password


@router.post("/forgot-password", response_model=SimpleMessage, status_code=202)
def forgot_password(payload: ForgotPasswordIn, request: Request, db: Session = Depends(get_db)):
    """Selalu 202 dengan pesan sama, terdaftar atau tidak."""
    ip = client_ip(request)
    email = auth.normalize_email(payload.email)
    _guard(db, f"forgot:ip:{ip}", settings.rl_forgot_ip)
    _guard(db, f"forgot:email:{email}", settings.rl_forgot_email)
    if captcha.is_enabled():
        _verify_captcha(payload.captcha_token, ip)

    auth.request_password_reset(db, payload.email, ip=ip)
    return GENERIC_EMAIL_RESPONSE


@router.post("/reset-password", response_model=SimpleMessage)
def reset_password(payload: ResetPasswordIn, request: Request, db: Session = Depends(get_db)):
    ip = client_ip(request)
    _guard(db, f"reset:ip:{ip}", settings.rl_reset_ip)

    try:
        auth.reset_password(db, payload.token, payload.new_password, ip=ip)
    except PasswordError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    except auth.TokenError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    return SimpleMessage(message="Password berhasil diubah. Silakan login dengan password baru.")


# --------------------------------------------------- penghubungan WhatsApp


@router.post("/link-code", response_model=LinkCodeOut, status_code=201)
def create_link_code(
    user: User = Depends(get_verified_user),
    db: Session = Depends(get_db),
):
    """Kode 6 digit untuk dikirim dari WhatsApp: /hubungkan <kode>."""
    if user.wa_id:
        raise HTTPException(
            status_code=409, detail=f"Akun sudah terhubung ke nomor +{user.wa_id}"
        )
    _guard(db, f"linkcode:user:{user.id}", settings.rl_link_code_user)

    code, expires_at = auth.issue_link_code(db, user)
    return LinkCodeOut(
        code=code,
        expires_at=expires_at,
        instruction=(
            f"Kirim pesan WhatsApp ke nomor FinSnap: /hubungkan {code} "
            f"(berlaku {settings.link_code_ttl_minutes} menit)"
        ),
    )


@router.delete("/link", status_code=204)
def unlink(user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    if not user.wa_id:
        raise HTTPException(status_code=409, detail="Akun belum terhubung ke nomor WhatsApp")
    auth.unlink_wa_id(db, user)


@router.get("/events", response_model=list[AuthEventOut])
def my_auth_events(
    limit: int = Query(20, ge=1, le=100),
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """Riwayat aktivitas keamanan akun sendiri (login, reset, hubungkan nomor)."""
    return list(
        db.scalars(
            select(AuthEvent)
            .where(AuthEvent.user_id == user.id)
            .order_by(AuthEvent.created_at.desc())
            .limit(limit)
        )
    )
