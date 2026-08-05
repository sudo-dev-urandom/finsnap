import logging
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware

from app import __version__
from app.config import get_settings
from app.db import SessionLocal, init_db
from app.routers import auth, transactions, webhook

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
logger = logging.getLogger("finsnap")
settings = get_settings()

_PLACEHOLDER_SECRETS = {"change-me", "ganti-dengan-string-acak-panjang"}


def _check_config() -> None:
    """Cegah deployment jalan dengan konfigurasi contoh."""
    production = settings.whatsapp_provider != "console"
    weak_jwt = settings.jwt_secret in _PLACEHOLDER_SECRETS

    if production and weak_jwt:
        raise RuntimeError("JWT_SECRET masih nilai contoh. Set di .env: openssl rand -hex 32")
    if weak_jwt or len(settings.jwt_secret) < 32:
        logger.warning("JWT_SECRET lemah — untuk production pakai: openssl rand -hex 32")

    if production:
        if settings.mail_provider == "console":
            logger.warning(
                "MAIL_PROVIDER=console — email verifikasi & reset password hanya masuk log"
            )
        if settings.captcha_provider == "none":
            logger.warning("CAPTCHA_PROVIDER=none — register/forgot-password tanpa captcha")
        if not settings.app_base_url.startswith("https://"):
            logger.warning("APP_BASE_URL bukan https — tautan di email akan memakai http")


@asynccontextmanager
async def lifespan(app: FastAPI):
    _check_config()
    init_db()

    with SessionLocal() as db:
        from app import ratelimit
        from app.auth_service import purge_expired_tokens

        ratelimit.purge_expired(db)
        purge_expired_tokens(db)

    yield


app = FastAPI(
    title=settings.app_name,
    version=__version__,
    description="Pencatatan keuangan sederhana lewat WhatsApp.",
    lifespan=lifespan,
)

if settings.cors_origin_list:
    app.add_middleware(
        CORSMiddleware,
        allow_origins=settings.cors_origin_list,
        allow_credentials=True,
        allow_methods=["GET", "POST", "PATCH", "DELETE", "OPTIONS"],
        allow_headers=["Authorization", "Content-Type"],
    )


@app.middleware("http")
async def security_headers(request: Request, call_next):
    response = await call_next(request)
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("X-Frame-Options", "DENY")
    response.headers.setdefault("Referrer-Policy", "no-referrer")
    response.headers.setdefault("Cross-Origin-Opener-Policy", "same-origin")
    response.headers.setdefault("Permissions-Policy", "geolocation=(), microphone=(), camera=()")
    if request.url.scheme == "https":
        response.headers.setdefault(
            "Strict-Transport-Security", "max-age=31536000; includeSubDomains"
        )
    # respons auth tidak boleh nyangkut di cache mana pun
    if request.url.path.startswith("/auth"):
        response.headers["Cache-Control"] = "no-store"
    return response


app.include_router(auth.router)
app.include_router(webhook.router)
app.include_router(transactions.router)


@app.get("/health", tags=["meta"])
def health() -> dict:
    return {
        "status": "ok",
        "app": settings.app_name,
        "version": __version__,
        "provider": settings.whatsapp_provider,
    }
