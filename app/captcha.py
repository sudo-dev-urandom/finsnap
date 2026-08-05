"""Verifikasi CAPTCHA. Provider: none | turnstile | hcaptcha | recaptcha.

`none` (default dev) selalu lolos. Di production pilih salah satu dan isi
CAPTCHA_SECRET; kalau secret kosong sedangkan provider diset, verifikasi
**gagal tertutup** (menolak) daripada diam-diam melewatkan semua request.
"""

import logging

import httpx

from app.config import get_settings

logger = logging.getLogger("finsnap.captcha")

VERIFY_URL = {
    "turnstile": "https://challenges.cloudflare.com/turnstile/v0/siteverify",
    "hcaptcha": "https://api.hcaptcha.com/siteverify",
    "recaptcha": "https://www.google.com/recaptcha/api/siteverify",
}


class CaptchaError(Exception):
    pass


def is_enabled() -> bool:
    return get_settings().captcha_provider.lower() != "none"


def site_key() -> str:
    return get_settings().captcha_site_key


def verify(token: str | None, remote_ip: str | None = None) -> None:
    """Raise CaptchaError kalau token tidak sah. No-op saat provider = none."""
    settings = get_settings()
    provider = settings.captcha_provider.lower()

    if provider == "none":
        return
    if provider not in VERIFY_URL:
        raise CaptchaError(f"CAPTCHA_PROVIDER tidak dikenal: {provider}")
    if not settings.captcha_secret:
        logger.error("CAPTCHA_PROVIDER=%s tapi CAPTCHA_SECRET kosong", provider)
        raise CaptchaError("Verifikasi CAPTCHA belum dikonfigurasi.")
    if not token:
        raise CaptchaError("Captcha wajib diisi.")

    data = {"secret": settings.captcha_secret, "response": token}
    if remote_ip:
        data["remoteip"] = remote_ip

    try:
        with httpx.Client(timeout=10) as client:
            response = client.post(VERIFY_URL[provider], data=data)
        payload = response.json()
    except (httpx.HTTPError, ValueError) as exc:
        # Gagal tertutup: lebih baik user mengulang daripada perlindungan mati diam-diam.
        logger.warning("Verifikasi captcha gagal dihubungi: %s", exc)
        raise CaptchaError("Verifikasi captcha gagal. Coba lagi.") from exc

    if not payload.get("success"):
        codes = payload.get("error-codes") or payload.get("error_codes") or []
        logger.info("Captcha ditolak: %s", codes)
        raise CaptchaError("Captcha tidak valid. Coba ulangi.")
