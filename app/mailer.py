"""Pengiriman email. Provider: console (dev) | smtp.

Provider `console` menulis email ke log dan ke `OUTBOX` — dipakai test dan
memudahkan dev mengambil link verifikasi tanpa server SMTP.
"""

import logging
import smtplib
from dataclasses import dataclass
from email.message import EmailMessage

from app.config import get_settings

logger = logging.getLogger("finsnap.mailer")


@dataclass
class SentMail:
    to: str
    subject: str
    body: str


OUTBOX: list[SentMail] = []


def send_mail(to: str, subject: str, body: str) -> None:
    """Kegagalan kirim tidak boleh menjatuhkan request auth — cukup dicatat."""
    settings = get_settings()

    if settings.mail_provider.lower() != "smtp":
        OUTBOX.append(SentMail(to, subject, body))
        logger.info("[email:console] to=%s subject=%s\n%s", to, subject, body)
        return

    message = EmailMessage()
    message["From"] = settings.mail_from
    message["To"] = to
    message["Subject"] = subject
    message.set_content(body)

    try:
        with smtplib.SMTP(settings.smtp_host, settings.smtp_port, timeout=15) as server:
            if settings.smtp_starttls:
                server.starttls()
            if settings.smtp_user:
                server.login(settings.smtp_user, settings.smtp_password)
            server.send_message(message)
    except (smtplib.SMTPException, OSError) as exc:
        logger.error("Gagal kirim email ke %s: %s", to, exc)


# ----------------------------------------------------------------- template


def send_verification_email(to: str, name: str, token: str) -> None:
    settings = get_settings()
    link = f"{settings.app_base_url}/auth/verify-email?token={token}"
    send_mail(
        to,
        f"Verifikasi email {settings.app_name}",
        f"Halo {name},\n\n"
        f"Klik tautan berikut untuk memverifikasi email kamu:\n{link}\n\n"
        f"Tautan berlaku {settings.email_verification_ttl_hours} jam.\n"
        "Abaikan email ini kalau kamu tidak merasa mendaftar.",
    )


def send_password_reset_email(to: str, name: str, token: str) -> None:
    settings = get_settings()
    link = f"{settings.app_base_url}/auth/reset-password?token={token}"
    send_mail(
        to,
        f"Reset password {settings.app_name}",
        f"Halo {name},\n\n"
        f"Ada permintaan reset password untuk akun ini. Buka tautan berikut:\n{link}\n\n"
        f"Tautan berlaku {settings.password_reset_ttl_minutes} menit dan hanya bisa dipakai sekali.\n"
        "Kalau bukan kamu yang meminta, abaikan email ini — password lama tetap berlaku.",
    )


def send_password_changed_email(to: str, name: str) -> None:
    settings = get_settings()
    send_mail(
        to,
        f"Password {settings.app_name} diubah",
        f"Halo {name},\n\n"
        "Password akun kamu baru saja diubah dan semua sesi lama telah dikeluarkan.\n"
        "Kalau bukan kamu, segera reset password dan hubungi dukungan.",
    )
