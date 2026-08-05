"""WAHA — WhatsApp HTTP API (https://waha.devlike.pro).

Self-hosted, pakai nomor WhatsApp biasa (pairing lewat QR), tanpa proses
persetujuan Meta. Trade-off: ini memakai WhatsApp Web di balik layar, bukan API
resmi — nomor bisa kena banned kalau dipakai spam, jadi pakai nomor khusus bot.

Kontrak yang dipakai (WAHA Core):
- Kirim   : POST {base}/api/sendText  {session, chatId, text}
- chatId  : "6281234567890@c.us"
- Auth    : header X-Api-Key
- Webhook : POST ke aplikasi ini dengan body {event, session, payload{...}}
- HMAC    : header X-Webhook-Hmac (sha512 atas raw body), X-Webhook-Hmac-Algorithm
"""

import hashlib
import hmac
import json
import logging

import httpx

from app.config import get_settings
from app.whatsapp.base import IncomingMessage, normalize_wa_id

logger = logging.getLogger("finsnap.whatsapp.waha")

# Event yang membawa pesan masuk. "message" = pesan dari orang lain.
# "message.any" juga memuat pesan yang kita kirim sendiri (fromMe), jadi disaring.
INBOUND_EVENTS = {"message", "message.any"}


class WahaProvider:
    name = "waha"

    def __init__(self) -> None:
        self.settings = get_settings()

    @property
    def _headers(self) -> dict[str, str]:
        headers = {"Content-Type": "application/json"}
        if self.settings.waha_api_key:
            headers["X-Api-Key"] = self.settings.waha_api_key
        return headers

    # -- verifikasi ---------------------------------------------------------
    def verify_signature(self, body: bytes, headers: dict[str, str], url: str) -> bool:
        key = self.settings.waha_hmac_key
        if not key:
            logger.warning("WAHA_HMAC_KEY kosong; verifikasi webhook dilewati")
            return True

        received = headers.get("x-webhook-hmac", "")
        if not received:
            return False

        algorithm = headers.get("x-webhook-hmac-algorithm", "sha512").lower()
        if algorithm not in {"sha512", "sha256"}:
            logger.warning("Algoritma HMAC tidak didukung: %s", algorithm)
            return False

        expected = hmac.new(key.encode(), body, getattr(hashlib, algorithm)).hexdigest()
        return hmac.compare_digest(expected, received)

    # -- inbound ------------------------------------------------------------
    def parse_webhook(self, body: bytes, headers: dict[str, str]) -> list[IncomingMessage]:
        try:
            envelope = json.loads(body or b"{}")
        except json.JSONDecodeError:
            return []

        if envelope.get("event") not in INBOUND_EVENTS:
            return []

        payload = envelope.get("payload") or {}
        chat_id = payload.get("from") or ""
        text = payload.get("body")

        # pesan kita sendiri -> abaikan, kalau tidak bot membalas balasannya sendiri
        if payload.get("fromMe"):
            return []
        # grup dan broadcast tidak dilayani: satu nomor = satu akun
        if not chat_id.endswith("@c.us"):
            return []
        if not text:
            return []

        return [
            IncomingMessage(
                provider=self.name,
                message_id=str(payload.get("id") or ""),
                wa_id=normalize_wa_id(chat_id),
                text=str(text),
                name=(envelope.get("payload", {}).get("_data", {}) or {}).get("notifyName"),
            )
        ]

    # -- outbound -----------------------------------------------------------
    async def send_text(self, to: str, text: str) -> None:
        if not self.settings.waha_base_url:
            logger.warning("WAHA_BASE_URL kosong; balasan tidak dikirim")
            return

        url = f"{self.settings.waha_base_url.rstrip('/')}/api/sendText"
        payload = {
            "session": self.settings.waha_session,
            "chatId": f"{normalize_wa_id(to)}@c.us",
            "text": text,
            "linkPreview": False,
        }

        async with httpx.AsyncClient(timeout=20) as client:
            response = await client.post(url, json=payload, headers=self._headers)
        if response.status_code >= 400:
            logger.error("Gagal kirim WA (%s): %s", response.status_code, response.text)

    # -- pengelolaan sesi ---------------------------------------------------
    def session_config(self, webhook_url: str) -> dict:
        """Body untuk POST /api/sessions — dipakai scripts/waha_setup.py."""
        webhook: dict = {
            "url": webhook_url,
            "events": ["message"],
            "retries": {"policy": "constant", "delaySeconds": 2, "attempts": 15},
        }
        if self.settings.waha_hmac_key:
            webhook["hmac"] = {"key": self.settings.waha_hmac_key}

        return {
            "name": self.settings.waha_session,
            "start": True,
            "config": {"webhooks": [webhook]},
        }
