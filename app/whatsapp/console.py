"""Provider dev: tanpa kredensial, payload JSON sederhana.

Payload webhook:
    {"from": "6281234567890", "text": "/tambah 25000 makan", "id": "opsional", "name": "Reza"}
Balasan dikembalikan di HTTP response (lihat routers/webhook.py) dan di-log.
"""

import json
import logging
import uuid

from app.whatsapp.base import IncomingMessage, normalize_wa_id

logger = logging.getLogger("finsnap.whatsapp.console")


class ConsoleProvider:
    name = "console"

    def verify_signature(self, body: bytes, headers: dict[str, str], url: str) -> bool:
        return True

    def parse_webhook(self, body: bytes, headers: dict[str, str]) -> list[IncomingMessage]:
        try:
            payload = json.loads(body or b"{}")
        except json.JSONDecodeError:
            return []

        sender = payload.get("from") or payload.get("wa_id")
        text = payload.get("text") or payload.get("body")
        if not sender or not text:
            return []

        return [
            IncomingMessage(
                provider=self.name,
                message_id=str(payload.get("id") or uuid.uuid4()),
                wa_id=normalize_wa_id(str(sender)),
                text=str(text),
                name=payload.get("name"),
            )
        ]

    async def send_text(self, to: str, text: str) -> None:
        logger.info("[console] -> %s\n%s", to, text)
