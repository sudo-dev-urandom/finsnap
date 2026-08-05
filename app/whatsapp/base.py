from dataclasses import dataclass
from typing import Protocol


@dataclass
class IncomingMessage:
    provider: str
    message_id: str
    wa_id: str          # nomor pengirim, format E.164 tanpa '+' (mis. 6281234567890)
    text: str
    name: str | None = None


class WhatsAppProvider(Protocol):
    name: str

    def verify_signature(self, body: bytes, headers: dict[str, str], url: str) -> bool:
        """False -> webhook ditolak 403."""

    def parse_webhook(self, body: bytes, headers: dict[str, str]) -> list[IncomingMessage]:
        """Ekstrak pesan teks; abaikan status/reaksi/media."""

    async def send_text(self, to: str, text: str) -> None:
        """Kirim balasan. Boleh no-op untuk provider yang balas via HTTP response."""


def normalize_wa_id(value: str) -> str:
    """'6281234567890@c.us' | '+62 812-3456-7890' -> '6281234567890'."""
    return (
        value.split("@")[0]
        .replace("+", "")
        .replace(" ", "")
        .replace("-", "")
        .strip()
    )
