import hashlib
import hmac
import json

from app.whatsapp import get_provider
from app.whatsapp.base import normalize_wa_id
from app.whatsapp.console import ConsoleProvider
from app.whatsapp.waha import WahaProvider


def waha_event(**overrides) -> bytes:
    payload = {
        "id": "false_6281234567890@c.us_ABCDEF",
        "timestamp": 1667561485,
        "from": "6281234567890@c.us",
        "fromMe": False,
        "to": "628999@c.us",
        "body": "/tambah 25000 makan",
        "hasMedia": False,
        "participant": None,
        "_data": {"notifyName": "Reza"},
    }
    payload.update(overrides.pop("payload", {}))
    envelope = {
        "id": "evt_1",
        "event": "message",
        "session": "default",
        "me": {"id": "628999@c.us", "pushName": "FinSnap"},
        "payload": payload,
        "engine": "WEBJS",
    }
    envelope.update(overrides)
    return json.dumps(envelope).encode()


# ----------------------------------------------------------------- inbound


def test_parse_pesan_masuk():
    messages = WahaProvider().parse_webhook(waha_event(), {})
    assert len(messages) == 1

    msg = messages[0]
    assert msg.wa_id == "6281234567890"       # sufiks @c.us dibuang
    assert msg.text == "/tambah 25000 makan"
    assert msg.message_id == "false_6281234567890@c.us_ABCDEF"
    assert msg.name == "Reza"
    assert msg.provider == "waha"


def test_pesan_dari_diri_sendiri_diabaikan():
    """Kalau tidak disaring, bot akan membalas balasannya sendiri terus-menerus."""
    assert WahaProvider().parse_webhook(waha_event(payload={"fromMe": True}), {}) == []


def test_pesan_grup_diabaikan():
    body = waha_event(payload={"from": "628111-1234@g.us", "participant": "6281234567890@c.us"})
    assert WahaProvider().parse_webhook(body, {}) == []


def test_event_selain_pesan_diabaikan():
    assert WahaProvider().parse_webhook(waha_event(event="session.status"), {}) == []
    assert WahaProvider().parse_webhook(waha_event(event="message.ack"), {}) == []


def test_pesan_tanpa_teks_diabaikan():
    assert WahaProvider().parse_webhook(waha_event(payload={"body": None}), {}) == []
    assert WahaProvider().parse_webhook(b"bukan json", {}) == []
    assert WahaProvider().parse_webhook(b"", {}) == []


# -------------------------------------------------------------------- HMAC


def test_hmac_sha512(monkeypatch):
    provider = WahaProvider()
    monkeypatch.setattr(provider.settings, "waha_hmac_key", "rahasia")

    body = waha_event()
    digest = hmac.new(b"rahasia", body, hashlib.sha512).hexdigest()

    assert provider.verify_signature(body, {"x-webhook-hmac": digest}, "")
    assert not provider.verify_signature(body, {"x-webhook-hmac": "salah"}, "")
    assert not provider.verify_signature(body, {}, "")
    # body diubah sedikit -> tanda tangan tidak lagi cocok
    assert not provider.verify_signature(body + b" ", {"x-webhook-hmac": digest}, "")


def test_hmac_sha256_didukung(monkeypatch):
    provider = WahaProvider()
    monkeypatch.setattr(provider.settings, "waha_hmac_key", "rahasia")

    body = waha_event()
    digest = hmac.new(b"rahasia", body, hashlib.sha256).hexdigest()
    headers = {"x-webhook-hmac": digest, "x-webhook-hmac-algorithm": "sha256"}
    assert provider.verify_signature(body, headers, "")


def test_algoritma_tak_dikenal_ditolak(monkeypatch):
    provider = WahaProvider()
    monkeypatch.setattr(provider.settings, "waha_hmac_key", "rahasia")
    headers = {"x-webhook-hmac": "apa pun", "x-webhook-hmac-algorithm": "md5"}
    assert not provider.verify_signature(waha_event(), headers, "")


def test_tanpa_hmac_key_verifikasi_dilewati(monkeypatch):
    provider = WahaProvider()
    monkeypatch.setattr(provider.settings, "waha_hmac_key", "")
    assert provider.verify_signature(waha_event(), {}, "")


# ------------------------------------------------------------------ outbound


def test_session_config_menyertakan_hmac(monkeypatch):
    provider = WahaProvider()
    monkeypatch.setattr(provider.settings, "waha_hmac_key", "rahasia")
    monkeypatch.setattr(provider.settings, "waha_session", "finsnap")

    config = provider.session_config("https://contoh.id/webhook/whatsapp")
    assert config["name"] == "finsnap"
    assert config["start"] is True

    webhook = config["config"]["webhooks"][0]
    assert webhook["url"] == "https://contoh.id/webhook/whatsapp"
    assert webhook["events"] == ["message"]
    assert webhook["hmac"] == {"key": "rahasia"}


def test_session_config_tanpa_hmac(monkeypatch):
    provider = WahaProvider()
    monkeypatch.setattr(provider.settings, "waha_hmac_key", "")
    assert "hmac" not in provider.session_config("https://contoh.id/hook")["config"]["webhooks"][0]


async def test_send_text_memakai_format_chat_id(monkeypatch):
    provider = WahaProvider()
    monkeypatch.setattr(provider.settings, "waha_base_url", "http://waha:3000")
    monkeypatch.setattr(provider.settings, "waha_api_key", "kunci")
    terkirim = {}

    class FakeResponse:
        status_code = 200
        text = ""

    class FakeClient:
        async def __aenter__(self):
            return self

        async def __aexit__(self, *args):
            return False

        async def post(self, url, json, headers):
            terkirim.update(url=url, json=json, headers=headers)
            return FakeResponse()

    monkeypatch.setattr("app.whatsapp.waha.httpx.AsyncClient", lambda timeout: FakeClient())

    await provider.send_text("+62 812-3456-7890", "halo")

    assert terkirim["url"] == "http://waha:3000/api/sendText"
    assert terkirim["json"]["chatId"] == "6281234567890@c.us"
    assert terkirim["json"]["text"] == "halo"
    assert terkirim["headers"]["X-Api-Key"] == "kunci"


# ------------------------------------------------------------------- lain


def test_normalize_wa_id():
    assert normalize_wa_id("6281234567890@c.us") == "6281234567890"
    assert normalize_wa_id("+62 812-3456-7890") == "6281234567890"
    assert normalize_wa_id("6281234567890") == "6281234567890"


def test_console_provider():
    body = json.dumps({"from": "6281234567890@c.us", "text": "/saldo"}).encode()
    messages = ConsoleProvider().parse_webhook(body, {})
    assert messages[0].wa_id == "6281234567890"
    assert messages[0].text == "/saldo"


def test_provider_default_console():
    assert get_provider().name == "console"
