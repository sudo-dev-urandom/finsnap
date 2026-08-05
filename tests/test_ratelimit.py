from datetime import timedelta

import pytest
from sqlalchemy import select

from app import captcha, ratelimit
from app.models import RateLimitHit, utcnow
from app.ratelimit import Policy, RateLimitExceeded


def test_policy_parse():
    policy = Policy.parse("5/900")
    assert policy.limit == 5
    assert policy.window == 900


def test_batas_ditegakkan(db):
    policy = Policy(3, 60)
    for _ in range(3):
        ratelimit.check_and_hit(db, "uji", policy)

    with pytest.raises(RateLimitExceeded) as exc:
        ratelimit.check_and_hit(db, "uji", policy)
    assert 0 < exc.value.retry_after <= 60


def test_bucket_terpisah(db):
    policy = Policy(1, 60)
    ratelimit.check_and_hit(db, "a", policy)
    ratelimit.check_and_hit(db, "b", policy)   # bucket lain tidak terpengaruh
    with pytest.raises(RateLimitExceeded):
        ratelimit.check_and_hit(db, "a", policy)


def test_jendela_geser(db):
    policy = Policy(2, 60)
    ratelimit.check_and_hit(db, "geser", policy)
    ratelimit.check_and_hit(db, "geser", policy)

    for row in db.scalars(select(RateLimitHit).where(RateLimitHit.bucket == "geser")):
        row.created_at = utcnow() - timedelta(seconds=61)
    db.commit()

    ratelimit.check_and_hit(db, "geser", policy)   # yang lama sudah keluar jendela


def test_reset_mengosongkan_bucket(db):
    policy = Policy(1, 60)
    ratelimit.check_and_hit(db, "reset-uji", policy)
    ratelimit.reset(db, "reset-uji")
    ratelimit.check_and_hit(db, "reset-uji", policy)


def test_purge_membuang_catatan_lama(db):
    ratelimit.hit(db, "lama")
    row = db.scalar(select(RateLimitHit).where(RateLimitHit.bucket == "lama"))
    row.created_at = utcnow() - timedelta(days=2)
    db.commit()

    assert ratelimit.purge_expired(db, max_window_seconds=86_400) == 1
    assert ratelimit.count(db, "lama", 999_999) == 0


# ------------------------------------------------------------------ captcha


def test_captcha_none_selalu_lolos(monkeypatch):
    monkeypatch.setattr(captcha.get_settings(), "captcha_provider", "none")
    captcha.verify(None)                      # tidak raise
    assert not captcha.is_enabled()


def test_captcha_tanpa_secret_gagal_tertutup(monkeypatch):
    settings = captcha.get_settings()
    monkeypatch.setattr(settings, "captcha_provider", "turnstile")
    monkeypatch.setattr(settings, "captcha_secret", "")
    assert captcha.is_enabled()
    with pytest.raises(captcha.CaptchaError):
        captcha.verify("token-apa-pun")


def test_captcha_token_kosong_ditolak(monkeypatch):
    settings = captcha.get_settings()
    monkeypatch.setattr(settings, "captcha_provider", "turnstile")
    monkeypatch.setattr(settings, "captcha_secret", "rahasia")
    with pytest.raises(captcha.CaptchaError):
        captcha.verify(None)


def test_captcha_provider_tak_dikenal(monkeypatch):
    monkeypatch.setattr(captcha.get_settings(), "captcha_provider", "ngaco")
    with pytest.raises(captcha.CaptchaError):
        captcha.verify("token")


def test_captcha_verifikasi_sukses(monkeypatch):
    settings = captcha.get_settings()
    monkeypatch.setattr(settings, "captcha_provider", "turnstile")
    monkeypatch.setattr(settings, "captcha_secret", "rahasia")

    class FakeResponse:
        @staticmethod
        def json():
            return {"success": True}

    class FakeClient:
        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

        def post(self, url, data):
            assert data["secret"] == "rahasia"
            return FakeResponse()

    monkeypatch.setattr(captcha.httpx, "Client", lambda timeout: FakeClient())
    captcha.verify("token-valid", "1.2.3.4")


def test_captcha_ditolak_provider(monkeypatch):
    settings = captcha.get_settings()
    monkeypatch.setattr(settings, "captcha_provider", "hcaptcha")
    monkeypatch.setattr(settings, "captcha_secret", "rahasia")

    class FakeResponse:
        @staticmethod
        def json():
            return {"success": False, "error-codes": ["invalid-input-response"]}

    class FakeClient:
        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

        def post(self, url, data):
            return FakeResponse()

    monkeypatch.setattr(captcha.httpx, "Client", lambda timeout: FakeClient())
    with pytest.raises(captcha.CaptchaError):
        captcha.verify("token-palsu")
