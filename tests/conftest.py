"""Test pakai SQLite in-memory supaya cepat & tanpa server.

Untuk menjalankan test terhadap MySQL sungguhan (mis. sebelum rilis):

    TEST_DATABASE_URL='mysql+pymysql://finsnap:finsnap@127.0.0.1/finsnap_test' pytest
"""

import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

TEST_DATABASE_URL = os.environ.get("TEST_DATABASE_URL", "sqlite://")
os.environ["DATABASE_URL"] = TEST_DATABASE_URL
# Dipaksa, bukan setdefault: test tidak boleh ikut berubah karena isi .env lokal.
os.environ["WHATSAPP_PROVIDER"] = "console"
os.environ["REQUIRE_EMAIL_VERIFICATION"] = "true"
os.environ["CAPTCHA_PROVIDER"] = "none"
os.environ["MAIL_PROVIDER"] = "console"
os.environ["MIN_PASSWORD_LENGTH"] = "10"
os.environ["JWT_SECRET"] = "0" * 64  # >=32 byte, hindari warning PyJWT

import pytest  # noqa: E402
from sqlalchemy import create_engine  # noqa: E402
from sqlalchemy.orm import sessionmaker  # noqa: E402
from sqlalchemy.pool import StaticPool  # noqa: E402

from app import auth_service as auth  # noqa: E402
from app import mailer  # noqa: E402
from app import models  # noqa: E402,F401
from app.db import Base  # noqa: E402


@pytest.fixture
def engine():
    if TEST_DATABASE_URL.startswith("sqlite"):
        eng = create_engine(
            TEST_DATABASE_URL,
            connect_args={"check_same_thread": False},
            poolclass=StaticPool,
        )
    else:
        eng = create_engine(TEST_DATABASE_URL, pool_pre_ping=True)
        Base.metadata.drop_all(eng)

    Base.metadata.create_all(eng)
    try:
        yield eng
    finally:
        if not TEST_DATABASE_URL.startswith("sqlite"):
            Base.metadata.drop_all(eng)
        eng.dispose()


@pytest.fixture
def db(engine):
    session = sessionmaker(bind=engine)()
    try:
        yield session
    finally:
        session.close()


@pytest.fixture
def user(db):
    """Akun terdaftar dengan nomor WA sudah terhubung."""
    account = auth.register_user(
        db, email="reza@example.com", password="rahasia123", name="Reza"
    )
    code, _ = auth.issue_link_code(db, account)
    return auth.link_wa_id(db, code, "6281234567890")


@pytest.fixture(autouse=True)
def clear_outbox():
    """Email dev provider menumpuk di memori antar-test."""
    mailer.OUTBOX.clear()
    yield
    mailer.OUTBOX.clear()


def verification_token_for(email: str) -> str:
    """Ambil token verifikasi dari email terakhir ke alamat tersebut."""
    for mail in reversed(mailer.OUTBOX):
        if mail.to == email and "verify-email" in mail.body:
            return mail.body.split("verify-email?token=")[1].split()[0]
    raise AssertionError(f"tidak ada email verifikasi untuk {email}")


def reset_token_for(email: str) -> str:
    for mail in reversed(mailer.OUTBOX):
        if mail.to == email and "reset-password" in mail.body:
            return mail.body.split("reset-password?token=")[1].split()[0]
    raise AssertionError(f"tidak ada email reset untuk {email}")
