from datetime import timedelta

import pytest
from sqlalchemy import select

from app import auth_service as auth
from app import mailer
from app.handler import BELUM_TERDAFTAR, handle_message
from app.models import (
    AuthEvent,
    EmailVerificationToken,
    LinkAttempt,
    LinkCode,
    PasswordResetToken,
    RefreshToken,
    utcnow,
)
from app.passwords import PasswordError, validate_password
from app.security import (
    create_access_token,
    decode_access_token,
    hash_password,
    hash_token,
    verify_password,
)
from tests.conftest import reset_token_for, verification_token_for

WA = "6281234567890"
WA_LAIN = "628999888777"
PW = "rahasia123"
PW_BARU = "kunciBaru88x"


def register(db, email="a@example.com", password=PW, name="A"):
    return auth.register_user(db, email=email, password=password, name=name)


def events(db, user, name):
    return list(
        db.scalars(select(AuthEvent).where(AuthEvent.user_id == user.id, AuthEvent.event == name))
    )


# ------------------------------------------------------------------ password


def test_hash_password_bergaram():
    a, b = hash_password(PW), hash_password(PW)
    assert a != b                # salt acak
    assert PW not in a           # plaintext tidak tersimpan
    assert a != b
    assert verify_password(PW, a)
    assert not verify_password("salah", a)


def test_verify_password_hash_rusak():
    assert not verify_password("apa pun", "bukan-hash")


@pytest.mark.parametrize(
    "password",
    [
        "pendek",              # < 10
        "1234567890",          # hanya angka
        "password123",         # blocklist
        "aaaaaaaaaa",          # variasi terlalu sedikit
        "abcde12345x",         # mengandung urutan abcde
        "qwertyuiop1",         # urutan keyboard
        " spasidepan1x",       # spasi di ujung
    ],
)
def test_password_lemah_ditolak(password):
    with pytest.raises(PasswordError):
        validate_password(password, email="reza@example.com", name="Reza")


def test_password_tidak_boleh_memuat_nama_atau_email():
    with pytest.raises(PasswordError):
        validate_password("rezaganteng12", email="reza@example.com", name="Reza")


def test_password_kuat_diterima():
    assert validate_password("Jagung#Biru42", email="reza@example.com", name="Reza")


def test_jwt_roundtrip(db):
    user = register(db)
    payload = decode_access_token(create_access_token(user.id, user.token_version, {"email": user.email}))
    assert payload["sub"] == str(user.id)
    assert payload["tv"] == user.token_version
    assert payload["typ"] == "access"


# --------------------------------------------------------------------- akun


def test_register_dan_login(db):
    user = register(db, email="Reza@Example.com ")
    assert user.email == "reza@example.com"     # dinormalisasi
    assert user.wa_id is None
    assert not user.is_email_verified

    assert auth.authenticate_user(db, "reza@example.com", PW).id == user.id
    assert events(db, user, "login")


def test_register_mengirim_email_verifikasi(db):
    register(db, email="a@example.com")
    assert any("verify-email" in mail.body for mail in mailer.OUTBOX)


def test_email_duplikat_ditolak(db):
    register(db)
    with pytest.raises(auth.DuplicateError):
        register(db)


def test_login_salah(db):
    register(db)
    with pytest.raises(auth.AuthError):
        auth.authenticate_user(db, "a@example.com", "salahsekali99")
    with pytest.raises(auth.AuthError):
        auth.authenticate_user(db, "tidakada@example.com", PW)


def test_pesan_login_gagal_seragam(db):
    """Email tidak ada dan password salah harus menghasilkan pesan identik."""
    register(db)
    with pytest.raises(auth.AuthError) as tidak_ada:
        auth.authenticate_user(db, "tidakada@example.com", PW)
    with pytest.raises(auth.AuthError) as salah:
        auth.authenticate_user(db, "a@example.com", "salahsekali99")
    assert str(tidak_ada.value) == str(salah.value) == auth.GENERIC_LOGIN_ERROR


def test_akun_nonaktif_ditolak(db):
    user = register(db)
    user.is_active = False
    db.commit()
    with pytest.raises(auth.AuthError):
        auth.authenticate_user(db, "a@example.com", PW)


def test_lockout_setelah_percobaan_beruntun(db):
    user = register(db)
    for _ in range(9):
        with pytest.raises(auth.AuthError):
            auth.authenticate_user(db, "a@example.com", "salahsekali99")
    assert not user.is_locked

    with pytest.raises(auth.AccountLockedError):
        auth.authenticate_user(db, "a@example.com", "salahsekali99")

    db.refresh(user)
    assert user.is_locked
    # password benar pun ditolak selama terkunci
    with pytest.raises(auth.AccountLockedError):
        auth.authenticate_user(db, "a@example.com", PW)


def test_lockout_lepas_setelah_waktunya(db):
    user = register(db)
    user.locked_until = utcnow() - timedelta(seconds=1)
    db.commit()
    assert auth.authenticate_user(db, "a@example.com", PW).id == user.id
    db.refresh(user)
    assert user.locked_until is None


def test_login_sukses_mereset_hitungan_gagal(db):
    user = register(db)
    for _ in range(3):
        with pytest.raises(auth.AuthError):
            auth.authenticate_user(db, "a@example.com", "salahsekali99")
    auth.authenticate_user(db, "a@example.com", PW)
    db.refresh(user)
    assert user.failed_login_count == 0
    assert user.last_login_at is not None


def test_ganti_password(db):
    user = register(db)
    auth.change_password(db, user, PW, PW_BARU)
    assert auth.authenticate_user(db, "a@example.com", PW_BARU)
    with pytest.raises(auth.AuthError):
        auth.change_password(db, user, "salahsekali99", "lainLagi77z")


def test_ganti_password_harus_beda(db):
    user = register(db)
    with pytest.raises(auth.AuthError):
        auth.change_password(db, user, PW, PW)


def test_ganti_password_mencabut_semua_sesi(db):
    user = register(db)
    pair = auth.issue_tokens(db, user)
    versi_awal = user.token_version

    auth.change_password(db, user, PW, PW_BARU)
    db.refresh(user)

    assert user.token_version == versi_awal + 1      # access token lama mati
    with pytest.raises(auth.TokenError):             # refresh token lama mati
        auth.rotate_refresh_token(db, pair.refresh_token)
    assert any("diubah" in mail.subject for mail in mailer.OUTBOX)


# ------------------------------------------------------------------ sesi


def test_refresh_token_dirotasi(db):
    user = register(db)
    pertama = auth.issue_tokens(db, user)
    kedua, same_user = auth.rotate_refresh_token(db, pertama.refresh_token)

    assert same_user.id == user.id
    assert kedua.refresh_token != pertama.refresh_token
    assert auth.rotate_refresh_token(db, kedua.refresh_token)


def test_refresh_token_dipakai_ulang_mencabut_semua_sesi(db):
    user = register(db)
    pertama = auth.issue_tokens(db, user)
    kedua, _ = auth.rotate_refresh_token(db, pertama.refresh_token)

    # token lama disodorkan lagi -> indikasi bocor
    with pytest.raises(auth.TokenError):
        auth.rotate_refresh_token(db, pertama.refresh_token)

    # bukan cuma token itu: seluruh keluarga sesi ikut mati
    with pytest.raises(auth.TokenError):
        auth.rotate_refresh_token(db, kedua.refresh_token)
    assert events(db, user, "refresh_reuse_detected")


def test_refresh_token_kedaluwarsa(db):
    user = register(db)
    pair = auth.issue_tokens(db, user)
    entry = db.scalar(
        select(RefreshToken).where(RefreshToken.token_hash == hash_token(pair.refresh_token))
    )
    entry.expires_at = utcnow() - timedelta(seconds=1)
    db.commit()

    with pytest.raises(auth.TokenError):
        auth.rotate_refresh_token(db, pair.refresh_token)


def test_refresh_token_asing_ditolak(db):
    with pytest.raises(auth.TokenError):
        auth.rotate_refresh_token(db, "token-yang-tidak-pernah-diterbitkan")


def test_logout_everywhere(db):
    user = register(db)
    pair = auth.issue_tokens(db, user)
    assert len(auth.active_sessions(db, user)) == 1

    auth.logout_everywhere(db, user)
    assert auth.active_sessions(db, user) == []
    with pytest.raises(auth.TokenError):
        auth.rotate_refresh_token(db, pair.refresh_token)


def test_revoke_satu_sesi_saja(db):
    user = register(db)
    a = auth.issue_tokens(db, user)
    b = auth.issue_tokens(db, user)

    auth.revoke_refresh_token(db, a.refresh_token)
    with pytest.raises(auth.TokenError):
        auth.rotate_refresh_token(db, a.refresh_token)
    assert auth.rotate_refresh_token(db, b.refresh_token)


# ------------------------------------------------------- verifikasi email


def test_verifikasi_email(db):
    user = register(db, email="a@example.com")
    token = verification_token_for("a@example.com")

    auth.verify_email(db, token)
    db.refresh(user)
    assert user.is_email_verified
    assert events(db, user, "email_verified")


def test_token_verifikasi_sekali_pakai(db):
    register(db, email="a@example.com")
    token = verification_token_for("a@example.com")
    auth.verify_email(db, token)
    with pytest.raises(auth.TokenError):
        auth.verify_email(db, token)


def test_token_verifikasi_kedaluwarsa(db):
    user = register(db, email="a@example.com")
    token = verification_token_for("a@example.com")
    entry = db.scalar(
        select(EmailVerificationToken).where(EmailVerificationToken.user_id == user.id)
    )
    entry.expires_at = utcnow() - timedelta(seconds=1)
    db.commit()

    with pytest.raises(auth.TokenError):
        auth.verify_email(db, token)


def test_kirim_ulang_verifikasi_membatalkan_token_lama(db):
    user = register(db, email="a@example.com")
    lama = verification_token_for("a@example.com")
    auth.send_verification_email(db, user)
    baru = verification_token_for("a@example.com")

    assert lama != baru
    with pytest.raises(auth.TokenError):
        auth.verify_email(db, lama)
    assert auth.verify_email(db, baru)


def test_kirim_ulang_untuk_email_tak_dikenal_diam_saja(db):
    auth.resend_verification(db, "tidakada@example.com")   # tidak boleh raise
    assert mailer.OUTBOX == []


# --------------------------------------------------------- reset password


def test_reset_password(db):
    user = register(db, email="a@example.com")
    token = auth.request_password_reset(db, "a@example.com")

    auth.reset_password(db, token, PW_BARU)
    assert auth.authenticate_user(db, "a@example.com", PW_BARU).id == user.id
    with pytest.raises(auth.AuthError):
        auth.authenticate_user(db, "a@example.com", PW)


def test_reset_password_untuk_email_tak_dikenal(db):
    assert auth.request_password_reset(db, "tidakada@example.com") is None
    assert not [m for m in mailer.OUTBOX if "reset" in m.body]


def test_token_reset_dikirim_lewat_email(db):
    register(db, email="a@example.com")
    auth.request_password_reset(db, "a@example.com")
    assert reset_token_for("a@example.com")


def test_token_reset_sekali_pakai(db):
    register(db, email="a@example.com")
    token = auth.request_password_reset(db, "a@example.com")
    auth.reset_password(db, token, PW_BARU)
    with pytest.raises(auth.TokenError):
        auth.reset_password(db, token, "lainLagi77z")


def test_token_reset_kedaluwarsa(db):
    user = register(db, email="a@example.com")
    token = auth.request_password_reset(db, "a@example.com")
    entry = db.scalar(select(PasswordResetToken).where(PasswordResetToken.user_id == user.id))
    entry.expires_at = utcnow() - timedelta(seconds=1)
    db.commit()

    with pytest.raises(auth.TokenError):
        auth.reset_password(db, token, PW_BARU)


def test_permintaan_reset_baru_membatalkan_yang_lama(db):
    register(db, email="a@example.com")
    lama = auth.request_password_reset(db, "a@example.com")
    baru = auth.request_password_reset(db, "a@example.com")

    with pytest.raises(auth.TokenError):
        auth.reset_password(db, lama, PW_BARU)
    assert auth.reset_password(db, baru, PW_BARU)


def test_reset_mencabut_sesi_dan_membuka_kunci(db):
    user = register(db, email="a@example.com")
    pair = auth.issue_tokens(db, user)
    user.locked_until = utcnow() + timedelta(minutes=30)
    user.failed_login_count = 7
    db.commit()

    token = auth.request_password_reset(db, "a@example.com")
    auth.reset_password(db, token, PW_BARU)
    db.refresh(user)

    assert not user.is_locked
    assert user.failed_login_count == 0
    assert user.is_email_verified      # klik tautan email = bukti kepemilikan email
    with pytest.raises(auth.TokenError):
        auth.rotate_refresh_token(db, pair.refresh_token)


def test_reset_menolak_password_lemah(db):
    register(db, email="a@example.com")
    token = auth.request_password_reset(db, "a@example.com")
    with pytest.raises(PasswordError):
        auth.reset_password(db, token, "12345678901")


# ------------------------------------------------------- penghubungan nomor


def test_hubungkan_nomor(db):
    user = register(db)
    code, _ = auth.issue_link_code(db, user)

    reply = handle_message(db, WA, f"/hubungkan {code}")
    assert "terhubung" in reply
    assert user.email in reply
    assert auth.get_user_by_wa_id(db, WA).id == user.id
    assert events(db, user, "wa_linked")


def test_nomor_belum_terdaftar_ditolak(db):
    assert handle_message(db, WA, "/tambah 25000 makan") == BELUM_TERDAFTAR
    assert handle_message(db, WA, "/saldo") == BELUM_TERDAFTAR
    assert handle_message(db, WA, "/laporan") == BELUM_TERDAFTAR
    # /bantuan tetap boleh, tapi diawali instruksi pendaftaran
    assert "/hubungkan" in handle_message(db, WA, "/bantuan")


def test_kode_hanya_sekali_pakai(db):
    user = register(db)
    code, _ = auth.issue_link_code(db, user)
    handle_message(db, WA, f"/hubungkan {code}")

    register(db, email="b@example.com", name="B")
    assert "tidak valid" in handle_message(db, WA_LAIN, f"/hubungkan {code}")


def test_kode_kedaluwarsa(db):
    user = register(db)
    code, _ = auth.issue_link_code(db, user)
    entry = db.scalar(select(LinkCode).where(LinkCode.user_id == user.id))
    entry.expires_at = utcnow() - timedelta(minutes=1)
    db.commit()

    assert "kedaluwarsa" in handle_message(db, WA, f"/hubungkan {code}")
    assert auth.get_user_by_wa_id(db, WA) is None


def test_brute_force_diblokir_per_nomor(db):
    user = register(db)
    code, _ = auth.issue_link_code(db, user)

    for _ in range(5):
        assert "tidak valid" in handle_message(db, WA, "/hubungkan 000000")

    # kode yang benar pun ditolak selama nomor masih diblokir
    assert "Terlalu banyak percobaan" in handle_message(db, WA, f"/hubungkan {code}")
    assert auth.get_user_by_wa_id(db, WA) is None

    # nomor lain tidak ikut terblokir
    assert auth.count_failed_link_attempts(db, WA_LAIN) == 0


def test_blokir_hilang_setelah_jendela_lewat(db):
    user = register(db)
    code, _ = auth.issue_link_code(db, user)
    for _ in range(5):
        handle_message(db, WA, "/hubungkan 000000")

    kadaluarsa = utcnow() - timedelta(minutes=16)
    for attempt in db.scalars(select(LinkAttempt).where(LinkAttempt.wa_id == WA)):
        attempt.created_at = kadaluarsa
    db.commit()

    assert "terhubung" in handle_message(db, WA, f"/hubungkan {code}")


def test_kode_baru_membatalkan_kode_lama(db):
    user = register(db)
    lama, _ = auth.issue_link_code(db, user)
    baru, _ = auth.issue_link_code(db, user)

    assert "tidak valid" in handle_message(db, WA, f"/hubungkan {lama}")
    assert "terhubung" in handle_message(db, WA, f"/hubungkan {baru}")


def test_nomor_sudah_terhubung_tidak_bisa_dipakai_akun_lain(db, user):
    lain = register(db, email="b@example.com", name="B")
    code, _ = auth.issue_link_code(db, lain)
    assert "sudah terhubung" in handle_message(db, WA, f"/hubungkan {code}")


def test_akun_sudah_punya_nomor_lain(db, user):
    code, _ = auth.issue_link_code(db, user)
    assert "sudah terhubung ke nomor lain" in handle_message(db, WA_LAIN, f"/hubungkan {code}")


def test_putuskan(db, user):
    handle_message(db, WA, "/tambah 25000 makan")
    assert "dilepas" in handle_message(db, WA, "/putuskan")

    assert auth.get_user_by_wa_id(db, WA) is None
    assert handle_message(db, WA, "/saldo") == BELUM_TERDAFTAR

    # data lama tetap ada setelah dihubungkan lagi
    code, _ = auth.issue_link_code(db, user)
    handle_message(db, WA, f"/hubungkan {code}")
    assert "Rp25.000" in handle_message(db, WA, "/daftar")


# ------------------------------------------------------------ housekeeping


def test_purge_token_kedaluwarsa(db):
    user = register(db)
    pair = auth.issue_tokens(db, user)
    entry = db.scalar(
        select(RefreshToken).where(RefreshToken.token_hash == hash_token(pair.refresh_token))
    )
    entry.expires_at = utcnow() - timedelta(days=30)
    db.commit()

    counts = auth.purge_expired_tokens(db)
    assert counts["refresh"] == 1
    assert db.scalar(select(RefreshToken).where(RefreshToken.user_id == user.id)) is None
