import pytest
from fastapi.testclient import TestClient
from sqlalchemy.orm import sessionmaker

from app import mailer
from app.db import get_db
from app.main import app
from tests.conftest import reset_token_for, verification_token_for

WA = "6281234567890"
PW = "rahasia123"
PW_BARU = "kunciBaru88x"


@pytest.fixture
def client(engine):
    Session = sessionmaker(bind=engine)

    def override_get_db():
        session = Session()
        try:
            yield session
        finally:
            session.close()

    app.dependency_overrides[get_db] = override_get_db
    with TestClient(app) as c:
        yield c
    app.dependency_overrides.clear()


def register(client, email="reza@example.com", password=PW, name="Reza"):
    response = client.post(
        "/auth/register", json={"email": email, "password": password, "name": name}
    )
    assert response.status_code == 201, response.text
    return response.json()


def bearer(token: str) -> dict:
    return {"Authorization": f"Bearer {token}"}


def verified_headers(client, email="reza@example.com", **kwargs):
    tokens = register(client, email=email, **kwargs)
    client.post("/auth/verify-email", json={"token": verification_token_for(email)})
    return bearer(tokens["access_token"])


def linked_headers(client, wa_id=WA, email="reza@example.com", **kwargs):
    headers = verified_headers(client, email=email, **kwargs)
    code = client.post("/auth/link-code", headers=headers).json()["code"]
    reply = client.post("/webhook/whatsapp", json={"from": wa_id, "text": f"/hubungkan {code}"})
    assert "terhubung" in reply.json()["replies"][0]["reply"]
    return headers


def test_health(client):
    assert client.get("/health").json()["status"] == "ok"


def test_security_headers(client):
    response = client.get("/health")
    assert response.headers["X-Content-Type-Options"] == "nosniff"
    assert response.headers["X-Frame-Options"] == "DENY"
    assert response.headers["Referrer-Policy"] == "no-referrer"


def test_respons_auth_tidak_di_cache(client):
    register(client)
    response = client.post("/auth/login", json={"email": "reza@example.com", "password": PW})
    assert response.headers["Cache-Control"] == "no-store"


def test_auth_config(client):
    config = client.get("/auth/config").json()
    assert config["captcha_provider"] == "none"
    assert config["min_password_length"] == 10


# ------------------------------------------------------------------ auth


def test_register_login_me(client):
    tokens = register(client)
    assert tokens["refresh_token"]
    assert tokens["email_verified"] is False

    me = client.get("/auth/me", headers=bearer(tokens["access_token"])).json()
    assert me["email"] == "reza@example.com"
    assert me["wa_id"] is None

    login = client.post("/auth/login", json={"email": "reza@example.com", "password": PW})
    assert login.status_code == 200
    assert login.json()["token_type"] == "bearer"


def test_register_email_duplikat(client):
    register(client)
    dup = client.post(
        "/auth/register", json={"email": "reza@example.com", "password": PW, "name": "Lain"}
    )
    assert dup.status_code == 409


def test_register_password_lemah(client):
    response = client.post(
        "/auth/register", json={"email": "a@example.com", "password": "password123", "name": "A"}
    )
    assert response.status_code == 422
    assert "umum" in response.json()["detail"]


def test_login_salah(client):
    register(client)
    bad = client.post("/auth/login", json={"email": "reza@example.com", "password": "salahsekali9"})
    assert bad.status_code == 401


def test_endpoint_butuh_token(client):
    assert client.get("/api/transactions").status_code == 401
    assert client.get("/api/transactions", headers=bearer("ngaco")).status_code == 401
    assert client.get("/auth/me").status_code == 401


# ------------------------------------------------------------ rate limit


def test_login_kena_rate_limit_per_email(client):
    register(client)
    payload = {"email": "reza@example.com", "password": "salahsekali9"}

    codes = [client.post("/auth/login", json=payload).status_code for _ in range(6)]
    assert codes[-1] == 429

    response = client.post("/auth/login", json=payload)
    assert response.status_code == 429
    assert int(response.headers["Retry-After"]) > 0


def test_login_sukses_membebaskan_kuota(client):
    register(client)
    for _ in range(4):
        client.post("/auth/login", json={"email": "reza@example.com", "password": "salahsekali9"})

    assert client.post(
        "/auth/login", json={"email": "reza@example.com", "password": PW}
    ).status_code == 200
    # kuota email sudah direset -> masih bisa login lagi
    assert client.post(
        "/auth/login", json={"email": "reza@example.com", "password": PW}
    ).status_code == 200


def test_register_kena_rate_limit_per_ip(client):
    for i in range(5):
        client.post(
            "/auth/register", json={"email": f"u{i}@example.com", "password": PW, "name": "U"}
        )
    response = client.post(
        "/auth/register", json={"email": "lagi@example.com", "password": PW, "name": "U"}
    )
    assert response.status_code == 429


def test_forgot_password_kena_rate_limit(client):
    register(client)
    for _ in range(3):
        assert client.post(
            "/auth/forgot-password", json={"email": "reza@example.com"}
        ).status_code == 202
    assert client.post(
        "/auth/forgot-password", json={"email": "reza@example.com"}
    ).status_code == 429


# ---------------------------------------------------------------- lockout


def test_akun_terkunci_setelah_banyak_gagal(client, monkeypatch):
    from app.routers import auth as auth_router

    # longgarkan rate limit supaya lockout yang teruji, bukan limiter
    monkeypatch.setattr(auth_router.settings, "rl_login_email", "100/900")
    monkeypatch.setattr(auth_router.settings, "rl_login_ip", "100/300")
    register(client)

    for _ in range(9):
        assert client.post(
            "/auth/login", json={"email": "reza@example.com", "password": "salahsekali9"}
        ).status_code == 401

    locked = client.post(
        "/auth/login", json={"email": "reza@example.com", "password": "salahsekali9"}
    )
    assert locked.status_code == 423
    assert int(locked.headers["Retry-After"]) > 0

    # password benar pun ditolak selama terkunci
    assert client.post(
        "/auth/login", json={"email": "reza@example.com", "password": PW}
    ).status_code == 423


# ------------------------------------------------------- verifikasi email


def test_verifikasi_email_lewat_post_dan_get(client):
    register(client)
    token = verification_token_for("reza@example.com")
    assert client.post("/auth/verify-email", json={"token": token}).status_code == 200
    assert client.post("/auth/verify-email", json={"token": token}).status_code == 400

    register(client, email="b@example.com", name="B")
    token_b = verification_token_for("b@example.com")
    assert client.get(f"/auth/verify-email?token={token_b}").status_code == 200


def test_link_code_butuh_email_terverifikasi(client):
    tokens = register(client)
    response = client.post("/auth/link-code", headers=bearer(tokens["access_token"]))
    assert response.status_code == 403
    assert "belum diverifikasi" in response.json()["detail"]

    headers = verified_headers(client, email="b@example.com", name="B")
    assert client.post("/auth/link-code", headers=headers).status_code == 201


def test_resend_verification_tidak_membocorkan_email(client):
    ada = client.post("/auth/resend-verification", json={"email": "tidakada@example.com"})
    register(client)
    mailer.OUTBOX.clear()
    terdaftar = client.post("/auth/resend-verification", json={"email": "reza@example.com"})

    assert ada.status_code == terdaftar.status_code == 200
    assert ada.json() == terdaftar.json()
    # tapi email hanya benar-benar terkirim untuk yang terdaftar
    assert len(mailer.OUTBOX) == 1


# --------------------------------------------------------- reset password


def test_alur_forgot_dan_reset_password(client):
    register(client)
    assert client.post(
        "/auth/forgot-password", json={"email": "reza@example.com"}
    ).status_code == 202

    token = reset_token_for("reza@example.com")
    assert client.post(
        "/auth/reset-password", json={"token": token, "new_password": PW_BARU}
    ).status_code == 200

    assert client.post(
        "/auth/login", json={"email": "reza@example.com", "password": PW}
    ).status_code == 401
    assert client.post(
        "/auth/login", json={"email": "reza@example.com", "password": PW_BARU}
    ).status_code == 200


def test_forgot_password_tidak_membocorkan_email(client):
    tidak_ada = client.post("/auth/forgot-password", json={"email": "tidakada@example.com"})
    register(client)
    terdaftar = client.post("/auth/forgot-password", json={"email": "reza@example.com"})
    assert tidak_ada.status_code == terdaftar.status_code == 202
    assert tidak_ada.json() == terdaftar.json()


def test_reset_token_sekali_pakai(client):
    register(client)
    client.post("/auth/forgot-password", json={"email": "reza@example.com"})
    token = reset_token_for("reza@example.com")

    client.post("/auth/reset-password", json={"token": token, "new_password": PW_BARU})
    ulang = client.post("/auth/reset-password", json={"token": token, "new_password": "lainLagi7z"})
    assert ulang.status_code == 400


def test_reset_menolak_password_lemah(client):
    register(client)
    client.post("/auth/forgot-password", json={"email": "reza@example.com"})
    token = reset_token_for("reza@example.com")
    response = client.post(
        "/auth/reset-password", json={"token": token, "new_password": "12345678901"}
    )
    assert response.status_code == 422


def test_reset_mematikan_token_lama(client):
    tokens = register(client)
    client.post("/auth/forgot-password", json={"email": "reza@example.com"})
    token = reset_token_for("reza@example.com")
    client.post("/auth/reset-password", json={"token": token, "new_password": PW_BARU})

    assert client.get("/auth/me", headers=bearer(tokens["access_token"])).status_code == 401
    assert client.post(
        "/auth/refresh", json={"refresh_token": tokens["refresh_token"]}
    ).status_code == 401


# ------------------------------------------------------------------ sesi


def test_refresh_merotasi_token(client):
    tokens = register(client)
    baru = client.post("/auth/refresh", json={"refresh_token": tokens["refresh_token"]})
    assert baru.status_code == 200
    assert baru.json()["refresh_token"] != tokens["refresh_token"]

    # token lama tidak bisa dipakai lagi
    assert client.post(
        "/auth/refresh", json={"refresh_token": tokens["refresh_token"]}
    ).status_code == 401


def test_logout_mencabut_satu_sesi(client):
    a = register(client)
    b = client.post("/auth/login", json={"email": "reza@example.com", "password": PW}).json()

    assert client.post("/auth/logout", json={"refresh_token": a["refresh_token"]}).status_code == 204
    assert client.post(
        "/auth/refresh", json={"refresh_token": a["refresh_token"]}
    ).status_code == 401
    assert client.post(
        "/auth/refresh", json={"refresh_token": b["refresh_token"]}
    ).status_code == 200


def test_logout_all_mematikan_semua(client):
    tokens = register(client)
    client.post("/auth/login", json={"email": "reza@example.com", "password": PW})

    assert client.post("/auth/logout-all", headers=bearer(tokens["access_token"])).status_code == 204
    assert client.get("/auth/me", headers=bearer(tokens["access_token"])).status_code == 401
    assert client.post(
        "/auth/refresh", json={"refresh_token": tokens["refresh_token"]}
    ).status_code == 401


def test_daftar_sesi_aktif(client):
    tokens = register(client)
    client.post("/auth/login", json={"email": "reza@example.com", "password": PW})

    sessions = client.get("/auth/sessions", headers=bearer(tokens["access_token"])).json()
    assert len(sessions) == 2
    assert {"id", "ip", "user_agent", "created_at", "expires_at"} == set(sessions[0])


def test_ganti_password_mematikan_sesi(client):
    tokens = register(client)
    response = client.post(
        "/auth/change-password",
        json={"old_password": PW, "new_password": PW_BARU},
        headers=bearer(tokens["access_token"]),
    )
    assert response.status_code == 204
    assert client.get("/auth/me", headers=bearer(tokens["access_token"])).status_code == 401
    assert client.post(
        "/auth/login", json={"email": "reza@example.com", "password": PW_BARU}
    ).status_code == 200


def test_riwayat_keamanan(client):
    tokens = register(client)
    events = client.get("/auth/events", headers=bearer(tokens["access_token"])).json()
    assert {e["event"] for e in events} >= {"register"}


# ------------------------------------------------------------- link nomor


def test_link_code_dan_hubungkan(client):
    headers = linked_headers(client)
    me = client.get("/auth/me", headers=headers).json()
    assert me["wa_id"] == WA
    assert me["linked_at"] is not None


def test_link_code_ditolak_kalau_sudah_terhubung(client):
    headers = linked_headers(client)
    assert client.post("/auth/link-code", headers=headers).status_code == 409


def test_unlink_lewat_api(client):
    headers = linked_headers(client)
    assert client.delete("/auth/link", headers=headers).status_code == 204
    assert client.get("/auth/me", headers=headers).json()["wa_id"] is None
    assert client.delete("/auth/link", headers=headers).status_code == 409


# -------------------------------------------------------------- transaksi


def test_crud_rest(client):
    headers = verified_headers(client)
    created = client.post(
        "/api/transactions",
        json={"amount": "25000", "category": "Makan", "note": "siang"},
        headers=headers,
    )
    assert created.status_code == 201
    ref = created.json()["ref"]
    assert created.json()["category"] == "makan"

    assert len(client.get("/api/transactions", headers=headers).json()) == 1

    patched = client.patch(f"/api/transactions/{ref}", json={"amount": "30000"}, headers=headers)
    assert patched.json()["amount"] == "30000.00"

    assert client.get("/api/balance", headers=headers).json()["balance"] == "-30000.00"

    report = client.get("/api/report", params={"period": "bulan"}, headers=headers).json()
    assert report["expense"] == "30000.00"
    assert report["by_category"][0]["category"] == "makan"

    assert client.delete(f"/api/transactions/{ref}", headers=headers).status_code == 204
    assert client.delete(f"/api/transactions/{ref}", headers=headers).status_code == 404


def test_transaksi_terisolasi_antar_akun(client):
    a = verified_headers(client)
    b = verified_headers(client, email="b@example.com", name="B")

    ref = client.post(
        "/api/transactions", json={"amount": "1000", "category": "makan"}, headers=a
    ).json()["ref"]

    assert client.get("/api/transactions", headers=b).json() == []
    assert client.get(f"/api/transactions/{ref}", headers=b).status_code == 404
    assert client.delete(f"/api/transactions/{ref}", headers=b).status_code == 404


def test_simulate_butuh_nomor_terhubung(client):
    headers = verified_headers(client)
    assert client.post("/api/simulate", json={"text": "/saldo"}, headers=headers).status_code == 409

    headers = linked_headers(client, email="b@example.com", name="B")
    reply = client.post(
        "/api/simulate", json={"text": "/tambah 10rb kopi"}, headers=headers
    ).json()["reply"]
    assert "Tercatat #1" in reply


# ---------------------------------------------------------------- webhook


def test_webhook_nomor_asing_ditolak(client):
    response = client.post(
        "/webhook/whatsapp", json={"from": "628000000000", "text": "/tambah 25000 makan"}
    )
    assert "belum terhubung" in response.json()["replies"][0]["reply"]


def test_webhook_idempotency(client):
    linked_headers(client)
    body = {"from": WA, "text": "/tambah 25000 makan", "id": "msg-1"}

    first = client.post("/webhook/whatsapp", json=body)
    assert "Tercatat #1" in first.json()["replies"][0]["reply"]

    # pengiriman ulang dengan message id sama tidak boleh dobel-catat
    assert client.post("/webhook/whatsapp", json=body).json()["handled"] == 0


def test_webhook_pesan_tanpa_teks_diabaikan(client):
    assert client.post("/webhook/whatsapp", json={"from": WA}).json()["handled"] == 0
