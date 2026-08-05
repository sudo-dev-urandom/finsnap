from decimal import Decimal

from app import auth_service as auth
from app import services
from app.handler import handle_message

WA = "6281234567890"
LAIN = "628999888777"


def test_alur_crud_lengkap(db, user):
    reply = handle_message(db, WA, "/tambah 25000 makan nasi padang")
    assert "Tercatat #1" in reply
    assert "Rp25.000" in reply

    reply = handle_message(db, WA, "/tambah masuk 5jt gaji")
    assert "Tercatat #2" in reply

    assert "Rp4.975.000" in handle_message(db, WA, "/saldo")

    reply = handle_message(db, WA, "/ubah 1 nominal=30rb kategori=transport")
    assert "#1 diubah" in reply
    assert "transport" in reply

    reply = handle_message(db, WA, "/daftar")
    assert "#1" in reply and "#2" in reply

    assert "dihapus" in handle_message(db, WA, "/hapus 1")
    assert "#1" not in handle_message(db, WA, "/daftar")


def test_ref_tidak_dipakai_ulang_setelah_hapus(db, user):
    handle_message(db, WA, "/tambah 1000 a")
    handle_message(db, WA, "/hapus 1")
    assert "Tercatat #2" in handle_message(db, WA, "/tambah 2000 b")


def test_ref_berurutan_per_user(db, user):
    lain = auth.register_user(db, email="b@example.com", password="rahasia123", name="B")
    code, _ = auth.issue_link_code(db, lain)
    auth.link_wa_id(db, code, LAIN)

    handle_message(db, WA, "/tambah 1000 a")
    handle_message(db, LAIN, "/tambah 1000 b")
    assert "Tercatat #2" in handle_message(db, LAIN, "/tambah 2000 c")


def test_tidak_bisa_akses_transaksi_user_lain(db, user):
    lain = auth.register_user(db, email="b@example.com", password="rahasia123", name="B")
    code, _ = auth.issue_link_code(db, lain)
    auth.link_wa_id(db, code, LAIN)

    handle_message(db, WA, "/tambah 1000 makan")
    assert "tidak ditemukan" in handle_message(db, LAIN, "/hapus 1")


def test_laporan_agregasi(db, user):
    handle_message(db, WA, "/tambah 30000 makan")
    handle_message(db, WA, "/tambah 20000 makan")
    handle_message(db, WA, "/tambah 10000 transport")
    handle_message(db, WA, "/tambah masuk 100000 bonus")

    reply = handle_message(db, WA, "/laporan bulan")
    assert "Rp100.000" in reply       # pemasukan
    assert "Rp60.000" in reply        # pengeluaran
    assert "makan: Rp50.000 (83%)" in reply
    assert "4 transaksi" in reply


def test_laporan_kosong(db, user):
    assert "Belum ada transaksi" in handle_message(db, WA, "/laporan hari")


def test_error_ramah(db, user):
    assert "/bantuan" in handle_message(db, WA, "halo")
    assert "Format" in handle_message(db, WA, "/tambah")
    assert "tidak ditemukan" in handle_message(db, WA, "/hapus 99")


def test_akun(db, user):
    reply = handle_message(db, WA, "/akun")
    assert "reza@example.com" in reply
    assert "Reza" in reply
    assert f"+{WA}" in reply


def test_label_periode_bahasa_indonesia(db, user):
    handle_message(db, WA, "/tambah 1000 makan")
    assert "Bulan " in handle_message(db, WA, "/laporan bulan")
    assert services.resolve_period("month", "2026-07")[2] == "Bulan Juli 2026"
    assert services.resolve_period("day", "2026-07-09")[2] == "9 Jul 2026"


def test_tambah_via_service(db, user):
    tx = services.create_transaction(
        db, user, kind="keluar", amount=Decimal("15000"), category="kopi"
    )
    assert tx.ref == 1
    assert tx.signed_amount == Decimal("-15000")
