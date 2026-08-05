from datetime import date
from decimal import Decimal

import pytest

from app.money import AmountError, format_rupiah, parse_amount
from app.parser import CommandError, parse


@pytest.mark.parametrize(
    "text,expected",
    [
        ("25000", "25000"),
        ("Rp25.000", "25000"),
        ("25rb", "25000"),
        ("25k", "25000"),
        ("1,5jt", "1500000"),
        ("2 juta", "2000000"),
        ("12.500,75", "12500.75"),
    ],
)
def test_parse_amount(text, expected):
    assert parse_amount(text) == Decimal(expected)


@pytest.mark.parametrize("text", ["", "abc", "-5000", "0"])
def test_parse_amount_invalid(text):
    with pytest.raises(AmountError):
        parse_amount(text)


def test_format_rupiah():
    assert format_rupiah(Decimal("1500000")) == "Rp1.500.000"
    assert format_rupiah(Decimal("-2500.5")) == "-Rp2.500,50"


def test_tambah_default_keluar():
    cmd = parse("/tambah 25000 makan nasi padang")
    assert cmd.name == "tambah"
    assert cmd.args == {
        "kind": "keluar",
        "amount": Decimal("25000.00"),
        "category": "makan",
        "note": "nasi padang",
    }


def test_tambah_masuk_dengan_tanggal():
    cmd = parse("/tambah masuk 5jt gaji agustus tgl=2026-08-01")
    assert cmd.args["kind"] == "masuk"
    assert cmd.args["amount"] == Decimal("5000000.00")
    assert cmd.args["category"] == "gaji"
    assert cmd.args["note"] == "agustus"
    assert cmd.args["occurred_on"] == date(2026, 8, 1)


def test_tambah_alias_dan_case_insensitive():
    assert parse("/ADD 10K Transport").args["category"] == "transport"


def test_tambah_kurang_argumen():
    with pytest.raises(CommandError):
        parse("/tambah 25000")


def test_ubah():
    cmd = parse("/ubah 12 nominal=30rb kategori=Transport")
    assert cmd.args["ref"] == 12
    assert cmd.args["changes"] == {"amount": Decimal("30000.00"), "category": "transport"}


def test_ubah_tanpa_field():
    with pytest.raises(CommandError):
        parse("/ubah 12")


def test_hapus():
    assert parse("/hapus 7").args["ref"] == 7
    with pytest.raises(CommandError):
        parse("/hapus abc")


def test_laporan():
    assert parse("/laporan").args["period"] == "bulan"
    assert parse("/laporan hari").args["period"] == "hari"
    assert parse("/laporan 2026-07").args == {"period": "month", "value": "2026-07"}
    with pytest.raises(CommandError):
        parse("/laporan besok")


def test_daftar_dibatasi():
    assert parse("/daftar 999").args["limit"] == 50


def test_bukan_command():
    with pytest.raises(CommandError):
        parse("halo bot")
    with pytest.raises(CommandError):
        parse("/xyz")
