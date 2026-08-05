"""Parser command WhatsApp.

Grammar (sengaja sederhana, nanti diganti/dilengkapi layer AI):

    /tambah [masuk|keluar] <nominal> <kategori> [catatan...] [tgl=YYYY-MM-DD]
    /ubah <id> <field>=<nilai> ...        field: nominal|kategori|catatan|tipe|tgl
    /hapus <id>
    /laporan [hari|kemarin|minggu|bulan|tahun|YYYY-MM|YYYY-MM-DD]
    /daftar [n]
    /saldo
    /hubungkan <kode>     hubungkan nomor ini ke akun (kode dari aplikasi)
    /akun                 info akun yang terhubung
    /putuskan             lepas nomor ini dari akun
    /bantuan
"""

import re
from dataclasses import dataclass, field
from datetime import date
from typing import Any

from app.money import AmountError, parse_amount

ALIASES: dict[str, str] = {
    "tambah": "tambah", "add": "tambah", "catat": "tambah", "t": "tambah",
    "ubah": "ubah", "edit": "ubah", "update": "ubah", "u": "ubah",
    "hapus": "hapus", "delete": "hapus", "del": "hapus", "h": "hapus",
    "laporan": "laporan", "report": "laporan", "lap": "laporan", "l": "laporan",
    "daftar": "daftar", "list": "daftar", "ls": "daftar",
    "saldo": "saldo", "balance": "saldo",
    "bantuan": "bantuan", "help": "bantuan", "menu": "bantuan", "start": "bantuan",
    "hubungkan": "hubungkan", "link": "hubungkan", "connect": "hubungkan",
    "akun": "akun", "account": "akun", "profil": "akun",
    "putuskan": "putuskan", "unlink": "putuskan",
}

# Command yang boleh dijalankan nomor yang belum terhubung ke akun
PUBLIC_COMMANDS = {"hubungkan", "bantuan"}

KINDS = {
    "masuk": "masuk", "in": "masuk", "income": "masuk", "pemasukan": "masuk", "+": "masuk",
    "keluar": "keluar", "out": "keluar", "expense": "keluar", "pengeluaran": "keluar", "-": "keluar",
}

FIELD_ALIASES = {
    "nominal": "amount", "jumlah": "amount", "amount": "amount", "harga": "amount",
    "kategori": "category", "kat": "category", "category": "category",
    "catatan": "note", "ket": "note", "note": "note", "keterangan": "note",
    "tipe": "kind", "jenis": "kind", "type": "kind",
    "tgl": "occurred_on", "tanggal": "occurred_on", "date": "occurred_on",
}

PERIODS = {"hari", "kemarin", "minggu", "bulan", "tahun", "semua"}

_KV_RE = re.compile(r"^(?P<key>[a-zA-Z]+)=(?P<value>.*)$", re.DOTALL)


class CommandError(ValueError):
    """Pesan error yang aman ditampilkan langsung ke user."""


@dataclass
class ParsedCommand:
    name: str
    args: dict[str, Any] = field(default_factory=dict)


def _split_kv(tokens: list[str]) -> tuple[list[str], dict[str, str]]:
    positional: list[str] = []
    kv: dict[str, str] = {}
    for token in tokens:
        m = _KV_RE.match(token)
        if m and m.group("key").lower() in FIELD_ALIASES:
            kv[FIELD_ALIASES[m.group("key").lower()]] = m.group("value").strip()
        else:
            positional.append(token)
    return positional, kv


def _parse_date(value: str) -> date:
    value = value.strip().lower()
    if value in {"hari ini", "hariini", "today"}:
        return date.today()
    for fmt in ("%Y-%m-%d", "%d-%m-%Y", "%d/%m/%Y", "%d-%m", "%d/%m"):
        try:
            from datetime import datetime

            parsed = datetime.strptime(value, fmt).date()
        except ValueError:
            continue
        if "%Y" not in fmt:
            parsed = parsed.replace(year=date.today().year)
        return parsed
    raise CommandError(f"Tanggal tidak dikenali: {value!r}. Pakai format YYYY-MM-DD.")


def _parse_ref(value: str) -> int:
    if not value.lstrip("#").isdigit():
        raise CommandError(f"ID transaksi harus angka, dapat {value!r}.")
    return int(value.lstrip("#"))


def parse(text: str) -> ParsedCommand:
    raw = (text or "").strip()
    if not raw:
        raise CommandError("Pesan kosong. Ketik /bantuan untuk lihat perintah.")

    if not raw.startswith("/"):
        raise CommandError(
            "Perintah harus diawali '/'. Contoh: /tambah 25000 makan. Ketik /bantuan."
        )

    tokens = raw[1:].split()
    if not tokens:
        raise CommandError("Perintah kosong. Ketik /bantuan.")

    head = tokens[0].lower()
    if head not in ALIASES:
        raise CommandError(f"Perintah /{head} tidak dikenal. Ketik /bantuan.")

    name = ALIASES[head]
    rest = tokens[1:]

    if name == "tambah":
        return _parse_tambah(rest)
    if name == "ubah":
        return _parse_ubah(rest)
    if name == "hapus":
        if len(rest) != 1:
            raise CommandError("Format: /hapus <id>. Contoh: /hapus 12")
        return ParsedCommand("hapus", {"ref": _parse_ref(rest[0])})
    if name == "hubungkan":
        if len(rest) != 1 or not rest[0].isdigit():
            raise CommandError(
                "Format: /hubungkan <kode>\n"
                "Kode 6 digit didapat dari aplikasi FinSnap (menu Hubungkan WhatsApp)."
            )
        return ParsedCommand("hubungkan", {"code": rest[0]})
    if name == "laporan":
        return _parse_laporan(rest)
    if name == "daftar":
        limit = 10
        if rest:
            if not rest[0].isdigit():
                raise CommandError("Format: /daftar [jumlah]. Contoh: /daftar 5")
            limit = max(1, min(int(rest[0]), 50))
        return ParsedCommand("daftar", {"limit": limit})
    return ParsedCommand(name)


def _parse_tambah(tokens: list[str]) -> ParsedCommand:
    usage = "Format: /tambah [masuk|keluar] <nominal> <kategori> [catatan]\nContoh: /tambah 25000 makan nasi padang"
    positional, kv = _split_kv(tokens)
    if not positional:
        raise CommandError(usage)

    kind = "keluar"
    if positional[0].lower() in KINDS:
        kind = KINDS[positional[0].lower()]
        positional = positional[1:]
    if "kind" in kv:
        if kv["kind"].lower() not in KINDS:
            raise CommandError("Tipe harus 'masuk' atau 'keluar'.")
        kind = KINDS[kv["kind"].lower()]

    if len(positional) < 2 and "amount" not in kv:
        raise CommandError(usage)

    if "amount" in kv:
        amount_text = kv["amount"]
    else:
        amount_text, positional = positional[0], positional[1:]

    try:
        amount = parse_amount(amount_text)
    except AmountError as exc:
        raise CommandError(f"{exc}\n{usage}") from exc

    category = kv.get("category")
    if not category:
        if not positional:
            raise CommandError(usage)
        category, positional = positional[0], positional[1:]

    note = kv.get("note") or (" ".join(positional) if positional else None)

    args: dict[str, Any] = {
        "kind": kind,
        "amount": amount,
        "category": category.lower(),
        "note": note,
    }
    if "occurred_on" in kv:
        args["occurred_on"] = _parse_date(kv["occurred_on"])
    return ParsedCommand("tambah", args)


def _parse_ubah(tokens: list[str]) -> ParsedCommand:
    usage = (
        "Format: /ubah <id> <field>=<nilai>\n"
        "Field: nominal, kategori, catatan, tipe, tgl\n"
        "Contoh: /ubah 12 nominal=30000 kategori=transport"
    )
    if not tokens:
        raise CommandError(usage)

    ref = _parse_ref(tokens[0])
    positional, kv = _split_kv(tokens[1:])
    if not kv:
        raise CommandError(usage)
    if positional:
        # sisa kata tanpa '=' dianggap lanjutan catatan bila catatan disebut
        if "note" in kv:
            kv["note"] = f"{kv['note']} {' '.join(positional)}".strip()
        else:
            raise CommandError(f"Bagian tidak dikenali: {' '.join(positional)}\n{usage}")

    changes: dict[str, Any] = {}
    if "amount" in kv:
        try:
            changes["amount"] = parse_amount(kv["amount"])
        except AmountError as exc:
            raise CommandError(str(exc)) from exc
    if "category" in kv:
        if not kv["category"]:
            raise CommandError("Kategori tidak boleh kosong.")
        changes["category"] = kv["category"].lower()
    if "note" in kv:
        changes["note"] = kv["note"] or None
    if "kind" in kv:
        if kv["kind"].lower() not in KINDS:
            raise CommandError("Tipe harus 'masuk' atau 'keluar'.")
        changes["kind"] = KINDS[kv["kind"].lower()]
    if "occurred_on" in kv:
        changes["occurred_on"] = _parse_date(kv["occurred_on"])

    return ParsedCommand("ubah", {"ref": ref, "changes": changes})


def _parse_laporan(tokens: list[str]) -> ParsedCommand:
    if not tokens:
        return ParsedCommand("laporan", {"period": "bulan"})

    value = tokens[0].lower()
    if value in PERIODS:
        return ParsedCommand("laporan", {"period": value})
    if re.fullmatch(r"\d{4}-\d{2}", value):
        return ParsedCommand("laporan", {"period": "month", "value": value})
    if re.fullmatch(r"\d{4}-\d{2}-\d{2}", value):
        return ParsedCommand("laporan", {"period": "day", "value": value})
    raise CommandError(
        "Format: /laporan [hari|kemarin|minggu|bulan|tahun|semua|YYYY-MM|YYYY-MM-DD]"
    )
