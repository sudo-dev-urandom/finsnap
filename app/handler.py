"""Jembatan pesan WhatsApp -> command -> balasan teks.

Layer AI nanti cukup mengganti/mendahului `parser.parse()`: ubah kalimat bebas
jadi ParsedCommand, sisanya (eksekusi + format balasan) tidak berubah.
"""

from sqlalchemy.orm import Session

from app import auth_service as auth
from app import services
from app.models import Transaction, User
from app.money import format_rupiah
from app.parser import PUBLIC_COMMANDS, CommandError, ParsedCommand, parse

HELP_TEXT = """*FinSnap* — catat keuangan lewat WhatsApp.

*/tambah* [masuk|keluar] <nominal> <kategori> [catatan]
  contoh: /tambah 25000 makan nasi padang
  contoh: /tambah masuk 5jt gaji agustus
  opsional: tgl=2026-08-01

*/ubah* <id> <field>=<nilai>
  field: nominal, kategori, catatan, tipe, tgl
  contoh: /ubah 12 nominal=30rb kategori=transport

*/hapus* <id>
  contoh: /hapus 12

*/laporan* [hari|kemarin|minggu|bulan|tahun|semua|YYYY-MM]
  contoh: /laporan bulan

*/daftar* [n]  — n transaksi terakhir
*/saldo*       — total pemasukan, pengeluaran, sisa
*/akun*        — akun yang terhubung ke nomor ini
*/putuskan*    — lepas nomor ini dari akun
*/bantuan*     — pesan ini"""

BELUM_TERDAFTAR = (
    "👋 Halo! Nomor ini belum terhubung ke akun FinSnap.\n\n"
    "1. Daftar/login di aplikasi FinSnap.\n"
    "2. Buka menu *Hubungkan WhatsApp* untuk dapat kode 6 digit.\n"
    "3. Kirim ke sini: */hubungkan 123456*\n\n"
    "Ketik /bantuan untuk lihat semua perintah."
)

_ICON = {"masuk": "🟢", "keluar": "🔴"}


def _line(tx: Transaction) -> str:
    local = services.to_local(tx.occurred_at)
    note = f" — {tx.note}" if tx.note else ""
    sign = "+" if tx.kind == "masuk" else "-"
    return (
        f"{_ICON[tx.kind]} #{tx.ref} {local:%d/%m %H:%M} "
        f"{sign}{format_rupiah(tx.amount)} · {tx.category}{note}"
    )


def handle_message(db: Session, wa_id: str, text: str, name: str | None = None) -> str:
    """Selalu mengembalikan teks balasan; error dikonversi jadi pesan ramah."""
    try:
        command = parse(text)
    except CommandError as exc:
        return str(exc)

    user = auth.get_user_by_wa_id(db, wa_id)
    if user is None and command.name not in PUBLIC_COMMANDS:
        return BELUM_TERDAFTAR

    try:
        if command.name == "hubungkan":
            return _handle_hubungkan(db, wa_id, command.args["code"], user)
        return _execute(db, user, command)
    except services.NotFoundError as exc:
        return f"⚠️ {exc}"
    except (CommandError, ValueError) as exc:
        return f"⚠️ {exc}"


def _handle_hubungkan(db: Session, wa_id: str, code: str, user: User | None) -> str:
    if user is not None:
        return f"ℹ️ Nomor ini sudah terhubung ke akun *{user.email}*. Kirim /putuskan untuk melepas."

    try:
        linked = auth.link_wa_id(db, code, wa_id)
    except auth.LinkError as exc:
        auth.record_failed_link_attempt(db, wa_id)
        return f"⚠️ {exc}"

    return (
        f"✅ Nomor terhubung ke akun *{linked.email}*.\n"
        f"Halo {linked.name}! Mulai catat: /tambah 25000 makan"
    )


def _execute(db: Session, user: User, command: ParsedCommand) -> str:
    if command.name == "bantuan":
        if user is None:
            return f"{BELUM_TERDAFTAR}\n\n{HELP_TEXT}"
        return HELP_TEXT

    if command.name == "akun":
        linked = services.to_local(user.linked_at) if user.linked_at else None
        return (
            "*Akun FinSnap*\n"
            f"👤 {user.name}\n"
            f"📧 {user.email}\n"
            f"📱 +{user.wa_id}"
            + (f"\n🔗 Terhubung sejak {linked:%d/%m/%Y %H:%M}" if linked else "")
        )

    if command.name == "putuskan":
        email = user.email
        auth.unlink_wa_id(db, user)
        return (
            f"🔌 Nomor ini dilepas dari akun *{email}*.\n"
            "Data transaksi tetap tersimpan. Hubungkan lagi dengan /hubungkan <kode>."
        )

    if command.name == "tambah":
        tx = services.create_transaction(db, user, **command.args)
        _, _, balance = services.current_balance(db, user)
        return f"✅ Tercatat #{tx.ref}\n{_line(tx)}\nSaldo: {format_rupiah(balance)}"

    if command.name == "ubah":
        tx = services.update_transaction(db, user, command.args["ref"], command.args["changes"])
        return f"✏️ Transaksi #{tx.ref} diubah\n{_line(tx)}"

    if command.name == "hapus":
        tx = services.delete_transaction(db, user, command.args["ref"])
        return f"🗑️ Transaksi #{tx.ref} dihapus ({format_rupiah(tx.amount)} · {tx.category})"

    if command.name == "daftar":
        rows = services.list_transactions(db, user, limit=command.args["limit"])
        if not rows:
            return "Belum ada transaksi. Mulai dengan /tambah 25000 makan"
        body = "\n".join(_line(tx) for tx in rows)
        return f"*{len(rows)} transaksi terakhir*\n{body}"

    if command.name == "saldo":
        income, expense, balance = services.current_balance(db, user)
        return (
            "*Saldo FinSnap*\n"
            f"🟢 Pemasukan  : {format_rupiah(income)}\n"
            f"🔴 Pengeluaran: {format_rupiah(expense)}\n"
            f"💰 Sisa       : {format_rupiah(balance)}"
        )

    if command.name == "laporan":
        report = services.build_report(db, user, command.args["period"], command.args.get("value"))
        if report.count == 0:
            return f"*Laporan {report.label}*\nBelum ada transaksi pada periode ini."

        lines = [
            f"*Laporan {report.label}*",
            f"🟢 Pemasukan  : {format_rupiah(report.income)}",
            f"🔴 Pengeluaran: {format_rupiah(report.expense)}",
            f"💰 Selisih    : {format_rupiah(report.balance)}",
            f"🧾 {report.count} transaksi",
        ]
        if report.by_category:
            lines.append("\n*Pengeluaran per kategori*")
            total = report.expense or 1
            for category, amount in report.by_category[:10]:
                pct = round(float(amount) / float(total) * 100)
                lines.append(f"• {category}: {format_rupiah(amount)} ({pct}%)")
        return "\n".join(lines)

    return HELP_TEXT
