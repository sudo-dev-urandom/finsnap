"""Logika bisnis keuangan: CRUD transaksi + laporan.

Urusan akun, sesi, dan penghubungan nomor WhatsApp ada di `app/auth_service.py`.

Konvensi waktu: semua nilai datetime yang masuk/keluar DB adalah **naive UTC**
(MySQL DATETIME tidak menyimpan offset). Konversi ke zona lokal hanya saat
ditampilkan, lewat `to_local()`.
"""

from dataclasses import dataclass
from datetime import date, datetime, time, timedelta, timezone
from decimal import Decimal
from typing import Any

from sqlalchemy import select, update
from sqlalchemy.orm import Session

from app.config import get_settings
from app.models import Transaction, User, utcnow

settings = get_settings()
LOCAL_TZ = timezone(timedelta(hours=settings.timezone_offset_hours))


class NotFoundError(Exception):
    pass


# ------------------------------------------------------------------ waktu


def as_utc(value: datetime) -> datetime:
    """Nilai dari DB bersifat naive dan selalu UTC."""
    return value.replace(tzinfo=timezone.utc) if value.tzinfo is None else value


def to_local(value: datetime) -> datetime:
    return as_utc(value).astimezone(LOCAL_TZ)


def to_db(value: datetime) -> datetime:
    """Datetime apa pun -> naive UTC siap simpan."""
    if value.tzinfo is None:
        return value
    return value.astimezone(timezone.utc).replace(tzinfo=None)


def local_day_bounds(day: date) -> tuple[datetime, datetime]:
    start = datetime.combine(day, time.min, tzinfo=LOCAL_TZ)
    return to_db(start), to_db(start + timedelta(days=1))


def now_local() -> datetime:
    return datetime.now(LOCAL_TZ)


BULAN = [
    "Januari", "Februari", "Maret", "April", "Mei", "Juni",
    "Juli", "Agustus", "September", "Oktober", "November", "Desember",
]


def format_month(day: date) -> str:
    """'Agustus 2026' — tidak pakai %B supaya tidak bergantung locale sistem."""
    return f"{BULAN[day.month - 1]} {day.year}"


def format_day(day: date) -> str:
    return f"{day.day} {BULAN[day.month - 1][:3]} {day.year}"


# --------------------------------------------------------------- transaksi


def _next_ref(db: Session, user: User) -> int:
    """Nomor urut per-user. UPDATE atomik supaya aman saat request paralel;
    nomor transaksi yang sudah dihapus tidak dipakai ulang."""
    db.execute(update(User).where(User.id == user.id).values(ref_seq=User.ref_seq + 1))
    db.refresh(user)
    return user.ref_seq


def create_transaction(
    db: Session,
    user: User,
    *,
    kind: str,
    amount: Decimal,
    category: str,
    note: str | None = None,
    occurred_on: date | None = None,
) -> Transaction:
    if occurred_on is not None:
        occurred_at = to_db(datetime.combine(occurred_on, now_local().timetz()))
    else:
        occurred_at = utcnow()

    tx = Transaction(
        user_id=user.id,
        ref=_next_ref(db, user),
        kind=kind,
        amount=amount,
        category=category,
        note=note,
        occurred_at=occurred_at,
    )
    db.add(tx)
    db.commit()
    db.refresh(tx)
    return tx


def get_transaction(db: Session, user: User, ref: int) -> Transaction:
    tx = db.scalar(
        select(Transaction).where(Transaction.user_id == user.id, Transaction.ref == ref)
    )
    if tx is None:
        raise NotFoundError(f"Transaksi #{ref} tidak ditemukan.")
    return tx


def update_transaction(db: Session, user: User, ref: int, changes: dict[str, Any]) -> Transaction:
    tx = get_transaction(db, user, ref)
    if not changes:
        raise ValueError("Tidak ada perubahan.")

    for key, value in changes.items():
        if key == "occurred_on":
            tx.occurred_at = to_db(datetime.combine(value, to_local(tx.occurred_at).timetz()))
        else:
            setattr(tx, key, value)

    db.commit()
    db.refresh(tx)
    return tx


def delete_transaction(db: Session, user: User, ref: int) -> Transaction:
    tx = get_transaction(db, user, ref)
    db.delete(tx)
    db.commit()
    return tx


def list_transactions(
    db: Session,
    user: User,
    *,
    limit: int = 10,
    offset: int = 0,
    start: datetime | None = None,
    end: datetime | None = None,
) -> list[Transaction]:
    stmt = select(Transaction).where(Transaction.user_id == user.id)
    if start is not None:
        stmt = stmt.where(Transaction.occurred_at >= start)
    if end is not None:
        stmt = stmt.where(Transaction.occurred_at < end)
    stmt = stmt.order_by(Transaction.occurred_at.desc(), Transaction.ref.desc())
    return list(db.scalars(stmt.limit(limit).offset(offset)))


# ----------------------------------------------------------------- laporan


@dataclass
class Report:
    label: str
    start: datetime | None
    end: datetime | None
    income: Decimal
    expense: Decimal
    count: int
    by_category: list[tuple[str, Decimal]]

    @property
    def balance(self) -> Decimal:
        return self.income - self.expense


def resolve_period(
    period: str, value: str | None = None
) -> tuple[datetime | None, datetime | None, str]:
    today = now_local().date()

    if period == "hari":
        start, end = local_day_bounds(today)
        return start, end, f"Hari ini ({format_day(today)})"
    if period == "kemarin":
        day = today - timedelta(days=1)
        start, end = local_day_bounds(day)
        return start, end, f"Kemarin ({format_day(day)})"
    if period == "minggu":
        monday = today - timedelta(days=today.weekday())
        sunday = monday + timedelta(days=6)
        start, _ = local_day_bounds(monday)
        _, end = local_day_bounds(sunday)
        return start, end, f"Minggu ini ({format_day(monday)} - {format_day(sunday)})"
    if period == "bulan":
        first = today.replace(day=1)
        start, _ = local_day_bounds(first)
        next_first = (first + timedelta(days=32)).replace(day=1)
        end, _ = local_day_bounds(next_first)
        return start, end, f"Bulan {format_month(first)}"
    if period == "tahun":
        start, _ = local_day_bounds(today.replace(month=1, day=1))
        end, _ = local_day_bounds(today.replace(year=today.year + 1, month=1, day=1))
        return start, end, f"Tahun {today.year}"
    if period == "semua":
        return None, None, "Semua waktu"
    if period == "month" and value:
        first = datetime.strptime(value, "%Y-%m").date()
        start, _ = local_day_bounds(first)
        next_first = (first + timedelta(days=32)).replace(day=1)
        end, _ = local_day_bounds(next_first)
        return start, end, f"Bulan {format_month(first)}"
    if period == "day" and value:
        day = datetime.strptime(value, "%Y-%m-%d").date()
        start, end = local_day_bounds(day)
        return start, end, format_day(day)

    raise ValueError(f"Periode tidak dikenali: {period}")


def build_report(db: Session, user: User, period: str, value: str | None = None) -> Report:
    start, end, label = resolve_period(period, value)

    base = select(Transaction).where(Transaction.user_id == user.id)
    if start is not None:
        base = base.where(Transaction.occurred_at >= start)
    if end is not None:
        base = base.where(Transaction.occurred_at < end)

    rows = list(db.scalars(base))
    income = sum((r.amount for r in rows if r.kind == "masuk"), Decimal("0"))
    expense = sum((r.amount for r in rows if r.kind == "keluar"), Decimal("0"))

    totals: dict[str, Decimal] = {}
    for row in rows:
        if row.kind == "keluar":
            totals[row.category] = totals.get(row.category, Decimal("0")) + row.amount

    by_category = sorted(totals.items(), key=lambda kv: kv[1], reverse=True)
    return Report(label, start, end, income, expense, len(rows), by_category)


def current_balance(db: Session, user: User) -> tuple[Decimal, Decimal, Decimal]:
    rows = list(db.scalars(select(Transaction).where(Transaction.user_id == user.id)))
    income = sum((r.amount for r in rows if r.kind == "masuk"), Decimal("0"))
    expense = sum((r.amount for r in rows if r.kind == "keluar"), Decimal("0"))
    return income, expense, income - expense
