"""Rate limit jendela-geser bersandar DB.

Disimpan di MySQL, bukan memori proses, supaya batasnya tetap benar saat aplikasi
jalan dengan banyak worker/instance. Untuk trafik besar, ganti backend-nya ke Redis
— antarmuka `check`/`hit` tidak perlu berubah.
"""

from dataclasses import dataclass
from datetime import timedelta

from sqlalchemy import delete, func, select
from sqlalchemy.orm import Session

from app.models import RateLimitHit, utcnow


class RateLimitExceeded(Exception):
    def __init__(self, retry_after: int, bucket: str) -> None:
        super().__init__(f"Terlalu banyak percobaan. Coba lagi dalam {retry_after} detik.")
        self.retry_after = retry_after
        self.bucket = bucket


@dataclass(frozen=True)
class Policy:
    limit: int
    window: int  # detik

    @classmethod
    def parse(cls, spec: str) -> "Policy":
        """'5/900' -> 5 percobaan per 900 detik."""
        limit, window = spec.split("/")
        return cls(int(limit), int(window))


def _count(db: Session, bucket: str, window: int) -> int:
    since = utcnow() - timedelta(seconds=window)
    return (
        db.scalar(
            select(func.count())
            .select_from(RateLimitHit)
            .where(RateLimitHit.bucket == bucket, RateLimitHit.created_at >= since)
        )
        or 0
    )


def count(db: Session, bucket: str, window: int) -> int:
    """Berapa kali bucket ini kena dalam `window` detik terakhir."""
    return _count(db, bucket, window)


def check(db: Session, bucket: str, policy: Policy) -> None:
    """Raise RateLimitExceeded kalau kuota bucket sudah habis."""
    if _count(db, bucket, policy.window) < policy.limit:
        return

    oldest = db.scalar(
        select(RateLimitHit.created_at)
        .where(
            RateLimitHit.bucket == bucket,
            RateLimitHit.created_at >= utcnow() - timedelta(seconds=policy.window),
        )
        .order_by(RateLimitHit.created_at.asc())
        .limit(1)
    )
    retry_after = policy.window
    if oldest is not None:
        elapsed = (utcnow() - oldest).total_seconds()
        retry_after = max(1, int(policy.window - elapsed))
    raise RateLimitExceeded(retry_after, bucket)


def hit(db: Session, bucket: str) -> None:
    db.add(RateLimitHit(bucket=bucket))
    db.commit()


def check_and_hit(db: Session, bucket: str, policy: Policy) -> None:
    check(db, bucket, policy)
    hit(db, bucket)


def reset(db: Session, bucket: str) -> None:
    """Dipanggil setelah percobaan berhasil, supaya user sah tidak kena batas."""
    db.execute(delete(RateLimitHit).where(RateLimitHit.bucket == bucket))
    db.commit()


def purge_expired(db: Session, max_window_seconds: int = 86_400) -> int:
    """Buang catatan lama. Panggil berkala (cron / startup)."""
    cutoff = utcnow() - timedelta(seconds=max_window_seconds)
    result = db.execute(delete(RateLimitHit).where(RateLimitHit.created_at < cutoff))
    db.commit()
    return result.rowcount or 0
