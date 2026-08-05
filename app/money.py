"""Parsing & format nominal rupiah dari teks bebas WhatsApp."""

import re
from decimal import Decimal, InvalidOperation

MULTIPLIER = {
    "k": 1_000,
    "rb": 1_000,
    "ribu": 1_000,
    "jt": 1_000_000,
    "juta": 1_000_000,
    "m": 1_000_000,
    "miliar": 1_000_000_000,
    "milyar": 1_000_000_000,
}

_AMOUNT_RE = re.compile(
    r"^(?:rp\.?\s*)?(?P<num>[\d.,]+)\s*(?P<suffix>k|rb|ribu|jt|juta|m|miliar|milyar)?$",
    re.IGNORECASE,
)


class AmountError(ValueError):
    pass


def parse_amount(text: str) -> Decimal:
    """'25000' | 'Rp25.000' | '25rb' | '1,5jt' | '12.500,75' -> Decimal."""
    raw = (text or "").strip().replace(" ", "")
    m = _AMOUNT_RE.match(raw)
    if not m:
        raise AmountError(f"Nominal tidak dikenali: {text!r}")

    num = m.group("num")
    suffix = (m.group("suffix") or "").lower()

    if "." in num and "," in num:
        # 12.500,75 -> titik ribuan, koma desimal
        num = num.replace(".", "").replace(",", ".")
    elif "," in num:
        num = num.replace(",", ".")
    elif num.count(".") > 1 or re.fullmatch(r"\d{1,3}(\.\d{3})+", num):
        num = num.replace(".", "")  # titik ribuan

    try:
        value = Decimal(num)
    except InvalidOperation as exc:
        raise AmountError(f"Nominal tidak dikenali: {text!r}") from exc

    if suffix:
        value *= MULTIPLIER[suffix]
    if value <= 0:
        raise AmountError("Nominal harus lebih besar dari 0.")
    return value.quantize(Decimal("0.01"))


def format_rupiah(value: Decimal | int | float) -> str:
    value = Decimal(str(value))
    negative = value < 0
    value = abs(value)
    whole = int(value)
    cents = int((value - whole) * 100)
    body = f"{whole:,}".replace(",", ".")
    if cents:
        body = f"{body},{cents:02d}"
    return f"{'-' if negative else ''}Rp{body}"
