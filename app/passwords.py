"""Aturan kekuatan password.

Sengaja tanpa aturan "harus ada simbol/angka/kapital" — NIST SP 800-63B menyarankan
panjang + blocklist, bukan komposisi karakter, karena aturan komposisi mendorong pola
tebak-able seperti "Password1!".
"""

import re
import unicodedata

from app.config import get_settings

# Password paling sering bocor + variasi lokal. Dipakai sebagai blocklist.
COMMON_PASSWORDS: frozenset[str] = frozenset(
    """
    123456 12345678 123456789 1234567890 111111 000000 121212 123123 654321 666666
    password password1 password123 passw0rd qwerty qwerty123 qwertyuiop asdfghjkl
    zxcvbnm 1q2w3e4r 1qaz2wsx abc123 iloveyou admin admin123 administrator welcome
    welcome1 monkey dragon sunshine princess football baseball superman batman
    trustno1 letmein master shadow michael jennifer jordan hunter harley ranger
    computer internet samsung google facebook whatsapp instagram
    indonesia jakarta bandung surabaya soekarno pancasila merdeka nusantara
    rahasia rahasia1 sayang sayangku cintaku kekasih bismillah alhamdulillah
    qwerty12345 asdf1234 asdfasdf aaaaaa abcdefgh abcd1234 test1234 testing123
    """.split()
)

_SEQUENCES = ("0123456789", "abcdefghijklmnopqrstuvwxyz", "qwertyuiop", "asdfghjkl", "zxcvbnm")


class PasswordError(ValueError):
    """Pesan sudah dalam bahasa Indonesia dan aman ditampilkan ke user."""


def normalize(password: str) -> str:
    """NFKC supaya password sama yang diketik dengan komposisi unicode berbeda cocok."""
    return unicodedata.normalize("NFKC", password)


def _has_run_or_sequence(lowered: str) -> bool:
    if re.search(r"(.)\1{3,}", lowered):        # aaaa, 1111
        return True
    for seq in _SEQUENCES:
        for i in range(len(seq) - 4):
            chunk = seq[i : i + 5]
            if chunk in lowered or chunk[::-1] in lowered:
                return True
    return False


def validate_password(password: str, *, email: str = "", name: str = "") -> str:
    """Kembalikan password ternormalisasi, atau raise PasswordError."""
    settings = get_settings()
    password = normalize(password)

    if len(password) < settings.min_password_length:
        raise PasswordError(f"Password minimal {settings.min_password_length} karakter.")
    if len(password) > 128:
        raise PasswordError("Password maksimal 128 karakter.")
    if password.strip() != password:
        raise PasswordError("Password tidak boleh diawali/diakhiri spasi.")

    lowered = password.lower()
    if lowered in COMMON_PASSWORDS:
        raise PasswordError("Password terlalu umum dan mudah ditebak. Pilih yang lain.")
    if re.fullmatch(r"\d+", password):
        raise PasswordError("Password tidak boleh hanya angka.")
    if len(set(lowered)) < 5:
        raise PasswordError("Password terlalu sedikit variasi karakternya.")
    if _has_run_or_sequence(lowered):
        raise PasswordError("Password mengandung urutan mudah ditebak (mis. 12345, abcde, qwerty).")

    local_part = email.split("@")[0].lower() if email else ""
    for personal in (local_part, name.lower()):
        if len(personal) >= 4 and personal in lowered:
            raise PasswordError("Password tidak boleh memuat nama atau email kamu.")

    return password
