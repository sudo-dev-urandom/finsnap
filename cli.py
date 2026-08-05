#!/usr/bin/env python3
"""Simulator WhatsApp di terminal — coba command tanpa provider.

    python cli.py                                        # chat sebagai nomor default
    python cli.py --wa 628123456789
    python cli.py --daftar reza@mail.com rahasia123 Reza  # buat akun + hubungkan nomor
"""

import argparse
import sys

from app import auth_service as auth
from app.db import SessionLocal, init_db
from app.handler import HELP_TEXT, handle_message

DEFAULT_WA = "6281234567890"


def register_and_link(db, email: str, password: str, name: str, wa_id: str) -> None:
    try:
        user = auth.register_user(db, email=email, password=password, name=name)
    except auth.DuplicateError:
        user = auth.authenticate_user(db, email, password)

    if user.wa_id == wa_id:
        print(f"Akun {user.email} sudah terhubung ke +{wa_id}.")
        return

    code, _ = auth.issue_link_code(db, user)
    print(handle_message(db, wa_id, f"/hubungkan {code}"))


def main() -> None:
    parser = argparse.ArgumentParser(description="FinSnap WhatsApp simulator")
    parser.add_argument("--wa", default=DEFAULT_WA, help="nomor WhatsApp pengirim")
    parser.add_argument(
        "--daftar",
        nargs=3,
        metavar=("EMAIL", "PASSWORD", "NAMA"),
        help="buat akun lalu hubungkan nomor --wa",
    )
    args = parser.parse_args()

    init_db()
    with SessionLocal() as db:
        if args.daftar:
            try:
                register_and_link(db, *args.daftar, wa_id=args.wa)
            except (auth.AuthError, ValueError) as exc:
                print(f"Gagal: {exc}")
                sys.exit(1)

        print(f"\nFinSnap CLI — sebagai +{args.wa}. Ketik 'exit' untuk keluar.\n")
        print(HELP_TEXT, "\n")

        while True:
            try:
                text = input("> ").strip()
            except (EOFError, KeyboardInterrupt):
                print()
                break
            if text.lower() in {"exit", "quit", "keluar"}:
                break
            if not text:
                continue
            print(handle_message(db, args.wa, text), "\n")


if __name__ == "__main__":
    main()
