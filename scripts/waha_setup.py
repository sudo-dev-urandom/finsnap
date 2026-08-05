#!/usr/bin/env python3
"""Daftarkan sesi WhatsApp di WAHA + arahkan webhook-nya ke FinSnap.

    python scripts/waha_setup.py --webhook https://xxxx.ngrok-free.app/webhook/whatsapp

Setelah sesi dibuat, scan QR yang muncul untuk memasangkan nomor:

    python scripts/waha_setup.py --qr        # simpan qr.png
    python scripts/waha_setup.py --status    # cek sudah WORKING atau belum
"""

import argparse
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import httpx  # noqa: E402

from app.config import get_settings  # noqa: E402
from app.whatsapp.waha import WahaProvider  # noqa: E402

settings = get_settings()
BASE = settings.waha_base_url.rstrip("/")
HEADERS = {"X-Api-Key": settings.waha_api_key} if settings.waha_api_key else {}


def _request(method: str, path: str, **kwargs) -> httpx.Response:
    headers = {**HEADERS, **kwargs.pop("headers", {})}
    try:
        return httpx.request(method, f"{BASE}{path}", headers=headers, timeout=30, **kwargs)
    except httpx.HTTPError as exc:
        sys.exit(f"Tidak bisa menghubungi WAHA di {BASE}: {exc}")


def create(webhook_url: str) -> None:
    config = WahaProvider().session_config(webhook_url)
    response = _request("POST", "/api/sessions", json=config)

    if response.status_code == 422 and "already exists" in response.text:
        print(f"Sesi '{config['name']}' sudah ada — perbarui konfigurasinya.")
        response = _request("PUT", f"/api/sessions/{config['name']}", json=config)

    if response.status_code == 422 and "only 'default' session" in response.text:
        sys.exit(
            f"WAHA Core hanya mendukung sesi bernama 'default', bukan '{config['name']}'.\n"
            "Set WAHA_SESSION=default di .env (atau pakai WAHA Plus untuk multi-sesi)."
        )
    if response.status_code >= 400:
        sys.exit(f"Gagal ({response.status_code}): {response.text}")

    # PUT hanya memperbarui konfigurasi; sesi yang STOPPED harus dinyalakan sendiri
    started = _request("POST", f"/api/sessions/{config['name']}/start")
    if started.status_code >= 400 and "already started" not in started.text:
        sys.exit(f"Sesi dibuat tapi gagal start ({started.status_code}): {started.text}")

    print(f"Sesi '{config['name']}' siap dan berjalan. Webhook -> {webhook_url}")
    if settings.waha_hmac_key:
        print("Webhook ditandatangani HMAC (X-Webhook-Hmac).")
    else:
        print("PERINGATAN: WAHA_HMAC_KEY kosong — webhook tidak diverifikasi.")
    print("\nLangkah berikutnya: python scripts/waha_setup.py --qr")


def status() -> None:
    response = _request("GET", f"/api/sessions/{settings.waha_session}")
    if response.status_code >= 400:
        sys.exit(f"Gagal ({response.status_code}): {response.text}")

    data = response.json()
    print(json.dumps({k: data.get(k) for k in ("name", "status", "me")}, indent=2))
    if data.get("status") == "WORKING":
        print("\nSesi aktif. Kirim /bantuan dari WhatsApp lain ke nomor ini.")
    elif data.get("status") == "SCAN_QR_CODE":
        print("\nBelum dipasangkan. Jalankan: python scripts/waha_setup.py --qr")


def qr(path: Path) -> None:
    response = _request(
        "GET", f"/api/{settings.waha_session}/auth/qr", headers={"Accept": "image/png"}
    )
    if response.status_code >= 400:
        sys.exit(
            f"Gagal ({response.status_code}): {response.text}\n"
            "QR hanya tersedia saat status sesi SCAN_QR_CODE — cek dengan --status."
        )

    path.write_bytes(response.content)
    print(f"QR disimpan di {path}. Buka file itu, lalu di HP:")
    print("  WhatsApp -> Perangkat tertaut -> Tautkan perangkat -> scan")


def main() -> None:
    parser = argparse.ArgumentParser(description="Setup sesi WAHA untuk FinSnap")
    parser.add_argument("--webhook", help="URL webhook publik FinSnap")
    parser.add_argument("--status", action="store_true", help="cek status sesi")
    parser.add_argument("--qr", action="store_true", help="ambil QR pairing")
    parser.add_argument("--qr-path", default="qr.png")
    args = parser.parse_args()

    if args.webhook:
        create(args.webhook)
    elif args.qr:
        qr(Path(args.qr_path))
    elif args.status:
        status()
    else:
        parser.print_help()


if __name__ == "__main__":
    main()
