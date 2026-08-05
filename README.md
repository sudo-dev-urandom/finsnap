# FinSnap

Pencatatan keuangan sederhana lewat WhatsApp, multi-user. Daftar/login lewat REST API,
verifikasi email, hubungkan nomor WhatsApp dengan kode 6 digit, lalu catat transaksi
dari chat: `/tambah 25000 makan`.

Stack: Python + FastAPI + SQLAlchemy + **MySQL/MariaDB**. Koneksi WhatsApp lewat
**WAHA** (WhatsApp HTTP API, self-hosted di Docker) — pakai nomor WhatsApp biasa,
tanpa proses persetujuan Meta. Provider `console` tersedia untuk development.

## Alur akun

```
1. POST /auth/register {email, password, name}   -> access_token + refresh_token
                                                    (email verifikasi terkirim)
2. POST /auth/verify-email {token}               -> email terverifikasi
3. POST /auth/link-code  (Bearer token)          -> kode 6 digit, berlaku 10 menit
4. WhatsApp: /hubungkan 482913                   -> nomor terikat ke akun
5. WhatsApp: /tambah 25rb makan                  -> tercatat
```

Nomor yang belum terhubung **tidak bisa** mencatat apa pun — bot membalas instruksi
pendaftaran. Satu nomor = satu akun.

## Command WhatsApp

| Command | Contoh | Keterangan |
|---|---|---|
| `/hubungkan <kode>` | `/hubungkan 482913` | Ikat nomor ini ke akun. Boleh sebelum terdaftar |
| `/tambah [masuk\|keluar] <nominal> <kategori> [catatan]` | `/tambah 25000 makan nasi padang` | Default `keluar`. Opsional `tgl=2026-08-01` |
| `/ubah <id> <field>=<nilai>` | `/ubah 12 nominal=30rb kategori=transport` | Field: `nominal`, `kategori`, `catatan`, `tipe`, `tgl` |
| `/hapus <id>` | `/hapus 12` | |
| `/laporan [periode]` | `/laporan bulan`, `/laporan 2026-07` | `hari`, `kemarin`, `minggu`, `bulan`, `tahun`, `semua`, `YYYY-MM`, `YYYY-MM-DD` |
| `/daftar [n]` | `/daftar 5` | n transaksi terakhir (maks 50) |
| `/saldo` | `/saldo` | Total masuk, keluar, sisa |
| `/akun` | `/akun` | Akun yang terhubung ke nomor ini |
| `/putuskan` | `/putuskan` | Lepas nomor dari akun (data transaksi tetap) |
| `/bantuan` | `/bantuan` | Daftar command |

Alias: `/add /edit /delete /report /list /help /link /account /unlink`, singkatan `/t /u /h /l`.

Nominal fleksibel: `25000`, `Rp25.000`, `25rb`, `25k`, `1,5jt`, `12.500,75`.

`<id>` adalah nomor urut per-user yang muncul di balasan (`Tercatat #3`), bukan primary key
global — dan tidak pernah dipakai ulang meski transaksi dihapus.

## Keamanan auth

| Lapisan | Implementasi |
|---|---|
| Hash password | **scrypt** (stdlib, n=16384/r=8/p=1, salt 16 byte acak) |
| Kebijakan password | Min 10 karakter, blocklist password umum, tolak urutan (`12345`, `qwerty`), tolak yang memuat nama/email. Tanpa aturan komposisi karakter — mengikuti NIST SP 800-63B |
| Anti user-enumeration | Pesan & waktu respons login identik untuk email tak dikenal vs password salah (`dummy_verify`); `forgot-password` dan `resend-verification` selalu membalas kalimat yang sama |
| Rate limit | Jendela geser di DB, per **IP** dan per **identitas**. Lihat `RL_*` di `.env`. Balasan 429 + header `Retry-After` |
| Lockout akun | 10 gagal beruntun → kunci 15 menit (423 + `Retry-After`). Login sukses mereset hitungan |
| CAPTCHA | Pluggable: Turnstile / hCaptcha / reCAPTCHA. Wajib di register, forgot-password, resend-verification; di login hanya setelah N kegagalan. Gagal-tertutup kalau secret tak diisi |
| Verifikasi email | Token 256-bit, TTL 24 jam, sekali pakai, token baru membatalkan yang lama. Wajib sebelum bisa menghubungkan nomor WhatsApp |
| Reset password | Token 256-bit, TTL 30 menit, sekali pakai, disimpan sebagai hash. Berhasil reset ⇒ semua sesi dicabut, akun dibuka kuncinya, email dianggap terverifikasi |
| Access token | JWT 15 menit, memuat `tv` (token_version). Ganti/reset password atau logout-all menaikkan `tv` ⇒ semua token lama langsung mati |
| Refresh token | Opaque 256-bit, disimpan sebagai hash, TTL 30 hari, **dirotasi** tiap dipakai. Token yang sudah dirotasi lalu disodorkan lagi = indikasi bocor ⇒ seluruh sesi user dicabut. Token yang dicabut lewat logout **tidak** memicu ini |
| Audit | Tabel `auth_events`: register, login, login_failed, login_blocked, password_changed, password_reset, refresh_reuse_detected, wa_linked, dst. Bisa dilihat user via `GET /auth/events` |
| Header HTTP | `X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy`, `Permissions-Policy`, COOP, HSTS (saat https), `Cache-Control: no-store` untuk semua respons `/auth/*` |
| Kode WhatsApp | 6 digit, TTL 10 menit, sekali pakai, disimpan sebagai hash. Percobaan gagal dibatasi **per nomor** (5×/15 menit) |

Catatan sadar-risiko: `POST /auth/register` membalas **409** untuk email yang sudah
terdaftar. Ini membocorkan keberadaan akun, tapi ditukar dengan UX pendaftaran yang jelas;
endpoint tersebut dilindungi rate limit + captcha. Kalau kamu butuh anti-enumerasi penuh,
ubah ke balasan 202 seragam dan kirim "akun sudah ada" lewat email.

## Setup

### 1. Database

```sql
CREATE DATABASE finsnap CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;
CREATE DATABASE finsnap_test CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;
CREATE USER 'finsnap'@'localhost' IDENTIFIED BY 'ganti-password';
GRANT ALL PRIVILEGES ON finsnap.* TO 'finsnap'@'localhost';
GRANT ALL PRIVILEGES ON finsnap_test.* TO 'finsnap'@'localhost';
FLUSH PRIVILEGES;
```

### 2. Aplikasi

```bash
python3 -m venv .venv && .venv/bin/pip install -r requirements.txt
cp .env.example .env
# WAJIB: isi DATABASE_URL dan JWT_SECRET
#   JWT_SECRET=$(openssl rand -hex 32)
.venv/bin/uvicorn app.main:app --reload
```

Docs interaktif: http://localhost:8000/docs · Health: http://localhost:8000/health

Tabel dibuat otomatis saat startup (`create_all`).

Di belakang reverse proxy, jalankan dengan `--proxy-headers --forwarded-allow-ips=<ip-proxy>`
supaya rate limit per-IP memakai IP klien asli, bukan IP proxy.

### 3. Coba tanpa WhatsApp dan tanpa SMTP

Dengan `MAIL_PROVIDER=console`, isi email (termasuk tautan verifikasi dan reset) ditulis
ke log aplikasi. Simulator terminal sekaligus membuat akun dev:

```bash
.venv/bin/python cli.py --daftar reza@mail.com 'Jagung#Biru42' Reza --wa 6281234567890
```

Lewat HTTP:

```bash
TOKEN=$(curl -s -X POST localhost:8000/auth/register -H 'content-type: application/json' \
  -d '{"email":"reza@mail.com","password":"Jagung#Biru42","name":"Reza"}' | jq -r .access_token)

# ambil token verifikasi dari log aplikasi, lalu:
curl -s -X POST localhost:8000/auth/verify-email -H 'content-type: application/json' \
  -d "{\"token\":\"$VERIFY_TOKEN\"}"

CODE=$(curl -s -X POST localhost:8000/auth/link-code \
  -H "authorization: Bearer $TOKEN" | jq -r .code)

curl -s -X POST localhost:8000/webhook/whatsapp -H 'content-type: application/json' \
  -d "{\"from\":\"6281234567890\",\"text\":\"/hubungkan $CODE\"}"

curl -s -X POST localhost:8000/webhook/whatsapp -H 'content-type: application/json' \
  -d '{"from":"6281234567890","text":"/tambah 25000 makan nasi padang"}'
```

## REST API

Semua `/api/*` dan sebagian `/auth/*` butuh header `Authorization: Bearer <access_token>`.
Data selalu di-scope ke pemilik token — tidak ada parameter `wa_id` yang bisa dipalsukan.

| Method | Path | Auth | Keterangan |
|---|---|---|---|
| GET | `/auth/config` | — | Site key captcha, min panjang password, dll |
| POST | `/auth/register` | — | Buat akun, langsung dapat token |
| POST | `/auth/login` | — | Email+password → token |
| POST | `/auth/refresh` | — | Rotasi refresh token → pasangan token baru |
| POST | `/auth/logout` | — | Cabut satu sesi (kirim refresh token) |
| POST | `/auth/logout-all` | JWT | Cabut semua sesi + matikan semua access token |
| GET | `/auth/sessions` | JWT | Daftar sesi aktif (IP, user agent, waktu) |
| GET | `/auth/me` | JWT | Profil akun |
| POST | `/auth/change-password` | JWT | Ganti password (semua sesi dicabut) |
| POST | `/auth/verify-email` | — | Tukar token verifikasi |
| GET | `/auth/verify-email?token=` | — | Versi klik-tautan |
| POST | `/auth/resend-verification` | — | Kirim ulang email verifikasi |
| POST | `/auth/forgot-password` | — | Kirim tautan reset (selalu 202) |
| POST | `/auth/reset-password` | — | Tukar token reset dengan password baru |
| GET | `/auth/events` | JWT | Riwayat aktivitas keamanan akun |
| POST | `/auth/link-code` | JWT + email terverifikasi | Kode 6 digit untuk `/hubungkan` |
| DELETE | `/auth/link` | JWT | Lepas nomor WhatsApp |
| POST | `/api/transactions` | JWT | Buat transaksi |
| GET | `/api/transactions?limit=&offset=` | JWT | List |
| GET | `/api/transactions/{ref}` | JWT | Detail |
| PATCH | `/api/transactions/{ref}` | JWT | Ubah |
| DELETE | `/api/transactions/{ref}` | JWT | Hapus |
| GET | `/api/balance` | JWT | Saldo |
| GET | `/api/report?period=&value=` | JWT | Laporan agregat |
| POST | `/api/simulate` | JWT | Jalankan teks command, balikan reply |
| POST | `/webhook/whatsapp` | HMAC WAHA | Callback pesan masuk |

## Struktur

```
app/
  main.py           FastAPI app, security headers, CORS, lifespan (cek config + purge)
  config.py         Settings dari .env (pydantic-settings)
  db.py             engine MySQL (pool_pre_ping + recycle), session, Base
  models.py         User, RefreshToken, PasswordResetToken, EmailVerificationToken,
                    RateLimitHit, AuthEvent, LinkCode, LinkAttempt, Transaction,
                    InboundMessage
  security.py       scrypt, JWT, token acak + hash
  passwords.py      kebijakan kekuatan password + blocklist
  ratelimit.py      jendela geser bersandar DB
  captcha.py        Turnstile / hCaptcha / reCAPTCHA
  mailer.py         console (dev) / SMTP + template email
  auth_service.py   akun, sesi, verifikasi, reset, penghubungan nomor, audit
  services.py       CRUD transaksi + laporan
  handler.py        ParsedCommand -> eksekusi -> teks balasan WhatsApp
  parser.py         teks command -> ParsedCommand
  money.py          parse & format rupiah
  schemas.py        Pydantic I/O REST API
  deps.py           client_ip, get_current_user, get_verified_user
  routers/
    auth.py         semua endpoint akun
    webhook.py      GET verify + POST inbound WhatsApp
    transactions.py REST API (/api/*)
  whatsapp/
    base.py         protocol provider + IncomingMessage
    waha.py         WAHA (WhatsApp HTTP API)
    console.py      provider dev tanpa kredensial
scripts/
  waha_setup.py     buat sesi WAHA, pasang webhook, ambil QR
docker-compose.yml  WAHA
cli.py              simulator terminal
tests/              150 test
```

## Setup WhatsApp (WAHA)

WAHA membungkus WhatsApp Web jadi HTTP API. Nomor dipasangkan lewat scan QR, sama
seperti WhatsApp Web di laptop.

### 1. Jalankan WAHA

`WAHA_API_KEY` di `.env` FinSnap dipakai juga oleh compose:

```bash
docker compose up -d          # butuh Docker Desktop jalan
docker compose logs -f waha   # pastikan sudah listen di :3000
```

### 2. Expose FinSnap ke internet

WAHA di Docker tidak bisa memanggil `localhost` milik host, dan kalau nanti WAHA
dipasang di server lain URL-nya harus publik:

```bash
ngrok http 8000
```

### 3. Daftarkan sesi + webhook

```bash
.venv/bin/python scripts/waha_setup.py --webhook https://xxxx.ngrok-free.app/webhook/whatsapp
```

Script ini membuat sesi bernama `WAHA_SESSION`, memasang webhook event `message`,
menyalakan tanda tangan HMAC, dan mengatur retry.

### 4. Pasangkan nomor

```bash
.venv/bin/python scripts/waha_setup.py --qr      # simpan qr.png
```

Buka `qr.png` → di HP: **WhatsApp → Perangkat tertaut → Tautkan perangkat** → scan.
Cek hasilnya:

```bash
.venv/bin/python scripts/waha_setup.py --status  # tunggu sampai status WORKING
```

### 5. Uji

Kirim `/bantuan` dari WhatsApp lain ke nomor yang barusan dipasangkan.

### Catatan penting soal WAHA

- **Ini bukan API resmi WhatsApp.** WAHA menjalankan WhatsApp Web di balik layar.
  Nomor yang dipakai spam bisa diblokir Meta — pakai nomor khusus bot, jangan nomor
  pribadi atau nomor bisnis utama.
- Webhook diverifikasi HMAC-SHA512 lewat header `X-Webhook-Hmac` (kunci `WAHA_HMAC_KEY`).
  Kalau kunci dikosongkan, verifikasi dilewati dengan warning — **isi di production**.
- Pesan dari diri sendiri (`fromMe: true`) dan pesan grup (`@g.us`) diabaikan. Tanpa
  filter `fromMe`, bot akan membalas balasannya sendiri tanpa henti.
- Port 3000 WAHA jangan diekspos ke internet. Dashboard dan Swagger sudah dimatikan
  di `docker-compose.yml`.
- Sesi disimpan di volume `waha-sessions`, jadi restart tidak perlu scan QR ulang.

## Test

```bash
.venv/bin/python -m pytest -q                    # SQLite in-memory, cepat

# terhadap MySQL sungguhan (jalankan sebelum rilis)
TEST_DATABASE_URL='mysql+pymysql://finsnap:finsnap@127.0.0.1/finsnap_test' \
  .venv/bin/python -m pytest -q
```

## Operasional

- **Cron harian** untuk membuang baris kedaluwarsa (juga dijalankan sekali saat startup):

  ```python
  from app.db import SessionLocal
  from app.auth_service import purge_expired_tokens
  from app.ratelimit import purge_expired

  with SessionLocal() as db:
      purge_expired(db)          # rate_limit_hits
      purge_expired_tokens(db)   # refresh / reset / verifikasi / kode WA
  ```

- Timezone laporan dari `TIMEZONE_OFFSET_HOURS` (default 7 = WIB). MySQL `DATETIME` tidak
  menyimpan offset, jadi semua waktu ditulis sebagai **naive UTC** dan dikonversi saat
  ditampilkan. REST API mengeluarkan ISO-8601 dengan `+00:00`.
- Webhook idempotent: `provider_message_id` unik di tabel `inbound_messages`, retry
  provider tidak menyebabkan dobel catat.
- App menolak start kalau `JWT_SECRET` masih nilai contoh dan `WHATSAPP_PROVIDER != console`.
  Konfigurasi berisiko lain (mail console, captcha none, base URL non-https) hanya diberi
  peringatan di log.

## Belum ada / langkah berikutnya

- **Migrasi skema (Alembic)**. `create_all` hanya membuat tabel baru, tidak meng-ALTER
  tabel yang sudah ada. Wajib dipasang sebelum ada data production.
- 2FA (TOTP) dan login lewat WhatsApp OTP.
- Rate limit terdistribusi berbasis Redis kalau trafik sudah besar (backend `ratelimit.py`
  tinggal diganti, antarmukanya tetap).
- Dashboard web.

## Rencana integrasi AI

Layer AI cukup menggantikan/mendahului `parser.parse()`: ubah kalimat bebas
("tadi beli kopi 25rb") jadi `ParsedCommand`, sisanya — eksekusi dan format balasan —
tidak berubah. Fallback ke parser command bila AI gagal atau confidence rendah.
