from functools import lru_cache

from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", extra="ignore")

    app_name: str = "FinSnap"
    app_base_url: str = "http://localhost:8000"
    database_url: str = "mysql+pymysql://finsnap:finsnap@127.0.0.1:3306/finsnap?charset=utf8mb4"
    timezone_offset_hours: int = 7
    default_currency: str = "IDR"
    cors_origins: str = ""                  # csv; kosong = tidak ada origin yang diizinkan

    # --- token ---
    jwt_secret: str = "change-me"
    jwt_algorithm: str = "HS256"
    access_token_expire_minutes: int = 15
    refresh_token_expire_days: int = 30

    # --- password ---
    min_password_length: int = 10
    password_reset_ttl_minutes: int = 30
    email_verification_ttl_hours: int = 24
    require_email_verification: bool = True

    # --- lockout akun ---
    lockout_threshold: int = 10             # gagal login beruntun sebelum akun dikunci
    lockout_minutes: int = 15

    # --- rate limit (jumlah / detik) ---
    rl_login_ip: str = "20/300"
    rl_login_email: str = "5/900"
    rl_register_ip: str = "5/3600"
    rl_forgot_ip: str = "5/3600"
    rl_forgot_email: str = "3/3600"
    rl_reset_ip: str = "10/3600"
    rl_verify_email: str = "5/3600"
    rl_link_code_user: str = "5/3600"
    rl_refresh_ip: str = "60/3600"

    # --- captcha: none | turnstile | hcaptcha | recaptcha ---
    captcha_provider: str = "none"
    captcha_secret: str = ""
    captcha_site_key: str = ""
    # login minta captcha setelah sekian kegagalan dari IP/email yang sama
    captcha_login_after_failures: int = 3

    # --- email ---
    mail_provider: str = "console"          # console | smtp
    mail_from: str = "FinSnap <no-reply@finsnap.local>"
    smtp_host: str = ""
    smtp_port: int = 587
    smtp_user: str = ""
    smtp_password: str = ""
    smtp_starttls: bool = True

    # --- penghubungan WhatsApp ---
    link_code_ttl_minutes: int = 10
    link_code_max_attempts: int = 5         # percobaan /hubungkan gagal per nomor...
    link_attempt_window_minutes: int = 15   # ...dalam jendela waktu ini

    # --- WhatsApp (WAHA) ---
    whatsapp_provider: str = "console"      # waha | console
    waha_base_url: str = "http://localhost:3000"
    waha_api_key: str = ""                  # X-Api-Key ke WAHA
    waha_session: str = "default"           # WAHA Core hanya mendukung "default"
    waha_hmac_key: str = ""                 # verifikasi webhook masuk dari WAHA

    @property
    def cors_origin_list(self) -> list[str]:
        return [o.strip() for o in self.cors_origins.split(",") if o.strip()]


@lru_cache
def get_settings() -> Settings:
    return Settings()
