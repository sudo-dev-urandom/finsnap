from datetime import date, datetime, timezone
from decimal import Decimal
from typing import Annotated, Literal

from pydantic import BaseModel, ConfigDict, EmailStr, Field, PlainSerializer


def _iso_utc(value: datetime) -> str:
    """DB menyimpan naive UTC; API mengeluarkannya dengan offset eksplisit."""
    aware = value.replace(tzinfo=timezone.utc) if value.tzinfo is None else value
    return aware.astimezone(timezone.utc).isoformat()


UtcDatetime = Annotated[datetime, PlainSerializer(_iso_utc, return_type=str)]


# ------------------------------------------------------------------ auth


class RegisterIn(BaseModel):
    email: EmailStr
    password: str = Field(min_length=1, max_length=128)
    name: str = Field(min_length=1, max_length=120)
    captcha_token: str | None = None


class LoginIn(BaseModel):
    email: EmailStr
    password: str = Field(min_length=1, max_length=128)
    captcha_token: str | None = None


class RefreshIn(BaseModel):
    refresh_token: str = Field(min_length=10, max_length=512)


class TokenOut(BaseModel):
    access_token: str
    refresh_token: str
    token_type: str = "bearer"
    expires_in: int
    email_verified: bool


class ChangePasswordIn(BaseModel):
    old_password: str = Field(min_length=1, max_length=128)
    new_password: str = Field(min_length=1, max_length=128)


class ForgotPasswordIn(BaseModel):
    email: EmailStr
    captcha_token: str | None = None


class ResetPasswordIn(BaseModel):
    token: str = Field(min_length=10, max_length=512)
    new_password: str = Field(min_length=1, max_length=128)


class VerifyEmailIn(BaseModel):
    token: str = Field(min_length=10, max_length=512)


class ResendVerificationIn(BaseModel):
    email: EmailStr
    captcha_token: str | None = None


class SimpleMessage(BaseModel):
    message: str


class AuthConfigOut(BaseModel):
    captcha_provider: str
    captcha_site_key: str
    min_password_length: int
    require_email_verification: bool


class AuthEventOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    event: str
    ip: str | None
    user_agent: str | None
    detail: str | None
    created_at: UtcDatetime


class SessionOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    ip: str | None
    user_agent: str | None
    created_at: UtcDatetime
    expires_at: UtcDatetime


class UserOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    email: EmailStr
    name: str
    wa_id: str | None
    email_verified_at: UtcDatetime | None
    last_login_at: UtcDatetime | None
    linked_at: UtcDatetime | None
    created_at: UtcDatetime


class LinkCodeOut(BaseModel):
    code: str
    expires_at: UtcDatetime
    instruction: str


# ------------------------------------------------------------ transaksi


class TransactionCreate(BaseModel):
    kind: Literal["masuk", "keluar"] = "keluar"
    amount: Decimal = Field(gt=0)
    category: str = Field(min_length=1, max_length=64)
    note: str | None = Field(default=None, max_length=255)
    occurred_on: date | None = None


class TransactionUpdate(BaseModel):
    kind: Literal["masuk", "keluar"] | None = None
    amount: Decimal | None = Field(default=None, gt=0)
    category: str | None = Field(default=None, min_length=1, max_length=64)
    note: str | None = Field(default=None, max_length=255)
    occurred_on: date | None = None


class TransactionOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    ref: int
    kind: str
    amount: Decimal
    category: str
    note: str | None
    occurred_at: UtcDatetime


class CategoryTotal(BaseModel):
    category: str
    total: Decimal


class ReportOut(BaseModel):
    label: str
    start: UtcDatetime | None
    end: UtcDatetime | None
    income: Decimal
    expense: Decimal
    balance: Decimal
    count: int
    by_category: list[CategoryTotal]


class BalanceOut(BaseModel):
    income: Decimal
    expense: Decimal
    balance: Decimal


class MessageIn(BaseModel):
    text: str = Field(min_length=1, max_length=1000)


class MessageOut(BaseModel):
    reply: str
