"""REST API transaksi. Semua endpoint scoped ke user pemilik token (Bearer JWT)."""

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy.orm import Session

from app import services
from app.db import get_db
from app.deps import get_current_user
from app.handler import handle_message
from app.models import User
from app.schemas import (
    BalanceOut,
    CategoryTotal,
    MessageIn,
    MessageOut,
    ReportOut,
    TransactionCreate,
    TransactionOut,
    TransactionUpdate,
)

router = APIRouter(prefix="/api", tags=["api"])


@router.post("/transactions", response_model=TransactionOut, status_code=201)
def create_transaction(
    payload: TransactionCreate,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    return services.create_transaction(
        db,
        user,
        kind=payload.kind,
        amount=payload.amount,
        category=payload.category.lower(),
        note=payload.note,
        occurred_on=payload.occurred_on,
    )


@router.get("/transactions", response_model=list[TransactionOut])
def list_transactions(
    limit: int = Query(20, ge=1, le=100),
    offset: int = Query(0, ge=0),
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    return services.list_transactions(db, user, limit=limit, offset=offset)


@router.get("/transactions/{ref}", response_model=TransactionOut)
def get_transaction(
    ref: int, user: User = Depends(get_current_user), db: Session = Depends(get_db)
):
    try:
        return services.get_transaction(db, user, ref)
    except services.NotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc


@router.patch("/transactions/{ref}", response_model=TransactionOut)
def update_transaction(
    ref: int,
    payload: TransactionUpdate,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    changes = payload.model_dump(exclude_unset=True, exclude_none=True)
    if not changes:
        raise HTTPException(status_code=400, detail="Tidak ada perubahan")
    if "category" in changes:
        changes["category"] = changes["category"].lower()

    try:
        return services.update_transaction(db, user, ref, changes)
    except services.NotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc


@router.delete("/transactions/{ref}", status_code=204)
def delete_transaction(
    ref: int, user: User = Depends(get_current_user), db: Session = Depends(get_db)
):
    try:
        services.delete_transaction(db, user, ref)
    except services.NotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc


@router.get("/balance", response_model=BalanceOut)
def balance(user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    income, expense, saldo = services.current_balance(db, user)
    return BalanceOut(income=income, expense=expense, balance=saldo)


@router.get("/report", response_model=ReportOut)
def report(
    period: str = Query("bulan"),
    value: str | None = None,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    try:
        result = services.build_report(db, user, period, value)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    return ReportOut(
        label=result.label,
        start=result.start,
        end=result.end,
        income=result.income,
        expense=result.expense,
        balance=result.balance,
        count=result.count,
        by_category=[CategoryTotal(category=c, total=t) for c, t in result.by_category],
    )


@router.post("/simulate", response_model=MessageOut)
def simulate_message(
    payload: MessageIn,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """Jalankan command WhatsApp seolah dikirim dari nomor akun ini — untuk testing.

    Butuh nomor yang sudah terhubung, sama seperti alur WhatsApp sungguhan.
    """
    if not user.wa_id:
        raise HTTPException(
            status_code=409,
            detail="Akun belum terhubung ke nomor WhatsApp. Buat kode via POST /auth/link-code.",
        )
    return MessageOut(reply=handle_message(db, user.wa_id, payload.text))
