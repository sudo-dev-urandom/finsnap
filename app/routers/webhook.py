import logging

from fastapi import APIRouter, Depends, HTTPException, Request, Response
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.db import get_db
from app.handler import handle_message
from app.models import InboundMessage
from app.whatsapp import get_provider

logger = logging.getLogger("finsnap.webhook")
router = APIRouter(prefix="/webhook", tags=["whatsapp"])


@router.get("/whatsapp")
def webhook_health() -> Response:
    """WAHA tidak melakukan handshake verifikasi; endpoint ini hanya untuk cek manual."""
    return Response(content="ok", media_type="text/plain")


@router.post("/whatsapp")
async def receive_webhook(request: Request, db: Session = Depends(get_db)) -> dict:
    provider = get_provider()
    body = await request.body()
    headers = {k.lower(): v for k, v in request.headers.items()}

    if not provider.verify_signature(body, headers, str(request.url)):
        raise HTTPException(status_code=403, detail="Signature tidak valid")

    replies: list[dict[str, str]] = []
    for message in provider.parse_webhook(body, headers):
        log = InboundMessage(
            provider=message.provider,
            provider_message_id=message.message_id,
            wa_id=message.wa_id,
            body=message.text[:4096],
        )
        db.add(log)
        try:
            db.commit()
        except IntegrityError:
            db.rollback()
            logger.info("Pesan duplikat %s diabaikan", message.message_id)
            continue

        reply = handle_message(db, message.wa_id, message.text, message.name)
        log.reply = reply[:4096]
        db.commit()

        try:
            await provider.send_text(message.wa_id, reply)
        except Exception:  # jangan sampai webhook 500 -> provider retry berulang
            logger.exception("Gagal mengirim balasan ke %s", message.wa_id)

        replies.append({"to": message.wa_id, "reply": reply})

    return {"status": "ok", "handled": len(replies), "replies": replies}
