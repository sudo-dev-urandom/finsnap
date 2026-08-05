from functools import lru_cache

from app.config import get_settings
from app.whatsapp.base import IncomingMessage, WhatsAppProvider, normalize_wa_id
from app.whatsapp.console import ConsoleProvider
from app.whatsapp.waha import WahaProvider

PROVIDERS = {
    "waha": WahaProvider,
    "console": ConsoleProvider,
}


@lru_cache
def get_provider() -> WhatsAppProvider:
    name = get_settings().whatsapp_provider.lower()
    if name not in PROVIDERS:
        raise ValueError(f"WHATSAPP_PROVIDER tidak dikenal: {name}. Pilih {list(PROVIDERS)}.")
    return PROVIDERS[name]()


__all__ = [
    "IncomingMessage",
    "WhatsAppProvider",
    "get_provider",
    "normalize_wa_id",
    "PROVIDERS",
]
