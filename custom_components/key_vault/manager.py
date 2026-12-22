"""Manager Key Vault: storage HA + utenti + invio email di recupero."""

from __future__ import annotations

import logging

from homeassistant.core import HomeAssistant
from homeassistant.helpers.storage import Store

from .const import DOMAIN, STORAGE_KEY, STORAGE_VERSION
from .vault import VaultData, VaultError

_LOGGER = logging.getLogger(__name__)


def get_manager(hass: HomeAssistant):
    return (hass.data.get(DOMAIN) or {}).get("manager")


class KeyVaultManager:
    def __init__(self, hass: HomeAssistant, options: dict) -> None:
        self.hass = hass
        self.options = options or {}
        self._store = Store(hass, STORAGE_VERSION, STORAGE_KEY)
        self.data = VaultData()

    async def async_start(self) -> None:
        self.data = VaultData(await self._store.async_load() or {})

    async def _save(self) -> None:
        await self._store.async_save(self.data.as_dict())

    async def _ha_users(self) -> list[dict]:
        users = await self.hass.auth.async_get_users()
        return [{"id": u.id, "name": u.name or "Utente"}
                for u in users if u.is_active and not u.system_generated]

    async def async_status(self, user_id: str) -> dict:
        users = await self._ha_users()
        return {
            "me": user_id,
            "my_vault": self.data.my_vault(user_id),
            "users": self.data.public_users(users),
            "recovery_email_configured": bool(
                self._recovery_entity(user_id)
                or self.options.get("recovery_notify_service")),
        }

    async def async_setup_user(self, user_id, payload):
        result = self.data.setup_user(user_id, payload)
        await self._save()
        return result

    async def async_update_wrapped(self, user_id, payload):
        result = self.data.update_wrapped(user_id, payload)
        await self._save()
        return result

    async def async_list(self, user_id):
        names = {u["id"]: u["name"] for u in await self._ha_users()}
        return {"items": self.data.list_items(user_id, names)}

    async def async_save_item(self, user_id, payload):
        result = self.data.save_item(user_id, payload)
        await self._save()
        return result

    async def async_update_sharing(self, user_id, payload):
        result = self.data.update_sharing(user_id, payload)
        await self._save()
        return result

    async def async_delete_item(self, user_id, item_id):
        result = self.data.delete_item(user_id, item_id)
        await self._save()
        return result

    def _recovery_entity(self, user_id) -> str:
        entities = self.options.get("recovery_entities") or {}
        return str(entities.get(user_id) or "").strip()

    async def async_request_recovery(self, user_id):
        entity_id = self._recovery_entity(user_id)
        service = str(self.options.get("recovery_notify_service") or "")
        if not entity_id and "." not in service:
            raise VaultError(
                "Recupero via email non attivo per te: un amministratore "
                "deve associare la tua entità email nelle opzioni di "
                "Key Vault")
        token, email = self.data.create_recovery_token(user_id)
        await self._save()
        base = (self.hass.config.external_url
                or self.hass.config.internal_url or "").rstrip("/")
        link = f"{base}/key-vault?recovery={token}"
        title = "Key Vault — recupero accesso"
        message = (
            "Hai chiesto di recuperare l'accesso al tuo Key Vault.\n\n"
            f"Apri questo link entro 30 minuti:\n{link}\n\n"
            "Per impostare un nuovo codice dovrai rispondere alle "
            "domande di recupero che hai impostato. Se non hai chiesto "
            "tu il recupero, ignora questa email.")
        if entity_id:
            # SMTP attuale di HA: entità notify per destinatario.
            await self.hass.services.async_call(
                "notify", "send_message",
                {"title": title, "message": message},
                target={"entity_id": entity_id}, blocking=True)
        else:
            # Fallback legacy: servizio tipo notify.smtp con target email.
            domain, name = service.split(".", 1)
            await self.hass.services.async_call(domain, name, {
                "title": title, "message": message, "target": [email],
            }, blocking=True)
        return {"ok": True, "email_hint": _mask_email(email)}

    async def async_recovery_payload(self, user_id, token):
        return self.data.recovery_payload(user_id, token)

    async def async_reset_password(self, user_id, token, wrapped):
        result = self.data.reset_password(user_id, token, wrapped)
        await self._save()
        return result


def _mask_email(email: str) -> str:
    local, _, domain = email.partition("@")
    return f"{local[:1]}•••@{domain}" if local else email
