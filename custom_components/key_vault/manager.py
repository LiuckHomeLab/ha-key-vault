"""Manager Key Vault: storage HA + utenti + invio email di recupero."""

from __future__ import annotations

import copy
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
            "Per impostare un nuovo codice ti servirà la chiave di "
            "recupero che hai scaricato al primo accesso. Se non hai "
            "chiesto tu il recupero, ignora questa email.")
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

    async def async_admin_users(self):
        users = await self._ha_users()
        out = []
        for user in users:
            record = self.data.users.get(user["id"])
            out.append({
                "id": user["id"], "name": user["name"],
                "has_vault": bool(record),
                "email": record.get("email", "") if record else "",
                "must_change_password": bool(
                    record and record.get("must_change_password")),
                "recovery_email_configured": bool(
                    self._recovery_entity(user["id"])
                    or self.options.get("recovery_notify_service")),
            })
        return {"users": out}

    async def async_admin_reset(self, target_user_id, payload):
        entity_id = self._recovery_entity(target_user_id)
        service = str(self.options.get("recovery_notify_service") or "")
        if not entity_id and "." not in service:
            raise VaultError(
                "Recupero via email non attivo per questo utente: "
                "associa prima la sua entità email nelle opzioni")
        temp_password = str(payload.get("temp_password") or "")
        if len(temp_password) < 12:
            raise VaultError("Password temporanea non valida")
        snapshot = copy.deepcopy(self.data.as_dict())
        result = self.data.admin_reset(target_user_id, payload)
        email = result["email"]
        title = "Key Vault — password temporanea"
        message = (
            "Un amministratore ha resettato il tuo Key Vault perché "
            "codice e chiave di recupero erano persi.\n\n"
            f"Password temporanea: {temp_password}\n\n"
            "Apri Key Vault, sblocca con questa password e imposta "
            "subito un nuovo codice scaricando la nuova chiave di "
            "recupero. Le credenziali del vecchio vault, cifrate con "
            "il vecchio codice, non erano recuperabili e sono state "
            "eliminate: chi ti aveva condiviso qualcosa dovrà "
            "condividerlo di nuovo.")
        try:
            if entity_id:
                await self.hass.services.async_call(
                    "notify", "send_message",
                    {"title": title, "message": message},
                    target={"entity_id": entity_id}, blocking=True)
            else:
                domain, name = service.split(".", 1)
                await self.hass.services.async_call(domain, name, {
                    "title": title, "message": message,
                    "target": [email],
                }, blocking=True)
        except Exception as err:  # noqa: BLE001
            # Invio fallito: il vecchio vault resta com'era.
            from .vault import VaultData as _VD
            self.data = _VD(snapshot)
            raise VaultError(
                f"Invio email fallito, reset annullato: {err}") from err
        await self._save()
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
