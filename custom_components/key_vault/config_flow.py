"""Config flow Key Vault: istanza singola, entità email per il recupero.

L'SMTP attuale di Home Assistant crea un'entità ``notify.*`` per ogni
destinatario: nelle opzioni l'amministratore associa a ogni utente HA
la sua entità email. Il link di recupero viene inviato con
``notify.send_message`` a quell'entità. Il vecchio servizio legacy
(``recovery_notify_service``, es. ``notify.smtp`` con target email)
resta supportato come fallback se nessuna entità è associata.
"""

from __future__ import annotations

import re
import unicodedata

import voluptuous as vol
from homeassistant.config_entries import ConfigEntry, ConfigFlow, OptionsFlow
from homeassistant.core import callback
from homeassistant.helpers import selector

from .const import DOMAIN


def _field_key(name: str, taken: set[str]) -> str:
    """Chiave campo leggibile dal nome utente (le etichette dinamiche
    non sono traducibili: la chiave stessa deve dire di chi è)."""
    slug = unicodedata.normalize("NFKD", name or "utente")
    slug = "".join(c for c in slug if not unicodedata.combining(c))
    slug = re.sub(r"[^a-z0-9]+", "_", slug.lower()).strip("_") or "utente"
    key = f"email_recupero_{slug}"
    suffix = 2
    while key in taken:
        key = f"email_recupero_{slug}_{suffix}"
        suffix += 1
    taken.add(key)
    return key


class KeyVaultConfigFlow(ConfigFlow, domain=DOMAIN):
    VERSION = 1

    async def async_step_user(self, user_input=None):
        if self._async_current_entries():
            return self.async_abort(reason="single_instance_allowed")
        return self.async_create_entry(title="Key Vault", data={})

    @staticmethod
    @callback
    def async_get_options_flow(config_entry: ConfigEntry) -> OptionsFlow:
        return KeyVaultOptionsFlow(config_entry)


class KeyVaultOptionsFlow(OptionsFlow):
    def __init__(self, config_entry: ConfigEntry) -> None:
        self._entry = config_entry

    async def _users(self) -> list:
        users = await self.hass.auth.async_get_users()
        return [u for u in users if u.is_active and not u.system_generated]

    async def async_step_init(self, user_input=None):
        users = await self._users()
        taken: set[str] = set()
        keys = {u.id: _field_key(u.name or "Utente", taken) for u in users}
        if user_input is not None:
            entities = {}
            for user in users:
                entity_id = str(user_input.get(keys[user.id]) or "").strip()
                if entity_id:
                    entities[user.id] = entity_id
            data = {}
            if entities:
                data["recovery_entities"] = entities
            # Conserva il fallback legacy già impostato, se presente.
            legacy = str((self._entry.options or {}).get(
                "recovery_notify_service") or "").strip()
            if legacy:
                data["recovery_notify_service"] = legacy
            return self.async_create_entry(title="", data=data)
        current = (self._entry.options or {}).get("recovery_entities") or {}
        schema = {}
        for user in users:
            suggested = current.get(user.id) or ""
            schema[vol.Optional(
                keys[user.id],
                description={"suggested_value": suggested} if suggested
                else None,
            )] = selector.EntitySelector(
                selector.EntitySelectorConfig(domain="notify"))
        return self.async_show_form(step_id="init",
                                    data_schema=vol.Schema(schema))
