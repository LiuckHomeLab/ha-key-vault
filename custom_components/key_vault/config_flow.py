"""Config flow Key Vault: istanza singola, servizio email per il recupero."""

from __future__ import annotations

import voluptuous as vol
from homeassistant.config_entries import ConfigEntry, ConfigFlow, OptionsFlow
from homeassistant.core import callback
from homeassistant.helpers import selector

from .const import DOMAIN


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

    async def async_step_init(self, user_input=None):
        if user_input is not None:
            service = str(
                user_input.get("recovery_notify_service") or "").strip()
            data = ({"recovery_notify_service": service}
                    if service else {})
            return self.async_create_entry(title="", data=data)
        current = self._entry.options or {}
        schema = vol.Schema({
            vol.Optional(
                "recovery_notify_service",
                description={"suggested_value":
                             current.get("recovery_notify_service", "")},
            ): selector.TextSelector(),
        })
        return self.async_show_form(step_id="init", data_schema=schema)
