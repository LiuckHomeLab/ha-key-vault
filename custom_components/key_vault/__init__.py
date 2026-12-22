"""Key Vault: password, PIN e oggetti privati per utente, cifrati.

Pannello per utente (non solo admin): ognuno crea il proprio codice al
primo accesso, vede solo le sue credenziali e i suoi oggetti (dove ha messo le
cose), può condividere una singola voce con un altro utente e revocarla. Home Assistant conserva solo
dati cifrati; recupero con link via email + chiave scaricabile.
"""

from __future__ import annotations

import logging
import os

from homeassistant.config_entries import ConfigEntry
from homeassistant.core import HomeAssistant
from homeassistant.helpers import config_validation as cv

from .const import (
    DOMAIN, FRONTEND_URL, PANEL_ELEMENT, PANEL_ICON, PANEL_TITLE,
    PANEL_URL, PANEL_URL_PATH, VERSION,
)
from .manager import KeyVaultManager
from .websocket import async_register_websocket

_LOGGER = logging.getLogger(__name__)
CONFIG_SCHEMA = cv.config_entry_only_config_schema(DOMAIN)


async def _async_register_frontend(hass: HomeAssistant) -> None:
    if "frontend" not in hass.config.components or \
            "http" not in hass.config.components:
        return
    try:
        from homeassistant.components.frontend import (
            async_register_built_in_panel, async_remove_panel)
        from homeassistant.components.http import StaticPathConfig

        frontend_dir = os.path.join(os.path.dirname(__file__), "frontend")
        await hass.http.async_register_static_paths(
            [StaticPathConfig(FRONTEND_URL, frontend_dir, False)])
        try:
            async_remove_panel(hass, PANEL_URL_PATH)
        except (KeyError, ValueError):
            pass
        async_register_built_in_panel(
            hass, component_name="custom", sidebar_title=PANEL_TITLE,
            sidebar_icon=PANEL_ICON, frontend_url_path=PANEL_URL_PATH,
            config={"_panel_custom": {
                "name": PANEL_ELEMENT,
                "module_url": f"{PANEL_URL}?v={VERSION}",
                "embed_iframe": False, "trust_external": False}},
            require_admin=False)
    except Exception:  # noqa: BLE001
        _LOGGER.exception("Registrazione frontend Key Vault fallita")


async def async_setup(hass: HomeAssistant, config: dict) -> bool:
    async_register_websocket(hass)
    await _async_register_frontend(hass)
    return True


async def async_setup_entry(hass: HomeAssistant, entry: ConfigEntry) -> bool:
    manager = KeyVaultManager(hass, dict(entry.options or {}))
    hass.data.setdefault(DOMAIN, {})["manager"] = manager
    await manager.async_start()
    entry.async_on_unload(entry.add_update_listener(_async_reload))
    return True


async def async_unload_entry(hass: HomeAssistant, entry: ConfigEntry) -> bool:
    (hass.data.get(DOMAIN) or {}).pop("manager", None)
    return True


async def _async_reload(hass: HomeAssistant, entry: ConfigEntry) -> None:
    await hass.config_entries.async_reload(entry.entry_id)
