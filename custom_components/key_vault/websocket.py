"""Comandi websocket Key Vault. Permessi lato server, per utente.

Nessun comando restituisce dati di un altro utente: ognuno riceve solo le
proprie voci (credenziali e oggetti) e quelle condivise con lui,
sempre cifrate. L'amministratore può solo
forzare l'invio dell'email di recupero (stesso vault, mai azzerato):
il link va all'utente e funziona solo col suo login HA.
"""

from __future__ import annotations

import voluptuous as vol
from homeassistant.components import websocket_api
from homeassistant.core import HomeAssistant, callback

from .const import DOMAIN
from .manager import get_manager
from .vault import VaultError


def _handler(method: str):
    async def _run(hass, connection, msg):
        manager = get_manager(hass)
        if manager is None:
            connection.send_error(msg["id"], "not_configured",
                                  "Key Vault non configurata")
            return
        user = connection.user
        if not user:
            connection.send_error(msg["id"], "not_allowed",
                                  "Utente non autenticato")
            return
        payload = {k: v for k, v in msg.items() if k not in ("id", "type")}
        try:
            if method == "status":
                result = await manager.async_status(user.id)
            elif method == "setup":
                result = await manager.async_setup_user(user.id, payload)
            elif method == "update_wrapped":
                result = await manager.async_update_wrapped(user.id, payload)
            elif method == "list":
                result = await manager.async_list(user.id)
            elif method == "save":
                result = await manager.async_save_item(user.id, payload)
            elif method == "sharing":
                result = await manager.async_update_sharing(user.id, payload)
            elif method == "delete":
                result = await manager.async_delete_item(
                    user.id, payload.get("item_id") or "")
            elif method == "request_recovery":
                result = await manager.async_request_recovery(user.id)
            elif method == "recovery_payload":
                result = await manager.async_recovery_payload(
                    user.id, payload.get("token") or "")
            elif method in ("admin_users", "admin_force_recovery"):
                if not user.is_admin:
                    raise VaultError("Solo un amministratore può farlo")
                if method == "admin_users":
                    result = await manager.async_admin_users()
                else:
                    result = await manager.async_admin_force_recovery(
                        user.id, payload.get("target_user_id") or "")
            elif method == "fingerprint_enable":
                result = await manager.async_fingerprint_enable(
                    user.id, bool(payload.get("enabled")))
            elif method == "fingerprint_start":
                result = await manager.async_fingerprint_start(user.id)
            elif method == "fingerprint_result":
                result = await manager.async_fingerprint_result(
                    user.id, payload.get("ref") or "")
            elif method == "reset_password":
                result = await manager.async_reset_password(
                    user.id, payload.get("token") or "", payload)
            else:  # pragma: no cover
                raise VaultError("Comando sconosciuto")
        except VaultError as err:
            connection.send_error(msg["id"], "vault_error", str(err))
            return
        connection.send_result(msg["id"], result)

    # async_response: HA registra un callback sincrono che schedula la
    # coroutine; senza, l'handler non viene mai awaitato, la risposta
    # non arriva e il pannello resta nero (bug 0.1.0/0.1.1).
    return websocket_api.async_response(_run)


_COMMANDS = {
    "status": {}, "setup": {}, "update_wrapped": {}, "list": {},
    "save": {}, "sharing": {}, "delete": {}, "request_recovery": {},
    "recovery_payload": {}, "reset_password": {},
    "admin_users": {}, "admin_force_recovery": {},
    "fingerprint_enable": {}, "fingerprint_start": {},
    "fingerprint_result": {},
}


@callback
def async_register_websocket(hass: HomeAssistant) -> None:
    for name in _COMMANDS:
        websocket_api.async_register_command(
            hass, f"{DOMAIN}/{name}", _handler(name),
            websocket_api.BASE_COMMAND_MESSAGE_SCHEMA.extend({
                vol.Required("type"): f"{DOMAIN}/{name}",
                vol.Optional("item_id"): str,
                vol.Optional("token"): str,
                vol.Optional("email"): str,
                vol.Optional("iv"): str,
                vol.Optional("ct"): str,
                vol.Optional("public_key"): dict,
                vol.Optional("wrapped_private"): dict,
                vol.Optional("recovery_wrapped_private"): dict,
                vol.Optional("escrow_wrapped_private"): dict,
                vol.Optional("escrow_secret"): str,
                vol.Optional("wrapped_keys"): {str: str},
                vol.Optional("pending"): [str],
                vol.Optional("target_user_id"): str,
                vol.Optional("enabled"): bool,
                vol.Optional("ref"): str,
            }))
