"""Manager Key Vault: storage HA + utenti + invio email di recupero."""

from __future__ import annotations

import logging
import secrets
import time

from homeassistant.core import HomeAssistant
from homeassistant.helpers.storage import Store

from cryptography.fernet import Fernet, InvalidToken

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
        # Chiave master separata dai dati del vault: cifra i segreti
        # delle copie di recupero amministratore. Chi accede ai backup
        # completi di HA potrebbe in teoria ricostruire: è il prezzo
        # perché l'admin possa forzare il recupero sullo stesso vault
        # anche a chiave persa (dichiarato in README e pannello).
        self._master_store = Store(
            hass, STORAGE_VERSION, f"{STORAGE_KEY}.master")
        self._fernet: Fernet | None = None
        self.data = VaultData()
        # Sblocco con impronta (test): richieste in attesa di conferma
        # Habix Confirm, solo memoria. ref -> {user_id, state, expires}
        self._fingerprint_pending: dict = {}

    async def async_start(self) -> None:
        self.data = VaultData(await self._store.async_load() or {})
        master = await self._master_store.async_load() or {}
        key = master.get("key") or ""
        if not key:
            key = Fernet.generate_key().decode()
            await self._master_store.async_save({"key": key})
        self._fernet = Fernet(key.encode())
        # Eventi Habix Confirm: conferma/rifiuto impronta verificati.
        self.hass.bus.async_listen(
            "habix_confirm_confirmed", self._on_confirm_event)
        self.hass.bus.async_listen(
            "habix_confirm_denied", self._on_confirm_event)

    def _encrypt_escrow_secret(self, payload: dict) -> dict:
        """Segreto copia di recupero: mai in chiaro nello storage."""
        payload = dict(payload or {})
        secret = str(payload.pop("escrow_secret", "") or "")
        if secret:
            if self._fernet is None:
                raise VaultError("Key Vault non ancora avviata")
            payload["escrow_secret_encrypted"] = self._fernet.encrypt(
                secret.encode()).decode()
        return payload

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
            "fingerprint_available": self._fingerprint_device(user_id)
            is not None,
        }

    async def async_setup_user(self, user_id, payload):
        result = self.data.setup_user(
            user_id, self._encrypt_escrow_secret(payload))
        await self._save()
        return result

    async def async_update_wrapped(self, user_id, payload):
        result = self.data.update_wrapped(
            user_id, self._encrypt_escrow_secret(payload))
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

    async def _send_recovery_email(self, user_id, email, title, message):
        entity_id = self._recovery_entity(user_id)
        service = str(self.options.get("recovery_notify_service") or "")
        if entity_id:
            # SMTP attuale di HA: entità notify per destinatario.
            await self.hass.services.async_call(
                "notify", "send_message",
                {"title": title, "message": message},
                target={"entity_id": entity_id}, blocking=True)
        elif "." in service:
            # Fallback legacy: servizio tipo notify.smtp con target email.
            domain, name = service.split(".", 1)
            await self.hass.services.async_call(domain, name, {
                "title": title, "message": message, "target": [email],
            }, blocking=True)
        else:
            raise VaultError(
                "Recupero via email non attivo per questo utente: un "
                "amministratore deve associare la sua entità email "
                "nelle opzioni di Key Vault")

    def _check_email_configured(self, user_id):
        if not self._recovery_entity(user_id) and "." not in str(
                self.options.get("recovery_notify_service") or ""):
            raise VaultError(
                "Recupero via email non attivo per questo utente: un "
                "amministratore deve associare la sua entità email "
                "nelle opzioni di Key Vault")

    def _recovery_link(self, token):
        base = (self.hass.config.external_url
                or self.hass.config.internal_url or "").rstrip("/")
        return f"{base}/key-vault?recovery={token}"

    async def async_request_recovery(self, user_id):
        self._check_email_configured(user_id)
        token, email = self.data.create_recovery_token(user_id, "key")
        await self._save()
        message = (
            "Hai chiesto di recuperare l'accesso al tuo Key Vault.\n\n"
            f"Apri questo link entro 30 minuti:\n"
            f"{self._recovery_link(token)}\n\n"
            "Accedi a Home Assistant con il tuo utente, carica la "
            "chiave di recupero che hai scaricato al primo accesso e "
            "imposta una nuova password: il vault e le credenziali "
            "restano gli stessi. Se non hai chiesto tu il recupero, "
            "ignora questa email.")
        await self._send_recovery_email(
            user_id, email, "Key Vault — recupero accesso", message)
        return {"ok": True, "email_hint": _mask_email(email)}

    async def async_admin_force_recovery(self, admin_id, target_user_id):
        """Admin forza l'email di recupero: stesso vault, mai azzerato.

        Il link va all'email dell'utente e funziona solo accedendo a
        HA come quell'utente, entro 30 minuti, una volta sola. Non
        serve la chiave scaricabile (scenario chiave persa).
        """
        self._check_email_configured(target_user_id)
        token, email = self.data.create_recovery_token(
            target_user_id, "admin")
        await self._save()
        message = (
            "Un amministratore ha avviato il recupero del tuo Key "
            "Vault.\n\n"
            f"Apri questo link entro 30 minuti:\n"
            f"{self._recovery_link(token)}\n\n"
            "Accedi a Home Assistant con il tuo utente e imposta una "
            "nuova password: il vault e le credenziali restano gli "
            "stessi, non serve la chiave di recupero scaricabile. "
            "Se non hai chiesto tu il recupero, ignora questa email "
            "e avvisa l'amministratore.")
        try:
            await self._send_recovery_email(
                target_user_id, email,
                "Key Vault — recupero avviato dall'amministratore",
                message)
        except Exception:
            self.data.recovery.pop(target_user_id, None)
            await self._save()
            raise
        _LOGGER.warning(
            "Key Vault: recupero forzato da admin %s per utente %s",
            admin_id, target_user_id)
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
                "has_escrow": bool(
                    record and record.get("escrow_wrapped_private")),
                "recovery_email_configured": bool(
                    self._recovery_entity(user["id"])
                    or self.options.get("recovery_notify_service")),
            })
        return {"users": out}

    async def async_recovery_payload(self, user_id, token):
        payload = self.data.recovery_payload(user_id, token)
        if payload.get("mode") == "admin":
            encrypted = payload.pop("escrow_secret_encrypted")
            try:
                payload["escrow_secret"] = self._fernet.decrypt(
                    encrypted.encode()).decode()
            except (InvalidToken, AttributeError) as err:
                raise VaultError(
                    "Copia di recupero non leggibile: contatta "
                    "l'amministratore") from err
        return payload

    async def async_reset_password(self, user_id, token, payload):
        payload = self._encrypt_escrow_secret(payload)
        result = self.data.reset_password(
            user_id, token, payload.get("wrapped_private"),
            payload.get("escrow_wrapped_private"),
            payload.get("escrow_secret_encrypted"))
        await self._save()
        return result

    # ------------------------------------------------ sblocco con impronta
    def _confirm_manager(self):
        # Integrazione opzionale: niente dipendenza rigida.
        return self.hass.data.get("habix_confirm")

    def _fingerprint_device(self, user_id):
        manager = self._confirm_manager()
        devices = getattr(manager, "devices", None) or {}
        matches = [did for did, dev in devices.items()
                   if dev.get("user_id") == user_id]
        return matches[0] if len(matches) == 1 else None

    def _on_confirm_event(self, event) -> None:
        data = event.data or {}
        if data.get("action_id") != "key_vault.unlock":
            return
        ref = (data.get("data") or {}).get("ref") or ""
        pending = self._fingerprint_pending.get(ref)
        if not pending or pending["user_id"] != data.get("user_id"):
            return
        pending["state"] = ("approved" if event.event_type
                            == "habix_confirm_confirmed" else "denied")
        pending["expires"] = time.time() + 60
        _LOGGER.info("Key Vault: sblocco impronta %s per utente %s",
                     pending["state"], pending["user_id"])

    async def async_fingerprint_enable(self, user_id, enabled):
        # Il pannello lo propone solo dopo sblocco con password
        # (prima volta password, poi impronta).
        if enabled and self._fingerprint_device(user_id) is None:
            raise VaultError(
                "Nessun telefono Habix Confirm abbinato al tuo utente: "
                "abbinalo prima, poi attiva l'impronta")
        result = self.data.set_fingerprint_unlock(user_id, enabled)
        await self._save()
        return result

    async def async_fingerprint_start(self, user_id):
        record = self.data.users.get(user_id) or {}
        if not record.get("fingerprint_unlock"):
            raise VaultError(
                "Sblocco con impronta non attivo: sblocca con la "
                "password e attivalo in Sicurezza")
        if not (record.get("escrow_wrapped_private")
                and record.get("escrow_secret_encrypted")):
            raise VaultError(
                "Copia di recupero non pronta: sblocca una volta con "
                "la password")
        manager = self._confirm_manager()
        if manager is None or self._fingerprint_device(user_id) is None:
            raise VaultError(
                "Habix Confirm non disponibile o telefono non abbinato")
        ref = secrets.token_hex(16)
        challenge = manager.create_challenge(
            action_id="key_vault.unlock",
            title="Sblocca Key Vault",
            description="Conferma con l'impronta per sbloccare il "
                        "tuo Key Vault.",
            data={"ref": ref}, user_id=user_id)
        if challenge is None:
            raise VaultError("Telefono Habix Confirm non abbinato")
        self._fingerprint_pending = {
            k: v for k, v in self._fingerprint_pending.items()
            if v["expires"] > time.time()}
        self._fingerprint_pending[ref] = {
            "user_id": user_id, "state": "pending",
            "expires": time.time() + 90}
        return {"ok": True, "ref": ref,
                "challenge_id": challenge["challenge_id"]}

    async def async_fingerprint_result(self, user_id, ref):
        pending = self._fingerprint_pending.get(ref or "")
        if (not pending or pending["user_id"] != user_id
                or pending["expires"] < time.time()):
            self._fingerprint_pending.pop(ref or "", None)
            return {"state": "expired"}
        if pending["state"] != "approved":
            state = pending["state"]
            if state == "denied":
                self._fingerprint_pending.pop(ref, None)
            return {"state": state}
        # Approvato con impronta verificata: rilascia la copia di
        # recupero (stesso meccanismo del recupero admin). Il
        # pannello la ruota subito dopo lo sblocco.
        self._fingerprint_pending.pop(ref, None)
        record = self.data.users.get(user_id) or {}
        try:
            secret = self._fernet.decrypt(
                record["escrow_secret_encrypted"].encode()).decode()
        except (InvalidToken, AttributeError, KeyError) as err:
            raise VaultError(
                "Copia di recupero non leggibile: usa la password") from err
        return {"state": "approved",
                "escrow_wrapped_private":
                    record["escrow_wrapped_private"],
                "escrow_secret": secret}


def _mask_email(email: str) -> str:
    local, _, domain = email.partition("@")
    return f"{local[:1]}•••@{domain}" if local else email
