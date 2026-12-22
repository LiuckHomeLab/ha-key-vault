"""Logica pura Key Vault: solo dati cifrati, permessi lato server.

Il server non vede mai password/PIN in chiaro: conserva chiavi pubbliche,
chiavi private cifrate (con codice utente e con la chiave di recupero
scaricabile, che HA non conserva) e
credenziali cifrate nel browser. Ogni credenziale ha una chiave propria,
cifrata per il proprietario e per ciascun destinatario della condivisione.
"""

from __future__ import annotations

import hashlib
import re
import secrets
import time
import uuid

MAX_BLOB = 200_000
MAX_ITEMS_PER_USER = 500
RECOVERY_TTL = 1800  # 30 minuti
_EMAIL = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")


class VaultError(Exception):
    """Errore di validazione/permessi con messaggio per l'utente."""


def _blob(value, field: str, limit: int = MAX_BLOB) -> str:
    if not isinstance(value, str) or not value or len(value) > limit:
        raise VaultError(f"Campo {field} non valido")
    return value


def _wrapped(value, field: str) -> dict:
    if not isinstance(value, dict):
        raise VaultError(f"Campo {field} non valido")
    return {
        "salt": _blob(value.get("salt"), field, 200),
        "iv": _blob(value.get("iv"), field, 200),
        "ct": _blob(value.get("ct"), field, 20000),
        "iterations": int(value.get("iterations") or 0),
    }


def _public_key(value) -> dict:
    if not isinstance(value, dict) or value.get("kty") != "RSA":
        raise VaultError("Chiave pubblica non valida")
    return {k: str(value[k])[:2000] for k in ("kty", "n", "e") if k in value}


class VaultData:
    """Stato persistito (dict serializzabile) + operazioni con permessi."""

    def __init__(self, data: dict | None = None) -> None:
        data = data or {}
        self.users: dict = data.get("users") or {}
        self.items: dict = data.get("items") or {}
        self.recovery: dict = data.get("recovery") or {}

    def as_dict(self) -> dict:
        return {"users": self.users, "items": self.items,
                "recovery": self.recovery}

    # --- utenti ---------------------------------------------------------
    def setup_user(self, user_id: str, payload: dict) -> dict:
        if user_id in self.users:
            raise VaultError("Vault già creato per questo utente")
        email = str(payload.get("email") or "").strip().lower()
        if not _EMAIL.match(email):
            raise VaultError("Serve un'email valida per il recupero")
        self.users[user_id] = {
            "public_key": _public_key(payload.get("public_key")),
            "wrapped_private": _wrapped(payload.get("wrapped_private"),
                                        "wrapped_private"),
            "recovery_wrapped_private": _wrapped(
                payload.get("recovery_wrapped_private"),
                "recovery_wrapped_private"),
            "email": email,
            "recovery_mode": "key",
            "created": int(time.time()),
        }
        return {"ok": True}

    def my_vault(self, user_id: str) -> dict | None:
        record = self.users.get(user_id)
        if not record:
            return None
        return {"wrapped_private": record["wrapped_private"],
                "email": record.get("email", ""),
                "must_change_password": bool(
                    record.get("must_change_password")),
                "recovery_mode": record.get("recovery_mode") or (
                    "legacy" if record.get("recovery_questions")
                    else "key")}

    def update_wrapped(self, user_id: str, payload: dict) -> dict:
        record = self.users.get(user_id)
        if not record:
            raise VaultError("Vault non ancora creato")
        if payload.get("wrapped_private"):
            record["wrapped_private"] = _wrapped(
                payload["wrapped_private"], "wrapped_private")
        if payload.get("recovery_wrapped_private"):
            # Nuova chiave di recupero scaricabile (o migrazione dai
            # vault creati con le domande): le domande spariscono.
            record["recovery_wrapped_private"] = _wrapped(
                payload["recovery_wrapped_private"],
                "recovery_wrapped_private")
            record["recovery_mode"] = "key"
            record.pop("recovery_questions", None)
        if "email" in payload:
            email = str(payload.get("email") or "").strip().lower()
            if email and not _EMAIL.match(email):
                raise VaultError("Email di recupero non valida")
            record["email"] = email
        if (record.get("must_change_password")
                and payload.get("wrapped_private")
                and payload.get("recovery_wrapped_private")):
            # Primo accesso dopo reset admin: nuovo codice + nuova
            # chiave scaricabile impostati insieme.
            record.pop("must_change_password", None)
        return {"ok": True}

    def public_users(self, ha_users: list[dict]) -> list[dict]:
        out = []
        for user in ha_users:
            record = self.users.get(user["id"])
            out.append({
                "id": user["id"], "name": user["name"],
                "has_vault": bool(record),
                "public_key": record["public_key"] if record else None,
            })
        return out

    # --- credenziali ------------------------------------------------------
    def _validate_wrapped_keys(self, owner_id: str, wrapped: dict) -> dict:
        if not isinstance(wrapped, dict) or owner_id not in wrapped:
            raise VaultError("Chiave del proprietario mancante")
        out = {}
        for uid, blob in wrapped.items():
            if uid not in self.users:
                raise VaultError("Destinatario senza vault attivo")
            out[uid] = _blob(blob, "wrapped_keys", 2000)
        return out

    def _require_active(self, user_id: str) -> None:
        record = self.users.get(user_id)
        if record and record.get("must_change_password"):
            raise VaultError(
                "Imposta prima il nuovo codice dopo il reset")

    def save_item(self, user_id: str, payload: dict) -> dict:
        self._require_active(user_id)
        item_id = payload.get("item_id") or uuid.uuid4().hex
        existing = self.items.get(item_id)
        if existing and existing["owner_id"] != user_id:
            raise VaultError("Solo il proprietario può modificare")
        if user_id not in self.users:
            raise VaultError("Vault non ancora creato")
        if not existing and sum(
                1 for i in self.items.values()
                if i["owner_id"] == user_id) >= MAX_ITEMS_PER_USER:
            raise VaultError("Limite credenziali raggiunto")
        pending = [uid for uid in (payload.get("pending") or [])
                   if uid != user_id]
        record = {
            "id": item_id,
            "owner_id": user_id,
            "iv": _blob(payload.get("iv"), "iv", 200),
            "ct": _blob(payload.get("ct"), "ct"),
            "wrapped_keys": self._validate_wrapped_keys(
                user_id, payload.get("wrapped_keys") or {}),
            "pending": pending,
            "updated": int(time.time()),
            "created": existing["created"] if existing else int(time.time()),
        }
        self.items[item_id] = record
        return {"item_id": item_id}

    def update_sharing(self, user_id: str, payload: dict) -> dict:
        """Condividi/revoca senza ritoccare il contenuto cifrato."""
        self._require_active(user_id)
        record = self.items.get(payload.get("item_id") or "")
        if not record:
            raise VaultError("Credenziale non trovata")
        if record["owner_id"] != user_id:
            raise VaultError("Solo il proprietario può condividere o revocare")
        record["wrapped_keys"] = self._validate_wrapped_keys(
            user_id, payload.get("wrapped_keys") or {})
        record["pending"] = [uid for uid in (payload.get("pending") or [])
                             if uid != user_id]
        record["updated"] = int(time.time())
        return {"ok": True}

    def delete_item(self, user_id: str, item_id: str) -> dict:
        self._require_active(user_id)
        record = self.items.get(item_id)
        if not record:
            raise VaultError("Credenziale non trovata")
        if record["owner_id"] != user_id:
            raise VaultError("Solo il proprietario può eliminare")
        del self.items[item_id]
        return {"ok": True}

    def list_items(self, user_id: str, names: dict) -> list[dict]:
        self._require_active(user_id)
        out = []
        for record in self.items.values():
            mine = record["owner_id"] == user_id
            if not mine and user_id not in record["wrapped_keys"]:
                continue
            out.append({
                "id": record["id"],
                "owner_id": record["owner_id"],
                "owner_name": names.get(record["owner_id"], ""),
                "mine": mine,
                "iv": record["iv"], "ct": record["ct"],
                "my_wrapped_key": record["wrapped_keys"].get(user_id),
                # Solo il proprietario vede con chi è condivisa.
                "shared_with": ([uid for uid in record["wrapped_keys"]
                                 if uid != user_id] if mine else []),
                # Blob cifrati: servono al proprietario per condividere/
                # revocare senza perdere le chiavi degli altri destinatari.
                "wrapped_keys": (dict(record["wrapped_keys"])
                                 if mine else {}),
                "pending": record.get("pending", []) if mine else [],
                "updated": record["updated"],
            })
        return sorted(out, key=lambda i: -i["updated"])

    # --- reset amministratore -------------------------------------------
    def admin_reset(self, user_id: str, payload: dict) -> dict:
        """Reset admin: vault nuovo con password temporanea via email.

        Codice e chiave persi = chiave privata irrecuperabile: le
        credenziali cifrate del vecchio vault vengono eliminate, le
        condivisioni ricevute vanno rifatte dai proprietari. Al primo
        accesso l'utente deve cambiare codice e scaricare la nuova
        chiave di recupero (must_change_password).
        """
        record = self.users.get(user_id)
        if not record:
            raise VaultError("Vault non ancora creato per questo utente")
        email = record.get("email") or ""
        if not email:
            raise VaultError("Nessuna email di recupero per questo utente")
        self.items = {
            item_id: item for item_id, item in self.items.items()
            if item["owner_id"] != user_id}
        for item in self.items.values():
            item["wrapped_keys"].pop(user_id, None)
            item["pending"] = [uid for uid in item.get("pending", [])
                               if uid != user_id]
        self.recovery.pop(user_id, None)
        self.users[user_id] = {
            "public_key": _public_key(payload.get("public_key")),
            "wrapped_private": _wrapped(payload.get("wrapped_private"),
                                        "wrapped_private"),
            "recovery_wrapped_private": _wrapped(
                payload.get("recovery_wrapped_private"),
                "recovery_wrapped_private"),
            "email": email,
            "recovery_mode": "pending",
            "must_change_password": True,
            "created": int(time.time()),
        }
        return {"email": email}

    # --- recupero email + chiave scaricabile ----------------------------
    def create_recovery_token(self, user_id: str) -> tuple[str, str]:
        record = self.users.get(user_id)
        if not record:
            raise VaultError("Vault non ancora creato")
        email = record.get("email") or ""
        if not email:
            raise VaultError(
                "Nessuna email di recupero salvata nel vault")
        token = secrets.token_urlsafe(32)
        self.recovery[user_id] = {
            "hash": hashlib.sha256(token.encode()).hexdigest(),
            "expires": int(time.time()) + RECOVERY_TTL,
        }
        return token, email

    def _check_token(self, user_id: str, token: str) -> None:
        entry = self.recovery.get(user_id)
        digest = hashlib.sha256(str(token or "").encode()).hexdigest()
        if (not entry or entry["expires"] < time.time()
                or not secrets.compare_digest(entry["hash"], digest)):
            raise VaultError("Link di recupero non valido o scaduto")

    def recovery_payload(self, user_id: str, token: str) -> dict:
        self._check_token(user_id, token)
        record = self.users[user_id]
        if record.get("must_change_password"):
            raise VaultError(
                "Vault resettato dall'amministratore: accedi con la "
                "password temporanea ricevuta via email")
        if record.get("recovery_questions") and \
                record.get("recovery_mode") != "key":
            raise VaultError(
                "Vault creato con le vecchie domande: accedi con il "
                "codice per generare la chiave di recupero scaricabile")
        return {"recovery_wrapped_private":
                record["recovery_wrapped_private"]}

    def reset_password(self, user_id: str, token: str, wrapped) -> dict:
        self._check_token(user_id, token)
        self.users[user_id]["wrapped_private"] = _wrapped(
            wrapped, "wrapped_private")
        del self.recovery[user_id]  # monouso
        return {"ok": True}
