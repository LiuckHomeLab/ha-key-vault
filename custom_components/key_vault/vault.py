"""Logica pura Key Vault: solo dati cifrati, permessi lato server.

Il server non vede mai password/PIN in chiaro: conserva chiavi pubbliche,
chiavi private cifrate (con codice utente e con le risposte di recupero) e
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


def _questions(value) -> list:
    if not isinstance(value, list) or not 2 <= len(value) <= 4:
        raise VaultError("Servono da 2 a 4 domande di recupero")
    out = [str(q).strip()[:200] for q in value]
    if any(len(q) < 5 for q in out):
        raise VaultError("Domande di recupero troppo corte")
    return out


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
        if email and not _EMAIL.match(email):
            raise VaultError("Email di recupero non valida")
        self.users[user_id] = {
            "public_key": _public_key(payload.get("public_key")),
            "wrapped_private": _wrapped(payload.get("wrapped_private"),
                                        "wrapped_private"),
            "recovery_wrapped_private": _wrapped(
                payload.get("recovery_wrapped_private"),
                "recovery_wrapped_private"),
            "email": email,
            "recovery_questions": _questions(
                payload.get("recovery_questions")),
            "created": int(time.time()),
        }
        return {"ok": True}

    def my_vault(self, user_id: str) -> dict | None:
        record = self.users.get(user_id)
        if not record:
            return None
        return {"wrapped_private": record["wrapped_private"],
                "email": record.get("email", ""),
                "recovery_questions": record.get("recovery_questions", [])}

    def update_wrapped(self, user_id: str, payload: dict) -> dict:
        record = self.users.get(user_id)
        if not record:
            raise VaultError("Vault non ancora creato")
        if payload.get("wrapped_private"):
            record["wrapped_private"] = _wrapped(
                payload["wrapped_private"], "wrapped_private")
        if payload.get("recovery_wrapped_private"):
            record["recovery_wrapped_private"] = _wrapped(
                payload["recovery_wrapped_private"],
                "recovery_wrapped_private")
        if payload.get("recovery_questions") is not None:
            record["recovery_questions"] = _questions(
                payload["recovery_questions"])
        if "email" in payload:
            email = str(payload.get("email") or "").strip().lower()
            if email and not _EMAIL.match(email):
                raise VaultError("Email di recupero non valida")
            record["email"] = email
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

    def save_item(self, user_id: str, payload: dict) -> dict:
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
        record = self.items.get(item_id)
        if not record:
            raise VaultError("Credenziale non trovata")
        if record["owner_id"] != user_id:
            raise VaultError("Solo il proprietario può eliminare")
        del self.items[item_id]
        return {"ok": True}

    def list_items(self, user_id: str, names: dict) -> list[dict]:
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

    # --- recupero email + domande/risposte ------------------------------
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
        return {"recovery_wrapped_private":
                record["recovery_wrapped_private"],
                "recovery_questions": record.get("recovery_questions", [])}

    def reset_password(self, user_id: str, token: str, wrapped) -> dict:
        self._check_token(user_id, token)
        self.users[user_id]["wrapped_private"] = _wrapped(
            wrapped, "wrapped_private")
        del self.recovery[user_id]  # monouso
        return {"ok": True}
