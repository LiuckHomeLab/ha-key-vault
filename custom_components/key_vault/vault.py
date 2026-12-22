"""Logica pura Key Vault: solo dati cifrati, permessi lato server.

Il server non vede mai password/PIN in chiaro: conserva chiavi pubbliche,
chiavi private cifrate (con codice utente, con la chiave di recupero
scaricabile, che HA non conserva, e con la copia di recupero
amministratore, il cui segreto HA conserva cifrato con una chiave
master separata: serve perché l'admin possa forzare via email la
creazione di una nuova password sullo stesso vault, senza azzerarlo) e
voci cifrate nel browser (credenziali e oggetti: il tipo sta dentro
il payload cifrato, il server non lo distingue). Ogni voce ha una chiave propria,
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
            "escrow_wrapped_private": _wrapped(
                payload.get("escrow_wrapped_private"),
                "escrow_wrapped_private"),
            "escrow_secret_encrypted": _blob(
                payload.get("escrow_secret_encrypted"),
                "escrow_secret_encrypted", 2000),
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
                "has_escrow": bool(
                    record.get("escrow_wrapped_private")
                    and record.get("escrow_secret_encrypted")),
                "fingerprint_unlock": bool(
                    record.get("fingerprint_unlock")),
                "recovery_mode": record.get("recovery_mode") or (
                    "legacy" if record.get("recovery_questions")
                    else "key")}

    def set_fingerprint_unlock(self, user_id: str, enabled: bool) -> dict:
        record = self.users.get(user_id)
        if not record:
            raise VaultError("Vault non ancora creato")
        record["fingerprint_unlock"] = bool(enabled)
        return {"ok": True, "fingerprint_unlock": bool(enabled)}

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
        if payload.get("escrow_wrapped_private"):
            # Copia di recupero amministratore (creazione o rotazione):
            # stessa chiave privata, vault invariato.
            record["escrow_wrapped_private"] = _wrapped(
                payload["escrow_wrapped_private"],
                "escrow_wrapped_private")
            record["escrow_secret_encrypted"] = _blob(
                payload.get("escrow_secret_encrypted"),
                "escrow_secret_encrypted", 2000)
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

    # --- voci: credenziali e oggetti ------------------------------------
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
            raise VaultError("Limite voci raggiunto")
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
            raise VaultError("Voce non trovata")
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
            raise VaultError("Voce non trovata")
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

    # --- recupero email: con chiave scaricabile o forzato da admin ---
    def create_recovery_token(self, user_id: str,
                              mode: str = "key") -> tuple[str, str]:
        """Token monouso per impostare una nuova password, stesso vault.

        mode="key": chiesto dall'utente, serve anche la chiave
        scaricabile. mode="admin": forzato da un amministratore quando
        la chiave è persa; usa la copia di recupero custodita da HA.
        In nessun caso il vault viene azzerato o le credenziali toccate.
        """
        if mode not in ("key", "admin"):
            raise VaultError("Modalità di recupero non valida")
        record = self.users.get(user_id)
        if not record:
            raise VaultError("Vault non ancora creato")
        email = record.get("email") or ""
        if not email:
            raise VaultError(
                "Nessuna email di recupero salvata nel vault")
        if mode == "admin" and not (
                record.get("escrow_wrapped_private")
                and record.get("escrow_secret_encrypted")):
            raise VaultError(
                "Questo vault è stato creato prima del recupero "
                "amministratore: l'utente deve accedere una volta col "
                "codice per attivarlo")
        token = secrets.token_urlsafe(32)
        self.recovery[user_id] = {
            "hash": hashlib.sha256(token.encode()).hexdigest(),
            "expires": int(time.time()) + RECOVERY_TTL,
            "mode": mode,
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
        mode = self.recovery[user_id].get("mode") or "key"
        if mode == "admin":
            # Il segreto della copia di recupero lo aggiunge il manager
            # (decifrato con la chiave master), solo per l'utente
            # autenticato in HA proprietario del vault e con token valido.
            return {"mode": "admin",
                    "escrow_wrapped_private":
                        record["escrow_wrapped_private"],
                    "escrow_secret_encrypted":
                        record["escrow_secret_encrypted"]}
        if record.get("recovery_questions") and \
                record.get("recovery_mode") != "key":
            raise VaultError(
                "Vault creato con le vecchie domande: accedi con il "
                "codice per generare la chiave di recupero scaricabile")
        return {"mode": "key",
                "recovery_wrapped_private":
                    record["recovery_wrapped_private"]}

    def reset_password(self, user_id: str, token: str, wrapped,
                       escrow_wrapped=None,
                       escrow_secret_encrypted=None) -> dict:
        """Nuova password sullo stesso vault: credenziali intatte."""
        self._check_token(user_id, token)
        record = self.users[user_id]
        record["wrapped_private"] = _wrapped(wrapped, "wrapped_private")
        if escrow_wrapped:
            # Rotazione della copia di recupero dopo l'uso.
            record["escrow_wrapped_private"] = _wrapped(
                escrow_wrapped, "escrow_wrapped_private")
            record["escrow_secret_encrypted"] = _blob(
                escrow_secret_encrypted, "escrow_secret_encrypted", 2000)
        record.pop("must_change_password", None)
        del self.recovery[user_id]  # monouso
        return {"ok": True}
