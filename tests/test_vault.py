"""Test logica pura Key Vault (senza Home Assistant)."""

import pathlib
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent
                       / "custom_components" / "key_vault"))
from vault import VaultData, VaultError  # noqa: E402

WRAPPED = {"salt": "c2FsdA==", "iv": "aXY=", "ct": "Y2lwaGVy",
           "iterations": 600000}


def make_user(data, uid):
    data.setup_user(uid, {
        "email": f"{uid}@esempio.it",
        "public_key": {"kty": "RSA", "n": "abc", "e": "AQAB"},
        "wrapped_private": WRAPPED,
        "recovery_wrapped_private": WRAPPED,
    })


def test_private_share_revoke_pending():
    data = VaultData()
    make_user(data, "luca")
    # Anna non ha ancora il vault: condivisione in attesa.
    data.save_item("luca", {"item_id": "i1", "iv": "aXY=", "ct": "Y2lwaGVy",
                            "wrapped_keys": {"luca": "blob-luca"},
                            "pending": ["anna"]})
    names = {"luca": "Luca", "anna": "Anna"}
    assert data.list_items("anna", names) == []
    mine = data.list_items("luca", names)[0]
    assert mine["pending"] == ["anna"] and mine["mine"]
    # Anna attiva il vault, Luca completa la condivisione.
    make_user(data, "anna")
    data.update_sharing("luca", {
        "item_id": "i1",
        "wrapped_keys": {"luca": "blob-luca", "anna": "blob-anna"},
        "pending": []})
    shared = data.list_items("anna", names)
    assert len(shared) == 1 and not shared[0]["mine"]
    assert shared[0]["shared_with"] == []  # non vede gli altri destinatari
    # Anna non può modificare, condividere o eliminare.
    for fn in (lambda: data.save_item("anna", {
                   "item_id": "i1", "iv": "aXY=", "ct": "Y2lwaGVy",
                   "wrapped_keys": {"anna": "x"}}),
               lambda: data.update_sharing("anna", {
                   "item_id": "i1", "wrapped_keys": {"anna": "x"}}),
               lambda: data.delete_item("anna", "i1")):
        try:
            fn()
        except VaultError:
            pass
        else:
            raise AssertionError("permesso negato atteso")
    # Revoca: Anna non vede più nulla.
    data.update_sharing("luca", {"item_id": "i1",
                                 "wrapped_keys": {"luca": "blob-luca"},
                                 "pending": []})
    assert data.list_items("anna", names) == []


def test_recovery_token_single_use():
    data = VaultData()
    make_user(data, "luca")
    token, email = data.create_recovery_token("luca")
    assert email == "luca@esempio.it"
    payload = data.recovery_payload("luca", token)
    assert payload == {"recovery_wrapped_private": WRAPPED}
    assert data.my_vault("luca")["recovery_mode"] == "key"
    data.reset_password("luca", token, WRAPPED)
    try:
        data.recovery_payload("luca", token)
    except VaultError:
        pass
    else:
        raise AssertionError("token monouso atteso")


def test_email_required_and_legacy_migration():
    data = VaultData()
    try:
        data.setup_user("x", {
            "public_key": {"kty": "RSA", "n": "abc", "e": "AQAB"},
            "wrapped_private": WRAPPED,
            "recovery_wrapped_private": WRAPPED})
    except VaultError:
        pass
    else:
        raise AssertionError("email obbligatoria attesa")
    # Vault creato con le vecchie domande: recupero bloccato finche'
    # non accede col codice e genera la chiave scaricabile.
    data.users["vecchio"] = {
        "public_key": {"kty": "RSA", "n": "abc", "e": "AQAB"},
        "wrapped_private": WRAPPED,
        "recovery_wrapped_private": WRAPPED,
        "email": "vecchio@esempio.it",
        "recovery_questions": ["Primo animale?"],
    }
    assert data.my_vault("vecchio")["recovery_mode"] == "legacy"
    token, _ = data.create_recovery_token("vecchio")
    try:
        data.recovery_payload("vecchio", token)
    except VaultError:
        pass
    else:
        raise AssertionError("recupero legacy bloccato atteso")
    data.update_wrapped("vecchio",
                        {"recovery_wrapped_private": WRAPPED})
    assert data.my_vault("vecchio")["recovery_mode"] == "key"
    assert "recovery_questions" not in data.users["vecchio"]
    assert data.recovery_payload("vecchio", token)


def test_admin_reset_forced_change():
    data = VaultData()
    make_user(data, "luca")
    make_user(data, "anna")
    data.save_item("anna", {"item_id": "a1", "iv": "aXY=", "ct": "Y2lwaGVy",
                            "wrapped_keys": {"anna": "blob-anna",
                                             "luca": "blob-luca"},
                            "pending": []})
    data.save_item("luca", {"item_id": "l1", "iv": "aXY=", "ct": "Y2lwaGVy",
                            "wrapped_keys": {"luca": "blob-luca"},
                            "pending": ["anna"]})
    result = data.admin_reset("luca", {
        "public_key": {"kty": "RSA", "n": "xyz", "e": "AQAB"},
        "wrapped_private": WRAPPED,
        "recovery_wrapped_private": WRAPPED})
    assert result["email"] == "luca@esempio.it"
    # Credenziali proprie eliminate, rimossa dalle condivisioni altrui.
    assert "l1" not in data.items
    assert data.items["a1"]["wrapped_keys"] == {"anna": "blob-anna"}
    assert data.my_vault("luca")["must_change_password"]
    # Bloccato finche' non cambia codice + nuova chiave insieme.
    for fn in (lambda: data.list_items("luca", {}),
               lambda: data.create_recovery_token("luca") and
               data.recovery_payload(
                   "luca", data.create_recovery_token("luca")[0])):
        try:
            fn()
        except VaultError:
            pass
        else:
            raise AssertionError("blocco cambio obbligatorio atteso")
    data.update_wrapped("luca", {"wrapped_private": WRAPPED})
    assert data.my_vault("luca")["must_change_password"]
    data.update_wrapped("luca", {"wrapped_private": WRAPPED,
                                 "recovery_wrapped_private": WRAPPED})
    assert not data.my_vault("luca")["must_change_password"]
    assert data.my_vault("luca")["recovery_mode"] == "key"
    assert data.list_items("luca", {}) == []


if __name__ == "__main__":
    test_private_share_revoke_pending()
    test_recovery_token_single_use()
    test_email_required_and_legacy_migration()
    test_admin_reset_forced_change()
    print("test_vault OK")
