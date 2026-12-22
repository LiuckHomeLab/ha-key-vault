"""Test logica pura Key Vault (senza Home Assistant)."""

import pathlib
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent
                       / "custom_components" / "key_vault"))
from vault import VaultData, VaultError  # noqa: E402

WRAPPED = {"salt": "c2FsdA==", "iv": "aXY=", "ct": "Y2lwaGVy",
           "iterations": 600000}
QUESTIONS = ["Primo animale?", "Via da bambino?", "Soprannome nonna?"]


def make_user(data, uid):
    data.setup_user(uid, {
        "email": f"{uid}@esempio.it",
        "public_key": {"kty": "RSA", "n": "abc", "e": "AQAB"},
        "wrapped_private": WRAPPED,
        "recovery_wrapped_private": WRAPPED,
        "recovery_questions": QUESTIONS,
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


def test_recovery_token_single_use_and_questions():
    data = VaultData()
    make_user(data, "luca")
    token, email = data.create_recovery_token("luca")
    assert email == "luca@esempio.it"
    payload = data.recovery_payload("luca", token)
    assert payload["recovery_questions"] == QUESTIONS
    data.reset_password("luca", token, WRAPPED)
    try:
        data.recovery_payload("luca", token)
    except VaultError:
        pass
    else:
        raise AssertionError("token monouso atteso")


def test_questions_required():
    data = VaultData()
    try:
        data.setup_user("x", {
            "public_key": {"kty": "RSA", "n": "abc", "e": "AQAB"},
            "wrapped_private": WRAPPED,
            "recovery_wrapped_private": WRAPPED,
            "recovery_questions": ["Una sola?"]})
    except VaultError:
        pass
    else:
        raise AssertionError("2-4 domande attese")


if __name__ == "__main__":
    test_private_share_revoke_pending()
    test_recovery_token_single_use_and_questions()
    test_questions_required()
    print("test_vault OK")
