"""Costanti per Key Vault."""

DOMAIN = "key_vault"
VERSION = "0.1.14"
FRONTEND_URL = "/key_vault"
PANEL_URL_PATH = "key-vault"
PANEL_ELEMENT = f"key-vault-panel-{VERSION.replace('.', '-')}"
PANEL_TITLE = "Key Vault"
PANEL_ICON = "mdi:key-variant"
PANEL_URL = "/key_vault/key-vault-panel.js"
STORAGE_KEY = "key_vault.data"
STORAGE_VERSION = 1
PLATFORMS: list[str] = []
