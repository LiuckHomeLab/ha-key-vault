# Key Vault 0.1.2

- Corretta la schermata nera all'apertura del pannello: gli handler
  websocket erano registrati senza `websocket_api.async_response`,
  quindi Home Assistant non li eseguiva mai (`coroutine was never
  awaited` nei log), la risposta a `key_vault/status` non arrivava e
  il pannello restava vuoto.
- Il pannello ora si disegna subito con «Caricamento…» e mostra
  l'errore in pagina se il caricamento fallisce, invece di restare
  nero.
- Include il recupero via entità email della 0.1.1.
- Versioni manifest/backend/pannello allineate 0.1.2.
