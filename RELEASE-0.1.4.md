# Key Vault 0.1.4

- **Niente più domande di recupero**: primo accesso con solo codice,
  email e **chiave di recupero scaricabile** generata nel browser
  (file `key-vault-chiave-recupero.txt`), con conferma di salvataggio.
  La chiave non viene salvata in Home Assistant.
- Recupero codice dimenticato: link via email (30 minuti, monouso) +
  chiave scaricata, da caricare come file o incollare. La chiave resta
  valida anche dopo il recupero.
- Dal pannello (box Sicurezza): cambio email di recupero e generazione
  di una nuova chiave (la vecchia smette di valere).
- Vault creati con le domande (0.1.0–0.1.3): al primo sblocco col
  codice il pannello genera la chiave scaricabile e rimuove le domande.
- **Reset amministratore** (box Amministrazione, solo admin): se un
  utente ha perso codice e chiave, l'admin resetta il suo vault e gli
  invia via email una password temporanea; al primo accesso cambio
  codice obbligatorio + nuova chiave scaricabile. Le credenziali del
  vecchio vault, irrecuperabili, vengono eliminate.
- Include la correzione 0.1.3: un errore di validazione non cancella
  più i campi compilati.
- Versioni manifest/backend/pannello allineate 0.1.4.
