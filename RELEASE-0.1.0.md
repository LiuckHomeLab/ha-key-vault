# Key Vault 0.1.0

Prima versione.

- Pannello privato per utente: ognuno vede solo le proprie credenziali,
  amministratore compreso.
- Primo accesso con codice personale, email di recupero e 3
  domande/risposte di recupero scelte dall'utente, con avviso se le
  risposte sono deboli.
- Cifratura nel browser (PBKDF2 + RSA-OAEP + AES-GCM): Home Assistant
  conserva solo dati cifrati.
- Condivisione per singola credenziale con revoca immediata e
  condivisione «in attesa» per chi non ha ancora attivato il vault.
- Recupero codice con link via email (30 minuti, monouso) + risposte
  alle domande di recupero.
- Categorie, ricerca, PIN/password, note sicure, scadenza, generatore,
  mostra 15 secondi, blocco automatico 5 minuti.
