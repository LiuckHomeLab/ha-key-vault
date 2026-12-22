# Key Vault 0.1.5

- **Il vault non viene mai azzerato.** Correzione del processo di
  recupero (la 0.1.4, mai installata, eliminava le credenziali nel
  reset amministratore: quel comportamento non esiste più).
- Primo accesso: password + email, poi **chiave di recupero
  scaricabile** da custodire.
- Password dimenticata: dal pannello si chiede il link via email
  (30 minuti, monouso), si accede a Home Assistant col proprio
  utente, si carica la chiave scaricata e si imposta una nuova
  password. **Stesso vault**, credenziali e condivisioni intatte.
- **Chiave persa**: un amministratore, dal box Amministrazione,
  forza l'invio dell'email di recupero. L'utente apre il link,
  accede a Home Assistant col proprio utente e imposta una nuova
  password senza chiave scaricabile. **Stesso vault**, mai azzerato.
  Il box è visibile anche da vault bloccato, così l'amministratore
  unico può avviare il recupero anche per sé.
- Per rendere possibile il recupero forzato, HA custodisce una copia
  di recupero della chiave privata il cui segreto è cifrato con una
  chiave master separata dai dati del vault. Vault creati con
  versioni precedenti: la copia si crea da sola al primo sblocco col
  codice. Dopo ogni recupero la copia viene ruotata.
- Sicurezza dichiarata: dopo l'avvio da parte dell'admin, email +
  login Home Assistant dell'utente bastano per impostare una nuova
  password; chi accede ai backup completi di HA potrebbe in teoria
  ricostruire la copia di recupero. Link monouso da 30 minuti e
  login HA obbligatorio sono le mitigazioni.
- Include le correzioni 0.1.3 (campi non cancellati in caso di
  errore) e 0.1.4 (niente domande di recupero).
- Versioni manifest/backend/pannello allineate 0.1.5.
