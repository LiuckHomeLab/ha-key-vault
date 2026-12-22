# Key Vault 0.1.1

- Recupero via email con l'SMTP attuale di Home Assistant: nelle
  opzioni si associa a ogni utente la sua entità email `notify.*`
  (una per destinatario, creata dall'integrazione SMTP) e il link di
  recupero viene inviato con `notify.send_message` a quell'entità.
  Il vecchio servizio legacy (es. `notify.smtp` con target email)
  resta supportato come fallback.
- Il pannello dichiara «Recupero via email non attivo per te» se
  l'utente non ha un'entità email associata.
- Versioni manifest/backend/pannello allineate 0.1.1.
