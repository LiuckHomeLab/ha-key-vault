# Key Vault 0.1.15

- Nuovo tipo **Codice (solo valore)**: per codici utente e simili
  (es. codice utente SmartLife) si salva solo il valore, senza nome
  utente né password. Note, categoria, scadenza e condivisione
  singola con revoca restano come per le altre credenziali.
- Anche il tipo **PIN** ora è solo valore: il campo nome utente non
  viene più mostrato né salvato.
- Per il tipo **Password** il nome utente è facoltativo ed è
  dichiarato come tale nel form.
- Validazione chiara per tipo: nome sempre obbligatorio, poi
  «Scrivi il codice» / «Scrivi il PIN» / «Scrivi la password».
  Un errore non cancella quanto già digitato, anche cambiando tipo.
- Lista e dettaglio mostrano «Codice»/«PIN» invece di un nome utente
  vuoto. Dati esistenti compatibili: le voci senza tipo restano
  password, il tipo sta nel payload cifrato come prima.
