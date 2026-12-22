# Key Vault

![Key Vault](custom_components/key_vault/brand/logo.png)

Password e PIN privati per utente dentro Home Assistant, cifrati nel
browser. Parte della suite **Habix Home Suite**.

![Pannello Key Vault — primo accesso](docs/pannello.png)

## Cosa fa

- **Pannello privato per utente**: ognuno vede solo le proprie
  credenziali, amministratore compreso.
- **Primo accesso**: l'utente crea il proprio codice del vault, indica
  l'email per il recupero e **scarica la chiave di recupero** generata
  nel browser, confermando di averla salvata.
- **Condivisione per singola credenziale**: il proprietario sceglie chi
  può vedere quella voce e può **revocare** in qualsiasi momento. Se il
  destinatario non ha ancora attivato il vault, la condivisione resta
  «in attesa» e si completa da sola al suo primo accesso.
- Categorie, ricerca, PIN/password, note sicure, scadenza, generatore
  password, mostra per 15 secondi, copia, blocco automatico dopo
  5 minuti.

## Come è cifrato

La cifratura avviene **nel browser**, non sul server:

- il codice dell'utente deriva una chiave (PBKDF2, 600.000 iterazioni)
  che cifra la sua chiave privata RSA;
- ogni credenziale ha una chiave AES propria, cifrata per il
  proprietario e per ciascun destinatario della condivisione;
- Home Assistant conserva solo dati cifrati: nemmeno chi legge i file o
  i backup di HA può leggere le credenziali;
- la **chiave di recupero scaricabile non viene salvata** in Home
  Assistant: cifra una seconda copia della chiave privata e la conosce
  solo chi ha scaricato il file.

## Recupero codice dimenticato

1. Dal pannello bloccato: «Hai dimenticato il codice?» → link temporaneo
   (30 minuti, monouso) via email.
2. Apri il link, carica il file della chiave di recupero (o incollala)
   e imposta un nuovo codice. La chiave resta la stessa; dal pannello
   puoi generane una nuova, e la vecchia smette di valere.

Chi entra solo nella casella email non ottiene nulla: senza la chiave
scaricata il vault resta cifrato.

## Codice e chiave persi: reset amministratore

Se un utente ha perso codice **e** chiave, le sue credenziali cifrate
non sono recuperabili. Un amministratore, dal box **Amministrazione**
del pannello, può resettare il suo vault: le vecchie credenziali
vengono eliminate (chi gli aveva condiviso qualcosa dovrà
condividerlo di nuovo) e l'utente riceve via email una **password
temporanea**. Al primo accesso deve impostare un nuovo codice e
scaricare la nuova chiave di recupero prima di poter usare il vault.

> La revoca chiude l'accesso futuro, ma non cancella ciò che il
> destinatario ha già visto o copiato: in quel caso cambia la password
> vera.

## Installazione

Dal Marketplace/HACS aggiungi questo repository, installa **Key Vault**,
riavvia Home Assistant e aggiungi l'integrazione da
**Impostazioni → Dispositivi e servizi**. Il pannello **Key Vault**
compare nella barra laterale per tutti gli utenti.

Per il recupero via email serve l'integrazione **SMTP** di Home
Assistant (Impostazioni → Dispositivi e servizi → Aggiungi integrazione
→ SMTP; per Gmail serve una password per le app): crea un'entità
`notify.*` per ogni destinatario. Nelle **opzioni** di Key Vault
associa a ogni utente la sua entità email: il link di recupero viene
inviato a quell'entità. Senza entità associata, il recupero via email
è disattivato per quell'utente e il pannello lo dichiara.

## Limiti

- Pensato per PIN e password di famiglia in HA (allarme, Wi-Fi,
  servizi condivisi), non sostituisce un password manager completo con
  autocompilazione nel browser.
- Nessuna entità/sensore: le credenziali non finiscono mai in stati,
  log, automazioni o notifiche.
