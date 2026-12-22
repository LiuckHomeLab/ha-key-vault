# Key Vault

![Key Vault](custom_components/key_vault/brand/logo.png)

Password e PIN privati per utente dentro Home Assistant, cifrati nel
browser. Parte della suite **Habix Home Suite**.

![Pannello Key Vault — primo accesso](docs/pannello.png)

## Cosa fa

- **Pannello privato per utente**: ognuno vede solo le proprie
  credenziali, amministratore compreso.
- **Primo accesso**: l'utente crea il proprio codice del vault, l'email
  per il recupero e **3 domande/risposte di recupero** scelte da lui.
  Se le risposte sono deboli (corte, comuni, date, ripetute) il pannello
  avvisa e chiede conferma esplicita.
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
- le **risposte di recupero non vengono salvate**: derivano la chiave
  che cifra una seconda copia della chiave privata.

## Recupero codice dimenticato

1. Dal pannello bloccato: «Hai dimenticato il codice?» → link temporaneo
   (30 minuti, monouso) via email.
2. Apri il link, rispondi alle tue 3 domande (maiuscole e accenti non
   contano) e imposta un nuovo codice.

Chi entra solo nella casella email non ottiene nulla: senza le risposte
il vault resta cifrato. Se dimentichi codice **e** risposte, le
credenziali non sono recuperabili.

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
