# Key Vault

![Key Vault](custom_components/key_vault/brand/logo.png)

Password, PIN, codici e oggetti privati per utente dentro Home Assistant,
cifrati nel browser. Parte della suite **Habix Home Suite**.

![Pannello Key Vault — credenziali](docs/pannello.png)

![Pannello Key Vault — oggetti](docs/oggetti.png)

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
- Categorie, ricerca, password (nome utente facoltativo), PIN e
  codici solo valore (nessun nome utente), note sicure, scadenza,
  generatore
  password, mostra per 15 secondi, copia, blocco automatico dopo
  5 minuti.
- **Oggetti** (selettore in alto nel pannello): ricordo
  oggetto-luogo — dove hai messo le cose (armadio, soffitta, cantina…
  luoghi liberi, creati da te) con dettaglio del posto, quantità,
  note, vista «Per luogo», ricerca per oggetto o per luogo, «Segna
  ritrovato» e spostamento in due tocchi. Stesso vault e stesso
  codice, cifrati come le credenziali (il tipo di voce sta dentro il
  payload cifrato: il server non distingue), privati di default,
  condivisione e revoca per singolo oggetto come per le credenziali.
  Niente foto nella prima versione.

## Come è cifrato

La cifratura avviene **nel browser**, non sul server:

- la password dell'utente deriva una chiave (PBKDF2, 600.000
  iterazioni) che cifra la sua chiave privata RSA;
- ogni voce (credenziale o oggetto) ha una chiave AES propria,
  cifrata per il proprietario e per ciascun destinatario della
  condivisione;
- la **chiave di recupero scaricabile non viene salvata** in Home
  Assistant: cifra una seconda copia della chiave privata e la conosce
  solo chi ha scaricato il file;
- una **terza copia** serve al recupero forzato dall'amministratore:
  il suo segreto è custodito da Home Assistant cifrato con una chiave
  master separata dai dati del vault. È ciò che permette di impostare
  una nuova password sullo **stesso vault** anche se la chiave
  scaricabile è persa — il vault non viene mai azzerato.

> **Implicazione di sicurezza, dichiarata:** dopo che un
> amministratore avvia il recupero, email + login Home Assistant
> dell'utente bastano per impostare una nuova password. Inoltre chi
> accede ai backup completi di Home Assistant potrebbe in teoria
> ricostruire la copia di recupero. Mitigazioni: link monouso da
> 30 minuti, login HA obbligatorio come l'utente proprietario,
> avvio possibile solo da un amministratore, registrazione
> dell'operazione nei log. Proteggi email, account HA e backup
> (backup cifrati consigliati).

## Recupero password dimenticata

1. Dal pannello bloccato: «Hai dimenticato il codice?» → link
   temporaneo (30 minuti, monouso) via email.
2. Apri il link, accedi a Home Assistant col tuo utente, carica il
   file della chiave di recupero (o incollala) e imposta una nuova
   password. **Stesso vault**: credenziali e condivisioni restano.
   La chiave scaricabile resta valida; dal pannello puoi generarne
   una nuova, e la vecchia smette di valere.

Chi entra solo nella casella email non ottiene nulla in questo
percorso: senza la chiave scaricata il vault resta cifrato.

## Chiave persa: recupero forzato dall'amministratore

Se hai perso anche la chiave scaricabile, chiama un amministratore:
dal box **Amministrazione** del pannello (visibile anche da vault
bloccato) forza l'invio dell'email di recupero. Apri il link, accedi
a Home Assistant col tuo utente e imposta una nuova password, senza
chiave. **Il vault resta sempre lo stesso, in nessun caso viene
azzerato.** Dopo il recupero scarica una nuova chiave dal box
Sicurezza.

Vault creati con versioni precedenti alla 0.1.5: la copia di recupero
amministratore si crea da sola al primo sblocco con la password;
prima di allora l'admin non può forzare il recupero e il pannello lo
dichiara.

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
- Nessuna entità/sensore: credenziali e oggetti non finiscono mai in stati,
  log, automazioni o notifiche.
