# Key Vault 0.1.9

- **Oggetti**: nuova sezione nel pannello (selettore Credenziali /
  Oggetti in alto) per ricordare dove hai messo le cose —
  associazione oggetto-luogo (armadio, soffitta, cantina, garage,
  studio, cucina e luoghi liberi creati da te, es. «scatola sotto
  il letto»), dal render approvato.
- Lista oggetti con ricerca per oggetto o per luogo, filtri per
  luogo e «Condivisi con me», luogo in evidenza, quantità e pill
  Privata / Condiviso con… / Da… / Condivisione in attesa.
- Dettaglio con luogo grande, dettaglio del posto, data di
  aggiornamento, note, «Sposta / Modifica» e «Segna ritrovato»;
  vista «Per luogo» con conteggi e contenuto, tocco → lista
  filtrata.
- Nuovo/modifica con luogo a chip (+ «Altro…» per crearne di
  nuovi: diventano scorciatoie), dettaglio del posto, quantità con
  unità libera (scatoloni, bottiglie…) e note. Campi conservati a
  ogni ridisegno ed errore di validazione, come per le credenziali.
- Stesso vault, stesso codice: gli oggetti sono cifrati nel browser
  come le credenziali (il tipo di voce sta dentro il payload
  cifrato, il server non distingue), privati di default,
  condivisione per singolo oggetto con revoca immediata e
  condivisione «in attesa» finché il destinatario non attiva il
  vault. Chi riceve un oggetto lo vede in sola lettura.
- Sottotitolo in testata: «Credenziali e oggetti, cifrati».
  Credenziali, recupero e amministrazione invariati; niente foto
  nella prima versione.
- Versioni manifest/backend/pannello allineate 0.1.9.
