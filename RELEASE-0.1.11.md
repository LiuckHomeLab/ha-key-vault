# Key Vault 0.1.11

Sblocco con impronta a flusso diretto, senza aprire l'app a mano.

- Tocchi «Sblocca con impronta» in Home Assistant e Habix Confirm
  si apre da sola sul telefono, con il prompt impronta automatico
  (URI intent Android, lo scheme custom grezzo non viene accettato
  dalla WebView Companion).
- Confermi con l'impronta: l'app si chiude, torni in Home
  Assistant e il vault è sbloccato. Il pannello ricontrolla subito
  al ritorno in primo piano.
- Su PC o senza Android resta il percorso manuale: apri Habix
  Confirm e confermi. Password e recupero invariati.
