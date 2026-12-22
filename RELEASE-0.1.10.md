# Key Vault 0.1.10

Test sblocco con impronta tramite Habix Confirm.

- Prima volta password: sblocchi con la password e attivi
  «Sblocco con impronta» in Sicurezza (serve telefono Habix Confirm
  abbinato al tuo utente HA).
- Poi, alla schermata di sblocco, «Sblocca con impronta»: apri
  Habix Confirm sul telefono e confermi con l'impronta. Home
  Assistant rilascia la copia di recupero solo dopo firma biometrica
  verificata; la copia viene ruotata subito dopo lo sblocco.
- Password e recupero email+chiave restano sempre disponibili.
  Senza Habix Confirm installata/abbinata, nulla cambia.
