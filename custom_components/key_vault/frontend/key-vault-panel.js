// Key Vault Panel v0.1.15
// Cifratura nel browser: codice utente -> PBKDF2 -> chiave privata RSA
// cifrata; ogni credenziale ha una chiave AES propria, cifrata per il
// proprietario e per chi riceve la condivisione. HA conserva solo cifrato.
const ITERATIONS = 600000;
const CATEGORIES = ["Casa", "Banca", "Web", "PIN", "Lavoro", "Altro"];
// Oggetti (render approvato 22/12/2026): ricordo oggetto-luogo nello
// stesso vault, cifrato come le credenziali (il tipo sta dentro il
// payload cifrato, il server non distingue). Luoghi liberi: questi
// sono solo le scorciatoie iniziali, quelli creati dall'utente si
// aggiungono da soli.
const DEFAULT_PLACES = ["Armadio", "Soffitta", "Cantina", "Garage",
  "Studio", "Cucina"];
const PLACE_ICONS = {
  Armadio: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><rect x="5" y="3" width="14" height="18" rx="1"/><path d="M12 3v18M10 12h.01M14 12h.01"/></svg>',
  Soffitta: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M3 12 12 4l9 8"/><path d="M6 10v9h12v-9"/><path d="M9.5 19v-5h5v5"/></svg>',
  Cantina: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M10 3h4M11 3v5l-2.5 4v8a1.5 1.5 0 0 0 1.5 1.5h4A1.5 1.5 0 0 0 15.5 20v-8L13 8V3"/><path d="M8.5 15h7"/></svg>',
  Garage: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M14.5 6.5a4 4 0 0 1 5.6-3.6l-3 3 1.4 2.8 3.4-.6a4 4 0 0 1-5.2 4.4L8 21.2a2 2 0 0 1-2.8-2.8l8.7-8.7a4 4 0 0 1 .6-3.2z"/></svg>',
  Studio: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><rect x="3" y="5" width="18" height="12" rx="2"/><path d="M9 21h6M12 17v4"/></svg>',
  Cucina: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M4 11h16v3a7 7 0 0 1-7 7h-2a7 7 0 0 1-7-7z"/><path d="M2 11h20M9 7c0-1.5 1.5-1.5 1.5-3M14 7c0-1.5 1.5-1.5 1.5-3"/></svg>',
};
const PIN_ICON = '<svg viewBox="0 0 24 24" fill="none" ' +
  'stroke="currentColor" stroke-width="2"><path d="M12 21s-7-5.5-7-11a7 7 0 0 1 14 0c0 5.5-7 11-7 11z"/>' +
  '<circle cx="12" cy="10" r="2.6"/></svg>';
const FINGERPRINT_ICON = '<svg viewBox="0 0 24 24" fill="none" ' +
  'stroke="currentColor" stroke-width="1.9" stroke-linecap="round" ' +
  'aria-hidden="true"><path d="M6.2 5.2A9 9 0 0 1 21 12c0 2.5-.4 4.8-1.2 7"/>' +
  '<path d="M3.6 8.6A9 9 0 0 0 3 12c0 1.8.2 3.5.7 5.1"/>' +
  '<path d="M12 6.5A5.5 5.5 0 0 1 17.5 12c0 2.9-.5 5.6-1.5 8.2"/>' +
  '<path d="M6.5 12a5.5 5.5 0 0 1 1-3.2M6.8 15.5c.2 1.6.6 3.1 1.2 4.6"/>' +
  '<path d="M12 9.8A2.2 2.2 0 0 1 14.2 12c0 3-.4 5.9-1.3 8.7"/>' +
  '<path d="M9.9 11.2c-.1.3-.1.5-.1.8 0 2.4.3 4.7 1 6.9"/></svg>';
const placeTileHtml = (place, big = false) => {
  const known = DEFAULT_PLACES.includes(place);
  const cls = known ? `t-place-${place.toLowerCase()}` : "t-altro";
  return `<div class="tile ${cls}${big ? " big-tile" : ""}">` +
    `${known ? PLACE_ICONS[place] : PIN_ICON}</div>`;
};
const isObject = (item) => item?.payload?.type === "object";
// Tipo credenziale: "code" e "pin" sono solo valore (niente nome
// utente); "password" puo' avere nome utente facoltativo. I dati
// esistenti senza kind restano password.
const credKind = (p) =>
  ["password", "pin", "code"].includes(p?.kind) ? p.kind : "password";
const kindLabel = (kind) =>
  kind === "code" ? "Codice" : kind === "pin" ? "PIN" : "Password";
const qtyText = (p) => {
  const qty = Number(p.quantity) || 0;
  if (qty > 1) return `${qty} ${p.quantity_label || ""}`.trim();
  if (qty === 1 && p.quantity_label) return `1 ${p.quantity_label}`;
  return "";
};
const updatedText = (item) => {
  const when = new Date((item.updated || 0) * 1000);
  const today = new Date();
  const day = (d) => d.toDateString();
  if (day(when) === day(today)) return "Aggiornato oggi";
  const yesterday = new Date(today - 86400000);
  if (day(when) === day(yesterday)) return "Aggiornato ieri";
  const opts = { day: "numeric", month: "long" };
  if (when.getFullYear() !== today.getFullYear()) opts.year = "numeric";
  return `Aggiornato il ${when.toLocaleDateString("it-IT", opts)}`;
};
// Restyling Habix (render approvato 22/12/2026): tile colorata per
// categoria con icone SVG a linea, niente emoji chiave/PIN.
const CATEGORY_ICONS = {
  Casa: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M3 11 12 3l9 8"/><path d="M5 10v10h14V10"/></svg>',
  Banca: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M3 9 12 4l9 5"/><path d="M5 10v8M10 10v8M14 10v8M19 10v8M3 20h18"/></svg>',
  Web: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><rect x="3" y="5" width="18" height="14" rx="2"/><path d="m3 7 9 6 9-6"/></svg>',
  PIN: '<svg viewBox="0 0 24 24" fill="currentColor"><circle cx="6" cy="6" r="1.8"/><circle cx="12" cy="6" r="1.8"/><circle cx="18" cy="6" r="1.8"/><circle cx="6" cy="12" r="1.8"/><circle cx="12" cy="12" r="1.8"/><circle cx="18" cy="12" r="1.8"/><circle cx="6" cy="18" r="1.8"/><circle cx="12" cy="18" r="1.8"/><circle cx="18" cy="18" r="1.8"/></svg>',
  Lavoro: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><rect x="3" y="8" width="18" height="12" rx="2"/><path d="M9 8V6a3 3 0 0 1 6 0v2"/></svg>',
  Altro: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><rect x="3" y="5" width="18" height="14" rx="3"/><path d="m10 9 5 3-5 3z" fill="currentColor"/></svg>',
};
const tileHtml = (category, big = false) => {
  const cat = CATEGORIES.includes(category) ? category : "Altro";
  return `<div class="tile t-${cat.toLowerCase()}${big ? " big-tile" : ""}">` +
    `${CATEGORY_ICONS[cat]}</div>`;
};
const logoSvg = (id) =>
  `<svg viewBox="0 0 100 100" aria-hidden="true"><defs>` +
  `<linearGradient id="${id}" x1="0" y1="0" x2="1" y2="1">` +
  `<stop offset="0" stop-color="#0091c9"/>` +
  `<stop offset="1" stop-color="#673ab7"/></linearGradient></defs>` +
  `<circle cx="36" cy="36" r="17" fill="none" stroke="url(#${id})" ` +
  `stroke-width="9"/><path d="M48 48 L80 80" stroke="url(#${id})" ` +
  `stroke-width="9" stroke-linecap="round"/>` +
  `<path d="M66 66 L78 54 M76 76 L88 64" stroke="#f5b301" ` +
  `stroke-width="8" stroke-linecap="round"/></svg>`;
const avatarHtml = (name) => {
  const text = String(name || "?").trim() || "?";
  const cls = [...text].reduce((a, c) => a + c.charCodeAt(0), 0) % 2
    ? "av-o" : "av-a";
  return `<div class="avatar ${cls}">${esc(text[0].toUpperCase())}</div>`;
};
const esc = (v) => String(v ?? "").replace(/&/g, "&amp;").replace(/</g, "&lt;")
  .replace(/>/g, "&gt;").replace(/"/g, "&quot;");
const b64 = (buf) => btoa(String.fromCharCode(...new Uint8Array(buf)));
const unb64 = (s) => Uint8Array.from(atob(s), (c) => c.charCodeAt(0)).buffer;
const subtle = () => crypto.subtle;

async function deriveKey(secret, salt, iterations) {
  const material = await subtle().importKey(
    "raw", new TextEncoder().encode(secret), "PBKDF2", false, ["deriveKey"]);
  return subtle().deriveKey(
    { name: "PBKDF2", salt, iterations: iterations || ITERATIONS,
      hash: "SHA-256" },
    material, { name: "AES-GCM", length: 256 }, false,
    ["encrypt", "decrypt"]);
}

async function wrapPrivate(privateKey, secret) {
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const key = await deriveKey(secret, salt, ITERATIONS);
  const pkcs8 = await subtle().exportKey("pkcs8", privateKey);
  const ct = await subtle().encrypt({ name: "AES-GCM", iv }, key, pkcs8);
  return { salt: b64(salt), iv: b64(iv), ct: b64(ct),
           iterations: ITERATIONS };
}

async function unwrapPrivate(wrapped, secret) {
  const key = await deriveKey(secret, unb64(wrapped.salt),
                              wrapped.iterations);
  const pkcs8 = await subtle().decrypt(
    { name: "AES-GCM", iv: unb64(wrapped.iv) }, key, unb64(wrapped.ct));
  return subtle().importKey(
    "pkcs8", pkcs8, { name: "RSA-OAEP", hash: "SHA-256" }, true,
    ["decrypt"]);
}

// Recupero: chiave scaricabile generata nel browser al primo accesso.
// HA non la conserva: cifra una seconda copia della chiave privata e
// serve, insieme al link via email, per impostare una nuova password
// sullo stesso vault. Terza copia: recupero amministratore, segreto
// custodito da HA cifrato con chiave master separata; l'admin può
// forzare l'email di recupero anche a chiave persa. Il vault non
// viene mai azzerato.
function newRecoveryKey() {
  const bytes = crypto.getRandomValues(new Uint8Array(32));
  const core = b64(bytes).replace(/\+/g, "-").replace(/\//g, "_")
    .replace(/=+$/, "");
  return "KV1-" + core.match(/.{1,4}/g).join("-");
}
function newEscrowSecret() {
  const bytes = crypto.getRandomValues(new Uint8Array(32));
  return b64(bytes).replace(/\+/g, "-").replace(/\//g, "_")
    .replace(/=+$/, "");
}
async function escrowPayload(privateKey) {
  const secret = newEscrowSecret();
  return { escrow_secret: secret,
           escrow_wrapped_private: await wrapPrivate(privateKey, secret) };
}
function recoveryKeySecret(text) {
  const match = String(text || "").match(
    /KV1-?[A-Za-z0-9_-]+(?:-[A-Za-z0-9_-]+)*/i);
  if (!match) return "";
  const core = match[0].replace(/^KV1-?/i, "").replace(/-/g, "");
  return core.length >= 40 ? core : "";
}

async function importPublic(jwk) {
  return subtle().importKey(
    "jwk", { ...jwk, alg: "RSA-OAEP-256", ext: true },
    { name: "RSA-OAEP", hash: "SHA-256" }, false, ["encrypt"]);
}

async function wrapItemKey(rawKey, publicJwk) {
  const pub = await importPublic(publicJwk);
  return b64(await subtle().encrypt({ name: "RSA-OAEP" }, pub, rawKey));
}

async function encryptPayload(rawKey, payload) {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const key = await subtle().importKey("raw", rawKey, "AES-GCM", false,
                                       ["encrypt"]);
  const ct = await subtle().encrypt(
    { name: "AES-GCM", iv }, key,
    new TextEncoder().encode(JSON.stringify(payload)));
  return { iv: b64(iv), ct: b64(ct) };
}

async function decryptItem(privateKey, item) {
  const rawKey = await subtle().decrypt(
    { name: "RSA-OAEP" }, privateKey, unb64(item.my_wrapped_key));
  const key = await subtle().importKey("raw", rawKey, "AES-GCM", false,
                                       ["decrypt"]);
  const plain = await subtle().decrypt(
    { name: "AES-GCM", iv: unb64(item.iv) }, key, unb64(item.ct));
  return { payload: JSON.parse(new TextDecoder().decode(plain)), rawKey };
}

class KeyVaultPanel extends HTMLElement {
  constructor() {
    super();
    this.attachShadow({ mode: "open" });
    this._status = null; this._privateKey = null; this._items = [];
    this._view = "loading"; this._error = ""; this._toast = "";
    this._search = ""; this._category = "Tutte"; this._detail = null;
    this._showSecretUntil = 0; this._lockTimer = null;
    this._setupDraft = null; this._pendingKey = null; this._adminUsers = null;
    this._recoveryWrapped = null; this._recoveryMode = "key";
    this._settingsOpen = false; this._lockAt = 0; this._lockTick = null;
    this._editCategory = "Casa";
    this._section = "credentials"; this._objSearch = "";
    this._objPlace = "Tutti"; this._editKind = "credential";
    this._editPlace = "Soffitta"; this._customPlace = false;
    this._editQty = 1;
    this._recoveryEscrowSecret = ""; this._recoveryToken =
      new URLSearchParams(location.search).get("recovery") || "";
  }
  connectedCallback() { this._render(); }
  set hass(hass) { this._hass = hass; this._syncMenu();
    if (!this._status && !this._loading) this._load(); }
  set panel(panel) { this._panel = panel; }
  set narrow(narrow) { this._narrow = narrow; this._syncMenu(); }
  _isNarrow() {
    if (this._narrow !== undefined && this._narrow !== null)
      return Boolean(this._narrow);
    return window.matchMedia("(max-width: 870px)").matches;
  }
  _syncMenu() {
    const btn = this.shadowRoot?.querySelector("ha-menu-button");
    if (btn) { btn.hass = this._hass; btn.narrow = this._isNarrow(); }
  }
  async _ws(type, data = {}) {
    return this._hass.callWS({ type: `key_vault/${type}`, ...data });
  }
  async _load() {
    this._loading = true;
    try {
      this._status = await this._ws("status");
      if (this._hass?.user?.is_admin) this._loadAdminUsers();
      if (this._recoveryToken) {
        const payload = await this._ws("recovery_payload",
          { token: this._recoveryToken });
        this._recoveryMode = payload.mode || "key";
        this._recoveryWrapped = payload.mode === "admin"
          ? payload.escrow_wrapped_private
          : payload.recovery_wrapped_private;
        this._recoveryEscrowSecret = payload.escrow_secret || "";
        this._view = "recover";
      } else {
        this._view = this._status.my_vault ? "unlock" : "setup";
      }
    } catch (e) { this._error = e?.message || "Errore di caricamento"; }
    this._loading = false;
    this._render();
  }
  _armLock() {
    clearTimeout(this._lockTimer);
    clearInterval(this._lockTick);
    this._lockAt = Date.now() + 5 * 60 * 1000;
    this._lockTimer = setTimeout(() => this._lock(), 5 * 60 * 1000);
    // Countdown reale nella striscia riepilogo: aggiorna solo il testo,
    // senza ridisegnare (niente focus/campi disturbati).
    this._lockTick = setInterval(() => {
      const el = this.shadowRoot?.querySelector("#lock-countdown");
      if (el) el.textContent = this._lockText();
    }, 1000);
  }
  _lockText() {
    if (!this._lockAt) return "5 minuti";
    const sec = Math.max(0, Math.ceil((this._lockAt - Date.now()) / 1000));
    const min = Math.floor(sec / 60);
    return min ? `${min} min ${sec % 60} s` : `${sec} s`;
  }
  _lock() {
    clearTimeout(this._lockTimer); clearInterval(this._lockTick);
    this._lockAt = 0;
    this._privateKey = null; this._items = []; this._detail = null;
    this._view = "unlock"; this._settingsOpen = false; this._render();
  }
  _say(text) {
    this._toast = text; this._render();
    setTimeout(() => { this._toast = ""; this._render(); }, 2600);
  }
  _user(id) { return (this._status?.users || []).find((u) => u.id === id); }
  _others() {
    return (this._status?.users || []).filter(
      (u) => u.id !== this._status.me);
  }

  async _refreshItems() {
    const { items } = await this._ws("list");
    const decrypted = [];
    for (const item of items) {
      try {
        const { payload, rawKey } =
          await decryptItem(this._privateKey, item);
        decrypted.push({ ...item, payload, rawKey });
      } catch (_) { /* voce non decifrabile: non mostrarla */ }
    }
    this._items = decrypted;
    await this._completePendingShares();
    this._loadAdminUsers();
  }

  // Condivisioni "in attesa": il destinatario ha attivato il vault dopo.
  async _completePendingShares() {
    for (const item of this._items) {
      if (!item.mine || !(item.pending || []).length) continue;
      const wrapped = { ...item.wrapped_keys };
      const stillPending = [];
      for (const uid of item.pending) {
        const user = this._user(uid);
        if (user?.has_vault && user.public_key) {
          wrapped[uid] = await wrapItemKey(item.rawKey, user.public_key);
        } else stillPending.push(uid);
      }
      if (stillPending.length !== item.pending.length) {
        await this._ws("sharing", { item_id: item.id,
          wrapped_keys: wrapped, pending: stillPending });
        item.wrapped_keys = wrapped; item.pending = stillPending;
        item.shared_with = Object.keys(wrapped)
          .filter((uid) => uid !== this._status.me);
      }
    }
  }

  async _setup() {
    const root = this.shadowRoot;
    const password = root.querySelector("#setup-password").value;
    const confirm = root.querySelector("#setup-confirm").value;
    const email = root.querySelector("#setup-email").value.trim();
    this._setupDraft = { email };
    if (password.length < 8)
      throw new Error("Il codice deve avere almeno 8 caratteri");
    if (password !== confirm) throw new Error("I codici non coincidono");
    if (!email) throw new Error(
      "Serve l'email per ricevere il link di recupero");
    const pair = await subtle().generateKey(
      { name: "RSA-OAEP", modulusLength: 2048,
        publicExponent: new Uint8Array([1, 0, 1]), hash: "SHA-256" },
      true, ["encrypt", "decrypt"]);
    const publicJwk = await subtle().exportKey("jwk", pair.publicKey);
    const key = newRecoveryKey();
    this._pendingKey = {
      key, action: "setup", privateKey: pair.privateKey,
      payload: {
        email,
        public_key: { kty: publicJwk.kty, n: publicJwk.n, e: publicJwk.e },
        wrapped_private: await wrapPrivate(pair.privateKey, password),
        recovery_wrapped_private: await wrapPrivate(
          pair.privateKey, recoveryKeySecret(key)),
        ...(await escrowPayload(pair.privateKey)),
      },
    };
    this._view = "recovery-key";
  }

  // Nuova chiave scaricabile: migrazione dai vecchi vault con domande
  // oppure sostituzione volontaria (la vecchia chiave smette di valere).
  async _newRecoveryKey(action) {
    const key = newRecoveryKey();
    this._pendingKey = {
      key, action,
      payload: { recovery_wrapped_private: await wrapPrivate(
        this._privateKey, recoveryKeySecret(key)) },
    };
    this._view = "recovery-key";
  }

  _downloadRecoveryKey() {
    const pending = this._pendingKey;
    if (!pending) return;
    const email = this._setupDraft?.email ||
      this._status?.my_vault?.email || "";
    const text = [
      "Key Vault — chiave di recupero", "",
      "Custodiscila in un posto sicuro: insieme al link via email",
      "serve per impostare un nuovo codice se dimentichi il tuo.",
      "Chi ha questa chiave e la tua email può entrare nel vault.", "",
      email ? `Email del vault: ${email}` : "",
      `Chiave di recupero: ${pending.key}`, "",
    ].join("\n");
    const url = URL.createObjectURL(
      new Blob([text], { type: "text/plain" }));
    const link = document.createElement("a");
    link.href = url;
    link.download = "key-vault-chiave-recupero.txt";
    link.click();
    setTimeout(() => URL.revokeObjectURL(url), 5000);
  }

  async _confirmRecoveryKey() {
    const pending = this._pendingKey;
    if (!pending) throw new Error("Nessuna chiave da confermare");
    if (!this.shadowRoot.querySelector("#key-saved")?.checked)
      throw new Error("Scarica la chiave e conferma di averla salvata");
    if (pending.action === "setup") {
      await this._ws("setup", pending.payload);
      this._privateKey = pending.privateKey;
      this._setupDraft = null;
    } else {
      await this._ws("update_wrapped", pending.payload);
    }
    this._pendingKey = null;
    this._status = await this._ws("status");
    await this._ensureEscrow();
    await this._refreshItems();
    this._view = "list"; this._armLock();
    this._say(pending.action === "setup" ? "Vault creato"
      : "Nuova chiave di recupero attiva");
  }

  // Vault creati prima del recupero amministratore: al primo sblocco
  // col codice si crea la copia di recupero, vault invariato.
  async _ensureEscrow() {
    if (!this._privateKey || this._status?.my_vault?.has_escrow) return;
    await this._ws("update_wrapped",
      await escrowPayload(this._privateKey));
    this._status = await this._ws("status");
  }

  async _unlock() {
    const password =
      this.shadowRoot.querySelector("#unlock-password").value;
    try {
      this._privateKey = await unwrapPrivate(
        this._status.my_vault.wrapped_private, password);
    } catch (_) { throw new Error("Codice non corretto"); }
    if (this._status.my_vault.must_change_password) {
      this._view = "forced-change";
      return;
    }
    if (this._status.my_vault.recovery_mode === "legacy") {
      // Vault creato con le domande: passa alla chiave scaricabile.
      await this._newRecoveryKey("migrate");
      return;
    }
    await this._ensureEscrow();
    this._unlockedWithPassword = true;
    await this._refreshItems();
    this._view = "list"; this._armLock(); this._render();
  }

  // Sblocco con impronta (test Habix Confirm): prima volta password
  // (attivazione in Sicurezza), poi impronta. HA rilascia la copia di
  // recupero solo dopo firma biometrica verificata; subito dopo lo
  // sblocco la copia viene ruotata.
  async _fingerprintUnlock() {
    const { ref, challenge_id } = await this._ws("fingerprint_start");
    // Flusso diretto: si apre Habix Confirm da sola (prompt impronta
    // automatico), alla conferma l'app si chiude e si torna qui.
    // Companion Android non accetta scheme custom grezzi nella
    // WebView: serve l'URI intent (come nelle notifiche).
    const isAndroid = /Android/i.test(navigator.userAgent || "");
    if (isAndroid && challenge_id) {
      this._say("Apro Habix Confirm: conferma con l'impronta");
      window.location.href =
        `intent://challenge/${challenge_id}` +
        "#Intent;scheme=habixconfirm;package=it.habix.confirm;end";
    } else {
      this._say("Apri Habix Confirm sul telefono e conferma con " +
        "l'impronta");
    }
    const deadline = Date.now() + 90000;
    while (Date.now() < deadline) {
      // Attesa breve, ma controllo immediato al ritorno in HA
      // (timers WebView in background possono essere sospesi).
      await new Promise((r) => {
        const t = setTimeout(r, 1500);
        const onVis = () => {
          if (!document.hidden) {
            clearTimeout(t);
            document.removeEventListener("visibilitychange", onVis);
            r();
          }
        };
        document.addEventListener("visibilitychange", onVis);
      });
      const result = await this._ws("fingerprint_result", { ref });
      if (result.state === "approved") {
        this._privateKey = await unwrapPrivate(
          result.escrow_wrapped_private, result.escrow_secret);
        this._unlockedWithPassword = false;
        await this._ws("update_wrapped",
          await escrowPayload(this._privateKey));
        this._status = await this._ws("status");
        await this._refreshItems();
        this._view = "list"; this._armLock(); this._render();
        this._say("Vault sbloccato con impronta");
        return;
      }
      if (result.state === "denied")
        throw new Error("Conferma rifiutata sul telefono");
      if (result.state === "expired") break;
    }
    throw new Error("Tempo scaduto: riprova o usa la password");
  }

  async _toggleFingerprint() {
    const enabled = !this._status.my_vault?.fingerprint_unlock;
    if (enabled && !this._unlockedWithPassword)
      throw new Error("Per attivare l'impronta sblocca prima con " +
        "la password");
    await this._ws("fingerprint_enable", { enabled });
    this._status = await this._ws("status");
    this._say(enabled ? "Sblocco con impronta attivo"
      : "Sblocco con impronta disattivato");
  }

  async _forcedChange() {
    const root = this.shadowRoot;
    const password = root.querySelector("#forced-password").value;
    const confirm = root.querySelector("#forced-confirm").value;
    if (password.length < 8)
      throw new Error("Il nuovo codice deve avere almeno 8 caratteri");
    if (password !== confirm) throw new Error("I codici non coincidono");
    const key = newRecoveryKey();
    this._pendingKey = {
      key, action: "forced",
      payload: {
        wrapped_private: await wrapPrivate(this._privateKey, password),
        recovery_wrapped_private: await wrapPrivate(
          this._privateKey, recoveryKeySecret(key)),
      },
    };
    this._view = "recovery-key";
  }

  async _loadAdminUsers() {
    if (!this._hass?.user?.is_admin || this._adminUsers) return;
    try {
      const { users } = await this._ws("admin_users");
      this._adminUsers = users;
      if (["list", "unlock"].includes(this._view)) this._render();
    } catch (_) { this._adminUsers = []; }
  }

  async _adminForceRecovery(user) {
    if (!confirm(
      `Inviare a ${user.name} l'email per impostare una nuova ` +
      "password?\n\nIl vault resta lo stesso: credenziali e " +
      "condivisioni non vengono toccate e non serve la chiave di " +
      "recupero scaricabile. Il link scade tra 30 minuti, è " +
      "monouso e funziona solo accedendo a Home Assistant come " +
      `${user.name}.`))
      return;
    const result = await this._ws("admin_force_recovery",
      { target_user_id: user.id });
    this._say(`Email di recupero inviata a ` +
      `${result.email_hint || user.name}`);
  }

  async _requestRecovery() {
    const result = await this._ws("request_recovery");
    this._say(`Link inviato a ${result.email_hint || "la tua email"}`);
  }

  async _recover() {
    const root = this.shadowRoot;
    const adminMode = this._recoveryMode === "admin";
    const secret = adminMode ? this._recoveryEscrowSecret
      : recoveryKeySecret(root.querySelector("#recover-key").value);
    const password = root.querySelector("#recover-password").value;
    const confirm = root.querySelector("#recover-confirm").value;
    if (!secret) throw new Error(adminMode
      ? "Link di recupero non valido: chiedi all'amministratore di " +
        "inviarne uno nuovo"
      : "Inserisci la chiave di recupero scaricata al primo accesso");
    if (password.length < 8)
      throw new Error("Il nuovo codice deve avere almeno 8 caratteri");
    if (password !== confirm) throw new Error("I codici non coincidono");
    let privateKey;
    try {
      privateKey = await unwrapPrivate(this._recoveryWrapped, secret);
    } catch (_) {
      throw new Error(adminMode
        ? "Recupero non riuscito: chiedi un nuovo link"
        : "Chiave di recupero non corretta per questo vault");
    }
    await this._ws("reset_password", {
      token: this._recoveryToken,
      wrapped_private: await wrapPrivate(privateKey, password),
      // Rotazione della copia di recupero dopo l'uso.
      ...(await escrowPayload(privateKey)),
    });
    this._recoveryToken = "";
    history.replaceState(null, "", location.pathname);
    this._status = await this._ws("status");
    this._privateKey = privateKey;
    await this._refreshItems();
    this._view = "list"; this._armLock();
    this._say(adminMode
      ? "Nuova password impostata, vault invariato. Scarica una " +
        "nuova chiave di recupero dal box Sicurezza."
      : "Nuova password impostata, vault invariato. La chiave di " +
        "recupero resta la stessa.");
  }

  // Salva un payload cifrato (credenziale o oggetto): stessa chiave
  // per voce, cifrata per proprietario e destinatari. Il tipo sta
  // dentro il payload, il server vede solo cifrato.
  async _persistPayload(existing, payload) {
    let rawKey, wrappedKeys, pending;
    if (existing) {
      rawKey = existing.rawKey; wrappedKeys = { ...existing.wrapped_keys };
      pending = existing.pending || [];
    } else {
      rawKey = crypto.getRandomValues(new Uint8Array(32)).buffer;
      const me = this._user(this._status.me);
      wrappedKeys = { [this._status.me]:
        await wrapItemKey(rawKey, me.public_key) };
      pending = [];
    }
    const { iv, ct } = await encryptPayload(rawKey, payload);
    const result = await this._ws("save", { item_id: existing?.id, iv, ct,
      wrapped_keys: wrappedKeys, pending });
    await this._refreshItems();
    return result.item_id || existing?.id;
  }

  async _saveItem() {
    const root = this.shadowRoot;
    const get = (id) => root.querySelector(id).value.trim();
    const kind = credKind({ kind: get("#item-kind") });
    const payload = {
      type: "credential",
      title: get("#item-title"),
      // Codice/PIN: solo valore, nessun nome utente salvato.
      username: kind === "password" ? get("#item-username") : "",
      secret: root.querySelector("#item-secret").value,
      category: get("#item-category") || "Altro",
      notes: get("#item-notes"), expires: get("#item-expires"),
      kind,
    };
    if (!payload.title)
      throw new Error("Scrivi un nome per questa voce");
    if (!payload.secret.trim())
      throw new Error(kind === "code" ? "Scrivi il codice"
        : kind === "pin" ? "Scrivi il PIN"
        : "Scrivi la password");
    const existing = this._detail?.id
      ? this._items.find((i) => i.id === this._detail.id) : null;
    await this._persistPayload(existing, payload);
    this._view = "list"; this._detail = null; this._armLock();
    this._say(kind === "code" ? "Codice salvato" : "Credenziale salvata");
  }

  async _saveObject() {
    const root = this.shadowRoot;
    const get = (id) => root.querySelector(id)?.value.trim() || "";
    const place = this._customPlace ? get("#obj-place-custom")
      : this._editPlace;
    const existing = this._detail?.id
      ? this._items.find((i) => i.id === this._detail.id) : null;
    const payload = {
      type: "object",
      title: get("#obj-title"), place,
      detail: get("#obj-detail"),
      quantity: this._editQty,
      quantity_label: get("#obj-qty-label"),
      notes: get("#obj-notes"),
      // Se cambia posto non e' piu' "ritrovato" li'.
      found_at: existing && existing.payload.place === place
        ? existing.payload.found_at || "" : "",
    };
    if (!payload.title) throw new Error("Scrivi che oggetto è");
    if (!payload.place) throw new Error("Scrivi dove sta");
    const id = await this._persistPayload(existing, payload);
    this._detail = this._items.find((i) => i.id === id) || null;
    this._view = this._detail ? "detail" : "list";
    this._armLock();
    this._say(existing
      ? `Salvato cifrato: «${payload.title}» ora sta in ${place}.`
      : `Salvato cifrato: «${payload.title}» in ${place}, ` +
        "privato di default.");
  }

  async _markFound(item) {
    const payload = { ...item.payload,
      found_at: new Date().toISOString() };
    await this._persistPayload(item, payload);
    this._detail = this._items.find((i) => i.id === item.id) || null;
    this._armLock();
    this._say("Segnato come ritrovato. Il luogo resta salvato per " +
      "la prossima volta.");
  }

  async _toggleShare(item, user, on) {
    const wrapped = { ...item.wrapped_keys };
    let pending = [...(item.pending || [])];
    if (on) {
      if (user.has_vault && user.public_key) {
        wrapped[user.id] = await wrapItemKey(item.rawKey, user.public_key);
      } else if (!pending.includes(user.id)) pending.push(user.id);
    } else {
      delete wrapped[user.id];
      pending = pending.filter((uid) => uid !== user.id);
    }
    await this._ws("sharing", { item_id: item.id,
      wrapped_keys: wrapped, pending });
    await this._refreshItems();
    this._detail = this._items.find((i) => i.id === item.id) || null;
    this._armLock();
    if (isObject(item)) {
      this._say(on ? `Condiviso con ${user.name}: ora vede dove sta.`
        : `Condivisione tolta a ${user.name}: non vedrà più gli ` +
          "aggiornamenti.");
    } else {
      this._say(on ? `Condivisa con ${user.name}`
        : `Condivisione revocata a ${user.name}. Se l'aveva già ` +
          "vista, cambia la password vera.");
    }
  }

  async _deleteItem(item) {
    await this._ws("delete", { item_id: item.id });
    await this._refreshItems();
    const wasObject = isObject(item);
    this._view = "list"; this._detail = null;
    this._say(wasObject ? "Oggetto eliminato dal vault"
      : "Credenziale eliminata");
  }

  async _changePassword() {
    const root = this.shadowRoot;
    const password = root.querySelector("#new-password").value;
    if (password.length < 8)
      throw new Error("Il codice deve avere almeno 8 caratteri");
    await this._ws("update_wrapped", {
      wrapped_private: await wrapPrivate(this._privateKey, password) });
    this._say("Codice del vault cambiato");
  }

  async _changeEmail() {
    const email = this.shadowRoot.querySelector("#vault-email")
      .value.trim();
    if (!email) throw new Error("Serve l'email per il recupero");
    await this._ws("update_wrapped", { email });
    this._status = await this._ws("status");
    this._say("Email di recupero aggiornata");
  }

  _generatePassword() {
    const chars = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnpqrstuvwxyz" +
      "23456789!@#$%";
    const bytes = crypto.getRandomValues(new Uint8Array(18));
    const value = [...bytes].map((b) => chars[b % chars.length]).join("");
    const field = this.shadowRoot.querySelector("#item-secret");
    if (field) { field.value = value; field.type = "text"; }
  }

  _recoveryKeyHtml() {
    const pending = this._pendingKey;
    if (!pending) return `<p class="muted">Nessuna chiave in attesa.</p>`;
    const intro = pending.action === "setup"
      ? "Ultimo passo: salva la chiave di recupero."
      : pending.action === "forced"
        ? "Ultimo passo del reset: salva la nuova chiave di recupero."
        : pending.action === "migrate"
        ? "Le domande di recupero non ci sono più: da ora il recupero " +
          "usa questa chiave scaricabile."
        : "Questa è la nuova chiave: la vecchia smetterà di valere.";
    return `
      <div class="center"><div class="biglogo">${logoSvg("kv-grad-big")}</div>
      <h2>Chiave di recupero</h2>
      <p class="muted">${intro} Se dimentichi la password, per
      rientrare ti serviranno il link via email <b>e</b> questa chiave.
      Non viene salvata in Home Assistant. Se perdi anche la chiave,
      un amministratore può forzare l'invio dell'email di recupero:
      in ogni caso il vault resta lo stesso, non viene mai azzerato.</p>
      <div class="keybox">${esc(pending.key)}</div>
      <div class="row-btns center-btns">
        <button class="btn small ghost" data-act="download-key">
          Scarica la chiave</button>
        <button class="btn small ghost" data-act="copy-key">Copia</button>
      </div>
      <label class="check"><input type="checkbox" id="key-saved">
        Ho salvato la chiave in un posto sicuro</label>
      <button class="btn grad" data-act="confirm-key">
        ${pending.action === "setup" ? "Crea vault cifrato"
          : pending.action === "forced" ? "Imposta nuovo codice"
          : "Attiva la nuova chiave"}</button></div>`;
  }

  _render() {
    const root = this.shadowRoot;
    // Conserva quanto già digitato: un errore di validazione ridisegna
    // il pannello e non deve cancellare i campi compilati.
    const typed = new Map();
    root.querySelectorAll("input[id], select[id], textarea[id]")
      .forEach((field) => typed.set(field.id,
        { value: field.value, checked: field.checked }));
    let body = "";
    if (this._view === "loading") body =
      `<div class="center"><div class="biglogo">${logoSvg("kv-grad-big")}</div>
      <p class="muted">Caricamento…</p></div>`;
    else if (this._view === "setup") body = `
      <div class="center"><div class="biglogo">${logoSvg("kv-grad-big")}</div>
      <h2>Primo accesso</h2>
      <p class="muted">Scegli il codice personale e l'email di recupero.
      Poi scarica la chiave di recupero e custodiscila: senza codice e
      senza chiave, l'amministratore può forzare l'email per una nuova
      password, sullo stesso vault.</p>
      <div class="box form-card">
      <label class="first">Codice personale (minimo 8 caratteri)
        <input id="setup-password" type="password"
          placeholder="••••••••" autocomplete="new-password"></label>
      <label>Ripeti il codice
        <input id="setup-confirm" type="password"
          placeholder="••••••••" autocomplete="new-password"></label>
      <label>Email di recupero
        <input id="setup-email" type="email" placeholder="nome@esempio.it"
          value="${esc(this._setupDraft?.email || "")}"></label>
      <button class="btn grad" data-act="setup">Continua</button>
      </div></div>`;
    else if (this._view === "recovery-key")
      body = this._recoveryKeyHtml();
    else if (this._view === "forced-change") body = `
      <div class="center"><div class="biglogo">${logoSvg("kv-grad-big")}</div>
      <h2>Imposta il nuovo codice</h2>
      <p class="muted">Hai sbloccato con la password temporanea inviata
      via email. Per continuare imposta il tuo nuovo codice: al passo
      dopo scarichi la nuova chiave di recupero.</p>
      <div class="box form-card">
      <label class="first">Nuovo codice (minimo 8 caratteri)
        <input id="forced-password" type="password"
          placeholder="••••••••" autocomplete="new-password"></label>
      <label>Conferma nuovo codice
        <input id="forced-confirm" type="password"
          placeholder="••••••••" autocomplete="new-password"></label>
      <button class="btn grad" data-act="forced-change">Continua</button>
      </div></div>`;
    else if (this._view === "unlock") body = `
      <div class="center"><div class="biglogo">${logoSvg("kv-grad-big")}</div>
      <h2>Vault bloccato</h2>
      <p class="muted">Inserisci il tuo codice personale.<br>
      Blocco automatico dopo 5 minuti.</p>
      <div class="box form-card">
      <label class="first">Codice personale
        <input id="unlock-password" type="password"
          placeholder="••••••••" autocomplete="current-password"></label>
      <button class="btn grad" data-act="unlock">Sblocca</button>
      ${this._status?.my_vault?.fingerprint_unlock &&
        this._status?.fingerprint_available ? `<button
        class="btn ghost with-icon fingerprint-only"
        data-act="fingerprint-unlock" aria-label="Sblocca con impronta"
        title="Sblocca con impronta">${FINGERPRINT_ICON}</button>
      <p class="muted">Si apre Habix Confirm: conferma con
      l'impronta e torni qui, vault sbloccato.</p>` : ""}
      <p class="center-link"><button class="link"
        data-act="request-recovery">Codice dimenticato? Recupero con
        email + chiave</button></p>
      ${this._status?.recovery_email_configured ? `<p class="muted">Ti
      invieremo un link via email: poi ti servirà la chiave di recupero
      scaricata al primo accesso. Se hai perso anche la chiave, un
      amministratore può forzare l'invio dell'email: il vault resta
      lo stesso.</p>` : `<p class="muted">⚠ Recupero via
      email non attivo per te: un amministratore deve associare la tua
      entità email nelle opzioni di Key Vault.</p>`}
      </div>
      ${this._settingsOpen ? this._adminHtml() : ""}</div>`;
    else if (this._view === "recover") body = `
      <div class="center"><div class="biglogo">${logoSvg("kv-grad-big")}</div>
      <h2>Recupera l'accesso</h2>
      <div class="box form-card">
      ${this._recoveryMode === "admin" ? `<p class="muted">Un
      amministratore ha avviato il recupero: imposta una nuova
      password. Il vault e le credenziali restano gli stessi, non
      serve la chiave di recupero scaricabile.</p>` : `<p class="muted">
      Carica il file della chiave di recupero oppure incollala qui,
      poi imposta una nuova password. Il vault resta lo stesso.</p>
      <label class="first">File della chiave
        <input id="recover-file" type="file" accept=".txt,text/plain"></label>
      <label>Chiave di recupero
        <textarea id="recover-key" rows="3"
          placeholder="KV1-…"></textarea></label>`}
      <label${this._recoveryMode === "admin" ? ' class="first"' : ""}>Nuova
        password (minimo 8 caratteri)
        <input id="recover-password" type="password"
          placeholder="••••••••" autocomplete="new-password"></label>
      <label>Conferma nuova password
        <input id="recover-confirm" type="password"
          placeholder="••••••••" autocomplete="new-password"></label>
      <button class="btn grad" data-act="recover">
        Imposta nuova password</button>
      </div></div>`;
    else if (this._view === "list") body = this._listHtml();
    else if (this._view === "places") body = this._placesHtml();
    else if (this._view === "detail") body = isObject(this._detail)
      ? this._objectDetailHtml() : this._detailHtml();
    else if (this._view === "edit") body = this._editKind === "object"
      ? this._objectEditHtml() : this._editHtml();

    root.innerHTML = `<style>${KeyVaultPanel._css()}</style>
      <div class="wrap">
        <header><ha-menu-button></ha-menu-button>
          <div class="logo">${logoSvg("kv-grad")}</div>
          <div class="brand"><b>Key Vault</b><small>Credenziali e oggetti, cifrati</small></div>
          <div class="header-actions">
          ${(this._privateKey || (this._view === "unlock" && this._hass?.user?.is_admin)) ? `<button class="gear ${this._settingsOpen ? "on" : ""}"
            data-act="toggle-settings" aria-label="Impostazioni" title="Impostazioni">⚙</button>` : ""}
          ${this._privateKey ? `<button class="btn small ghost"
            data-act="lock">Blocca</button>` : ""}
          </div>
        </header>
        ${this._error ? `<div class="error">${esc(this._error)}</div>` : ""}
        <main>${body}</main>
        ${this._toast ? `<div class="toast">${esc(this._toast)}</div>` : ""}
      </div>`;
    typed.forEach((saved, id) => {
      const field = root.querySelector(`#${CSS.escape(id)}`);
      if (!field) return;
      field.value = saved.value;
      if (field.type === "checkbox") field.checked = saved.checked;
    });
    this._syncMenu();
    root.querySelectorAll("[data-act]").forEach((el) =>
      el.addEventListener("click", () => this._action(el)));
    const keyFile = root.querySelector("#recover-file");
    if (keyFile) keyFile.addEventListener("change", async () => {
      const file = keyFile.files?.[0];
      if (!file) return;
      const field = this.shadowRoot.querySelector("#recover-key");
      if (field) field.value = await file.text();
    });
    const kindField = root.querySelector("#item-kind");
    if (kindField) kindField.addEventListener("change", () => {
      this._credKind = kindField.value;
      this._render();
    });
    const search = root.querySelector("#search");
    if (search) search.addEventListener("input", () => {
      if (this._section === "objects") this._objSearch = search.value;
      else this._search = search.value;
      this._render();
      const again = this.shadowRoot.querySelector("#search");
      again.focus(); again.setSelectionRange(again.value.length,
                                             again.value.length);
    });
  }

  _segHtml() {
    const on = (section) => this._section === section ? "on" : "";
    return `<div class="seg" role="tablist" aria-label="Sezione del vault">
      <button class="${on("credentials")}" data-act="seg-credentials"
        role="tab" aria-selected="${this._section === "credentials"}">
        Credenziali</button>
      <button class="${on("objects")}" data-act="seg-objects"
        role="tab" aria-selected="${this._section === "objects"}">
        Oggetti</button></div>`;
  }

  _summaryHtml(items, one, many, sharedOne = "condivisa",
               sharedMany = "condivise", receivedOne = "ricevuta",
               receivedMany = "ricevute") {
    const shared = items.filter(
      (i) => i.mine && (i.shared_with || []).length).length;
    const received = items.filter((i) => !i.mine).length;
    const plural = (n, a, b) => `${n} ${n === 1 ? a : b}`;
    return `
      <div class="summary">
        <div class="shield"><svg viewBox="0 0 24 24" fill="none"
          stroke="currentColor" stroke-width="2"><path
          d="M12 3l7 3v5c0 5-3 8-7 10-4-2-7-5-7-10V6z"/><path
          d="m9 12 2 2 4-4"/></svg></div>
        <div><b>Vault sbloccato</b>
          <div class="muted">${plural(items.length, one, many)}
            · ${plural(shared, sharedOne, sharedMany)}
            · ${plural(received, receivedOne, receivedMany)}<br>
            Blocco automatico tra <span class="amber"
              id="lock-countdown">${this._lockText()}</span></div></div>
      </div>`;
  }

  _listHtml() {
    if (this._settingsOpen) return this._settingsHtml();
    const objects = this._section === "objects";
    const items = this._items.filter(
      (i) => isObject(i) === objects);
    return this._segHtml() +
      this._summaryHtml(items,
        objects ? "oggetto" : "credenziale",
        objects ? "oggetti" : "credenziali",
        objects ? "condiviso" : "condivisa",
        objects ? "condivisi" : "condivise",
        objects ? "ricevuto" : "ricevuta",
        objects ? "ricevuti" : "ricevute") +
      (objects ? this._objectsHtml() : this._credentialsHtml());
  }

  // Luoghi in uso (dai payload decifrati) oltre alle scorciatoie.
  _knownPlaces() {
    const places = [...DEFAULT_PLACES];
    for (const item of this._items) {
      const place = item.payload?.place;
      if (isObject(item) && place && !places.includes(place))
        places.push(place);
    }
    return places;
  }

  _sharePills(item) {
    const sharedNames = (item.shared_with || [])
      .map((uid) => this._user(uid)?.name).filter(Boolean);
    const out = [];
    if (!item.mine)
      out.push(`<span class="pill p-from">Da ${esc(item.owner_name)}</span>`);
    else if (sharedNames.length)
      out.push(`<span class="pill p-shared">Condivis${
        isObject(item) ? "o" : "a"} con ${esc(sharedNames.join(", "))}</span>`);
    else if (!(item.pending || []).length)
      out.push(`<span class="pill p-priv">Privat${
        isObject(item) ? "o" : "a"}</span>`);
    if (item.mine && (item.pending || []).length)
      out.push(`<span class="pill p-wait">Condivisione in attesa</span>`);
    return out;
  }

  _objectsHtml() {
    const q = this._objSearch.toLowerCase();
    const filterPlaces = ["Tutti",
      ...this._knownPlaces().filter((place) => place !== "Cucina" ||
        this._items.some((i) => isObject(i) &&
          i.payload.place === "Cucina")),
      "Condivisi con me"];
    const items = this._items.filter((item) => {
      if (!isObject(item)) return false;
      const p = item.payload;
      const inPlace = this._objPlace === "Tutti" ||
        (this._objPlace === "Condivisi con me" ? !item.mine
          : p.place === this._objPlace);
      return inPlace && (!q ||
        `${p.title} ${p.place} ${p.detail || ""} ${p.notes || ""}`
          .toLowerCase().includes(q));
    });
    return `
      <div class="searchrow">
        <input id="search" placeholder="Cerca oggetto o luogo…"
          value="${esc(this._objSearch)}">
        <button class="btn small" data-act="new-object">+ Nuovo</button>
      </div>
      <div class="chips">${filterPlaces.map((place) =>
        `<button class="chip ${place === this._objPlace ? "on" : ""}"
          data-act="obj-place" data-place="${esc(place)}">
          ${esc(place)}</button>`).join("")}</div>
      <div class="places-row">
        <button class="link" data-act="places">Per luogo ›</button></div>
      <div class="grid">${items.map((item) => {
        const p = item.payload;
        const qty = qtyText(p);
        return `
        <article class="cred" data-act="open" data-id="${item.id}">
          ${placeTileHtml(p.place)}
          <div class="grow"><div class="name">${esc(p.title)}</div>
            <div class="sub obj-place">📍 ${esc(p.place)}${
              p.detail ? ` · ${esc(p.detail)}` : ""}</div>
            ${qty ? `<div class="sub">Quantità: ${esc(qty)}</div>` : ""}
            <div class="pills">${this._sharePills(item).join("")}</div></div>
          <div class="chev">›</div>
        </article>`;
      }).join("") ||
        `<p class="muted">Nessun oggetto qui. Tocca «+ Nuovo» per
        ricordare dove hai messo qualcosa: armadio, soffitta,
        cantina… Privato di default, lo vedi solo tu.</p>`}</div>
      <p class="hint">Tocca un oggetto per vedere dove sta, spostarlo
      o condividerlo.</p>`;
  }

  _placesHtml() {
    const objects = this._items.filter(isObject);
    return `
      <button class="link back" data-act="back-list">← Oggetti</button>
      <h2 class="places-title">Per luogo</h2>
      <p class="muted">Tutto quello che hai messo via, posto per
      posto. Tocca un luogo per vedere solo i suoi oggetti.</p>
      <div class="grid">${this._knownPlaces().map((place) => {
        const inside = objects.filter((i) => i.payload.place === place);
        const preview = inside.length
          ? inside.map((i) => i.payload.title).join(" · ")
          : "Ancora niente qui";
        return `
        <article class="cred" data-act="place-open"
          data-place="${esc(place)}">
          ${placeTileHtml(place)}
          <div class="grow"><div class="name">${esc(place)}</div>
            <div class="sub">${esc(preview)}</div></div>
          <span class="pill p-due">${inside.length} ${
            inside.length === 1 ? "oggetto" : "oggetti"}</span>
          <div class="chev">›</div>
        </article>`;
      }).join("")}</div>
      <p class="hint">I luoghi sono liberi: armadio, soffitta,
      cantina, garage… o anche «scatola sotto il letto». Li crei tu,
      quando ti servono.</p>`;
  }

  _credentialsHtml() {
    const q = this._search.toLowerCase();
    const items = this._items.filter((item) => {
      if (isObject(item)) return false;
      const p = item.payload;
      const inCategory = this._category === "Tutte" ||
        (this._category === "Condivise con me" ? !item.mine
          : p.category === this._category);
      return inCategory && (!q || `${p.title} ${p.username || ""} ` +
        `${p.category} ${kindLabel(credKind(p))}`
        .toLowerCase().includes(q));
    });
    const expiryPill = (p) => {
      if (!p.expires) return "";
      const days = Math.ceil((new Date(p.expires) - Date.now()) / 86400000);
      const text = days < 0 ? "Scaduta" : days === 0 ? "Scade oggi"
        : days === 1 ? "Scade domani" : `Scade tra ${days} giorni`;
      return `<span class="pill p-due">${text}</span>`;
    };
    const pills = (item) => {
      const p = item.payload;
      const sharedNames = (item.shared_with || [])
        .map((uid) => this._user(uid)?.name).filter(Boolean);
      const out = [];
      if (!item.mine)
        out.push(`<span class="pill p-from">Da ${esc(item.owner_name)}</span>`);
      else if (sharedNames.length)
        out.push(`<span class="pill p-shared">Condivisa con ` +
          `${esc(sharedNames.join(", "))}</span>`);
      else if (!(item.pending || []).length)
        out.push(`<span class="pill p-priv">Privata</span>`);
      if (item.mine && (item.pending || []).length)
        out.push(`<span class="pill p-wait">Condivisione in attesa</span>`);
      if (p.category)
        out.push(`<span class="pill p-priv">${esc(p.category)}</span>`);
      out.push(expiryPill(p));
      return out.join("");
    };
    return `
      <div class="searchrow">
        <input id="search" placeholder="Cerca credenziale…"
          value="${esc(this._search)}">
        <button class="btn small" data-act="new">+ Nuova</button>
      </div>
      <div class="chips">${["Tutte", ...CATEGORIES, "Condivise con me"]
        .map((c) => `<button class="chip ${c === this._category ? "on" : ""}"
          data-act="category" data-cat="${esc(c)}">${esc(c)}</button>`)
        .join("")}</div>
      <div class="grid">${items.map((item) => `
        <article class="cred" data-act="open" data-id="${item.id}">
          ${tileHtml(item.payload.category)}
          <div class="grow"><div class="name">${esc(item.payload.title)}</div>
            <div class="sub">${esc(credKind(item.payload) === "password"
              ? item.payload.username || item.payload.category || ""
              : kindLabel(credKind(item.payload)))}</div>
            <div class="pills">${pills(item)}</div></div>
          <div class="chev">›</div>
        </article>`).join("") ||
        `<p class="muted">Nessuna credenziale qui.</p>`}</div>`;
  }

  // Sicurezza + Amministrazione dietro la rotellina: schermata a se'.
  _settingsHtml() {
    return `<div class="box"><h3>Sicurezza</h3>
        <label>Nuovo codice del vault
          <input id="new-password" type="password"
            placeholder="••••••••" autocomplete="new-password"></label>
        <div class="row-btns">
          <button class="btn small ghost" data-act="change-password">
            Cambia codice</button>
        </div>
        <label>Email per il link di recupero
          <input id="vault-email" type="email"
            value="${esc(this._status.my_vault?.email || "")}"></label>
        <div class="row-btns">
          <button class="btn small ghost" data-act="change-email">
            Salva email</button>
          <button class="btn small ghost" data-act="rotate-key">
            Nuova chiave di recupero</button>
        </div>
        <p class="muted">Generando una nuova chiave, quella scaricata
        prima smette di valere. Il vault resta sempre lo stesso.</p>
        <div class="row-btns">
          <button class="btn small ghost with-icon"
            data-act="toggle-fingerprint">${FINGERPRINT_ICON}<span>
            ${this._status.my_vault?.fingerprint_unlock
              ? "Disattiva sblocco con impronta"
              : "Attiva sblocco con impronta"}</span></button>
        </div>
        <p class="muted">${this._status.fingerprint_available
          ? "Telefono Habix Confirm abbinato: dopo l'attivazione, " +
            "alla schermata di sblocco potrai usare l'impronta " +
            "invece della password (test)."
          : "Per l'impronta serve l'app Habix Confirm abbinata al " +
            "tuo utente Home Assistant."}</p></div>
      ${this._adminHtml()}`;
  }

  _adminHtml() {
    if (!this._hass?.user?.is_admin) return "";
    const users = (this._adminUsers || []).filter((u) => u.has_vault);
    return `<div class="box"><h3>Amministrazione</h3>
      <p class="muted">Se un utente ha perso password e chiave di
      recupero, forza l'invio dell'email per impostare una nuova
      password: <b>il vault resta lo stesso</b>, credenziali e
      condivisioni non vengono toccate. Il link scade tra 30 minuti,
      è monouso e funziona solo accedendo a Home Assistant come
      quell'utente.</p>
      ${users.map((u) => `<div class="share-row">
        ${avatarHtml(u.name)}
        <div class="grow"><b>${esc(u.name)}${u.id === this._status?.me ? " (tu)" : ""}</b><br><small class="muted">
          ${esc(u.email || "nessuna email")}
          ${u.has_escrow ? "" :
            " · ⚠ recupero admin da attivare: deve accedere una volta col codice"}
          ${u.recovery_email_configured ? "" :
            " · ⚠ entità email non associata"}</small></div>
        <button class="btn small" data-act="admin-force"
          data-user="${u.id}">Invia email di recupero</button>
      </div>`).join("") ||
        `<p class="muted">Nessun utente con vault attivo.</p>`}
      </div>`;
  }

  _detailHtml() {
    const item = this._detail;
    if (!item) return `<p class="muted">Credenziale non trovata.</p>`;
    const p = item.payload;
    const show = Date.now() < this._showSecretUntil;
    const sharedNames = (item.shared_with || [])
      .map((uid) => this._user(uid)?.name).filter(Boolean);
    const pills = [];
    if (!item.mine)
      pills.push(`<span class="pill p-from">Da ${esc(item.owner_name)}</span>`);
    else if (sharedNames.length)
      pills.push(`<span class="pill p-shared">Condivisa con ` +
        `${esc(sharedNames.join(", "))}</span>`);
    else if (!(item.pending || []).length)
      pills.push(`<span class="pill p-priv">Privata</span>`);
    if (item.mine && (item.pending || []).length)
      pills.push(`<span class="pill p-wait">Condivisione in attesa</span>`);
    if (p.category)
      pills.push(`<span class="pill p-priv">${esc(p.category)}</span>`);
    if (p.expires) {
      const days = Math.ceil((new Date(p.expires) - Date.now()) / 86400000);
      const text = days < 0 ? "Scaduta" : days === 0 ? "Scade oggi"
        : days === 1 ? "Scade domani" : `Scade tra ${days} giorni`;
      pills.push(`<span class="pill p-due">${text}</span>`);
    }
    return `
      <button class="link back" data-act="back-list">← Tutte le credenziali</button>
      <div class="detail-head">${tileHtml(p.category, true)}
        <div><h2>${esc(p.title)}</h2>
        <div class="muted">${item.mine ? "Proprietario: tu" :
          `Condivisa con te da ${esc(item.owner_name)} · sola lettura`}
          ${p.category ? `· ${esc(p.category)}` : ""}
          ${credKind(p) !== "password"
            ? `· ${kindLabel(credKind(p))}` : ""}</div>
        <div class="pills">${pills.join("")}</div></div></div>
      <div class="detail">
        <div class="box">
          ${credKind(p) === "password" && p.username
            ? `<label class="first">Nome utente <input readonly
              value="${esc(p.username)}"></label>` : ""}
          <label${credKind(p) === "password" && p.username
            ? "" : ' class="first"'}>${kindLabel(credKind(p))}
            <input readonly type="${show ? "text" : "password"}"
              value="${esc(p.secret)}"></label>
          <div class="row-btns">
            <button class="btn small ghost" data-act="show">Mostra 15 s</button>
            <button class="btn small ghost" data-act="copy">Copia</button>
            ${item.mine ? `<button class="btn small" data-act="edit">
              Modifica</button>` : ""}
          </div>
          ${p.notes ? `<label>Note sicure<textarea readonly rows="3">${esc(p.notes)}</textarea></label>` : ""}
          ${p.expires ? `<p class="muted">Scadenza: ${esc(p.expires)}</p>` : ""}
        </div>
        ${item.mine ? this._shareBoxHtml(item) : ""}
      </div>`;
  }

  _shareBoxHtml(item) {
    const object = isObject(item);
    const others = this._others();
    return `<div class="box"><h3>Condivisione</h3>
      <p class="muted">${object
        ? "Si condivide un oggetto alla volta. Se togli la " +
          "condivisione, l'accesso futuro si chiude subito: la " +
          "persona non vedrà più gli aggiornamenti."
        : "Solo chi scegli può vedere questa credenziale. " +
          "Revocando chiudi l'accesso futuro: se l'ha già vista, " +
          "cambia la password vera."}</p>
      ${others.map((user) => {
        const on = item.shared_with.includes(user.id) ||
          (item.pending || []).includes(user.id);
        const pending = (item.pending || []).includes(user.id);
        return `<div class="share-row">
          ${avatarHtml(user.name)}
          <div class="grow"><b>${esc(user.name)}</b><br><small class="muted">
            ${pending ? "In attesa: non ha ancora attivato il vault"
              : on ? (object ? "Vede dove sta questo oggetto"
                : "Può vedere e copiare")
              : (object ? "Non lo vede" : "Nessun accesso")}
          </small></div>
          <button class="switch ${on ? "on" : ""}" data-act="share"
            data-user="${user.id}" data-on="${on ? "0" : "1"}"
            aria-label="Condividi con ${esc(user.name)}"></button>
        </div>`;
      }).join("") || `<p class="muted">Nessun altro utente.</p>`}
      ${object ? "" : `<button class="btn danger" data-act="delete">
        Elimina credenziale</button>`}</div>`;
  }

  _objectDetailHtml() {
    const item = this._detail;
    if (!item) return `<p class="muted">Oggetto non trovato.</p>`;
    const p = item.payload;
    const qty = qtyText(p);
    const foundToday = p.found_at &&
      new Date(p.found_at).toDateString() === new Date().toDateString();
    return `
      <button class="link back" data-act="back-list">← Oggetti</button>
      <div class="detail-head">${placeTileHtml(p.place, true)}
        <div><h2>${esc(p.title)}</h2>
        <div class="muted">${qty ? `${esc(qty)} · ` : ""}${item.mine
          ? "lo vedi solo tu, finché non lo condividi"
          : `condiviso con te da ${esc(item.owner_name)} · sola lettura`}
          </div>
        <div class="pills">${this._sharePills(item).join("")}</div>
        </div></div>
      <div class="placebox">
        <div class="where">📍 ${esc(p.place)}</div>
        ${p.detail ? `<div class="place-detail">${esc(p.detail)}</div>` : ""}
        <div class="place-upd">${updatedText(item)}${
          p.found_at ? ` · ritrovato il ${new Date(p.found_at)
            .toLocaleDateString("it-IT",
              { day: "numeric", month: "long" })}` : ""}</div>
      </div>
      ${p.notes ? `<div class="box"><h3>Note</h3>
        <p class="obj-notes">${esc(p.notes)}</p></div>` : ""}
      ${item.mine ? `<div class="row-btns obj-actions">
        <button class="btn grad grow-btn" data-act="edit">
          Sposta / Modifica</button>
        <button class="btn ghost grow-btn ${foundToday ? "found" : ""}"
          data-act="found">${foundToday ? "✓ Ritrovato"
            : "✓ Segna ritrovato"}</button>
      </div>
      <div class="detail">${this._shareBoxHtml(item)}</div>
      <button class="btn danger obj-delete" data-act="delete">
        Elimina oggetto</button>` : ""}`;
  }

  _objectEditHtml() {
    const p = this._detail?.payload || {};
    const places = this._knownPlaces();
    const chips = [...places, "Altro…"];
    return `
      <button class="link back" data-act="back-list">← Oggetti</button>
      <div class="box form-card">
        <h3>${this._detail?.id ? "Sposta / Modifica" : "Nuovo oggetto"}</h3>
        <p class="muted">Scrivi cosa hai messo via e dove. La
        prossima volta lo ritrovi in due tocchi.</p>
        <label>Oggetto <input id="obj-title" value="${esc(p.title || "")}"
          placeholder="Es. Decorazioni di Natale"></label>
        <label>Dove sta?</label>
        <div class="chips cat-chips">${chips.map((place) =>
          `<button class="chip ${
            (!this._customPlace && place === this._editPlace) ||
            (this._customPlace && place === "Altro…") ? "on" : ""}"
            data-act="pick-place" data-place="${esc(place)}">
            ${esc(place)}</button>`).join("")}</div>
        ${this._customPlace ? `<label>Luogo nuovo
          <input id="obj-place-custom" placeholder="Es. scatola sotto il letto"></label>` : ""}
        <label>Dettaglio del posto <input id="obj-detail"
          value="${esc(p.detail || "")}"
          placeholder="Es. scaffale in fondo, scatoloni rossi"></label>
        <label>Quantità</label>
        <div class="qty-row">
          <button class="btn small ghost qty-btn" data-act="qty-minus"
            aria-label="Diminuisci quantità">−</button>
          <b>${this._editQty}</b>
          <button class="btn small ghost qty-btn" data-act="qty-plus"
            aria-label="Aumenta quantità">+</button>
          <input id="obj-qty-label" value="${esc(p.quantity_label || "")}"
            placeholder="pezzi, scatoloni, bottiglie… (facoltativo)">
        </div>
        <label>Note (facoltative) <textarea id="obj-notes" rows="3"
          placeholder="Qualcosa da ricordare quando lo cercherai…">${esc(p.notes || "")}</textarea></label>
        <div class="row-btns save-row">
          <button class="btn grad grow-btn" data-act="save-object">
            🔒 Salva cifrato</button>
          <button class="btn ghost grow-btn" data-act="back-list">
            Annulla</button>
        </div>
        <p class="hint">I luoghi che usi diventano scorciatoie qui
        sopra, così non devi riscriverli ogni volta.</p>
      </div>`;
  }

  _editHtml() {
    const p = this._detail?.payload || {};
    const category = CATEGORIES.includes(this._editCategory)
      ? this._editCategory : "Altro";
    const kind = credKind({ kind: this._credKind || p.kind });
    const onlyValue = kind !== "password";
    return `
      <button class="link back" data-act="back-list">← Credenziali</button>
      <div class="box form-card">
        <h3>${this._detail?.id ? "Modifica" : "Nuova"} credenziale</h3>
        <label>Nome <input id="item-title" value="${esc(p.title || "")}"
          placeholder="Es. Allarme casa"></label>
        <label>Categoria</label>
        <input type="hidden" id="item-category" value="${esc(category)}">
        <div class="chips cat-chips">${CATEGORIES.map((c) =>
          `<button class="chip ${c === category ? "on" : ""}"
            data-act="pick-category" data-cat="${esc(c)}">${esc(c)}</button>`)
          .join("")}</div>
        <label>Tipo <select id="item-kind">
          <option value="password" ${kind === "password" ? "selected" : ""}>
            Password</option>
          <option value="pin" ${kind === "pin" ? "selected" : ""}>
            PIN</option>
          <option value="code" ${kind === "code" ? "selected" : ""}>
            Codice (solo valore)</option></select></label>
        ${onlyValue ? `<p class="hint">Solo il ${kind === "code"
          ? "codice" : "PIN"}: nessun nome utente da inserire.</p>` : ""}
        <label${onlyValue ? ' hidden' : ""}>Nome utente (facoltativo)
          <input id="item-username"
          value="${esc(p.username || "")}"></label>
        <label>${kindLabel(kind)}</label>
        <div class="secret-row"><input id="item-secret"
          value="${esc(p.secret || "")}" autocomplete="off"
          placeholder="${kind === "code" ? "Es. codice utente SmartLife"
            : kind === "pin" ? "Es. 1234" : ""}">
          ${kind === "password" ? `<button class="btn small ghost"
            data-act="generate">Genera</button>` : ""}
        </div>
        <label>Note sicure <textarea id="item-notes" rows="3">${esc(p.notes || "")}</textarea></label>
        <label>Scadenza (facoltativa)
          <input id="item-expires" type="date"
            value="${esc(p.expires || "")}"></label>
        <div class="row-btns save-row">
          <button class="btn grad grow-btn" data-act="save">
            Salva cifrata</button>
          <button class="btn ghost grow-btn" data-act="back-list">
            Annulla</button>
        </div>
      </div>`;
  }

  async _action(el) {
    const act = el.dataset.act;
    this._error = "";
    try {
      if (act === "setup") await this._setup();
      else if (act === "unlock") await this._unlock();
      else if (act === "fingerprint-unlock")
        await this._fingerprintUnlock();
      else if (act === "toggle-fingerprint")
        await this._toggleFingerprint();
      else if (act === "request-recovery") await this._requestRecovery();
      else if (act === "recover") await this._recover();
      else if (act === "lock") { this._lock(); return; }
      else if (act === "toggle-settings") this._settingsOpen = !this._settingsOpen;
      else if (act === "seg-credentials") this._section = "credentials";
      else if (act === "seg-objects") this._section = "objects";
      else if (act === "obj-place") this._objPlace = el.dataset.place;
      else if (act === "places") this._view = "places";
      else if (act === "place-open") {
        this._objPlace = el.dataset.place; this._objSearch = "";
        this._section = "objects"; this._view = "list";
      } else if (act === "new") {
        this._detail = null; this._editCategory = "Casa";
        this._credKind = "password";
        this._editKind = "credential"; this._view = "edit";
      } else if (act === "new-object") {
        this._detail = null; this._editKind = "object";
        this._editPlace = this._objPlace !== "Tutti" &&
          this._objPlace !== "Condivisi con me"
          ? this._objPlace : "Soffitta";
        this._customPlace = false; this._editQty = 1;
        this._view = "edit";
      } else if (act === "pick-place") {
        if (el.dataset.place === "Altro…") this._customPlace = true;
        else {
          this._editPlace = el.dataset.place;
          this._customPlace = false;
        }
      } else if (act === "qty-minus")
        this._editQty = Math.max(1, this._editQty - 1);
      else if (act === "qty-plus")
        this._editQty = Math.min(99, this._editQty + 1); else if (act === "pick-category") {
        // Valore nel campo nascosto (snapshot lo conserva) e nello state.
        this._editCategory = el.dataset.cat;
        const field = this.shadowRoot.querySelector("#item-category");
        if (field) field.value = el.dataset.cat;
      }
      else if (act === "category") this._category = el.dataset.cat;
      else if (act === "open") {
        this._detail = this._items.find((i) => i.id === el.dataset.id);
        this._view = "detail";
      } else if (act === "back-list") {
        this._view = "list"; this._detail = null; this._setupDraft = null;
      } else if (act === "edit") {
        if (isObject(this._detail)) {
          this._editKind = "object";
          this._editPlace = this._detail.payload.place;
          this._customPlace = false;
          this._editQty = Number(this._detail.payload.quantity) || 1;
        } else {
          this._editKind = "credential";
          this._credKind = credKind(this._detail?.payload);
          this._editCategory = this._detail?.payload?.category || "Altro";
        }
        this._view = "edit";
      }
      else if (act === "save") await this._saveItem();
      else if (act === "save-object") await this._saveObject();
      else if (act === "found") { await this._markFound(this._detail); return; }
      else if (act === "generate") { this._generatePassword(); return; }
      else if (act === "show") {
        this._showSecretUntil = Date.now() + 15000;
        setTimeout(() => this._render(), 15100);
      } else if (act === "copy") {
        await navigator.clipboard.writeText(this._detail.payload.secret);
        this._say("Copiata. Resta nella cronologia appunti del telefono.");
        return;
      } else if (act === "share") {
        const user = this._user(el.dataset.user);
        await this._toggleShare(this._detail, user, el.dataset.on === "1");
        return;
      } else if (act === "delete") {
        if (confirm(isObject(this._detail)
          ? "Eliminare questo oggetto per tutti?"
          : "Eliminare questa credenziale per tutti?"))
          await this._deleteItem(this._detail);
        return;
      } else if (act === "change-password") await this._changePassword();
      else if (act === "change-email") await this._changeEmail();
      else if (act === "rotate-key") await this._newRecoveryKey("rotate");
      else if (act === "download-key") {
        this._downloadRecoveryKey(); return;
      } else if (act === "copy-key") {
        await navigator.clipboard.writeText(this._pendingKey?.key || "");
        this._say("Chiave copiata. Incollala in un posto sicuro.");
        return;
      } else if (act === "confirm-key") await this._confirmRecoveryKey();
      else if (act === "forced-change") await this._forcedChange();
      else if (act === "admin-force") {
        const user = (this._adminUsers || []).find(
          (u) => u.id === el.dataset.user);
        if (user) await this._adminForceRecovery(user);
        return;
      }
      if (this._privateKey) this._armLock();
    } catch (e) {
      this._error = e?.message || String(e);
    }
    this._render();
  }

  static _css() {
    return `
    *{box-sizing:border-box}
    [hidden]{display:none!important}
    :host{display:block;min-height:100%;color-scheme:dark;
      background:#101112;color:#F5F5F5;
      font-family:Inter,system-ui,-apple-system,"Segoe UI",Roboto,
        var(--paper-font-body1_-_font-family,sans-serif)}
    .wrap{max-width:980px;margin:auto;padding:16px 16px 44px;
      position:relative}
    header{display:flex;align-items:center;gap:10px;margin-bottom:6px}
    ha-menu-button{color:#fff;flex:none}
    .logo{width:44px;height:44px;flex:none;border-radius:13px;
      background:#f4f6f8;display:grid;place-items:center;
      box-shadow:0 6px 18px rgba(0,0,0,.35)}
    .logo svg{width:34px;height:34px;display:block}
    .brand{min-width:0;flex:1}
    .brand b{font-size:21px;white-space:nowrap;overflow:hidden;
      text-overflow:ellipsis;display:block}
    .brand small{color:#A8ADB3;font-size:12.5px;display:block}
    .header-actions{display:flex;gap:8px;align-items:center;flex:none}
    .gear{width:42px;height:42px;flex:none;border-radius:50%;
      border:1px solid rgba(255,255,255,.09);background:#232527;color:#A8ADB3;
      font-size:19px;cursor:pointer;padding:0;line-height:1}
    .gear.on{border-color:#F5F5F5;color:#F5F5F5}
    .btn{border:0;border-radius:14px;padding:11px 16px;background:linear-gradient(120deg,#1F4E5F,#2F4F74 55%,#4B3F6E);
      color:#fff;font:inherit;font-weight:850;cursor:pointer;
      box-shadow:0 6px 20px rgba(0,0,0,.35);width:100%;margin-top:14px}
    .btn.grad{background:linear-gradient(120deg,#1F4E5F,#2F4F74 55%,#4B3F6E);color:#fff;
      box-shadow:0 6px 20px rgba(0,0,0,.35)}
    .btn.ghost{background:#232527;color:#F5F5F5;border:1px solid rgba(255,255,255,.09);
      box-shadow:none}
    .btn.small{width:auto;padding:9px 14px;margin-top:0;font-size:14px}
    .btn.with-icon{display:flex;align-items:center;justify-content:center;
      gap:9px}
    .btn.with-icon svg{width:22px;height:22px;flex:none;color:#6FA8BB}
    .btn.fingerprint-only{padding:10px 16px;background:linear-gradient(145deg,rgba(31,78,95,.45),rgba(75,63,110,.4));border:1px solid rgba(111,168,187,.5);color:#CFE6EE;box-shadow:none}
    .btn.fingerprint-only svg{width:40px;height:40px}
    .btn.danger{width:100%;margin-top:14px;background:transparent;
      color:#F87171;border:1px solid rgba(248,113,113,.35);box-shadow:none}
    .link{background:none;border:0;color:#F5F5F5;text-decoration:underline;text-underline-offset:3px;cursor:pointer;
      font:inherit;font-size:14px;font-weight:750;padding:8px 0}
    .link.back{margin-top:8px}
    .center-link{text-align:center;margin:8px 0 0}
    .muted{color:#A8ADB3;font-size:13.5px;line-height:1.5}
    .amber{color:#FBBF24;font-weight:850}
    .center{max-width:520px;margin:10px auto}
    .center h2{text-align:center;margin:0 0 8px;font-size:22px}
    .center>.muted{text-align:center}
    .biglogo{width:84px;height:84px;margin:26px auto 14px;
      border-radius:24px;background:#f4f6f8;display:grid;place-items:center;
      box-shadow:0 18px 40px rgba(0,0,0,.45)}
    .biglogo svg{width:64px;height:64px;display:block}
    .keybox{background:rgba(251,191,36,.07);border:1px solid rgba(251,191,36,.35);border-radius:14px;
      padding:13px;margin-top:14px;font-family:ui-monospace,Menlo,monospace;
      font-size:13.5px;color:#FBBF24;word-break:break-all;line-height:1.6;
      text-align:left}
    .check{display:flex;gap:10px;align-items:flex-start;margin-top:16px;
      font-size:14px;line-height:1.45;text-transform:none;
      letter-spacing:0;color:#F5F5F5;font-weight:600;cursor:pointer}
    .check input{width:20px;height:20px;flex:none;margin:1px 0 0;
      accent-color:#2F5F73}
    .center-btns{justify-content:center}
    .box{background:#1B1C1E;border:1px solid rgba(255,255,255,.09);border-radius:18px;
      padding:16px;margin-top:14px;box-shadow:0 10px 28px rgba(0,0,0,.32)}
    .box h3{margin:0 0 4px;font-size:17px}
    .form-card{border-radius:18px;text-align:left}
    label{display:block;font-size:11.5px;letter-spacing:.07em;
      text-transform:uppercase;color:#7D838A;font-weight:850;
      margin:14px 0 6px}
    label.first{margin-top:2px}
    input,select,textarea{width:100%;background:#141516;
      border:1px solid rgba(255,255,255,.09);color:#F5F5F5;border-radius:12px;
      padding:11px 12px;font:inherit;font-size:15px;margin-top:6px;
      font-weight:400;text-transform:none;letter-spacing:normal;
      text-align:left}
    label input,label select,label textarea{margin-top:6px}
    input:focus,select:focus,textarea:focus{outline:none;
      border-color:#4A7D8F}
    input::placeholder,textarea::placeholder{color:#7D838A}
    .secret-row{display:flex;gap:8px;align-items:center}
    .secret-row input{flex:1;margin-top:0}
    .summary{display:flex;gap:12px;align-items:center;
      background:#1B1C1E;
      border:1px solid rgba(255,255,255,.09);border-radius:18px;padding:14px;
      margin-top:14px;box-shadow:0 10px 28px rgba(0,0,0,.32)}
    .summary .shield{width:46px;height:46px;flex:none;border-radius:14px;
      background:#232527;
      display:grid;place-items:center;color:#6FA8BB}
    .summary .shield svg{width:25px;height:25px}
    .summary b{font-size:16px}
    .summary .muted{margin-top:2px}
    .searchrow{display:flex;gap:8px;margin-top:14px;align-items:center}
    .searchrow input{flex:1;border-radius:999px;margin-top:0;min-width:0}
    .chips{display:flex;gap:7px;flex-wrap:wrap;margin-top:12px}
    .cat-chips{margin-top:0}
    .chip{border:0;border-radius:999px;padding:7px 12px;background:#232527;
      color:#A8ADB3;font:inherit;font-size:13.5px;font-weight:750;
      cursor:pointer}
    .chip.on{background:#F5F5F5;color:#111}
    .grid,.detail{display:grid;grid-template-columns:1fr 1fr;gap:12px;
      margin-top:4px}
    .cred{display:flex;gap:12px;align-items:center;background:#1B1C1E;
      border:1px solid rgba(255,255,255,.09);border-radius:18px;padding:13px 14px;
      margin-top:10px;box-shadow:0 8px 22px rgba(0,0,0,.28);cursor:pointer}
    .grid .cred{margin-top:0}
    .tile{width:44px;height:44px;flex:none;border-radius:13px;
      display:grid;place-items:center}
    .tile svg{width:23px;height:23px}
    .tile.big-tile{width:50px;height:50px;border-radius:15px}
    .tile.big-tile svg{width:26px;height:26px}
    .t-casa{background:#232527;color:#A8ADB3}
    .t-banca{background:#232527;color:#A8ADB3}
    .t-web{background:#232527;color:#A8ADB3}
    .t-pin{background:#232527;color:#A8ADB3}
    .t-lavoro{background:#232527;color:#A8ADB3}
    .t-altro{background:#232527;color:#A8ADB3}
    .seg{display:grid;grid-template-columns:1fr 1fr;gap:4px;
      margin-top:14px;background:#141516;border:1px solid rgba(255,255,255,.09);
      border-radius:999px;padding:4px}
    .seg button{border:0;border-radius:999px;background:transparent;
      color:#A8ADB3;padding:9px 6px;font:inherit;font-size:14.5px;
      font-weight:800;cursor:pointer}
    .seg button.on{background:#F5F5F5;
      color:#111;box-shadow:none}
    .t-place-armadio{background:#232527;color:#A8ADB3}
    .t-place-soffitta{background:#232527;color:#A8ADB3}
    .t-place-cantina{background:#232527;color:#A8ADB3}
    .t-place-garage{background:#232527;color:#A8ADB3}
    .t-place-studio{background:#232527;color:#A8ADB3}
    .t-place-cucina{background:#232527;color:#A8ADB3}
    .obj-place{color:#A8ADB3 !important;white-space:normal !important}
    .places-row{display:flex;justify-content:flex-end;margin-top:2px}
    .places-title{margin:4px 0 2px;font-size:21px}
    .hint{color:#7D838A;font-size:12.5px;line-height:1.5;
      margin:14px 4px 0}
    .placebox{border:1px solid rgba(255,255,255,.09);border-radius:18px;
      padding:15px 16px;margin-top:14px;
      background:#1B1C1E}
    .placebox .where{font-size:20px;font-weight:850}
    .place-detail{color:#F5F5F5;font-size:14px;margin-top:4px;
      line-height:1.45}
    .place-upd{color:#A8ADB3;font-size:12.5px;margin-top:9px}
    .obj-notes{margin:6px 0 2px;font-size:14.5px;line-height:1.55;
      color:#F5F5F5;white-space:pre-wrap}
    .obj-actions .grow-btn{flex:1;width:auto;margin-top:0}
    .obj-actions .found{border-color:rgba(52,211,153,.35);
      color:#34D399}
    .obj-delete{max-width:320px;margin:16px auto 0;display:block}
    .qty-row{display:flex;align-items:center;gap:12px;margin-top:6px}
    .qty-row b{font-size:18px;min-width:26px;text-align:center}
    .qty-row input{flex:1;margin-top:0;min-width:0}
    .qty-btn{width:42px;height:42px;border-radius:13px;font-size:20px;
      padding:0;flex:none}
    .cred .grow,.share-row .grow{flex:1;min-width:0}
    .cred .name{font-weight:850}
    .cred .sub{color:#A8ADB3;font-size:13px;margin-top:1px;
      white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
    .pills{display:flex;gap:6px;flex-wrap:wrap;margin-top:7px}
    .pill{display:inline-flex;align-items:center;gap:4px;font-size:11.5px;
      font-weight:850;padding:4px 9px;border-radius:999px;white-space:nowrap}
    .p-priv{background:#232527;color:#A8ADB3}
    .p-shared{background:#232527;color:#A8ADB3}
    .p-from{background:rgba(251,191,36,.14);color:#FBBF24}
    .p-wait{background:rgba(251,191,36,.14);color:#FBBF24}
    .p-due{background:rgba(251,191,36,.14);color:#FBBF24}
    .cred .chev{color:#7D838A;font-size:18px;flex:none}
    .detail-head{display:flex;gap:12px;align-items:center;margin-top:8px}
    .detail-head h2{margin:0;font-size:21px}
    .detail .box{margin-top:14px}
    .row-btns{display:flex;gap:8px;flex-wrap:wrap;margin-top:12px}
    .save-row .grow-btn{flex:1;width:auto;margin-top:0}
    .share-row{display:flex;align-items:center;gap:11px;padding:11px 0;
      border-top:1px solid rgba(255,255,255,.09)}
    .share-row:first-of-type{border-top:0}
    .avatar{width:38px;height:38px;flex:none;border-radius:50%;
      display:grid;place-items:center;font-weight:900;color:#fff}
    .av-a{background:#2F5F73}
    .av-o{background:#3A3D40}
    .share-row small{color:#A8ADB3}
    .switch{width:50px;height:29px;border-radius:99px;background:#3A3D40;
      position:relative;flex:none;cursor:pointer;border:0;padding:0}
    .switch::after{content:"";position:absolute;top:3px;left:3px;
      width:23px;height:23px;border-radius:50%;background:#A8ADB3;
      transition:.15s}
    .switch.on{background:#2F5F73}
    .switch.on::after{left:24px;background:#fff}
    .error{background:rgba(248,113,113,.14);border:1px solid rgba(248,113,113,.35);
      color:#F87171;border-radius:14px;padding:12px 14px;margin-top:14px}
    .toast{position:fixed;left:50%;bottom:24px;transform:translateX(-50%);
      background:#232527;color:#F5F5F5;border:1px solid rgba(255,255,255,.09);
      padding:12px 16px;border-radius:999px;font-weight:700;max-width:92vw;
      text-align:center;z-index:10;box-shadow:0 12px 32px rgba(0,0,0,.45)}
    @media(max-width:700px){.grid,.detail{grid-template-columns:1fr}
      .brand b{font-size:19px}.btn{padding:10px 14px}
      .wrap{padding:12px 12px 40px}}`;
  }
}
const PANEL_TAG = "key-vault-panel-0-1-15";
if (!customElements.get(PANEL_TAG))
  customElements.define(PANEL_TAG, KeyVaultPanel);
// Sessioni app vecchie possono chiedere il tag precedente.
if (!customElements.get("key-vault-panel-0-1-14"))
  customElements.define("key-vault-panel-0-1-14", KeyVaultPanel);
