// Key Vault Panel v0.1.7
// Cifratura nel browser: codice utente -> PBKDF2 -> chiave privata RSA
// cifrata; ogni credenziale ha una chiave AES propria, cifrata per il
// proprietario e per chi riceve la condivisione. HA conserva solo cifrato.
const ITERATIONS = 600000;
const CATEGORIES = ["Casa", "Banca", "Web", "PIN", "Lavoro", "Altro"];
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
    this._settingsOpen = false;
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
    this._lockTimer = setTimeout(() => this._lock(), 5 * 60 * 1000);
  }
  _lock() {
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
    await this._refreshItems();
    this._view = "list"; this._armLock(); this._render();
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

  async _saveItem() {
    const root = this.shadowRoot;
    const get = (id) => root.querySelector(id).value.trim();
    const payload = {
      title: get("#item-title"), username: get("#item-username"),
      secret: root.querySelector("#item-secret").value,
      category: get("#item-category") || "Altro",
      notes: get("#item-notes"), expires: get("#item-expires"),
      kind: get("#item-kind") || "password",
    };
    if (!payload.title || !payload.secret)
      throw new Error("Nome e password/PIN sono obbligatori");
    const existing = this._detail?.id
      ? this._items.find((i) => i.id === this._detail.id) : null;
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
    await this._ws("save", { item_id: existing?.id, iv, ct,
      wrapped_keys: wrappedKeys, pending });
    await this._refreshItems();
    this._view = "list"; this._detail = null; this._armLock();
    this._say("Credenziale salvata");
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
    this._say(on ? `Condivisa con ${user.name}`
      : `Condivisione revocata a ${user.name}. Se l'aveva già vista, ` +
        "cambia la password vera.");
  }

  async _deleteItem(item) {
    await this._ws("delete", { item_id: item.id });
    await this._refreshItems();
    this._view = "list"; this._detail = null;
    this._say("Credenziale eliminata");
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
      <div class="center"><div class="big">🗝️</div>
      <h2>Chiave di recupero</h2>
      <p class="muted">${intro} Se dimentichi la password, per
      rientrare ti serviranno il link via email <b>e</b> questa chiave.
      Non viene salvata in Home Assistant. Se perdi anche la chiave,
      un amministratore può forzare l'invio dell'email di recupero:
      in ogni caso il vault resta lo stesso, non viene mai azzerato.</p>
      <div class="warn"><b>${esc(pending.key)}</b></div>
      <button class="btn" data-act="download-key">
        ⬇️ Scarica la chiave</button>
      <label class="check"><input type="checkbox" id="key-saved">
        Ho salvato la chiave in un posto sicuro</label>
      <button class="btn" data-act="confirm-key">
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
    if (this._view === "loading") body = `<p class="muted">Caricamento…</p>`;
    else if (this._view === "setup") body = `
      <div class="center"><div class="big">🛡️</div>
      <h2>Crea il tuo codice</h2>
      <p class="muted">Al primo accesso scegli il codice che protegge le
      tue credenziali e l'email per il recupero. Al passo dopo scarichi
      la chiave di recupero.</p>
      <label>Nuovo codice del vault (minimo 8 caratteri)
        <input id="setup-password" type="password"></label>
      <label>Conferma codice
        <input id="setup-confirm" type="password"></label>
      <label>Email per il link di recupero
        <input id="setup-email" type="email"
          value="${esc(this._setupDraft?.email || "")}"></label>
      <button class="btn" data-act="setup">Continua</button></div>`;
    else if (this._view === "recovery-key")
      body = this._recoveryKeyHtml();
    else if (this._view === "forced-change") body = `
      <div class="center"><div class="big">🔑</div>
      <h2>Imposta il nuovo codice</h2>
      <p class="muted">Hai sbloccato con la password temporanea inviata
      via email. Per continuare imposta il tuo nuovo codice: al passo
      dopo scarichi la nuova chiave di recupero.</p>
      <label>Nuovo codice (minimo 8 caratteri)
        <input id="forced-password" type="password"></label>
      <label>Conferma nuovo codice
        <input id="forced-confirm" type="password"></label>
      <button class="btn" data-act="forced-change">Continua</button>
      </div>`;
    else if (this._view === "unlock") body = `
      <div class="center"><div class="big">🔒</div>
      <h2>Vault bloccato</h2>
      <p class="muted">Inserisci il tuo codice. Blocco automatico dopo
      5 minuti di inattività.</p>
      <label>Codice del vault
        <input id="unlock-password" type="password"></label>
      <button class="btn" data-act="unlock">Sblocca</button>
      <button class="link" data-act="request-recovery">
        Hai dimenticato il codice?</button>
      ${this._status?.recovery_email_configured ? `<p class="muted">Ti
      invieremo un link via email: poi ti servirà la chiave di recupero
      scaricata al primo accesso. Se hai perso anche la chiave, un
      amministratore può forzare l'invio dell'email: il vault resta
      lo stesso.</p>` : `<p class="muted">⚠ Recupero via
      email non attivo per te: un amministratore deve associare la tua
      entità email nelle opzioni di Key Vault.</p>`}
      ${this._settingsOpen ? this._adminHtml() : ""}</div>`;
    else if (this._view === "recover") body = `
      <div class="center"><div class="big">✉️</div>
      <h2>Recupera l'accesso</h2>
      ${this._recoveryMode === "admin" ? `<p class="muted">Un
      amministratore ha avviato il recupero: imposta una nuova
      password. Il vault e le credenziali restano gli stessi, non
      serve la chiave di recupero scaricabile.</p>` : `<p class="muted">
      Carica il file della chiave di recupero oppure incollala qui,
      poi imposta una nuova password. Il vault resta lo stesso.</p>
      <label>File della chiave
        <input id="recover-file" type="file" accept=".txt,text/plain"></label>
      <label>Chiave di recupero
        <textarea id="recover-key" rows="3"
          placeholder="KV1-…"></textarea></label>`}
      <label>Nuova password (minimo 8 caratteri)
        <input id="recover-password" type="password"></label>
      <label>Conferma nuova password
        <input id="recover-confirm" type="password"></label>
      <button class="btn" data-act="recover">Imposta nuova password</button>
      </div>`;
    else if (this._view === "list") body = this._listHtml();
    else if (this._view === "detail") body = this._detailHtml();
    else if (this._view === "edit") body = this._editHtml();

    root.innerHTML = `<style>${KeyVaultPanel._css()}</style>
      <div class="wrap">
        <header><ha-menu-button></ha-menu-button>
          <div class="logo"><svg viewBox="0 0 100 100" aria-hidden="true"><defs><linearGradient id="kv-grad" x1="0" y1="0" x2="1" y2="0"><stop offset="0" stop-color="#0091c9"/><stop offset="1" stop-color="#673ab7"/></linearGradient></defs><path d="M34 16 a18 18 0 1 0 0.1 0" fill="none" stroke="url(#kv-grad)" stroke-width="9.5" stroke-linecap="round" stroke-linejoin="round"/><path d="M47 47 L79 79" fill="none" stroke="url(#kv-grad)" stroke-width="9.5" stroke-linecap="round" stroke-linejoin="round"/><path d="M62 62 V77" fill="none" stroke="#f5b301" stroke-width="8.5" stroke-linecap="round" stroke-linejoin="round"/><path d="M74 74 V87" fill="none" stroke="#f5b301" stroke-width="8.5" stroke-linecap="round" stroke-linejoin="round"/></svg></div>
          <div><b>Key Vault</b><small>Solo le tue credenziali, cifrate</small></div>
          <div class="header-actions">
          ${(this._privateKey || (this._view === "unlock" && this._hass?.user?.is_admin)) ? `<button class="btn small ghost gear ${this._settingsOpen ? "on" : ""}"
            data-act="toggle-settings" aria-label="Impostazioni" title="Impostazioni">⚙️</button>` : ""}
          ${this._privateKey ? `<button class="btn small ghost"
            data-act="lock">🔒 Blocca</button>` : ""}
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
    const search = root.querySelector("#search");
    if (search) search.addEventListener("input", () => {
      this._search = search.value; this._render();
      const again = this.shadowRoot.querySelector("#search");
      again.focus(); again.setSelectionRange(again.value.length,
                                             again.value.length);
    });
  }

  _listHtml() {
    const q = this._search.toLowerCase();
    const items = this._items.filter((item) => {
      const p = item.payload;
      const inCategory = this._category === "Tutte" ||
        (this._category === "Condivise con me" ? !item.mine
          : p.category === this._category);
      return inCategory && (!q || `${p.title} ${p.username} ${p.category}`
        .toLowerCase().includes(q));
    });
    const expiry = (p) => {
      if (!p.expires) return "";
      const days = Math.ceil((new Date(p.expires) - Date.now()) / 86400000);
      return days < 0 ? " · ⏳ scaduta" : ` · ⏳ scade tra ${days} giorni`;
    };
    return `
      <div class="toolbar">
        <input id="search" placeholder="🔎 Cerca credenziale…"
          value="${esc(this._search)}">
        <button class="btn small" data-act="new">＋ Nuova</button>
      </div>
      <div class="chips">${["Tutte", ...CATEGORIES, "Condivise con me"]
        .map((c) => `<button class="chip ${c === this._category ? "on" : ""}"
          data-act="category" data-cat="${esc(c)}">${esc(c)}</button>`)
        .join("")}</div>
      <div class="grid">${items.map((item) => `
        <article class="card" data-act="open" data-id="${item.id}">
          <h3>${item.payload.kind === "pin" ? "🔢" : "🔑"}
            ${esc(item.payload.title)}</h3>
          <p>${esc(item.payload.username || item.payload.category || "")}</p>
          <div class="meta">
            <span class="pill">${item.mine ? "🔒 Privata" :
              `👥 Da ${esc(item.owner_name)}`}</span>
            ${item.mine && item.shared_with.length ?
              `<span class="pill">👥 Condivisa</span>` : ""}
            ${item.mine && (item.pending || []).length ?
              `<span class="pill">⏳ Condivisione in attesa</span>` : ""}
            <span class="pill">${esc(item.payload.category || "")}
              ${expiry(item.payload)}</span>
          </div></article>`).join("") ||
        `<p class="muted">Nessuna credenziale qui.</p>`}</div>
      ${this._settingsOpen ? `<div class="box"><h3>Sicurezza</h3>
        <label>Nuovo codice del vault
          <input id="new-password" type="password"></label>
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
        prima smette di valere.</p></div>
      ${this._adminHtml()}` : ""}`;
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
        <div><b>${esc(u.name)}${u.id === this._status?.me ? " (tu)" : ""}</b><br><small class="muted">
          ${esc(u.email || "nessuna email")}
          ${u.has_escrow ? "" :
            " · ⚠ recupero admin da attivare: deve accedere una volta col codice"}
          ${u.recovery_email_configured ? "" :
            " · ⚠ entità email non associata"}</small></div>
        <button class="btn small ghost" data-act="admin-force"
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
    const others = this._others();
    return `
      <button class="link" data-act="back-list">← Tutte le credenziali</button>
      <h2>${p.kind === "pin" ? "🔢" : "🔑"} ${esc(p.title)}</h2>
      <p class="muted">${item.mine ? "Proprietario: tu" :
        `Condivisa con te da ${esc(item.owner_name)} · sola lettura`}
        · ${esc(p.category || "")}</p>
      <div class="detail">
        <div class="box">
          <label>Nome utente <input readonly
            value="${esc(p.username || "")}"></label>
          <label>${p.kind === "pin" ? "PIN" : "Password"}
            <input readonly type="${show ? "text" : "password"}"
              value="${esc(p.secret)}"></label>
          <div class="row-btns">
            <button class="btn small ghost" data-act="show">Mostra 15s</button>
            <button class="btn small ghost" data-act="copy">Copia</button>
            ${item.mine ? `<button class="btn small" data-act="edit">
              Modifica</button>` : ""}
          </div>
          ${p.notes ? `<label>Note sicure<textarea readonly rows="3">
            ${esc(p.notes)}</textarea></label>` : ""}
          ${p.expires ? `<p class="muted">Scadenza: ${esc(p.expires)}</p>` : ""}
        </div>
        ${item.mine ? `<div class="box"><h3>Condivisione</h3>
          <p class="muted">Solo chi scegli può vedere questa credenziale.
          Revocando chiudi l'accesso futuro: se l'ha già vista, cambia
          la password vera.</p>
          ${others.map((user) => {
            const on = item.shared_with.includes(user.id) ||
              (item.pending || []).includes(user.id);
            const pending = (item.pending || []).includes(user.id);
            return `<div class="share-row">
              <div><b>${esc(user.name)}</b><br><small class="muted">
                ${pending ? "In attesa: non ha ancora attivato il vault"
                  : on ? "Può vedere e copiare" : "Nessun accesso"}
              </small></div>
              <button class="switch ${on ? "on" : ""}" data-act="share"
                data-user="${user.id}" data-on="${on ? "0" : "1"}"
                aria-label="Condividi con ${esc(user.name)}"></button>
            </div>`;
          }).join("") || `<p class="muted">Nessun altro utente.</p>`}
          <button class="btn danger" data-act="delete">
            Elimina credenziale</button></div>` : ""}
      </div>`;
  }

  _editHtml() {
    const p = this._detail?.payload || {};
    return `
      <button class="link" data-act="back-list">← Credenziali</button>
      <h2>${this._detail?.id ? "Modifica" : "Nuova"} credenziale</h2>
      <div class="box">
        <label>Nome <input id="item-title" value="${esc(p.title || "")}"
          placeholder="Es. Allarme casa"></label>
        <label>Tipo <select id="item-kind">
          <option value="password" ${p.kind !== "pin" ? "selected" : ""}>
            Password</option>
          <option value="pin" ${p.kind === "pin" ? "selected" : ""}>
            PIN</option></select></label>
        <label>Nome utente <input id="item-username"
          value="${esc(p.username || "")}"></label>
        <label>Password / PIN <input id="item-secret"
          value="${esc(p.secret || "")}" autocomplete="off"></label>
        <button class="btn small ghost" data-act="generate">
          🎲 Genera password</button>
        <label>Categoria <select id="item-category">
          ${CATEGORIES.map((c) => `<option ${p.category === c ?
            "selected" : ""}>${c}</option>`).join("")}</select></label>
        <label>Scadenza (facoltativa)
          <input id="item-expires" type="date"
            value="${esc(p.expires || "")}"></label>
        <label>Note sicure <textarea id="item-notes" rows="3">
          ${esc(p.notes || "")}</textarea></label>
        <button class="btn" data-act="save">Salva cifrata</button>
      </div>`;
  }

  async _action(el) {
    const act = el.dataset.act;
    this._error = "";
    try {
      if (act === "setup") await this._setup();
      else if (act === "unlock") await this._unlock();
      else if (act === "request-recovery") await this._requestRecovery();
      else if (act === "recover") await this._recover();
      else if (act === "lock") { this._lock(); return; }
      else if (act === "toggle-settings") this._settingsOpen = !this._settingsOpen;
      else if (act === "new") { this._detail = null; this._view = "edit"; }
      else if (act === "category") this._category = el.dataset.cat;
      else if (act === "open") {
        this._detail = this._items.find((i) => i.id === el.dataset.id);
        this._view = "detail";
      } else if (act === "back-list") {
        this._view = "list"; this._detail = null; this._setupDraft = null;
      } else if (act === "edit") this._view = "edit";
      else if (act === "save") await this._saveItem();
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
        if (confirm("Eliminare questa credenziale per tutti?"))
          await this._deleteItem(this._detail);
        return;
      } else if (act === "change-password") await this._changePassword();
      else if (act === "change-email") await this._changeEmail();
      else if (act === "rotate-key") await this._newRecoveryKey("rotate");
      else if (act === "download-key") {
        this._downloadRecoveryKey(); return;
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
    *{box-sizing:border-box} :host{display:block;min-height:100%;
      background:var(--primary-background-color);color:var(--primary-text-color);
      font-family:var(--paper-font-body1_-_font-family,system-ui,sans-serif)}
    .wrap{max-width:980px;margin:auto;padding:16px}
    header{display:flex;align-items:center;gap:12px;margin-bottom:16px}
    header small{display:block;color:var(--secondary-text-color)}
    header .header-actions{margin-left:auto;display:flex;gap:8px;align-items:center}.logo{width:44px;height:44px;border-radius:13px;
      background:#f4f6f8;display:grid;place-items:center;flex:none}.logo svg{width:34px;height:34px}.btn.gear{font-size:18px;line-height:1;padding:9px 11px}.btn.gear.on{border-color:#38bdf8;color:#38bdf8}
    .center{max-width:520px;margin:24px auto}.big{font-size:52px;text-align:center}
    .center h2{text-align:center} label{display:block;margin:14px 0;
      font-size:14px;font-weight:600}
    input,select,textarea{width:100%;margin-top:6px;padding:12px;
      border-radius:12px;border:1px solid var(--divider-color);
      background:var(--card-background-color);color:inherit;font-size:16px}
    .btn{border:0;border-radius:12px;padding:13px 16px;font-weight:800;
      cursor:pointer;background:linear-gradient(90deg,#0091c9,#673ab7);
      color:#fff;width:100%;margin-top:10px}
    .btn.small{width:auto;padding:9px 13px;margin-top:0}
    .btn.ghost{background:var(--card-background-color);color:inherit;
      border:1px solid var(--divider-color)}
    .btn.danger{background:#ef444422;color:#ef4444;
      border:1px solid #ef444466}
    .link{background:none;border:0;color:#38bdf8;cursor:pointer;
      font-weight:700;padding:10px 0}
    .muted{color:var(--secondary-text-color);line-height:1.5}
    .warn{background:#f5b30122;border:1px solid #f5b301;border-radius:14px;
      padding:12px 16px;margin:14px 0}.warn ul{margin:8px 0;padding-left:18px}
    .check{display:flex;gap:8px;align-items:center}.check input{width:auto}
    .error{background:#ef444422;border:1px solid #ef4444;border-radius:12px;
      padding:12px;margin-bottom:14px}
    .toolbar{display:grid;grid-template-columns:1fr auto;gap:10px;align-items:center}
    .chips{display:flex;gap:8px;flex-wrap:wrap;margin:14px 0}
    .chip{border:1px solid var(--divider-color);border-radius:999px;
      padding:8px 12px;background:var(--card-background-color);color:inherit;
      cursor:pointer;font-weight:650}
    .chip.on{background:#1d4ed8;color:#fff}
    .grid,.detail{display:grid;grid-template-columns:1fr 1fr;gap:12px}
    .card,.box{background:var(--card-background-color);
      border:1px solid var(--divider-color);border-radius:18px;padding:16px}
    .card{cursor:pointer}.card h3{margin:4px 0}.card p{margin:4px 0;
      color:var(--secondary-text-color)}
    .meta{display:flex;gap:7px;flex-wrap:wrap;margin-top:10px}
    .pill{font-size:12px;padding:5px 8px;border-radius:999px;
      background:var(--primary-background-color)}
    .box{margin-top:16px}.row-btns{display:flex;gap:8px;flex-wrap:wrap;
      margin:10px 0}
    .share-row{display:flex;align-items:center;gap:10px;padding:11px 0;
      border-bottom:1px solid var(--divider-color)}
    .switch{margin-left:auto;width:48px;height:27px;border-radius:99px;
      border:0;background:#64748b;position:relative;cursor:pointer;flex:none}
    .switch:after{content:"";position:absolute;width:21px;height:21px;
      border-radius:50%;background:#fff;top:3px;left:3px;transition:.2s}
    .switch.on{background:#22c55e}.switch.on:after{left:24px}
    .toast{position:fixed;left:50%;bottom:24px;transform:translateX(-50%);
      background:#052e16;color:#dcfce7;border:1px solid #22c55e;
      padding:12px 16px;border-radius:999px;font-weight:700;max-width:92vw;
      text-align:center;z-index:10}
    @media(max-width:700px){.grid,.detail{grid-template-columns:1fr}
      .toolbar{grid-template-columns:1fr auto}}`;
  }
}
const PANEL_TAG = "key-vault-panel-0-1-7";
if (!customElements.get(PANEL_TAG))
  customElements.define(PANEL_TAG, KeyVaultPanel);
