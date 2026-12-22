// Key Vault Panel v0.1.3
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

// Recupero con domande/risposte scelte dall'utente: le risposte (mai
// salvate) derivano la chiave che cifra la chiave privata di recupero.
const normalizeAnswer = (s) => String(s || "").toLowerCase()
  .normalize("NFD").replace(/[\u0300-\u036f]/g, "")
  .replace(/[^a-z0-9 ]/g, " ").replace(/\s+/g, " ").trim();
const answersSecret = (answers) =>
  answers.map(normalizeAnswer).join("\n");
function weakAnswerWarnings(questions, answers) {
  const warnings = [];
  const common = ["si", "no", "italia", "roma", "cane", "gatto",
    "mamma", "papa", "casa", "calcio", "rosso", "blu"];
  const normalized = answers.map(normalizeAnswer);
  normalized.forEach((answer, i) => {
    if (answer.length < 4)
      warnings.push(`Risposta ${i + 1} molto corta: facile da indovinare.`);
    if (common.includes(answer))
      warnings.push(`Risposta ${i + 1} troppo comune.`);
    if (answer && normalizeAnswer(questions[i]).includes(answer))
      warnings.push(`Risposta ${i + 1} è contenuta nella domanda.`);
    if (/^\d+$/.test(answer) && answer.length <= 4)
      warnings.push(`Risposta ${i + 1} è un numero breve (anno/data?): ` +
        "facile da provare.");
  });
  if (new Set(normalized).size !== normalized.length)
    warnings.push("Hai usato la stessa risposta più volte.");
  if (normalized.join("").length < 15)
    warnings.push("Insieme le risposte sono corte: chi ti conosce " +
      "potrebbe indovinarle.");
  return warnings;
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
    this._setupDraft = null; this._weakWarnings = [];
    this._recoveryQuestions = []; this._recoveryWrapped = null; this._recoveryToken =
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
      if (this._recoveryToken) {
        const payload = await this._ws("recovery_payload",
          { token: this._recoveryToken });
        this._recoveryQuestions = payload.recovery_questions || [];
        this._recoveryWrapped = payload.recovery_wrapped_private;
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
    this._view = "unlock"; this._render();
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

  _readQA(prefix) {
    const root = this.shadowRoot;
    const questions = [1, 2, 3].map(
      (n) => root.querySelector(`#${prefix}-q${n}`).value.trim());
    const answers = [1, 2, 3].map(
      (n) => root.querySelector(`#${prefix}-a${n}`).value);
    if (questions.some((q) => q.length < 5) ||
        answers.some((a) => !normalizeAnswer(a)))
      throw new Error("Compila le 3 domande e le 3 risposte di recupero");
    return { questions, answers };
  }

  async _setup() {
    const root = this.shadowRoot;
    const password = root.querySelector("#setup-password").value;
    const confirm = root.querySelector("#setup-confirm").value;
    const email = root.querySelector("#setup-email").value.trim();
    const { questions, answers } = this._readQA("setup");
    this._setupDraft = { email, questions, answers };
    if (password.length < 8)
      throw new Error("Il codice deve avere almeno 8 caratteri");
    if (password !== confirm) throw new Error("I codici non coincidono");
    if (!email) throw new Error(
      "Serve l'email per ricevere il link di recupero");
    this._weakWarnings = weakAnswerWarnings(questions, answers);
    if (this._weakWarnings.length &&
        !root.querySelector("#weak-ack")?.checked) {
      this._render();
      throw new Error("Risposte deboli: rafforzale o conferma di volerle " +
        "usare lo stesso");
    }
    const pair = await subtle().generateKey(
      { name: "RSA-OAEP", modulusLength: 2048,
        publicExponent: new Uint8Array([1, 0, 1]), hash: "SHA-256" },
      true, ["encrypt", "decrypt"]);
    const publicJwk = await subtle().exportKey("jwk", pair.publicKey);
    await this._ws("setup", {
      email, recovery_questions: questions,
      public_key: { kty: publicJwk.kty, n: publicJwk.n, e: publicJwk.e },
      wrapped_private: await wrapPrivate(pair.privateKey, password),
      recovery_wrapped_private: await wrapPrivate(
        pair.privateKey, answersSecret(answers)),
    });
    this._privateKey = pair.privateKey;
    this._setupDraft = null; this._weakWarnings = [];
    this._status = await this._ws("status");
    await this._refreshItems();
    this._view = "list"; this._armLock();
    this._say("Vault creato");
  }

  async _unlock() {
    const password =
      this.shadowRoot.querySelector("#unlock-password").value;
    try {
      this._privateKey = await unwrapPrivate(
        this._status.my_vault.wrapped_private, password);
    } catch (_) { throw new Error("Codice non corretto"); }
    await this._refreshItems();
    this._view = "list"; this._armLock(); this._render();
  }

  async _requestRecovery() {
    const result = await this._ws("request_recovery");
    this._say(`Link inviato a ${result.email_hint || "la tua email"}`);
  }

  async _recover() {
    const root = this.shadowRoot;
    const answers = this._recoveryQuestions.map(
      (_, i) => root.querySelector(`#recover-a${i}`).value);
    const password = root.querySelector("#recover-password").value;
    const confirm = root.querySelector("#recover-confirm").value;
    if (password.length < 8)
      throw new Error("Il nuovo codice deve avere almeno 8 caratteri");
    if (password !== confirm) throw new Error("I codici non coincidono");
    let privateKey;
    try {
      privateKey = await unwrapPrivate(
        this._recoveryWrapped, answersSecret(answers));
    } catch (_) {
      throw new Error("Risposte non corrette: controlla ortografia e " +
        "maiuscole non contano");
    }
    await this._ws("reset_password", {
      token: this._recoveryToken,
      wrapped_private: await wrapPrivate(privateKey, password),
    });
    this._recoveryToken = "";
    history.replaceState(null, "", location.pathname);
    this._status = await this._ws("status");
    this._privateKey = privateKey;
    await this._refreshItems();
    this._view = "list"; this._armLock();
    this._say("Nuovo codice impostato");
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

  async _changeQA() {
    const { questions, answers } = this._readQA("qa");
    this._setupDraft = { questions, answers };
    this._weakWarnings = weakAnswerWarnings(questions, answers);
    if (this._weakWarnings.length &&
        !this.shadowRoot.querySelector("#weak-ack")?.checked) {
      this._render();
      throw new Error("Risposte deboli: rafforzale o conferma di volerle " +
        "usare lo stesso");
    }
    await this._ws("update_wrapped", {
      recovery_questions: questions,
      recovery_wrapped_private: await wrapPrivate(
        this._privateKey, answersSecret(answers)) });
    this._setupDraft = null; this._weakWarnings = [];
    this._status = await this._ws("status");
    this._view = "list";
    this._say("Domande di recupero aggiornate");
  }

  _generatePassword() {
    const chars = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnpqrstuvwxyz" +
      "23456789!@#$%";
    const bytes = crypto.getRandomValues(new Uint8Array(18));
    const value = [...bytes].map((b) => chars[b % chars.length]).join("");
    const field = this.shadowRoot.querySelector("#item-secret");
    if (field) { field.value = value; field.type = "text"; }
  }

  _qaFields(prefix, draft) {
    const questions = draft?.questions || ["", "", ""];
    const answers = draft?.answers || ["", "", ""];
    const hints = [
      "Es. Come si chiamava il mio primo animale?",
      "Es. In che via abitavo da bambino?",
      "Es. Qual è il soprannome che mi dava nonna?",
    ];
    return [0, 1, 2].map((i) => `
      <label>Domanda ${i + 1}
        <input id="${prefix}-q${i + 1}" value="${esc(questions[i])}"
          placeholder="${esc(hints[i])}"></label>
      <label>Risposta ${i + 1}
        <input id="${prefix}-a${i + 1}" value="${esc(answers[i])}"
          autocomplete="off"></label>`).join("") + `
      <p class="muted">Scegli domande che sai solo tu: niente date di
      nascita, nomi di familiari o cose che si trovano sui social. Le
      risposte non vengono salvate: servono a cifrare. Maiuscole e accenti
      non contano quando le riscrivi.</p>
      ${this._weakWarnings.length ? `
        <div class="warn"><b>⚠️ Risposte deboli</b><ul>
          ${this._weakWarnings.map((w) => `<li>${esc(w)}</li>`).join("")}
        </ul><label class="check"><input type="checkbox" id="weak-ack">
          Ho capito, uso queste risposte lo stesso</label></div>` : ""}`;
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
      tue credenziali e le domande per recuperarlo se lo dimentichi.</p>
      <label>Nuovo codice del vault (minimo 8 caratteri)
        <input id="setup-password" type="password"></label>
      <label>Conferma codice
        <input id="setup-confirm" type="password"></label>
      <label>Email per il link di recupero
        <input id="setup-email" type="email"
          value="${esc(this._setupDraft?.email || "")}"></label>
      <h3>Domande di recupero</h3>
      ${this._qaFields("setup", this._setupDraft)}
      <button class="btn" data-act="setup">Crea vault cifrato</button></div>`;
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
      invieremo un link via email: poi dovrai rispondere alle tue
      domande di recupero.</p>` : `<p class="muted">⚠ Recupero via
      email non attivo per te: un amministratore deve associare la tua
      entità email nelle opzioni di Key Vault.</p>`}</div>`;
    else if (this._view === "recover") body = `
      <div class="center"><div class="big">✉️</div>
      <h2>Recupera l'accesso</h2>
      <p class="muted">Rispondi alle tue domande e imposta un nuovo
      codice. Maiuscole e accenti non contano.</p>
      ${this._recoveryQuestions.map((q, i) => `
        <label>${esc(q)}
          <input id="recover-a${i}" autocomplete="off"></label>`).join("")}
      <label>Nuovo codice (minimo 8 caratteri)
        <input id="recover-password" type="password"></label>
      <label>Conferma nuovo codice
        <input id="recover-confirm" type="password"></label>
      <button class="btn" data-act="recover">Imposta nuovo codice</button>
      </div>`;
    else if (this._view === "qa") body = `
      <button class="link" data-act="back-list">← Credenziali</button>
      <h2>Domande di recupero</h2>
      ${this._qaFields("qa", this._setupDraft)}
      <button class="btn" data-act="change-qa">Salva domande</button>`;
    else if (this._view === "list") body = this._listHtml();
    else if (this._view === "detail") body = this._detailHtml();
    else if (this._view === "edit") body = this._editHtml();

    root.innerHTML = `<style>${KeyVaultPanel._css()}</style>
      <div class="wrap">
        <header><ha-menu-button></ha-menu-button>
          <div class="logo">🔑</div>
          <div><b>Key Vault</b><small>Solo le tue credenziali, cifrate</small></div>
          ${this._privateKey ? `<button class="btn small ghost"
            data-act="lock">🔒 Blocca</button>` : ""}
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
      <div class="box"><h3>Sicurezza</h3>
        <label>Nuovo codice del vault
          <input id="new-password" type="password"></label>
        <div class="row-btns">
          <button class="btn small ghost" data-act="change-password">
            Cambia codice</button>
          <button class="btn small ghost" data-act="open-qa">
            Domande di recupero</button>
        </div></div>`;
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
      else if (act === "new") { this._detail = null; this._view = "edit"; }
      else if (act === "category") this._category = el.dataset.cat;
      else if (act === "open") {
        this._detail = this._items.find((i) => i.id === el.dataset.id);
        this._view = "detail";
      } else if (act === "back-list") {
        this._view = "list"; this._detail = null; this._setupDraft = null;
        this._weakWarnings = [];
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
      else if (act === "open-qa") {
        const questions = this._status.my_vault?.recovery_questions || [];
        this._setupDraft = { questions, answers: ["", "", ""] };
        this._view = "qa";
      } else if (act === "change-qa") await this._changeQA();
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
    header .btn{margin-left:auto}.logo{width:44px;height:44px;border-radius:13px;
      background:#f4f6f8;display:grid;place-items:center;font-size:24px}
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
const PANEL_TAG = "key-vault-panel-0-1-3";
if (!customElements.get(PANEL_TAG))
  customElements.define(PANEL_TAG, KeyVaultPanel);
