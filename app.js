'use strict';
/* Tresor: lokaler, verschlüsselter Speicher. Kein Server, kein Sync.
   Passwort --PBKDF2-SHA256--> Schlüssel A --AES-GCM--> Hauptschlüssel --AES-GCM--> Einträge und Bilder */

const ITERATIONS = 600000;
const MIN_PASSWORD = 12;
const BACKGROUND_LOCK_MS = 30 * 1000;
const PICKER_LOCK_MS = 5 * 60 * 1000;
const IDLE_LOCK_MS = 3 * 60 * 1000;

const enc = new TextEncoder();
const dec = new TextDecoder();
const $ = (id) => document.getElementById(id);

let db = null;
let key = null;          // Hauptschlüssel, nur im Arbeitsspeicher und nur solange entsperrt
let items = [];          // entschlüsselte Einträge, dito
let query = '';
let hiddenAt = 0;
let picking = false;
let idleTimer = 0;
let hideTimer = 0;
let failures = 0;
let urls = [];

/* ---------- Datenbank ---------- */

function openDb() {
  return new Promise((resolve, reject) => {
    const req = indexedDB.open('tresor', 1);
    req.onupgradeneeded = () => {
      req.result.createObjectStore('meta', { keyPath: 'id' });
      req.result.createObjectStore('items', { keyPath: 'id' });
      req.result.createObjectStore('images', { keyPath: 'id' });
    };
    req.onsuccess = () => resolve(req.result);
    req.onerror = () => reject(req.error);
  });
}

function read(store, id) {
  return new Promise((resolve, reject) => {
    const s = db.transaction(store).objectStore(store);
    const req = id === undefined ? s.getAll() : s.get(id);
    req.onsuccess = () => resolve(req.result);
    req.onerror = () => reject(req.error);
  });
}

function write(work) {
  return new Promise((resolve, reject) => {
    const tx = db.transaction(['meta', 'items', 'images'], 'readwrite');
    tx.oncomplete = () => resolve();
    tx.onerror = tx.onabort = () => reject(tx.error || new Error('Speichern abgebrochen'));
    work((name) => tx.objectStore(name));
  });
}

/* ---------- Verschlüsselung ---------- */

const random = (n) => crypto.getRandomValues(new Uint8Array(n));
const newId = () => [...random(16)].map((b) => b.toString(16).padStart(2, '0')).join('');

async function passwordKey(password, salt, iterations) {
  const base = await crypto.subtle.importKey('raw', enc.encode(password.normalize('NFC')), 'PBKDF2', false, ['deriveKey']);
  return crypto.subtle.deriveKey({ name: 'PBKDF2', hash: 'SHA-256', salt, iterations }, base,
    { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
}

async function seal(k, id, bytes) {
  const iv = random(12);
  const ct = await crypto.subtle.encrypt({ name: 'AES-GCM', iv, additionalData: enc.encode(id) }, k, bytes);
  return { id, iv, ct: new Uint8Array(ct) };
}

const unseal = (k, r) =>
  crypto.subtle.decrypt({ name: 'AES-GCM', iv: r.iv, additionalData: enc.encode(r.id) }, k, r.ct);

const importMaster = (raw) => crypto.subtle.importKey('raw', raw, 'AES-GCM', false, ['encrypt', 'decrypt']);

async function wrapMaster(password, raw) {
  const salt = random(16);
  const box = await seal(await passwordKey(password, salt, ITERATIONS), 'vault', raw);
  return { ...box, salt, iterations: ITERATIONS, version: 1 };
}

const unwrapMaster = async (password, meta) =>
  new Uint8Array(await unseal(await passwordKey(password, meta.salt, meta.iterations), meta));

async function loadItems(k) {
  const out = [];
  for (const r of await read('items')) out.push(JSON.parse(dec.decode(await unseal(k, r))));
  return out;
}

/* ---------- Face ID ----------
   Die WebAuthn-Erweiterung PRF liefert nach erfolgreicher Prüfung ein Geheimnis.
   Damit wird eine zweite Kopie des Hauptschlüssels verschlüsselt. Das Passwort bleibt gültig. */

const bioName = () => (isIos() ? 'Face ID' : 'Biometrie');

async function bioAvailable() {
  try { return !!globalThis.PublicKeyCredential && await PublicKeyCredential.isUserVerifyingPlatformAuthenticatorAvailable(); }
  catch { return false; }
}

async function withPrompt(work) {
  picking = true;
  try { return await work(); } finally { uncover(); setTimeout(() => { picking = false; }, 1000); }
}

const prfOf = (cred) => {
  const r = cred.getClientExtensionResults().prf;
  return r && r.results && r.results.first;
};

async function bioKey(secret) {
  const base = await crypto.subtle.importKey('raw', secret, 'HKDF', false, ['deriveKey']);
  return crypto.subtle.deriveKey({ name: 'HKDF', hash: 'SHA-256', salt: new Uint8Array(32), info: enc.encode('tresor-face-v1') },
    base, { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
}

async function bioSecret(credId, prfSalt) {
  const cred = await withPrompt(() => navigator.credentials.get({ publicKey: {
    challenge: random(32), userVerification: 'required', timeout: 60000,
    allowCredentials: [{ type: 'public-key', id: credId, transports: ['internal'] }],
    extensions: { prf: { eval: { first: prfSalt } } },
  } }));
  const secret = prfOf(cred);
  if (!secret) throw new Error('nicht unterstützt');
  return secret;
}

async function enableBio(raw) {
  const prfSalt = random(32);
  const cred = await withPrompt(() => navigator.credentials.create({ publicKey: {
    challenge: random(32), timeout: 60000, rp: { name: 'Tresor' },
    user: { id: random(32), name: 'Tresor', displayName: 'Tresor' },
    pubKeyCredParams: [{ type: 'public-key', alg: -7 }, { type: 'public-key', alg: -257 }],
    authenticatorSelection: { authenticatorAttachment: 'platform', userVerification: 'required', residentKey: 'preferred' },
    extensions: { prf: { eval: { first: prfSalt } } },
  } }));
  const credId = new Uint8Array(cred.rawId);
  // Immer einmal echt entsperren, bevor gespeichert wird: so ist sicher, dass es später klappt.
  const box = await seal(await bioKey(await bioSecret(credId, prfSalt)), 'face', raw);
  await write((s) => { s('meta').put({ ...box, credId, prfSalt }); });
}

const bioMaster = async (face) =>
  new Uint8Array(await unseal(await bioKey(await bioSecret(face.credId, face.prfSalt)), face));

const bioError = (err) => (err.name === 'NotAllowedError'
  ? `${bioName()} wurde abgebrochen.`
  : `${bioName()} klappt auf diesem Gerät nicht. Auf dem iPhone brauchst du iOS 18.4 oder neuer.`);

/* ---------- Oberfläche: Hilfen ---------- */

function h(tag, props, ...children) {
  const el = document.createElement(tag);
  for (const [name, value] of Object.entries(props || {})) {
    if (name.startsWith('on')) el.addEventListener(name.slice(2), value);
    else if (name in el) el[name] = value;
    else el.setAttribute(name, value);
  }
  el.append(...children.flat().filter((c) => c !== null && c !== undefined && c !== false));
  return el;
}

function show(...nodes) {
  freeUrls();
  $('overlay').replaceChildren();
  $('app').replaceChildren(...nodes);
  scrollTo(0, 0);
}

function freeUrls() { urls.forEach((u) => URL.revokeObjectURL(u)); urls = []; }
function blobUrl(blob) { const u = URL.createObjectURL(blob); urls.push(u); return u; }

let toastTimer = 0;
function toast(text) {
  $('toast').textContent = text;
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => { $('toast').textContent = ''; }, 3500);
}

function passwordField(label, isNew) {
  const input = h('input', { type: 'password', autocomplete: isNew ? 'new-password' : 'current-password', autocapitalize: 'off', spellcheck: false });
  return { input, el: h('label', {}, label, input) };
}

function ask(title, text, action, danger) {
  return new Promise((resolve) => {
    const close = (v) => { $('overlay').replaceChildren(); resolve(v); };
    const cancel = h('button', { onclick: () => close(false) }, 'Abbrechen');
    $('overlay').replaceChildren(h('div', { className: 'sheet', role: 'dialog', 'aria-modal': 'true', 'aria-label': title },
      h('div', { className: 'stack' }, h('h2', {}, title), h('p', { className: 'soft' }, text),
        h('div', { className: 'two' }, cancel,
          h('button', { className: danger ? 'danger' : 'main', onclick: () => close(true) }, action)))));
    cancel.focus();
  });
}

async function busy(button, text, work) {
  const before = button.textContent;
  button.disabled = true;
  button.textContent = text;
  try { return await work(); } finally { button.disabled = false; button.textContent = before; }
}

/* ---------- Sperren ---------- */

function lock() {
  if (!key) return;
  key = null;
  items = [];
  query = '';
  clearTimeout(idleTimer);
  showUnlock();
}

function touch() {
  clearTimeout(idleTimer);
  if (key) idleTimer = setTimeout(lock, IDLE_LOCK_MS);
}

const uncover = () => { $('cover').hidden = true; };

document.addEventListener('visibilitychange', () => {
  const limit = picking ? PICKER_LOCK_MS : BACKGROUND_LOCK_MS;
  if (document.hidden) {
    $('cover').hidden = false;
    hiddenAt = Date.now();
    hideTimer = setTimeout(lock, limit);
  } else {
    clearTimeout(hideTimer);
    if (hiddenAt && Date.now() - hiddenAt > limit) lock();
    hiddenAt = 0;
    uncover();
    touch();
  }
});
addEventListener('blur', () => { if (key) $('cover').hidden = false; });
addEventListener('focus', uncover);
addEventListener('pageshow', uncover);
addEventListener('pointerdown', () => { uncover(); touch(); }, true);
addEventListener('keydown', () => { uncover(); touch(); }, true);

/* ---------- Start, Einrichten, Entsperren ---------- */

const isIos = () => /iPhone|iPad|iPod/.test(navigator.userAgent) || (navigator.platform === 'MacIntel' && navigator.maxTouchPoints > 1);
const installed = () => navigator.standalone === true || matchMedia('(display-mode: standalone)').matches;

async function start() {
  if (!globalThis.crypto || !crypto.subtle || !globalThis.indexedDB) {
    show(h('div', { className: 'gate stack' }, h('h1', {}, 'Hier geht es nicht'),
      h('p', {}, 'Dieser Browser kann nicht sicher verschlüsseln. Öffne die App über eine https-Adresse in Safari oder Chrome.')));
    return;
  }
  if ('serviceWorker' in navigator && location.protocol !== 'file:') navigator.serviceWorker.register('sw.js').catch(() => {});
  db = await openDb();
  if (await read('meta', 'vault')) showUnlock();
  else if (!installed()) showInstall();
  else showSetup();
}

function showInstall() {
  show(h('div', { className: 'gate stack' },
    h('h1', {}, 'Erst installieren'),
    h('p', {}, isIos()
      ? 'Tippe in Safari auf „Teilen“ und dann auf „Zum Home-Bildschirm“. Öffne den Tresor danach über das neue Symbol.'
      : 'Öffne in Chrome das Menü ⋮ und tippe auf „App installieren“ oder „Zum Startbildschirm hinzufügen“. Öffne den Tresor danach über das neue Symbol.'),
    h('p', { className: 'soft' }, 'Wichtig: Im normalen Browser-Tab können deine Daten automatisch gelöscht werden.'),
    h('button', { onclick: showSetup }, 'Nur im Browser ausprobieren')));
}

function showSetup() {
  const a = passwordField(`Neues Passwort (mindestens ${MIN_PASSWORD} Zeichen)`, true);
  const b = passwordField('Passwort wiederholen', true);
  const error = h('p', { className: 'error', role: 'alert' });
  const go = h('button', { className: 'main', type: 'submit' }, 'Tresor anlegen');
  show(h('form', { className: 'gate stack', onsubmit: async (e) => {
    e.preventDefault();
    error.textContent = checkNew(a.input.value, b.input.value);
    if (error.textContent) return;
    await busy(go, 'Wird angelegt …', async () => {
      const raw = random(32);
      const meta = await wrapMaster(a.input.value, raw);
      await write((s) => { s('meta').put(meta); });
      key = await importMaster(raw);
      items = [];
      if (navigator.storage && navigator.storage.persist) navigator.storage.persist().catch(() => {});
      touch();
      if (await bioAvailable()) showBioOffer(raw);
      else { raw.fill(0); showList(); }
    }).catch((err) => { error.textContent = 'Anlegen fehlgeschlagen: ' + err.message; });
  } },
    h('h1', {}, 'Passwort festlegen'),
    h('p', { className: 'soft' }, 'Nimm am besten vier zufällige Wörter. Ohne das Passwort kommt niemand an die Daten, auch du nicht. Es lässt sich nicht zurücksetzen.'),
    a.el, b.el, error, go,
    h('button', { type: 'button', className: 'plain', onclick: pickBackup }, 'Backup einspielen')));
}

function showBioOffer(raw) {
  const error = h('p', { className: 'error', role: 'alert' });
  const finish = (text) => { raw.fill(0); if (!key) return; showList(); if (text) toast(text); };
  const go = h('button', { className: 'main', onclick: () => busy(go, 'Einen Moment …', async () => {
    error.textContent = '';
    try { await enableBio(raw); finish(`${bioName()} ist an`); } catch (err) { error.textContent = bioError(err); }
  }) }, `${bioName()} einrichten`);
  show(h('div', { className: 'gate stack' }, h('h1', {}, `Mit ${bioName()} öffnen?`),
    h('p', {}, `Dein Handy fragt gleich zweimal nach: einmal zum Anlegen, einmal zum Testen. Dein Passwort brauchst du weiterhin als Ersatz und für Backups.`),
    h('p', { className: 'soft' }, 'Dabei entsteht ein Passkey namens „Tresor“. Klappt die Gesichtserkennung nicht, akzeptiert das Handy auch seinen Gerätecode.'),
    error, go, h('button', { onclick: () => finish() }, 'Nur Passwort benutzen')));
}

function checkNew(a, b) {
  if (a.length < MIN_PASSWORD) return `Das Passwort braucht mindestens ${MIN_PASSWORD} Zeichen.`;
  if (new Set(a).size < 5) return 'Das Passwort ist zu einfach. Nimm mehr verschiedene Zeichen.';
  if (a !== b) return 'Die beiden Passwörter sind nicht gleich.';
  return '';
}

async function showUnlock() {
  const p = passwordField('Passwort');
  const error = h('p', { className: 'error', role: 'alert' });
  const go = h('button', { className: 'main', type: 'submit' }, 'Entsperren');
  const open = async (raw) => {
    try {
      const k = await importMaster(raw);
      raw.fill(0);
      items = await loadItems(k);
      key = k;
      failures = 0;
      touch();
      showList();
    } catch { error.textContent = 'Die gespeicherten Daten sind beschädigt. Spiele dein Backup ein.'; }
  };
  const bioSlot = h('div', { className: 'stack', hidden: true });
  show(h('form', { className: 'gate stack', onsubmit: async (e) => {
    e.preventDefault();
    error.textContent = '';
    await busy(go, 'Wird geprüft …', async () => {
      if (failures > 2) await new Promise((r) => setTimeout(r, Math.min(30000, 1000 * 2 ** (failures - 2))));
      let raw;
      try {
        raw = await unwrapMaster(p.input.value, await read('meta', 'vault'));
      } catch {
        failures++;
        p.input.value = '';
        error.textContent = 'Falsches Passwort.';
        return;
      }
      await open(raw);
    });
  } },
    h('h1', {}, 'Tresor'), bioSlot, p.el, error, go,
    h('button', { type: 'button', className: 'plain', onclick: pickBackup }, 'Backup einspielen')));
  const face = await read('meta', 'face');
  if (!face) return;
  const bio = h('button', { type: 'button', className: 'main', onclick: () => busy(bio, 'Einen Moment …', async () => {
    error.textContent = '';
    let raw;
    try { raw = await bioMaster(face); }
    catch (err) { error.textContent = `${bioError(err)} Nimm dein Passwort.`; return; }
    await open(raw);
  }) }, `Mit ${bioName()} entsperren`);
  go.className = '';
  go.textContent = 'Mit Passwort entsperren';
  bioSlot.append(bio);
  bioSlot.hidden = false;
}

/* ---------- Liste ---------- */

async function copy(text) {
  try { await navigator.clipboard.writeText(text); toast('Kopiert'); }
  catch { toast('Kopieren nicht möglich. Halte die Nummer gedrückt.'); }
}

function showList() {
  const list = h('ul', { className: 'list' });
  const empty = h('div', { className: 'empty soft' });
  const search = h('input', { type: 'search', placeholder: 'Suchen', value: query, 'aria-label': 'Suchen', autocomplete: 'off',
    oninput: () => { query = search.value; fill(); } });
  const fill = () => {
    const q = query.trim().toLowerCase();
    const hits = items.filter((i) => !q || [i.title, i.number, i.note].join('\n').toLowerCase().includes(q))
      .sort((x, y) => x.title.localeCompare(y.title, 'de'));
    list.replaceChildren(...hits.map((i) => h('li', {},
      h('button', { className: 'row', onclick: () => showItem(i.id) }, h('b', {}, i.title),
        h('span', { className: i.number ? 'num' : 'soft' }, i.number || (i.images.length === 1 ? '1 Bild' : i.images.length ? `${i.images.length} Bilder` : 'Notiz'))),
      i.number && h('button', { className: 'small', 'aria-label': `${i.title}: Nummer kopieren`, onclick: () => copy(i.number) }, 'Kopieren'))));
    empty.hidden = hits.length > 0;
    empty.textContent = items.length ? 'Nichts gefunden.' : 'Noch leer. Lege mit „Neuer Eintrag“ deine erste Kundennummer oder deinen Ausweis an.';
  };
  fill();
  show(h('div', { className: 'bar' }, h('h1', {}, 'Tresor'),
    h('div', {}, h('button', { className: 'small', onclick: showSettings }, 'Mehr'),
      h('button', { className: 'small', onclick: lock }, 'Sperren'))),
  h('div', { className: 'stack' }, h('button', { className: 'main', onclick: () => showEdit(null) }, 'Neuer Eintrag'),
    items.length > 5 && search), list, empty);
}

/* ---------- Eintrag ansehen ---------- */

async function loadImage(id) {
  const k = key;
  const r = await read('images', id);
  return new Blob([await unseal(k, r)], { type: 'image/jpeg' });
}

function viewImage(url, title) {
  const back = document.activeElement;
  const box = h('div', { className: 'viewer', role: 'dialog', 'aria-label': title });
  const close = h('button', { onclick: () => { $('overlay').replaceChildren(); back && back.focus(); } }, 'Schließen');
  box.append(h('img', { src: url, alt: title, onclick: () => box.classList.toggle('zoomed') }), close);
  $('overlay').replaceChildren(box);
  close.focus();
}

function showItem(id) {
  const item = items.find((i) => i.id === id);
  if (!item) return showList();
  const pics = h('div', { className: 'pics' });
  show(h('div', { className: 'bar' }, h('button', { className: 'small', onclick: showList }, 'Zurück'),
    h('button', { className: 'small', onclick: () => showEdit(item) }, 'Bearbeiten')),
  h('div', { className: 'stack' }, h('h1', {}, item.title),
    item.number && h('p', { className: 'num big' }, item.number),
    item.number && h('button', { onclick: () => copy(item.number) }, 'Nummer kopieren'),
    item.note && h('p', { className: 'note' }, item.note), pics));
  item.images.forEach(async (imageId, n) => {
    const name = `${item.title}, Bild ${n + 1}`;
    const slot = h('button', { className: 'pic', 'aria-label': `${name} öffnen` });
    pics.append(slot);
    try {
      const blob = await loadImage(imageId);
      if (!key || !slot.isConnected) return;
      const url = blobUrl(blob);
      slot.append(h('img', { src: url, alt: '' }));
      slot.addEventListener('click', () => viewImage(url, name));
    } catch { if (slot.isConnected) slot.textContent = 'Nicht lesbar'; }
  });
}

/* ---------- Eintrag bearbeiten ---------- */

// Neu zeichnen entfernt versteckte Angaben im Foto (Ort, Zeit, Gerät).
async function cleanPhoto(file) {
  const url = URL.createObjectURL(file);
  try {
    const img = new Image();
    img.src = url;
    await img.decode();
    const scale = Math.min(1, 2400 / Math.max(img.naturalWidth, img.naturalHeight));
    const c = document.createElement('canvas');
    c.width = Math.round(img.naturalWidth * scale);
    c.height = Math.round(img.naturalHeight * scale);
    const g = c.getContext('2d');
    g.fillStyle = '#fff';
    g.fillRect(0, 0, c.width, c.height);
    g.drawImage(img, 0, 0, c.width, c.height);
    const blob = await new Promise((r) => c.toBlob(r, 'image/jpeg', 0.88));
    c.width = c.height = 0;
    if (!blob) throw new Error('Bild nicht lesbar');
    return blob;
  } finally { URL.revokeObjectURL(url); }
}

function pickFiles(props, onFiles) {
  picking = true;
  const done = () => { setTimeout(() => { picking = false; }, 1000); input.remove(); };
  const input = h('input', { type: 'file', hidden: true, ...props,
    onchange: () => { const files = [...input.files]; done(); onFiles(files); }, oncancel: done });
  document.body.append(input);
  input.click();
}

function showEdit(item) {
  const title = h('input', { value: item ? item.title : '', maxLength: 120, autocomplete: 'off', placeholder: 'z. B. Krankenkasse' });
  const number = h('input', { value: item ? item.number : '', className: 'num', maxLength: 300, autocomplete: 'off', autocapitalize: 'off', spellcheck: false });
  const note = h('textarea', { value: item ? item.note : '', maxLength: 5000 });
  const pics = h('div', { className: 'pics' });
  const error = h('p', { className: 'error', role: 'alert' });
  const slots = [];
  const addSlot = (slot) => {
    slots.push(slot);
    const img = h('img', { alt: `Bild ${slots.length}` });
    const el = h('div', {}, h('div', { className: 'pic' }, img),
      h('button', { type: 'button', className: 'small danger', onclick: () => { slots.splice(slots.indexOf(slot), 1); el.remove(); } }, 'Entfernen'));
    pics.append(el);
    Promise.resolve(slot.blob || loadImage(slot.id)).then((b) => { if (key && el.isConnected) img.src = blobUrl(b); }).catch(() => {});
  };
  const save = h('button', { className: 'main', type: 'submit' }, 'Speichern');
  const add = h('button', { type: 'button', onclick: () => pickFiles({ accept: 'image/*', multiple: true }, (files) => busy(add, 'Wird geladen …', async () => {
    for (const f of files) {
      try { const blob = await cleanPhoto(f); if (key && pics.isConnected) addSlot({ id: newId(), blob }); }
      catch { error.textContent = `„${f.name}“ lässt sich nicht als Bild lesen.`; }
    }
    if (files.length && pics.isConnected) toast('Übernommen. Denk an das Original in deiner Fotos-App.');
  })) }, 'Foto hinzufügen');

  show(h('form', { className: 'stack', onsubmit: async (e) => {
    e.preventDefault();
    error.textContent = '';
    if (!title.value.trim()) { error.textContent = 'Gib dem Eintrag einen Namen.'; title.focus(); return; }
    await busy(save, 'Wird gespeichert …', async () => {
      const k = key;
      const next = { id: item ? item.id : newId(), title: title.value.trim(), number: number.value.trim(), note: note.value.trim(), images: slots.map((s) => s.id) };
      const record = await seal(k, next.id, enc.encode(JSON.stringify(next)));
      const fresh = [];
      for (const s of slots) if (s.blob) fresh.push(await seal(k, s.id, await s.blob.arrayBuffer()));
      const gone = item ? item.images.filter((i) => !next.images.includes(i)) : [];
      await write((s) => {
        fresh.forEach((r) => s('images').put(r));
        gone.forEach((i) => s('images').delete(i));
        s('items').put(record);
      });
      if (!key) return;
      items = items.filter((i) => i.id !== next.id).concat(next);
      showItem(next.id);
      toast('Gespeichert');
    }).catch((err) => { error.textContent = 'Speichern fehlgeschlagen: ' + (err.name === 'QuotaExceededError' ? 'Der Speicher ist voll.' : err.message); });
  } },
    h('div', { className: 'bar' }, h('h1', {}, item ? 'Bearbeiten' : 'Neuer Eintrag'),
      h('button', { type: 'button', className: 'small', onclick: () => (item ? showItem(item.id) : showList()) }, 'Abbrechen')),
    h('label', {}, 'Name', title), h('label', {}, 'Nummer', number), h('label', {}, 'Notiz', note),
    pics, add, error, save,
    item && h('button', { type: 'button', className: 'danger', onclick: async () => {
      if (!await ask('Eintrag löschen?', `„${item.title}“ und alle Bilder darin werden endgültig gelöscht.`, 'Löschen', true) || !key) return;
      await write((s) => { s('items').delete(item.id); item.images.forEach((i) => s('images').delete(i)); });
      items = items.filter((i) => i.id !== item.id);
      showList();
      toast('Gelöscht');
    } }, 'Eintrag löschen')));
  if (item) item.images.forEach((id) => addSlot({ id }));
}

/* ---------- Backup ---------- */

function toB64(bytes) {
  let s = '';
  for (let i = 0; i < bytes.length; i += 32768) s += String.fromCharCode(...bytes.subarray(i, i + 32768));
  return btoa(s);
}
const fromB64 = (s) => Uint8Array.from(atob(s), (c) => c.charCodeAt(0));
const packed = (r) => ({ ...r, iv: toB64(r.iv), ct: toB64(r.ct), ...(r.salt ? { salt: toB64(r.salt) } : {}) });

function unpacked(r) {
  if (!r || typeof r.id !== 'string') throw new Error('Format');
  return { id: r.id, iv: fromB64(r.iv), ct: fromB64(r.ct) };
}

async function makeBackup() {
  const data = { format: 'tresor-backup', version: 1, vault: packed(await read('meta', 'vault')),
    items: (await read('items')).map(packed), images: (await read('images')).map(packed) };
  return new File([JSON.stringify(data)], `Tresor-Backup-${new Date().toLocaleDateString('sv')}.txt`, { type: 'text/plain' });
}

async function saveBackup(file) {
  if (navigator.canShare && navigator.canShare({ files: [file] })) {
    picking = true;
    try { await navigator.share({ files: [file] }); return; }
    catch (e) { if (e.name === 'AbortError') return; }
    finally { setTimeout(() => { picking = false; }, 1000); }
  }
  const url = URL.createObjectURL(file);
  const a = h('a', { href: url, download: file.name });
  document.body.append(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 60000);
}

function pickBackup() {
  pickFiles({}, async ([file]) => {
    if (!file) return;
    try {
      const d = JSON.parse(await file.text());
      if (d.format !== 'tresor-backup' || d.version !== 1) throw new Error('Format');
      const it = d.vault.iterations;
      if (!Number.isInteger(it) || it < 100000 || it > 10000000) throw new Error('Format');
      showRestore({ vault: { ...unpacked(d.vault), salt: fromB64(d.vault.salt), iterations: it, version: 1 },
        items: d.items.map(unpacked), images: d.images.map(unpacked) });
    } catch { toast('Das ist keine gültige Backup-Datei.'); }
  });
}

function showRestore(data) {
  const p = passwordField('Passwort des Backups');
  const error = h('p', { className: 'error', role: 'alert' });
  const go = h('button', { className: 'main', type: 'submit' }, 'Einspielen');
  const back = async () => { if (key) showList(); else if (await read('meta', 'vault')) showUnlock(); else showSetup(); };
  show(h('form', { className: 'gate stack', onsubmit: async (e) => {
    e.preventDefault();
    error.textContent = '';
    await busy(go, 'Wird geprüft …', async () => {
      let k;
      const plain = [];
      try { k = await importMaster(await unwrapMaster(p.input.value, data.vault)); }
      catch { error.textContent = 'Falsches Passwort.'; return; }
      try {
        for (const r of data.items) plain.push(JSON.parse(dec.decode(await unseal(k, r))));
        for (const r of data.images) await unseal(k, r);
      } catch { error.textContent = 'Das Backup ist beschädigt. Es wurde nichts geändert.'; return; }
      if (await read('meta', 'vault') && !await ask('Alles ersetzen?', 'Der jetzige Inhalt des Tresors wird durch das Backup ersetzt.', 'Ersetzen', true)) return;
      await write((s) => {
        for (const n of ['meta', 'items', 'images']) s(n).clear();
        s('meta').put(data.vault);
        data.items.forEach((r) => s('items').put(r));
        data.images.forEach((r) => s('images').put(r));
      });
      key = k; items = plain; failures = 0;
      if (navigator.storage && navigator.storage.persist) navigator.storage.persist().catch(() => {});
      touch();
      showList();
      toast('Backup eingespielt');
    }).catch((err) => { error.textContent = 'Einspielen fehlgeschlagen: ' + err.message; });
  } }, h('h1', {}, 'Backup einspielen'), p.el, error, go,
  h('button', { type: 'button', onclick: back }, 'Abbrechen')));
}

/* ---------- Mehr ---------- */

function showSettings() {
  const old = passwordField('Altes Passwort');
  const a = passwordField(`Neues Passwort (mindestens ${MIN_PASSWORD} Zeichen)`, true);
  const b = passwordField('Neues Passwort wiederholen', true);
  const error = h('p', { className: 'error', role: 'alert' });
  const change = h('button', { type: 'submit' }, 'Passwort ändern');
  // Zwei Schritte, weil das Teilen-Menü direkt auf ein Antippen folgen muss.
  const backup = h('button', { className: 'main', onclick: async () => {
    if (backup.file) { await saveBackup(backup.file); return; }
    const file = await busy(backup, 'Wird vorbereitet …', makeBackup);
    backup.file = file;
    backup.textContent = 'Backup-Datei jetzt sichern';
  } }, 'Backup erstellen');
  const bioBox = h('section', { className: 'section stack', hidden: true });
  fillBio(bioBox);
  show(h('div', { className: 'bar' }, h('h1', {}, 'Mehr'), h('button', { className: 'small', onclick: showList }, 'Zurück')),
    h('div', { className: 'stack' }, bioBox,
      h('section', { className: 'section stack' }, h('div', {}, h('h2', {}, 'Backup'),
        h('p', { className: 'soft' }, 'Die Datei ist mit deinem Passwort verschlüsselt. Ohne Backup sind die Daten weg, wenn das Handy kaputtgeht oder du die App löschst.')),
      backup, h('button', { onclick: pickBackup }, 'Backup einspielen')),
      h('form', { className: 'section stack', onsubmit: async (e) => {
        e.preventDefault();
        error.textContent = checkNew(a.input.value, b.input.value);
        if (error.textContent) return;
        await busy(change, 'Wird geändert …', async () => {
          let raw;
          try { raw = await unwrapMaster(old.input.value, await read('meta', 'vault')); }
          catch { error.textContent = 'Das alte Passwort stimmt nicht.'; return; }
          const meta = await wrapMaster(a.input.value, raw);
          raw.fill(0);
          await write((s) => { s('meta').put(meta); });
          if (!key) return;
          showList();
          toast('Passwort geändert. Erstelle ein neues Backup.');
        }).catch((err) => { error.textContent = 'Ändern fehlgeschlagen: ' + err.message; });
      } }, h('div', {}, h('h2', {}, 'Passwort ändern'), h('p', { className: 'soft' }, 'Alte Backups behalten ihr altes Passwort.')), old.el, a.el, b.el, error, change),
      h('section', { className: 'section' }, h('h2', {}, 'Gut zu wissen'),
        h('p', { className: 'soft' }, 'Kopierte Nummern liegen kurz in der Zwischenablage. Andere Apps und, je nach Einstellung, deine anderen Apple-Geräte können sie dort lesen.'))));
}

async function fillBio(box) {
  const face = await read('meta', 'face');
  if (!face && !await bioAvailable()) return;
  box.hidden = false;
  const head = (text) => h('div', {}, h('h2', {}, bioName()), h('p', { className: 'soft' }, text));
  if (face) {
    box.replaceChildren(head(`${bioName()} ist an. Nach dem Ausschalten kannst du den Passkey „Tresor“ in deiner Passwort-App löschen.`),
      h('button', { onclick: async () => {
        await write((s) => { s('meta').delete('face'); });
        toast(`${bioName()} ist aus`);
        fillBio(box);
      } }, `${bioName()} ausschalten`));
    return;
  }
  const p = passwordField('Passwort zur Bestätigung');
  const error = h('p', { className: 'error', role: 'alert' });
  const go = h('button', { type: 'submit' }, `${bioName()} einrichten`);
  box.replaceChildren(head(`${bioName()} ist aus.`), h('form', { className: 'stack', onsubmit: async (e) => {
    e.preventDefault();
    error.textContent = '';
    await busy(go, 'Wird geprüft …', async () => {
      let raw;
      try { raw = await unwrapMaster(p.input.value, await read('meta', 'vault')); }
      catch { error.textContent = 'Falsches Passwort.'; return; }
      if (key) showBioOffer(raw);
    });
  } }, p.el, error, go));
}

start().catch((err) => show(h('div', { className: 'gate stack' }, h('h1', {}, 'Start fehlgeschlagen'), h('p', {}, String(err && err.message)))));
