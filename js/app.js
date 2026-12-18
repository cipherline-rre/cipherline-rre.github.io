// Interface de Cipherline. Toutes les données utilisateur passent par
// `.value` ou `.textContent` : jamais de HTML construit à partir d'elles.

import { encryptText, decryptText, inspectMessage, CipherError } from './cipher.js';
import { assessPassphrase } from './strength.js';
import { normalizePassphrase, generatePassphrase } from './passphrase.js';
import { buildLink, parseFragment, shareOptions, isValidToken } from './link.js';
import {
  INACTIVITY_CLEAR_MS,
  CLIPBOARD_CLEAR_MS,
  MIN_PASSPHRASE_LENGTH,
  MAX_TEXT_BYTES,
  LINK_MAX_CHARS,
  FILE_NAME,
  MAX_FILE_BYTES,
  OFFICIAL_HOST,
} from './config.js';

const ERROR_MESSAGES = {
  INVALID_FORMAT:
    "Ce texte n'est pas un message chiffré valide. Vérifiez qu'il a été copié en entier.",
  UNSUPPORTED_VERSION:
    'Ce message a été créé avec une version plus récente de Cipherline. Utilisez la dernière version de l’outil.',
  DECRYPT_FAILED:
    'Déchiffrement impossible : la phrase de passe est incorrecte ou le message a été modifié.',
  WRONG_CONTENT_TYPE: 'Ce message ne contient pas un texte (probablement un fichier).',
};
const LINK_ERROR =
  "Ce lien ne contient pas un message chiffré valide : il a peut-être été coupé en route. Demandez à l'expéditeur " +
  'de vous renvoyer le message sous forme de texte ou de fichier.';
const FILE_ERROR = 'Ce fichier ne contient pas un message chiffré Cipherline valide.';
const GENERIC_ERROR = "Une erreur inattendue s'est produite. Rechargez la page et réessayez.";

// Au-delà, certaines messageries coupent le message : on prévient l'utilisateur.
const LONG_MESSAGE_CHARS = 60000;

const $ = (id) => document.getElementById(id);

let busy = false;
let generation = 0; // incrémenté par clearAll : invalide un résultat en cours
let idleTimer = 0;
let lastActivity = Date.now();
let clipboardTimer = 0;
let clipboardDirty = false; // on a copié quelque chose qui n'a pas encore été effacé
let clipboardDue = false; // le délai est écoulé mais l'effacement a échoué
let costlyConfirmed = null; // message coûteux dont l'utilisateur a confirmé le calcul
let shareToken = ''; // dernier message chiffré affiché (jamais la phrase de passe)

// Caractères invisibles qui changent le sens d'affichage du texte.
const BIDI_CONTROLS = /[؜‎‏‪-‮⁦-⁩]/;

// ---------------------------------------------------------------------------
// Utilitaires
// ---------------------------------------------------------------------------

function nextPaint() {
  // Laisse le navigateur afficher l'indicateur avant le calcul Argon2.
  return new Promise((resolve) => {
    requestAnimationFrame(() => setTimeout(resolve, 0));
    setTimeout(resolve, 120); // si l'onglet est masqué, rAF ne se déclenche pas
  });
}

function utf8Length(s) {
  let n = 0;
  for (let i = 0; i < s.length; i++) {
    const c = s.charCodeAt(i);
    if (c < 0x80) n += 1;
    else if (c < 0x800) n += 2;
    else if (c >= 0xd800 && c < 0xdc00 && i + 1 < s.length) {
      n += 4;
      i++;
    } else n += 3;
  }
  return n;
}

function formatSize(bytes) {
  if (bytes < 1024) return `${bytes} octets`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toLocaleString('fr-FR', { maximumFractionDigits: 1 })} Ko`;
  return `${(bytes / 1024 / 1024).toLocaleString('fr-FR', { maximumFractionDigits: 1 })} Mo`;
}

function setStatus(text, kind = 'info', spinning = false) {
  const box = $('status');
  if (!text) {
    box.hidden = true;
    $('status-text').textContent = '';
    $('spinner').hidden = true;
    return;
  }
  box.hidden = false;
  box.dataset.kind = kind;
  box.setAttribute('role', kind === 'error' ? 'alert' : 'status');
  $('spinner').hidden = !spinning;
  $('status-text').textContent = text;
}

function setBusy(value) {
  busy = value;
  $('btn-encrypt').disabled = value;
  $('btn-decrypt').disabled = value;
  $('btn-download').disabled = value;
  $('btn-force-link').disabled = value;
  $('dec-file').disabled = value;
  for (const b of document.querySelectorAll('[data-copy]')) b.disabled = value;
}

function errorText(err) {
  if (err instanceof CipherError && ERROR_MESSAGES[err.code]) return ERROR_MESSAGES[err.code];
  return GENERIC_ERROR;
}

// ---------------------------------------------------------------------------
// Onglets
// ---------------------------------------------------------------------------

function selectTab(tab) {
  for (const t of document.querySelectorAll('[role="tab"]')) {
    const selected = t === tab;
    t.setAttribute('aria-selected', String(selected));
    t.tabIndex = selected ? 0 : -1;
    $(t.getAttribute('aria-controls')).hidden = !selected;
  }
  setStatus('');
}

function initTabs() {
  const tabs = [...document.querySelectorAll('[role="tab"]')];
  for (const tab of tabs) {
    tab.addEventListener('click', () => selectTab(tab));
    tab.addEventListener('keydown', (e) => {
      const i = tabs.indexOf(tab);
      let next = null;
      if (e.key === 'ArrowRight') next = tabs[(i + 1) % tabs.length];
      else if (e.key === 'ArrowLeft') next = tabs[(i - 1 + tabs.length) % tabs.length];
      else if (e.key === 'Home') next = tabs[0];
      else if (e.key === 'End') next = tabs[tabs.length - 1];
      if (next) {
        e.preventDefault();
        selectTab(next);
        next.focus();
      }
    });
  }
}

// ---------------------------------------------------------------------------
// Phrase de passe : afficher/masquer, robustesse
// ---------------------------------------------------------------------------

function setVisibility(button, visible) {
  for (const id of button.dataset.targets.split(' ')) {
    $(id).type = visible ? 'text' : 'password';
  }
  button.setAttribute('aria-pressed', String(visible));
  button.textContent = visible ? 'Masquer' : 'Afficher';
}

function onGenerate() {
  const phrase = generatePassphrase();
  $('enc-pass').value = phrase;
  $('enc-pass2').value = phrase;
  setVisibility(document.querySelector('[data-targets="enc-pass enc-pass2"]'), true);
  updateStrength();
  // Affichée en entier (le champ coupe les longues phrases sur mobile).
  $('generated').textContent = phrase;
  $('generated-row').hidden = false;
  setStatus(
    'Phrase proposée. Notez-la ou dictez-la au destinataire par un autre moyen (appel, de vive voix) : elle n’est enregistrée nulle part.',
    'info',
  );
}

function setReveal(visible) {
  $('dec-out').hidden = !visible;
  $('dec-masked').hidden = visible;
  $('btn-reveal').setAttribute('aria-pressed', String(visible));
  $('btn-reveal').textContent = visible ? 'Masquer le message' : 'Afficher le message';
}

function resetCostlyConfirmation() {
  costlyConfirmed = null;
  $('btn-decrypt').textContent = 'Déchiffrer';
}

function initVisibilityToggles() {
  for (const button of document.querySelectorAll('.toggle-visibility')) {
    button.addEventListener('click', () => {
      setVisibility(button, button.getAttribute('aria-pressed') !== 'true');
    });
  }
}

function updateStrength() {
  const value = $('enc-pass').value;
  const meter = $('strength');
  const hints = $('strength-hints');
  hints.replaceChildren();
  $('weak-accept').checked = false;
  if (value !== $('generated').textContent) {
    $('generated').textContent = '';
    $('generated-row').hidden = true;
  }
  if (value === '') {
    meter.dataset.score = 'none';
    $('strength-label').textContent = '';
    $('weak-warning').hidden = true;
    return;
  }
  const r = assessPassphrase(value);
  meter.dataset.score = String(r.score);
  $('strength-label').textContent = `Robustesse : ${r.label}`;
  for (const hint of r.hints) {
    const li = document.createElement('li');
    li.textContent = hint;
    hints.append(li);
  }
  $('weak-warning').hidden = !(r.weak && !r.tooShort);
}

// ---------------------------------------------------------------------------
// Chiffrer / déchiffrer
// ---------------------------------------------------------------------------

async function onEncrypt() {
  if (busy) return;
  let text = $('enc-plain').value;
  let pass = $('enc-pass').value;
  const confirmation = $('enc-pass2').value;

  if (text.length === 0) return setStatus('Saisissez un message à chiffrer.', 'error');
  if (utf8Length(text) > MAX_TEXT_BYTES) {
    return setStatus(`Message trop long (maximum ${formatSize(MAX_TEXT_BYTES)}).`, 'error');
  }
  if (Array.from(normalizePassphrase(pass)).length < MIN_PASSPHRASE_LENGTH) {
    return setStatus(`La phrase de passe doit contenir au moins ${MIN_PASSPHRASE_LENGTH} caractères.`, 'error');
  }
  if (normalizePassphrase(pass) !== normalizePassphrase(confirmation)) {
    return setStatus('Les deux phrases de passe ne sont pas identiques.', 'error');
  }
  if (assessPassphrase(pass).weak && !$('weak-accept').checked) {
    $('weak-warning').hidden = false;
    return setStatus('Phrase faible : choisissez-en une plus longue, ou cochez la case pour confirmer.', 'error');
  }

  const gen = generation;
  setBusy(true);
  setStatus('Chiffrement en cours… (calcul de la clé, quelques secondes)', 'info', true);
  await nextPaint();
  try {
    const token = await encryptText(text, pass);
    if (gen !== generation) return; // tout a été effacé entre-temps
    showShare(token);
    // Vider le clair et la phrase dès que le résultat est prêt.
    $('enc-plain').value = '';
    $('enc-pass').value = '';
    $('enc-pass2').value = '';
    updateStrength();
    setStatus('Message chiffré. Le texte en clair et la phrase de passe ont été effacés de la page.', 'ok');
  } catch (err) {
    setStatus(errorText(err), 'error');
  } finally {
    text = null;
    pass = null;
    setBusy(false);
  }
}

async function onDecrypt() {
  if (busy) return;
  const token = $('dec-in').value;
  let pass = $('dec-pass').value;
  if (token.trim() === '') return setStatus('Collez le message chiffré.', 'error');
  if (normalizePassphrase(pass).length === 0) return setStatus('Saisissez la phrase de passe.', 'error');

  // Lecture des paramètres sans calcul : un message piégé pourrait demander
  // un calcul assez lourd pour bloquer l'appareil.
  let info;
  try {
    info = inspectMessage(token);
  } catch (err) {
    return setStatus(errorText(err), 'error');
  }
  if (info.costly && costlyConfirmed !== token) {
    costlyConfirmed = token;
    $('btn-decrypt').textContent = 'Déchiffrer quand même';
    const mib = Math.round(info.params.memoryKiB / 1024);
    const it = info.params.iterations;
    return setStatus(
      `Ce message demande un calcul inhabituellement lourd (${mib} Mio de mémoire, ${it} itération${it > 1 ? 's' : ''}) ` +
        'qui peut bloquer votre appareil un moment. Si vous attendiez bien ce message, cliquez sur « Déchiffrer quand même ».',
      'error',
    );
  }

  $('dec-out').value = '';
  $('dec-result').hidden = true;
  setReveal(false);
  const gen = generation;
  setBusy(true);
  setStatus('Déchiffrement en cours… (calcul de la clé, quelques secondes)', 'info', true);
  await nextPaint();
  let plain = null;
  try {
    plain = await decryptText(token, pass);
    if (gen !== generation) return;
    $('dec-out').value = plain;
    $('dec-meta').textContent = `${plain.length.toLocaleString('fr-FR')} caractères`;
    $('dec-result').hidden = false;
    $('dec-pass').value = '';
    resetCostlyConfirmation();
    let note = 'Message déchiffré. Cliquez sur « Afficher le message » pour le lire, puis effacez-le (« Tout effacer »).';
    if (BIDI_CONTROLS.test(plain)) {
      note +=
        ' Attention : ce message contient des caractères invisibles qui modifient le sens d’affichage du texte ; ' +
        'il peut ne pas se lire comme il a été écrit.';
    }
    setStatus(note, 'ok');
  } catch (err) {
    setStatus(errorText(err), 'error');
  } finally {
    plain = null;
    pass = null;
    setBusy(false);
  }
}

// ---------------------------------------------------------------------------
// Partage : lien, texte, fichier
// ---------------------------------------------------------------------------

const ACTION_BUTTONS = { 'copy-link': 'btn-copy-link', 'copy-text': 'btn-copy-text', download: 'btn-download' };

/** Adresse de la page sans fragment, ou null si un lien n'aurait pas de sens (fichier local…). */
function linkBase() {
  const { protocol, hostname, origin, pathname } = window.location;
  const local = hostname === '127.0.0.1' || hostname === 'localhost';
  if (protocol === 'https:' || (protocol === 'http:' && local)) return origin + pathname;
  return null;
}

function placeLast(id) {
  $('share-actions').insertBefore($(id), $('enc-meta'));
}

function showLink(link) {
  $('enc-link').value = link;
  $('enc-link-meta').textContent = `Lien de ${link.length.toLocaleString('fr-FR')} caractères`;
  $('share-link').hidden = false;
  $('btn-copy-link').hidden = false;
}

function hideShare() {
  shareToken = '';
  $('enc-link').value = '';
  $('enc-link-meta').textContent = '';
  $('share-link').hidden = true;
  $('share-long').hidden = true;
  $('share-long-text').textContent = '';
  $('btn-force-link').hidden = true;
  $('btn-copy-link').hidden = true;
  $('btn-download').hidden = true;
  $('enc-meta').textContent = '';
  $('enc-result').hidden = true;
}

/** Affiche le résultat du chiffrement et les boutons adaptés à sa taille. */
function showShare(token) {
  hideShare();
  shareToken = token;
  $('enc-out').value = token;
  const base = linkBase();
  const link = base ? buildLink(base, token) : '';
  const options = shareOptions(link.length);

  if (options.mode === 'link') {
    showLink(link);
  } else if (options.mode === 'long' || options.mode === 'too-long') {
    $('share-long-text').textContent =
      `Message trop long pour un lien : il ferait ${link.length.toLocaleString('fr-FR')} caractères. ` +
      `Au-delà d'environ ${LINK_MAX_CHARS.toLocaleString('fr-FR')}, les SMS, messageries et clients mail coupent ` +
      'souvent les liens, et un lien coupé ne peut plus être déchiffré. Envoyez plutôt le texte, ou le fichier ' +
      'chiffré en pièce jointe.';
    $('btn-force-link').hidden = !options.forceLink;
    $('share-long').hidden = false;
  }
  $('btn-download').hidden = !options.actions.includes('download');
  options.actions.forEach((action, i) => {
    const id = ACTION_BUTTONS[action];
    $(id).className = i === 0 ? 'primary' : 'ghost';
    placeLast(id);
  });

  const meta = [`Texte de ${token.length.toLocaleString('fr-FR')} caractères`];
  if (token.length > LONG_MESSAGE_CHARS) meta.push('certaines messageries le couperont, préférez le fichier');
  $('enc-meta').textContent = meta.join(' — ');
  $('enc-result').hidden = false;
}

function onForceLink() {
  const base = linkBase();
  if (busy || !shareToken || !base) return;
  const link = buildLink(base, shareToken);
  if (shareOptions(link.length).mode !== 'long') return;
  showLink(link);
  $('btn-copy-link').className = 'ghost';
  placeLast('btn-copy-link');
  $('btn-force-link').hidden = true;
  $('share-long-text').textContent =
    `Lien généré malgré sa longueur (${link.length.toLocaleString('fr-FR')} caractères). Il risque d'être coupé en ` +
    "route : demandez au destinataire s'il s'ouvre bien, et gardez le texte ou le fichier en secours.";
}

function onDownload() {
  if (busy || !shareToken) return;
  const url = URL.createObjectURL(new Blob([`${shareToken}\n`], { type: 'text/plain;charset=utf-8' }));
  const a = document.createElement('a');
  a.href = url;
  a.download = FILE_NAME;
  a.hidden = true;
  document.body.append(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 60000);
  setStatus(
    `Fichier « ${FILE_NAME} » enregistré. Envoyez-le en pièce jointe par un canal, et la phrase de passe par un autre.`,
    'ok',
  );
}

// ---------------------------------------------------------------------------
// Réception : lien (fragment) ou fichier
// ---------------------------------------------------------------------------

/**
 * Vide l'onglet Déchiffrer et l'affiche : un message reçu (lien ou fichier)
 * ne doit jamais se retrouver à côté d'un message précédent ou de son
 * texte déchiffré.
 */
function resetDecrypt() {
  generation++; // un déchiffrement en cours ne doit plus rien afficher
  selectTab($('tab-decrypt'));
  $('dec-in').value = '';
  $('dec-pass').value = '';
  $('dec-out').value = '';
  $('dec-meta').textContent = '';
  $('dec-result').hidden = true;
  $('dec-from-link').hidden = true;
  setReveal(false);
  resetCostlyConfirmation();
}

/** Place un message chiffré déjà validé dans l'onglet Déchiffrer. */
function showReceived(token, fromLink) {
  resetDecrypt();
  $('dec-in').value = token; // donnée uniquement : jamais interprétée comme du HTML
  $('dec-from-link').hidden = !fromLink;
}

function loadFromFragment() {
  const hash = window.location.hash;
  if (!hash) return;
  // Retiré tout de suite de la barre d'adresse, qu'il soit valide ou non.
  history.replaceState(null, '', window.location.pathname + window.location.search);
  let token;
  try {
    token = parseFragment(hash);
  } catch {
    resetDecrypt();
    return setStatus(LINK_ERROR, 'error');
  }
  if (token === null) return;
  showReceived(token, true);
  setStatus('Message chargé depuis le lien. Saisissez la phrase de passe, puis cliquez sur « Déchiffrer ».', 'info');
  $('dec-pass').focus();
}

async function loadFile(file) {
  if (busy || !file) return;
  if (file.size > MAX_FILE_BYTES) return setStatus(FILE_ERROR, 'error');
  let token;
  try {
    token = (await file.text()).replace(/\s+/g, '');
  } catch {
    return setStatus(FILE_ERROR, 'error');
  }
  if (!isValidToken(token, Infinity)) return setStatus(FILE_ERROR, 'error');
  showReceived(token, false);
  setStatus('Fichier chargé. Saisissez la phrase de passe, puis cliquez sur « Déchiffrer ».', 'info');
  $('dec-pass').focus();
}

function hasFiles(e) {
  return !!e.dataTransfer && [...e.dataTransfer.types].includes('Files');
}

function initFileInputs() {
  $('dec-file').addEventListener('change', () => {
    const file = $('dec-file').files[0];
    $('dec-file').value = '';
    loadFile(file);
  });
  // Un fichier lâché à côté de la zone ne doit pas remplacer la page.
  window.addEventListener('dragover', (e) => {
    if (hasFiles(e)) e.preventDefault();
  });
  window.addEventListener('drop', (e) => {
    if (hasFiles(e)) e.preventDefault();
  });
  const zone = $('dec-drop');
  zone.addEventListener('dragover', (e) => {
    if (!hasFiles(e)) return;
    e.preventDefault();
    zone.classList.add('dragging');
  });
  zone.addEventListener('dragleave', () => zone.classList.remove('dragging'));
  zone.addEventListener('drop', (e) => {
    zone.classList.remove('dragging');
    if (!hasFiles(e)) return;
    e.preventDefault();
    loadFile(e.dataTransfer.files[0]);
  });
}

// ---------------------------------------------------------------------------
// Presse-papier
// ---------------------------------------------------------------------------

async function clearClipboard() {
  clearTimeout(clipboardTimer);
  if (!clipboardDirty) return;
  try {
    await navigator.clipboard.writeText('');
    clipboardDirty = false;
    clipboardDue = false;
    setStatus('Presse-papier vidé.', 'info');
  } catch {
    // Les navigateurs refusent l'accès quand la page n'est pas au premier plan.
    clipboardDue = true;
    setStatus(
      "Le presse-papier n'a pas pu être vidé automatiquement. Il le sera à votre retour sur cette page ; sinon, copiez autre chose.",
      'error',
    );
  }
}

// Rappels ajoutés au message de copie, selon ce qui a été copié.
const COPY_NOTES = {
  passphrase:
    ' Ne collez jamais la phrase dans la conversation où vous envoyez le message chiffré : ' +
    'transmettez-la par un autre moyen (appel, de vive voix).',
};

async function onCopy(button) {
  const field = $(button.dataset.copy);
  const text = field.value;
  if (!text) return;
  const seconds = Math.round(CLIPBOARD_CLEAR_MS / 1000);
  if (navigator.clipboard && typeof navigator.clipboard.writeText === 'function') {
    try {
      await navigator.clipboard.writeText(text);
      clipboardDirty = true;
      clipboardDue = false;
      clearTimeout(clipboardTimer);
      clipboardTimer = setTimeout(clearClipboard, CLIPBOARD_CLEAR_MS);
      const note = COPY_NOTES[button.dataset.copyNote] || '';
      setStatus(`Copié. Le presse-papier sera vidé dans ${seconds} secondes.${note}`, 'ok');
      return;
    } catch {
      /* repli ci-dessous */
    }
  }
  field.focus();
  field.select();
  setStatus(
    'Copie automatique impossible : le texte est sélectionné, copiez-le vous-même (Ctrl+C ou appui long). ' +
      'Le presse-papier ne pourra pas être vidé automatiquement : pensez à copier autre chose ensuite.',
    'error',
  );
}

// ---------------------------------------------------------------------------
// Effacement (bouton, inactivité, fermeture)
// ---------------------------------------------------------------------------

function hasContent() {
  return [...document.querySelectorAll('textarea, input[type="password"], input[type="text"]')].some(
    (el) => el.value !== '',
  );
}

function clearAll() {
  generation++;
  for (const el of document.querySelectorAll('textarea, input[type="password"], input[type="text"]')) {
    el.value = '';
  }
  $('weak-accept').checked = false;
  hideShare();
  $('dec-result').hidden = true;
  $('dec-from-link').hidden = true;
  $('dec-file').value = '';
  $('dec-meta').textContent = '';
  for (const b of document.querySelectorAll('.toggle-visibility')) setVisibility(b, false);
  setReveal(false);
  resetCostlyConfirmation();
  updateStrength();
  setStatus('');
  setBusy(false);
  if (clipboardDirty) clearClipboard();
}

function armIdleTimer() {
  clearTimeout(idleTimer);
  idleTimer = setTimeout(onIdle, INACTIVITY_CLEAR_MS);
}

function onIdle() {
  if (busy) return armIdleTimer();
  if (hasContent()) {
    clearAll();
    const minutes = Math.round(INACTIVITY_CLEAR_MS / 60000);
    setStatus(`Champs effacés automatiquement après ${minutes} minutes d'inactivité.`, 'info');
  }
}

function onActivity() {
  lastActivity = Date.now();
  armIdleTimer();
}

function onReturn() {
  // Les minuteurs sont ralentis dans un onglet en arrière-plan : on vérifie au retour.
  if (Date.now() - lastActivity >= INACTIVITY_CLEAR_MS) onIdle();
  if (clipboardDue) clearClipboard();
}

// ---------------------------------------------------------------------------
// Démarrage
// ---------------------------------------------------------------------------

function fatal(message) {
  setStatus(message, 'error');
  $('btn-encrypt').disabled = true;
  $('btn-decrypt').disabled = true;
}

function isFramed() {
  // `window` et `window.top` ne peuvent pas être remplacés par une page
  // (contrairement à `window.self`, qu'une page de même origine peut écraser).
  try {
    return window.top !== window || window.parent !== window || window.frameElement !== null;
  } catch {
    return true;
  }
}

function init() {
  // Refuse d'être affichée dans un cadre (protection contre le « clickjacking »
  // et contre l'espionnage par une autre page de la même origine).
  if (isFramed()) {
    const p = document.createElement('p');
    p.className = 'noscript';
    p.textContent = 'Pour votre sécurité, Cipherline doit être ouvert directement, pas dans une autre page.';
    document.body.replaceChildren(p);
    return;
  }
  document.documentElement.classList.add('ready');

  initTabs();
  initVisibilityToggles();
  $('enc-pass').addEventListener('input', updateStrength);
  $('btn-generate').addEventListener('click', onGenerate);
  $('btn-reveal').addEventListener('click', () => {
    setReveal($('btn-reveal').getAttribute('aria-pressed') !== 'true');
  });
  $('official-host').textContent = OFFICIAL_HOST;
  $('dec-in').addEventListener('input', () => {
    resetCostlyConfirmation();
    $('dec-from-link').hidden = true; // le contenu ne vient plus du lien
  });
  $('btn-force-link').addEventListener('click', onForceLink);
  $('btn-download').addEventListener('click', onDownload);
  initFileInputs();
  $('btn-encrypt').addEventListener('click', onEncrypt);
  $('btn-decrypt').addEventListener('click', onDecrypt);
  $('btn-clear').addEventListener('click', () => {
    clearAll();
    setStatus('Tout a été effacé.', 'info');
  });
  for (const b of document.querySelectorAll('[data-copy]')) {
    b.addEventListener('click', () => onCopy(b));
  }
  $('enc-pass2').addEventListener('keydown', (e) => {
    if (e.key === 'Enter') onEncrypt();
  });
  $('dec-pass').addEventListener('keydown', (e) => {
    if (e.key === 'Enter') onDecrypt();
  });

  for (const type of ['pointerdown', 'keydown', 'input', 'wheel', 'touchstart', 'scroll']) {
    document.addEventListener(type, onActivity, { passive: true, capture: true });
  }
  armIdleTimer();
  document.addEventListener('visibilitychange', () => {
    if (document.visibilityState === 'visible') onReturn();
  });
  window.addEventListener('focus', onReturn);
  // Ne rien laisser dans le cache « page précédente » du navigateur.
  window.addEventListener('pagehide', clearAll);
  window.addEventListener('pageshow', (e) => {
    if (e.persisted) clearAll();
  });

  // Lien de partage : <adresse de la page>#<message chiffré>
  window.addEventListener('hashchange', loadFromFragment);
  loadFromFragment();

  if (!window.isSecureContext || !globalThis.crypto || !globalThis.crypto.subtle) {
    return fatal('Cette page doit être ouverte en HTTPS (ou depuis le fichier hors ligne) pour fonctionner.');
  }
  if (!globalThis.hashwasm || typeof globalThis.hashwasm.argon2id !== 'function') {
    return fatal("Le module Argon2 n'a pas pu être chargé. Rechargez la page.");
  }
  if (typeof WebAssembly === 'undefined') {
    return fatal('Votre navigateur est trop ancien (WebAssembly indisponible).');
  }
}

init();
