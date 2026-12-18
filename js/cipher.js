// Chiffrement / déchiffrement : Argon2id (hash-wasm) + AES-256-GCM (Web Crypto).
//
// Ce module ne touche pas au DOM : il est utilisé tel quel par l'interface
// et par les tests Node.

import { ARGON2_PARAMS, ARGON2_CONFIRM_FACTOR } from './config.js';
import { toBase64Url, fromBase64Url, utf8Encode, utf8Decode, wipe } from './encoding.js';
import { normalizePassphrase } from './passphrase.js';
import {
  CURRENT_VERSION,
  SALT_LENGTH,
  IV_LENGTH,
  KEY_LENGTH,
  PAYLOAD_TEXT,
  FormatError,
  buildHeaderV1,
  parseMessage,
  packPayload,
  unpackPayload,
} from './format.js';

/**
 * Erreur présentée à l'utilisateur. Le code ne révèle rien de technique :
 *  - INVALID_FORMAT      : la chaîne n'est pas un message (mal copiée, incomplète)
 *  - UNSUPPORTED_VERSION : message créé par une version plus récente de l'outil
 *  - DECRYPT_FAILED      : mauvaise phrase OU message modifié (indiscernables)
 *  - WRONG_CONTENT_TYPE  : le message contient autre chose que du texte
 */
export class CipherError extends Error {
  constructor(code) {
    super(code);
    this.name = 'CipherError';
    this.code = code;
  }
}

function webCrypto() {
  const c = globalThis.crypto;
  if (!c || !c.subtle || typeof c.getRandomValues !== 'function') {
    throw new Error('Web Crypto indisponible (la page doit être servie en HTTPS).');
  }
  return c;
}

function argon2id() {
  const lib = globalThis.hashwasm;
  if (!lib || typeof lib.argon2id !== 'function') {
    throw new Error('Bibliothèque Argon2 non chargée.');
  }
  return lib.argon2id;
}

function randomBytes(length) {
  const bytes = new Uint8Array(length);
  webCrypto().getRandomValues(bytes);
  return bytes;
}

/** Phrase -> octets UTF-8 de sa forme canonique (à effacer après usage). */
function passphraseBytes(passphrase) {
  if (typeof passphrase !== 'string') throw new TypeError('Phrase de passe invalide');
  const canonical = normalizePassphrase(passphrase);
  if (canonical.length === 0) throw new TypeError('Phrase de passe vide');
  return utf8Encode(canonical);
}

/** Dérive une clé AES-GCM non exportable. Les octets intermédiaires sont effacés. */
async function deriveKey(passphrase, salt, params, usage) {
  const password = passphraseBytes(passphrase);
  let raw;
  try {
    raw = await argon2id()({
      password,
      salt,
      memorySize: params.memoryKiB,
      iterations: params.iterations,
      parallelism: params.parallelism,
      hashLength: KEY_LENGTH,
      outputType: 'binary',
    });
    return await webCrypto().subtle.importKey('raw', raw, { name: 'AES-GCM' }, false, [usage]);
  } finally {
    wipe(password);
    wipe(raw);
  }
}

function parseToken(token) {
  try {
    return parseMessage(fromBase64Url(String(token)));
  } catch (err) {
    if (err instanceof FormatError) throw new CipherError(err.code);
    throw new CipherError('INVALID_FORMAT');
  }
}

/**
 * Lit les paramètres d'un message sans rien calculer.
 * `costly` est vrai si le message demande nettement plus de calcul que
 * les réglages par défaut (l'interface demande alors confirmation).
 */
export function inspectMessage(token) {
  const { version, params } = parseToken(token);
  const costly =
    params.memoryKiB > ARGON2_PARAMS.memoryKiB * ARGON2_CONFIRM_FACTOR ||
    params.iterations > ARGON2_PARAMS.iterations * ARGON2_CONFIRM_FACTOR;
  return { version, params, costly };
}

/**
 * Chiffre des données d'un type donné et renvoie la chaîne base64url.
 * `data` n'est pas modifié ; la copie interne est effacée après usage.
 */
export async function encryptPayload(type, data, passphrase, params = ARGON2_PARAMS) {
  const payload = packPayload(type, data);
  try {
    const salt = randomBytes(SALT_LENGTH);
    const iv = randomBytes(IV_LENGTH);
    const header = buildHeaderV1({ params, salt, iv });
    const key = await deriveKey(passphrase, salt, params, 'encrypt');
    const ct = new Uint8Array(
      await webCrypto().subtle.encrypt(
        { name: 'AES-GCM', iv, additionalData: header, tagLength: 128 },
        key,
        payload,
      ),
    );
    const out = new Uint8Array(header.length + ct.length);
    out.set(header, 0);
    out.set(ct, header.length);
    return toBase64Url(out);
  } finally {
    wipe(payload);
  }
}

/**
 * Déchiffre une chaîne et renvoie { type, data, buffer }.
 * L'appelant doit effacer `buffer` (wipe) après usage.
 */
export async function decryptPayload(token, passphrase) {
  const message = parseToken(token);
  let plain;
  try {
    const key = await deriveKey(passphrase, message.salt, message.params, 'decrypt');
    plain = new Uint8Array(
      await webCrypto().subtle.decrypt(
        { name: 'AES-GCM', iv: message.iv, additionalData: message.header, tagLength: 128 },
        key,
        message.ciphertext,
      ),
    );
  } catch {
    throw new CipherError('DECRYPT_FAILED');
  }
  try {
    const { type, data } = unpackPayload(plain);
    return { version: message.version, type, data, buffer: plain };
  } catch {
    wipe(plain);
    throw new CipherError('DECRYPT_FAILED');
  }
}

/** Chiffre un texte (UTF-8). */
export async function encryptText(text, passphrase, params = ARGON2_PARAMS) {
  if (typeof text !== 'string') throw new TypeError('Texte attendu');
  const utf8 = utf8Encode(text);
  try {
    return await encryptPayload(PAYLOAD_TEXT, utf8, passphrase, params);
  } finally {
    wipe(utf8);
  }
}

/** Déchiffre un texte. */
export async function decryptText(token, passphrase) {
  const result = await decryptPayload(token, passphrase);
  try {
    if (result.type !== PAYLOAD_TEXT) throw new CipherError('WRONG_CONTENT_TYPE');
    try {
      return utf8Decode(result.data);
    } catch {
      throw new CipherError('DECRYPT_FAILED');
    }
  } finally {
    wipe(result.buffer);
  }
}

export { CURRENT_VERSION, normalizePassphrase };
