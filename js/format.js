// Format binaire versionné des messages chiffrés. Spécification : docs/FORMAT.md
//
// Chaque version a son lecteur. Un lecteur n'est jamais supprimé, pour que
// les messages déjà envoyés restent lisibles.

import { ARGON2_LIMITS } from './config.js';

export const CURRENT_VERSION = 1;

export const SALT_LENGTH = 16;
export const IV_LENGTH = 12;
export const TAG_LENGTH = 16;
export const KEY_LENGTH = 32;

/** Types de contenu (premier octet du contenu chiffré). */
export const PAYLOAD_TEXT = 0x01;
export const PAYLOAD_FILE = 0x02; // réservé (phase 2)

/** Erreur de format : la chaîne n'est pas un message lisible. */
export class FormatError extends Error {
  constructor(code) {
    super(code);
    this.name = 'FormatError';
    this.code = code; // 'INVALID_FORMAT' | 'UNSUPPORTED_VERSION'
  }
}

// ---- Version 1 ------------------------------------------------------------

const V1_HEADER_LENGTH = 1 + 4 + 4 + 1 + SALT_LENGTH + IV_LENGTH; // 38

function checkArgon2Params({ memoryKiB, iterations, parallelism }) {
  const L = ARGON2_LIMITS;
  return (
    Number.isInteger(memoryKiB) &&
    Number.isInteger(iterations) &&
    Number.isInteger(parallelism) &&
    parallelism >= L.minParallelism &&
    parallelism <= L.maxParallelism &&
    iterations >= L.minIterations &&
    iterations <= L.maxIterations &&
    memoryKiB >= 8 * parallelism &&
    memoryKiB <= L.maxMemoryKiB
  );
}

/** Construit l'en-tête v1 (qui sert aussi d'AAD pour AES-GCM). */
export function buildHeaderV1({ params, salt, iv }) {
  if (!checkArgon2Params(params)) throw new RangeError('Paramètres Argon2 hors bornes');
  if (salt.length !== SALT_LENGTH || iv.length !== IV_LENGTH) {
    throw new RangeError('Sel ou IV de mauvaise taille');
  }
  const header = new Uint8Array(V1_HEADER_LENGTH);
  const view = new DataView(header.buffer);
  view.setUint8(0, 1);
  view.setUint32(1, params.memoryKiB, false);
  view.setUint32(5, params.iterations, false);
  view.setUint8(9, params.parallelism);
  header.set(salt, 10);
  header.set(iv, 10 + SALT_LENGTH);
  return header;
}

function parseV1(bytes) {
  // Le contenu chiffré fait toujours au moins 64 octets (bourrage).
  if (bytes.length < V1_HEADER_LENGTH + 64 + TAG_LENGTH) {
    throw new FormatError('INVALID_FORMAT');
  }
  // La taille du contenu est toujours un résultat de paddedLength : un
  // message coupé (copie ou lien incomplet) est détecté ici, sans calcul.
  if (!isPaddedLength(bytes.length - V1_HEADER_LENGTH - TAG_LENGTH)) {
    throw new FormatError('INVALID_FORMAT');
  }
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const params = {
    memoryKiB: view.getUint32(1, false),
    iterations: view.getUint32(5, false),
    parallelism: view.getUint8(9),
  };
  if (!checkArgon2Params(params)) throw new FormatError('INVALID_FORMAT');
  return {
    version: 1,
    kdf: 'argon2id',
    cipher: 'AES-256-GCM',
    params,
    header: bytes.subarray(0, V1_HEADER_LENGTH),
    salt: bytes.subarray(10, 10 + SALT_LENGTH),
    iv: bytes.subarray(10 + SALT_LENGTH, V1_HEADER_LENGTH),
    ciphertext: bytes.subarray(V1_HEADER_LENGTH),
  };
}

// ---- Contenu chiffré : type, longueur, données, bourrage -------------------
//
//   [type 1 o][longueur des données 4 o, big-endian][données][zéros]
//
// Le bourrage cache la longueur exacte du secret : un code de 4 chiffres et
// un IBAN donnent un message de même taille.

const ENVELOPE_HEADER = 5;
const MIN_PADDED = 64;

/**
 * Taille après bourrage (algorithme « Padmé ») : au moins 64 octets, puis
 * arrondi qui ne révèle que l'ordre de grandeur (surcoût ≤ 12 %).
 */
export function paddedLength(n) {
  if (n <= MIN_PADDED) return MIN_PADDED;
  const e = Math.floor(Math.log2(n));
  const s = Math.floor(Math.log2(e)) + 1;
  const step = 2 ** (e - s);
  return Math.ceil(n / step) * step;
}

/** Vrai si `n` est une taille que paddedLength peut produire. */
export function isPaddedLength(n) {
  return Number.isInteger(n) && n >= MIN_PADDED && paddedLength(n) === n;
}

/** Construit le contenu à chiffrer. `data` n'est pas modifié. */
export function packPayload(type, data) {
  const total = paddedLength(ENVELOPE_HEADER + data.length);
  const out = new Uint8Array(total); // zéros = bourrage
  out[0] = type;
  new DataView(out.buffer).setUint32(1, data.length, false);
  out.set(data, ENVELOPE_HEADER);
  return out;
}

/** Lit le contenu déchiffré. Lève une RangeError s'il est incohérent. */
export function unpackPayload(plain) {
  if (plain.length < ENVELOPE_HEADER) throw new RangeError('contenu trop court');
  const view = new DataView(plain.buffer, plain.byteOffset, plain.byteLength);
  const length = view.getUint32(1, false);
  const end = ENVELOPE_HEADER + length;
  if (end > plain.length) throw new RangeError('longueur incohérente');
  for (let i = end; i < plain.length; i++) {
    if (plain[i] !== 0) throw new RangeError('bourrage non nul');
  }
  return { type: plain[0], data: plain.subarray(ENVELOPE_HEADER, end) };
}

// ---- Registre des versions ------------------------------------------------

const READERS = new Map([[1, parseV1]]);

/** Lit un message binaire, quelle que soit sa version connue. */
export function parseMessage(bytes) {
  if (!(bytes instanceof Uint8Array) || bytes.length < 1) {
    throw new FormatError('INVALID_FORMAT');
  }
  const reader = READERS.get(bytes[0]);
  if (!reader) {
    // 0x00 ne sera jamais une version : c'est une chaîne mal copiée.
    throw new FormatError(bytes[0] === 0 ? 'INVALID_FORMAT' : 'UNSUPPORTED_VERSION');
  }
  return reader(bytes);
}
