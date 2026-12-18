// Conversions d'octets, sans dépendance. Écrit à la main (et non avec
// Uint8Array.toBase64) pour fonctionner sur tous les navigateurs.

const ALPHABET =
  'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_';

const DECODE_TABLE = new Int16Array(128).fill(-1);
for (let i = 0; i < ALPHABET.length; i++) {
  DECODE_TABLE[ALPHABET.charCodeAt(i)] = i;
}

/** Octets -> base64url sans padding. */
export function toBase64Url(bytes) {
  const parts = [];
  const CHUNK = 3 * 8192; // multiple de 3 : pas de padding intermédiaire
  for (let start = 0; start < bytes.length; start += CHUNK) {
    const end = Math.min(start + CHUNK, bytes.length);
    let out = '';
    let i = start;
    for (; i + 2 < end; i += 3) {
      const n = (bytes[i] << 16) | (bytes[i + 1] << 8) | bytes[i + 2];
      out +=
        ALPHABET[(n >>> 18) & 63] +
        ALPHABET[(n >>> 12) & 63] +
        ALPHABET[(n >>> 6) & 63] +
        ALPHABET[n & 63];
    }
    const rest = end - i;
    if (rest === 1) {
      const n = bytes[i] << 16;
      out += ALPHABET[(n >>> 18) & 63] + ALPHABET[(n >>> 12) & 63];
    } else if (rest === 2) {
      const n = (bytes[i] << 16) | (bytes[i + 1] << 8);
      out +=
        ALPHABET[(n >>> 18) & 63] +
        ALPHABET[(n >>> 12) & 63] +
        ALPHABET[(n >>> 6) & 63];
    }
    parts.push(out);
  }
  return parts.join('');
}

/**
 * base64url -> octets. Les blancs (espaces, retours à la ligne) sont
 * ignorés ; tout autre caractère invalide déclenche une erreur.
 */
export function fromBase64Url(text) {
  if (typeof text !== 'string') throw new TypeError('base64url: texte attendu');
  const clean = text.replace(/[\s]+/g, '');
  const len = clean.length;
  if (len % 4 === 1) throw new RangeError('base64url: longueur invalide');
  const out = new Uint8Array(Math.floor((len * 3) / 4));
  let o = 0;
  let acc = 0;
  let bits = 0;
  for (let i = 0; i < len; i++) {
    const c = clean.charCodeAt(i);
    const v = c < 128 ? DECODE_TABLE[c] : -1;
    if (v < 0) throw new RangeError('base64url: caractère invalide');
    acc = (acc << 6) | v;
    bits += 6;
    if (bits >= 8) {
      bits -= 8;
      out[o++] = (acc >>> bits) & 0xff;
    }
    acc &= 0xffff; // évite le débordement de l'accumulateur
  }
  // Les bits restants (padding implicite) doivent être nuls : une seule
  // écriture valide par message.
  if (bits > 0 && (acc & ((1 << bits) - 1)) !== 0) {
    throw new RangeError('base64url: bits de fin non nuls');
  }
  return o === out.length ? out : out.subarray(0, o);
}

const encoder = new TextEncoder();

/** Texte -> UTF-8. */
export function utf8Encode(text) {
  return encoder.encode(text);
}

/** UTF-8 -> texte. Strict : un octet invalide déclenche une erreur. */
export function utf8Decode(bytes) {
  return new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(bytes);
}

/** Écrase un tableau d'octets avec des zéros (si possible). */
export function wipe(bytes) {
  if (bytes && typeof bytes.fill === 'function') {
    try {
      bytes.fill(0);
    } catch {
      /* tampon détaché : rien à faire */
    }
  }
}
