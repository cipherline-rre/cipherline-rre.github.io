// Normalisation et génération des phrases de passe.

import { WORDS } from './wordlist.js';
import { GENERATED_WORDS } from './config.js';

/**
 * Forme canonique d'une phrase, utilisée pour dériver la clé (docs/FORMAT.md).
 * Une même phrase tapée sur PC, Mac, iPhone ou Android donne ainsi les mêmes
 * octets :
 *  1. Unicode NFC (« é » composé ou décomposé) ;
 *  2. apostrophes typographiques -> ' ; guillemets -> " ; tirets -> - ;
 *     points de suspension -> ... (ponctuation « intelligente » des téléphones) ;
 *  3. tout blanc (espace, insécable, tabulation, retour à la ligne) répété
 *     -> une seule espace ; blancs de début et de fin retirés.
 * La casse n'est PAS modifiée.
 */
export function normalizePassphrase(passphrase) {
  return String(passphrase)
    .normalize('NFC')
    .replace(/[‘’‚‛′ʼ`´]/g, "'")
    .replace(/[“”„‟″«»]/g, '"')
    .replace(/[‐-―−]/g, '-')
    .replace(/…/g, '...')
    .replace(/\s+/gu, ' ')
    .trim();
}

/** Entier aléatoire uniforme dans [0, n), sans biais (rejet). */
function randomIndex(n) {
  const limit = Math.floor(0x100000000 / n) * n;
  const buf = new Uint32Array(1);
  for (;;) {
    globalThis.crypto.getRandomValues(buf);
    if (buf[0] < limit) return buf[0] % n;
  }
}

/** Phrase de `count` mots DIFFÉRENTS tirés au hasard dans la liste intégrée. */
export function generatePassphrase(count = GENERATED_WORDS) {
  const pool = WORDS.slice();
  const words = [];
  for (let i = 0; i < count; i++) {
    const j = randomIndex(pool.length);
    words.push(pool[j]);
    pool[j] = pool[pool.length - 1];
    pool.pop();
  }
  return words.join(' ');
}

/** Robustesse (bits) d'une phrase produite par generatePassphrase. */
export function generatedBits(count = GENERATED_WORDS) {
  let bits = 0;
  for (let i = 0; i < count; i++) bits += Math.log2(WORDS.length - i);
  return bits;
}
