// Partage par lien : <adresse de la page>#<message chiffré>
//
// Le message chiffré est placé dans le fragment (après #), que le navigateur
// n'envoie jamais au serveur. Ce module ne touche pas au DOM : il est utilisé
// par l'interface et par les tests Node.
//
// La phrase de passe n'entre JAMAIS dans un lien : buildLink n'accepte qu'un
// message chiffré, validé comme tel.

import { LINK_MAX_CHARS, LINK_HARD_MAX_CHARS } from './config.js';
import { fromBase64Url } from './encoding.js';
import { parseMessage } from './format.js';

/** Lien invalide. Volontairement sans détail : un seul message pour l'utilisateur. */
export class LinkError extends Error {
  constructor() {
    super('INVALID_LINK');
    this.name = 'LinkError';
    this.code = 'INVALID_LINK';
  }
}

const TOKEN_PATTERN = /^[A-Za-z0-9_-]+$/;

/**
 * Vrai si `token` est un message chiffré complet et lisible (alphabet
 * base64url strict, sans blanc, version connue, structure cohérente).
 * Ne fait aucun calcul cryptographique.
 */
export function isValidToken(token, maxLength = LINK_HARD_MAX_CHARS) {
  if (typeof token !== 'string' || token.length === 0 || token.length > maxLength) return false;
  if (!TOKEN_PATTERN.test(token)) return false;
  try {
    parseMessage(fromBase64Url(token));
    return true;
  } catch {
    return false;
  }
}

/**
 * Construit le lien de partage. `base` est l'adresse de la page sans
 * fragment (origine + chemin) ; `token` le message chiffré, rien d'autre.
 */
export function buildLink(base, token) {
  if (typeof base !== 'string' || base === '' || base.includes('#')) {
    throw new TypeError('Adresse de base invalide');
  }
  if (!isValidToken(token, Infinity)) throw new TypeError('Message chiffré invalide');
  return `${base}#${token}`;
}

/**
 * Lit le fragment d'une adresse (`location.hash`, avec ou sans « # »).
 * Renvoie null s'il est vide, le message chiffré s'il est valide, et lève
 * une LinkError dans tous les autres cas (jamais une autre exception).
 */
export function parseFragment(hash) {
  if (typeof hash !== 'string') throw new LinkError();
  const fragment = hash.startsWith('#') ? hash.slice(1) : hash;
  if (fragment === '') return null;
  // Longueur vérifiée avant toute autre opération (pas de traitement coûteux).
  if (fragment.length > LINK_HARD_MAX_CHARS) throw new LinkError();
  if (!isValidToken(fragment)) throw new LinkError();
  return fragment;
}

/**
 * Choisit ce que l'interface propose après chiffrement, selon la longueur
 * du lien complet :
 *  - 'link'     : lien court, proposé en premier, texte en second ;
 *  - 'long'     : lien risqué, texte ou fichier, lien seulement sur demande ;
 *  - 'too-long' : texte ou fichier uniquement ;
 *  - 'none'     : pas de lien possible (page ouverte hors HTTPS).
 */
export function shareOptions(linkLength, limits = {}) {
  const max = limits.max ?? LINK_MAX_CHARS;
  const hardMax = limits.hardMax ?? LINK_HARD_MAX_CHARS;
  if (!Number.isInteger(linkLength) || linkLength <= 0) {
    return { mode: 'none', actions: ['copy-text', 'download'], forceLink: false };
  }
  if (linkLength <= max) {
    return { mode: 'link', actions: ['copy-link', 'copy-text'], forceLink: false };
  }
  if (linkLength <= hardMax) {
    return { mode: 'long', actions: ['copy-text', 'download'], forceLink: true };
  }
  return { mode: 'too-long', actions: ['copy-text', 'download'], forceLink: false };
}
