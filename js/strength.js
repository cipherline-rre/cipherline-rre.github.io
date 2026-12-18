// Estimation PRUDENTE de la robustesse d'une phrase de passe. Le but est
// d'encourager une phrase de mots tirés au hasard, pas de mesurer l'entropie
// exacte. En cas de doute, on sous-estime.
//
// Modèle : la phrase est découpée en morceaux. Chaque morceau vaut un nombre
// de bits selon ce qu'un attaquant essaierait en premier :
//  - mot de la liste du générateur : log2(taille de la liste) ;
//  - prénom, mot ou mot de passe courant : 5 bits ;
//  - petit mot (le, de, que…) : 1 bit ;
//  - autre mot : 11 bits au plus ;
//  - année (1900-2099) : 7 bits ; autres chiffres : 3,3 bits par chiffre ;
//  - leetspeak (P@ssw0rd) : ramené au mot d'origine, +2 bits ;
//  - suite au hasard de lettres, chiffres et symboles : 3 à 4 bits par caractère.

import { MIN_PASSPHRASE_LENGTH, MIN_SCORE_WITHOUT_CONFIRMATION } from './config.js';
import { WORDS } from './wordlist.js';
import { normalizePassphrase } from './passphrase.js';

export const LABELS = ['Très faible', 'Faible', 'Moyenne', 'Bonne', 'Excellente'];

const LIST_WORDS = new Set(WORDS);
const LIST_BITS = Math.log2(WORDS.length);

// Mots vides : n'apportent presque rien.
const STOPWORDS = new Set(
  `le la les l de des du d un une et en a au aux que qui qu tu je j il elle on nous vous ils
  mon ma mes ton ta tes son sa ses ne n pas plus mieux pour par sur dans avec sans ou mais
  ce c se s y est sont the of and to is my me i you it`.split(/\s+/),
);

// Prénoms, mots et mots de passe que tout attaquant essaie en premier.
const COMMON = new Set(
  `password motdepasse azerty qwerty bonjour salut soleil amour jetaime iloveyou chouchou
  doudou loulou bebe cherie cheri coeur princesse football marseille paris lyon toulouse
  nice nantes bordeaux lille france secret admin welcome dragon master monkey shadow
  sunshine letmein maman papa mamie papi mamy papy famille enfant bisou bisous chocolat
  nicolas thomas lucas hugo louis gabriel jules arthur adam leo raphael noah paul jean pierre
  michel philippe alain patrick christophe julien david sebastien antoine maxime alexandre
  emma jade louise alice chloe lea manon camille sarah ines lina rose anna julie marie
  sophie nathalie isabelle sylvie catherine christine sandrine celine aurelie laura
  pauline clara zoe mia lola eva juliette charlotte lucie mathilde margaux elise
  bleus allez olympique psg om real barca`.split(/\s+/),
);

const LEET = { 0: 'o', 1: 'i', 3: 'e', 4: 'a', 5: 's', 7: 't', 8: 'b', '@': 'a', $: 's', '!': 'i', '€': 'e' };
const SEQUENCES = /^(?:0?123456789?0?|abcdef?g?h?|azerty(?:uiop)?|qwerty(?:uiop)?|aze|qsd|wxc)/;

function deburr(s) {
  return s.normalize('NFD').replace(/\p{M}/gu, '').toLowerCase();
}

function charClasses(s) {
  let classes = 0;
  if (/\p{Ll}/u.test(s)) classes++;
  if (/\p{Lu}/u.test(s)) classes++;
  if (/\p{Nd}/u.test(s)) classes++;
  if (/[^\p{L}\p{Nd}]/u.test(s)) classes++;
  return classes;
}

function wordBits(word) {
  const w = deburr(word);
  if (w.length === 0) return 0;
  if (STOPWORDS.has(w)) return 1;
  if (COMMON.has(w) || SEQUENCES.test(w)) return 5;
  if (LIST_WORDS.has(w)) return LIST_BITS;
  const distinct = new Set(w).size;
  if (distinct <= 2) return Math.min(w.length, 4);
  return Math.min(w.length * 2.5, 11);
}

function digitsBits(d) {
  if (/^(19|20)\d\d$/.test(d)) return 7; // année
  if (/^(\d)\1*$/.test(d) || SEQUENCES.test(d)) return 3;
  return Math.min(d.length * 3.3, 40);
}

function tokenBits(token) {
  // 1. Mot simple
  if (/^\p{L}+$/u.test(token)) return wordBits(token);
  // 2. Nombre seul
  if (/^\d+$/.test(token)) return digitsBits(token);
  // 3. Mot (éventuellement en leetspeak) + chiffres + symboles :
  //    Lucas2010, Marseille13!, P@ssw0rd!2024 -> mot + année + symbole
  const [, base, digits, tail] = token.match(/^(.*?)(\d*)([^\p{L}\d]*)$/u);
  const lower = base.toLowerCase();
  const plain = Array.from(lower, (c) => LEET[c] || c).join('');
  if (plain.length >= 3 && /^\p{L}+$/u.test(plain)) {
    return (
      wordBits(plain) +
      (plain !== lower ? 2 : 0) +
      (digits ? digitsBits(digits) : 0) +
      (tail ? 3 : 0)
    );
  }
  // 4. Suite quelconque
  const chars = Array.from(token);
  const distinct = new Set(chars).size;
  if (distinct <= 2) return Math.min(chars.length, 4);
  return chars.length * (charClasses(token) >= 3 ? 4 : 3);
}

const SEPARATORS = /[\s\-_.,;:?'"/\\|+*()[\]{}&]+/u;

/**
 * @returns {{score:number,label:string,bits:number,words:number,tooShort:boolean,
 *            weak:boolean,hints:string[]}}
 */
export function assessPassphrase(passphrase) {
  const p = normalizePassphrase(typeof passphrase === 'string' ? passphrase : '');
  const length = Array.from(p).length;
  const tokens = p.split(SEPARATORS).filter(Boolean);
  const unique = [...new Set(tokens.map((t) => t.toLowerCase()))];
  const words = unique.filter((t) => /\p{L}{3,}/u.test(t)).length;

  let bits = unique.reduce((sum, t) => sum + tokenBits(t), 0);
  bits = Math.min(bits, length * 6); // jamais plus que la longueur brute ne permet

  let score;
  if (bits < 30) score = 0;
  else if (bits < 45) score = 1;
  else if (bits < 55) score = 2;
  else if (bits < 70) score = 3;
  else score = 4;

  const tooShort = length < MIN_PASSPHRASE_LENGTH;
  if (tooShort) score = 0;

  const hints = [];
  if (tooShort) hints.push(`Au moins ${MIN_PASSPHRASE_LENGTH} caractères sont nécessaires.`);
  if (score < MIN_SCORE_WITHOUT_CONFIRMATION) {
    hints.push('Le plus sûr : cliquez sur « Proposer un mot de passe » (6 mots tirés au hasard).');
    if (/\d/.test(p)) hints.push('Prénoms, dates et années se devinent facilement.');
    if (unique.length < tokens.length) hints.push('Évitez de répéter les mêmes mots.');
  }

  return {
    score,
    label: LABELS[score],
    bits: Math.round(bits),
    words,
    tooShort,
    weak: score < MIN_SCORE_WITHOUT_CONFIRMATION,
    hints,
  };
}
