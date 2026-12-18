// Réglages de Cipherline. Modifier ici, nulle part ailleurs.

// Paramètres Argon2id utilisés pour CHIFFRER. Ils sont écrits dans chaque
// message : les changer n'empêche pas de relire les anciens messages.
export const ARGON2_PARAMS = Object.freeze({
  memoryKiB: 64 * 1024, // 64 Mio
  iterations: 3,
  parallelism: 1,
});

// Bornes acceptées au DÉCHIFFREMENT (protection contre un message piégé
// qui demanderait des paramètres démesurés et bloquerait l'appareil).
export const ARGON2_LIMITS = Object.freeze({
  maxMemoryKiB: 256 * 1024, // 256 Mio
  minIterations: 1,
  maxIterations: 10,
  minParallelism: 1,
  maxParallelism: 8,
});

// Au-delà de ce facteur par rapport à ARGON2_PARAMS, l'interface demande
// confirmation avant de lancer le calcul (message inhabituellement coûteux).
export const ARGON2_CONFIRM_FACTOR = 2;

// Phrase de passe
export const GENERATED_WORDS = 6; // mots proposés par le générateur
export const MIN_SCORE_WITHOUT_CONFIRMATION = 3; // « Bonne » ou mieux

// Interface
export const INACTIVITY_CLEAR_MS = 5 * 60 * 1000; // effacement auto après 5 min
export const CLIPBOARD_CLEAR_MS = 30 * 1000; // vidage du presse-papier après 30 s
export const MIN_PASSPHRASE_LENGTH = 8; // en dessous : refus
export const MAX_TEXT_BYTES = 64 * 1024 * 1024; // texte clair max (64 Mio)

// Partage par lien (<adresse de la page>#<message chiffré>)
// Au-delà de LINK_MAX_CHARS (lien complet), SMS, messageries et clients mail
// risquent de couper le lien : il n'est plus proposé par défaut.
export const LINK_MAX_CHARS = 2000;
// Au-delà, aucun lien n'est généré, même sur demande : fichier ou texte.
// Sert aussi de longueur maximale acceptée pour un lien reçu.
export const LINK_HARD_MAX_CHARS = 32 * 1024;

// Fichier chiffré (téléchargement et glisser-déposer)
export const FILE_NAME = 'message-chiffre.txt';
export const MAX_FILE_BYTES = 100 * 1024 * 1024; // un message de 64 Mio chiffré tient dedans

// Adresse officielle, rappelée au destinataire d'un lien avant qu'il tape
// la phrase (protection contre un faux site qui imiterait la page).
export const OFFICIAL_HOST = 'cipherline-rre.github.io';
