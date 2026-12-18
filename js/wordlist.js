// Liste de mots pour le générateur de phrases de passe.
//
// Règles : mots français courants, en minuscules, SANS accent ni cédille
// (une phrase dictée au téléphone doit s'écrire d'une seule façon), sans
// tiret, et en évitant les homophones (ver/verre/vert, pain/pin…).
// Les doublons éventuels sont retirés au chargement. Le nombre de mots
// détermine la robustesse : chaque mot tiré au hasard apporte log2(N) bits.

const RAW = `
abeille aboyer abricot acier acrobate agenda aigle aiguille albatros
alligator alpaga aluminium amande ambre ananas anguille antenne applaudir
argent argile armoire arroser artichaut artiste asperge aspirateur assiette
astronaute attraper auberge aubergine automne autruche aventurier avenue
avion avocat avril bague baguette baignoire balai balcon baleine balise
ballon bambou banane banjo banque banquier barbe barrage basilic bateau beige
beignet belette berger betterave beurre biche bijoutier billard bille biscuit
bison bivouac bizarre blaireau blanc bleu blues bobine boire bol bonbon
bondir bonnet botte boucher boucle bougie bouilloire boulanger boulangerie
boulevard boulon bourgeon boussole bouteille boutique bouton bowling boxe
bracelet branche bras bricoler brillant briller brioche brochet broder bronze
brosse brouette brouillard buffle bureau cabane cabestan cachalot cacher
cactus cadenas cahier caillou calendrier calme camion camper camping canal
canard cannelle canyon capitaine caramel caribou carillon carmin carotte
carpe carrefour carrosse carte carton cascade caserne casquette casserole
cassis castor ceinture cerise cerisier chacal chaise chalet chameau
champignon chanter chanteur chapeau charbon chariot  chaud chaussette
chaussure chemise chenille chercher cheval chevalier cheveu cheville
chevreuil   chouette chuchoter ciboulette cigale cigogne cirque
ciseaux citron citrouille clarinette clavier cloche clou clouer clown cobra
coccinelle cochon cocon colibri collier colline colorier concert concombre
condor confiture construire coquelicot coquillage corail corbeau corde
cornichon coton coude coudre couloir courgette courir couscous cousin coussin
couteau couverture crabe crapaud cravate crayon crevette crier criquet
cristal crocodile croissant cueillir cuir cuisine cuisiner cuisinier cuivre
cumin curieux curry cyan cyclisme cyclone cymbale danser danseur dauphin
dentelle dentiste dessiner diamant digue dimanche dinde disco docteur dodo
domino donjon dormir douche doux  dune empereur engrenage enveloppe
escalier escargot escrime explorateur explorer facteur falaise fanfare
farceur farine faucon fauteuil fenouil fermer fermier feuille ficelle figue
flotter  forgeron fourchette fourmi fragile fraise framboise frigo
frites froid fromage furet galet galoper gant garage gardien gardon gare
gaufre genou gentil gilet girafe gland glisser gomme gonfler gorille goujon
gouvernail goyave graine grange graver grelot grenade grenier grenouille
grillon grimper gris groseille guitare hamac hamster haricot harpe hermine
hibou hiver homard horloge horloger hublot humide igloo immense impasse
imprimante indigo infirmier inventer inventeur iris ivoire  jaguar jambe
janvier jardin jardiner jardinier jasmin jaune jazz jeudi jongleur jonquille
joue jouer journal joyeux judo juge juillet juin jumelles jungle jupe kaki
kangourou kayak kiwi koala lagon laine laitue lama lampe lancer  laurier
lavabo lavande laver lentille levier libellule librairie licorne lierre lilas
limace  livre lombric lotus loup loupe lourd loutre luge lundi lune lutin
lynx macareux magasin magenta magicien magique mairie malin mammouth manchot
mandarine manger mangue manteau maracas marais marathon marbre marcher mardi
marguerite marin marionnette marmite marmotte marraine marron mars marteau
matelas matin melon menton mercredi mercure merle mesurer meunier miauler
microscope midi miel minuit minuscule miroir moineau montagne montre moquette
morse morue moto mouche mouchoir mouette mouillage moule moulin moustache
moustique moutarde mouton muguet mulet musicien myrtille nager nain narval
natation navet nectarine neige nettoyer ninja noir noisette nombril notaire
nougat novembre nuage oasis ocre octobre ogre olive olivier omelette oncle
ongle onyx opale orage orange orchestre ordinateur oreille oreiller orgue
orque orteil osselet otarie ouragan ours ouvrir pagayer palais palmier panda
panier pantalon pantoufle papaye papillon paprika parapluie parasol parc
parfum parrain patin patiner peigne peindre peintre peluche percer perceuse
perche perle perroquet persil peuplier pharaon phare pharmacie phoque piano
pieuvre pigeon pilote piment pince pingouin pirate piscine pistache pivoine
pizza placard plafond plage plancher planter platane platine plier plomb
plonger pluie plume poche poignet pointu poire poireau poivre poivron polka
pomme pommier pompier poney porter poser potage potager potier potiron
poubelle pouce poule poulie poulpe pourpre pousser prairie praline prince
 printemps professeur prune pull puma puzzle pyramide quai quartier
quartz quiche racine radeau radiateur radio radis raisin ramer ramper ranger
rapide raquette rasoir refrain refuge renard repasser requin ressort rhubarbe
rideau rigolo risotto riz robe robinet robot rocher roi roller romarin rond
ronronner rosier rouge rouler ruban rubis rugby rugir rugueux ruisseau rumba
rythme sable sablier safran sage saison salade salon salsa samedi sandale
sandwich sanglier saphir sapin sardine satellite sauge saule saumon sauter
sauvage savane savon saxophone scooter sculpter sculpteur semer septembre
serpent serrure serviette siffler sifflet singe sirop skier soir soldat
 solide sombre sonnette sorcier souffler soupe sourcil sourire souris
stade stylo sucre surfer tablette tabouret tailler tailleur talon tambour
tango tapis tarte tasse tatou taupe taxi temple tennis terrasse  tilleul
timbre timide tirer tiroir titane toboggan tomate tonnerre topaze tornade
tortue toucan toupie tourner tournesol tournevis tracteur train trampoline
tramway triangle tricoter tricycle trompette trottinette trottoir trouver
truffe truite tulipe tunnel turquoise usine vache valise valse vanille
vautour velours vendredi ventilateur ventre verger veste viking village
vinaigre violet violette violon viser vison visser voguer voile voilier
voisin voiture volcan voler voyager voyageur wagon wasabi xylophone yak zinc
`;

export const WORDS = Object.freeze(
  [...new Set(RAW.split(/\s+/).filter((w) => /^[a-z]{3,11}$/.test(w)))],
);
