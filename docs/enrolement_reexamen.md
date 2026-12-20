# enrolement_reexamen.md — « l'enrôlement natif est muré par l'ACM » : réexamen après le match natif

2026-12-20 — sceptique (lecture seule : aucun matériel, aucun sudo, aucun outil lancé, rien de commité).
Convention : **VU** = lu dans une trace ou un log (fichier + ligne) ; **DÉDUIT** ; **INCONNU**. Rien ici n'est `vérifié`.
Limites : pas de shell, donc aucun sha recalculé (les sha8 cités sont ceux écrits par le traceur dans `sep.log`).
Aucun tampon OOL de `~/hv-capture-bit2/ool/` n'a été ouvert ; aucun octet de credential ou de secret n'est cité.

## 0. Verdict

**Le mur ACM de l'enrôlement est À RETESTER. Il n'est ni confirmé ni tombé.**

- Les deux seuls `0x03` jamais envoyés en natif (J6a, J26) ont reçu **le même code `1`** que le `0x09` d'avant cette
  nuit, et ils sont partis dans un état encore plus pauvre que celui où le match échouait (§1).
- Aucun `0x03` n'a jamais été envoyé dans l'état où le match marche (catacombe importée, `0x71`, keybag macOS -501
  chargé, lockState `0x0228`, SAVE acquittés). La conclusion « mur ACM » repose donc sur n=2 runs confondus avec la
  précondition d'état, plus des reverses qui disent tous « décision SEPOS, non lisible hors-ligne ».
- Mais rien ne montre non plus que le `0x03` passe sans credential : sous macOS, 2/2 `0x03` sont précédés (72 ms et
  436 ms) d'un `verify_secret` réussi portant les mêmes 16 o (§2). État et credential sont confondus, exactement
  comme A et B l'étaient pour le match.
- Fait nouveau contre le plan H2 tel que posé : **`~/hv-capture-bit2` ne contient aucun `verify_secret` réussi** (§3).

## 1. Les expériences matérielles d'enrôlement déjà faites

Il n'y en a que **deux** qui ont envoyé un `0x03`. J18 n'a jamais tourné (aucun dossier `logs/*j18*` ; journal
l.3911 « rien lancé »). J20 à J29 n'envoient aucun `0x03` : ce sont des essais EP 0x12 / EP 0x0a.

| | J6a — 2026-11-22 23:04 | J26 — 2026-12-08 01:39 |
|---|---|---|
| log | `logs/20261122-230441_j6a-enroll-start/` | `logs/20261208-013915_j26-native-enroll-probe/` |
| `allow_sks` | aucun (EP 0x12 jamais ouvert) | 17 (`allow_sbio_bio=2`) |
| époque servie | store natif, seal frais (12 SAVE acquittés au boot, `kernel.log` l.98-145) | store natif chaîné `sepd-run-20261122-230441` |
| keybag | aucun | natif créé dans le run (`create` → `copy` → `make_system` → `change_lock_state` cible 0), uid 1000, notif EP 0x12 `TAG 0x00 DATA 0xfffffc18` (`run.log` l.299) |
| `device_state_transition` 0x18 | non | **non** |
| catacombe `0x6d` | non | **non** |
| `0x71` biolockout | non | **non** |
| lockState EP 0x08 de l'uid | aucune notif (seul `TAG 0x04`) | **aucune notif** (seul `TAG 0x04`, `kernel.log` l.387) : uid sans gabarit, donc état non observable |
| SAVE | acquittés (boot) | ACK autorisé, **0 SAVE reçu** (`run.log` l.375) |
| `0x03` envoyé | 68 o à zéro (tokenLength 0) | trame fidèle 13.7.8 : uid 1000, usingAuthToken 0, tokenLength 0x10, 16 o de sonde |
| réponse | `TAG 0xff`, B8 `+0x10 = 01` (`run.log` l.311) | `TAG 0xff`, B8 `+0x10 = 01` (`run.log` l.269), en ~3 ms |

Points VU :
- **J6a a rendu code 1 lui aussi.** Le journal (l.2708) dit « lecture du code d'erreur : aucune » ; le dump montre
  `+0x10 = 01000000`. Donc code 1 avec une charge nulle sans keystore, et code 1 avec une charge fidèle sous keybag
  déverrouillé : **le code ne distingue pas** « forme », « credential » et « état ».
- Le même code 1 sortait du `0x09` à lockState `0x0015`/`0x0011` (3 runs) et a disparu à `0x0228` + SAVE acquittés.
- J26 n'a aucune des quatre briques qui ont débloqué le match : pas de catacombe, pas de `0x71`, pas de `0x18`,
  pas le keybag utilisateur macOS (un keybag SYSTEM natif sans secret).

DÉDUIT :
- L'argument du log J26 (« trame byte-exact, donc refus de POLITIQUE = credential ») ne tient plus tel quel :
  « politique » couvre aussi bien l'état de l'uid que le credential. Le même raisonnement, appliqué au `0x09`
  (« `0x06` sans jeton, donc D6 »), s'est révélé faux cette nuit.
- **Oui, le refus J26 peut s'expliquer par la même précondition manquante que le code 1 du match.** Ce n'est pas
  prouvé : dans J26 l'état « déverrouillé depuis le boot » de l'uid 1000 est INCONNU (pas de notif), pas « absent ».

INCONNU :
- Si un uid sans gabarit peut avoir le bit `0x0200` côté SEP. Sous macOS (ENR), l'uid 0x1f6 n'a **aucune** notif
  lockState avant la 7e pose ; la première série est `0x0004` → `0x0200` → `0x0208` (`sep.log` l.6325-6335).
- Les `-5` / `-13` de J21, J22, J27, J28 sont partis avec `@0x58 = 0xfffffffffffffc18`
  (`logs/20261207-123526_j22-native-enroll-nocs/kernel.log` l.373), lecture du champ antérieure à celle du 19/12
  (`@0x58` = constante par processus, journal l.5034 et l.5076). Les codes diffèrent du `-11` BadArgument, donc
  probablement sans rapport, mais ce n'est pas contrôlé. Et ces essais visaient un keybag natif SANS secret : ils
  ne disent rien d'un `verify_secret` contre le keybag macOS -501, qui se charge en natif depuis le 20/12 00:44.

## 2. Ce que fait macOS au moment du `0x03` (captures 13.7.8, seules existantes)

`traces/20261206-012002_hv-13_7_8-newacct-keybag-enroll/sep.log` (ENR) et `…015145_hv-13_7_8-2nd-finger/sep.log` (2F).

VU :
- **Le `0x03`** (ENR l.6003, seq 3329, `003329_08_A.bin`) : 0x44 o, flags 0, userID, usingAuthToken 0, tokenLength
  0x10, 16 o. Réponse `TAG 0xfc` en 4,5 ms. Même forme en 2F (l.3897).
- **Le `verify_secret` 0x8c n'est pas celui du login** : il précède le `0x03` de **72 ms** en ENR (l.5987, seq 3319,
  PARAM 0, réponse 0x60 o) et de 436 ms en 2F (l.3865 ; un autre à l.3825). C'est la demande de mot de passe des
  Réglages. Le journal (l.4750 « au LOGIN ») est à corriger sur ce point. L'égalité d'octets entre les 16 o du
  `verify_secret` et ceux du `0x03` est rapportée par les reverses (`acm_token.md` §7.2) ; je ne l'ai pas recontrôlée.
- **Au login, le `verify_secret` échoue toujours** : forme 0x7c (0x10 o de moins, donc sans les 16 o — DÉDUIT des
  longueurs), réponse `PARAM 0xff`. 6 boots sur 6 : ENR l.898, 2F l.1020, delete-pwd l.880, `~/hv-capture-bit2`
  l.627, `~/hv-capture-l6` l.807, `~/hv-capture-l4` l.726. Le login passe par `fv_unwrap_vek` (0x41, 0x1c8 o,
  PARAM 0) puis la chaîne keybag. C'est cohérent avec cette nuit : `0x0228` s'obtient sans `verify_secret`.
- **lockState au `0x03`** : en 2F, `0x0228` pour l'uid 0x1f6 (l.3869), notifié 2 ms après la réponse de chaque
  `verify_secret` 0x8c réussi (3/3 : l.2111, l.3829, l.3869). En ENR, aucune notif (uid sans gabarit) ; le keybag
  -502 est ouvert depuis le login (l.940-942).
  **`0x0228` est exactement l'état que le natif atteint après la chaîne keybag.**
- Entre `verify_secret` et `0x03` : 4 mots EP 0x0a (DATA 0) et 2× sbio `0x7c` (GetBioDeviceList) ; après : `0x7d`.
- **Aucun mot EP 0x13 entre le `0x03` et la fin de la 7e pose** (ENR : rien entre l.2194 et l.6383). Les SAVE
  n'arrivent qu'avec `0x6c`/`0x37`. Un `0x03` seul ne fait donc pas avancer l'époque (13.7.8, n=1).
- Côté kext (`source: kext`, `native_enroll_sensor.md` §7.2) : `commandStartEnroll` lit le bit 0 des flags et relaie
  les 0x44 o tels quels. Il ne lit ni `usingAuthToken` ni le jeton.

DÉDUIT :
- **Variante sans jeton prévue par le kext : il n'y en a pas besoin, le kext ne contrôle rien.** Il n'existe pas de
  chemin « token-less » construit par macOS (l'espace utilisateur met toujours 16 o), mais rien côté AP n'interdit
  tokenLength 0. La phrase de `match_relay_spec.md` §7.6 point 3 (« aucun chemin token-less, mur matériel prouvé
  J26/J27/J28/J29/J20 ») est trop forte : J26 a envoyé 16 o non nuls dans un mauvais état, J29 était une erreur
  d'argument (corrigée le 20/12), J20 concerne EP 0x0a, J27/J28 un keybag sans secret.
- D'où vient le credential : 16 o choisis par l'AP (objet ACM local, `native_credentialset.md` §2), enregistrés
  côté SEP par le `verify_secret` 0x8c qui porte aussi le secret de 6 o (mot de passe, en clair d'après le journal
  l.4808). Le SEP peut donc comparer les 16 o du `0x03` à ceux du dernier `verify_secret` réussi.

INCONNU : ce que le SEP contrôle réellement au `0x03` ; la séquence d'enrôlement 13.5 (jamais capturée) ; si le
SEPOS chargé en natif attend la structure 13.7.8 (0x44 o). Contrôle hors matériel possible : `inLen` de
`commandStartEnroll` dans le noyau 13.5 (déjà utilisé le 19/12, journal l.5031).

## 3. Hypothèses

| | H1 — état seul | H2 — credential issu d'un `verify_secret` de la session | H3 — mur ACM réel (session d'audit / scrd) |
|---|---|---|---|
| énoncé | `0x03` accepté dès lockState `0x02xx`, 16 o quelconques ou absents | il faut un `verify_secret` PARAM 0 portant les mêmes 16 o, dans le même boot | il faut en plus un contexte ACM vivant |
| VU pour | code 1 identique au `0x09` d'avant ; J6a et J26 hors état ; les poses `0x06` d'enrôlement sont déjà sans jeton (7× 0x97, `match_code1_diff.md` §4) ; `kc_wrap` classe 7 accepté sans rien (J24/J25) | 2/2 `0x03` macOS suivent de moins de 0,5 s un `verify_secret` 0x8c aux mêmes 16 o ; ce `verify_secret` n'a pas d'autre raison d'être visible | mots EP 0x0a autour du `verify_secret` ; chaînes ACM « passcode must be set » |
| VU contre | macOS n'envoie jamais de `0x03` sans ce `verify_secret` : 0 observation | aucune : jamais testé en natif contre un keybag qui porte un secret | le kext n'appelle pas l'ACM pour `0x03` ; les mots EP 0x0a ont DATA 0 ; le match, annoncé muré par le même objet, ne l'était pas |
| statut | hypothèse, testable tout de suite | hypothèse, testable après H1 | hypothèse par défaut si H1 et H2 échouent |

**Rejouer le `verify_secret` de `~/hv-capture-bit2` : non.** VU dans son `sep.log` : un seul `TAG 0x21` de toute la
capture, l.627, seq 585, **0x7c o**, sha8 traceur `e26c59d2`, fichier `ool/000585_12_A.bin` présent, et **macOS
lui-même reçoit `PARAM 0xff`** (l.629). Il n'y a ni forme 0x8c ni credential. Le mot de passe du login est passé
par `fv_unwrap_vek` (l.589, seq 560, 0x1c8 o, sha8 `4e4d5721`, `ool/000560_12_A.bin` présent). Même constat pour
L4 et L6. **Il n'existe aucun `verify_secret` réussi pour l'installation 13.5 / uid 501.** Les seuls 0x8c PARAM 0
sont en 13.7.8 / uid 502, époque effacée (journal l.4793).

Ce qui reste possible pour H2 :
- (a) construire le `verify_secret` en natif (forme 0x8c connue, `sks-setenv` sait l'émettre depuis J21) contre le
  keybag -501 chargé par la chaîne, avec le mot de passe saisi au clavier au moment du run et 16 o choisis par nous.
  C'est ce que fait macOS. Le mot de passe transite : jamais journalisé, jamais stocké, décision d'Albert.
- (b) capturer un 0x8c au prochain DFU (enrôlement sous hyperviseur). Le rejouer revient au même que (a).

## 4. L'expérience la moins chère qui tranche H1

**E1 = `pending/mk27_save_ack_match_go.sh` inchangé jusqu'au `0x70`, puis UN `0x03` de sonde, sans pose.**

1. Run mk27 normal depuis le dernier store (`FROM_STORE=state/store-linux-20261220-020333`), doigt enrôlé : verdict
   `0x09`, `0x0b`, `0x70`, `biolockout_after.bin`, 5 SAVE acquittés. C'est l'état éprouvé 3 fois.
2. **Fermer la fenêtre d'ACK** (nouveau : tout SAVE reçu ensuite = Halt sans ACK). Le store de travail est alors
   figé dans l'état d'un run mk27 réussi.
3. Envoyer un `0x03` : flags 0, uid 0x1f5, usingAuthToken 0, tokenLength 0x10, les 16 o de sonde de J26.
4. Lire la réponse. `TAG 0xfc` : envoyer `0x0b` tout de suite et s'arrêter. `TAG 0xff` : noter le code. Aucune
   pose, aucun `0x23`/`0x06`/`0x08`, aucun `0x6c`/`0x37`.

Une seule variable par rapport à J26 : l'état. Attendu si H1 vraie : `TAG 0xfc`. Si fausse : `TAG 0xff` (code 1 ou
autre) ; H2 et H3 restent, et E2 les sépare.

**E2 (seulement si E1 refuse)** : même run, avec avant le `0x03` un `verify_secret` 0x8c natif sur le handle
`0xfffffe0b` (voie (a) du §3), puis le `0x03` aux mêmes 16 o. `verify_secret` PARAM 0 puis `0x03` `0xfc` : H2.
PARAM 0 puis `0xff` : H3, le mur est réel. PARAM ≠ 0 : noter le code ; l'expérience ne tranche pas.

Classe : niveau noyau neuf (`0x03` combiné à `allow_sks=25`, fermeture de fenêtre), script neuf, donc `pending/` +
go d'Albert. EXPÉRIENCE HUMAINE : une pose du doigt enrôlé, reboot avant et après. E2 ajoute la saisie du mot de passe.

Risques :
- **Gabarit actuel** : la catacombe vit dans `state/catacomb-bhv` et n'est modifiée que par `0x6c`/`0x37`, que E1
  n'envoie pas. Le gabarit entre dans le SEP au plus tôt à la 7e pose (ENR l.6327). Risque jugé faible. INCONNU :
  l'effet d'un `0x03` accepté puis annulé par `0x0b` sans aucune pose (jamais vu sous macOS).
- **Époque** : sous macOS le `0x03` n'émet aucun mot EP 0x13 (§2). Si le SEP natif émettait un SAVE, il serait
  refusé (fenêtre fermée) ; un SAVE refusé a laissé l'époque resservable 3 fois (J32, mk25, mk26).
- **Compteur d'échecs** : INCONNU si un `0x03` refusé compte. J6a et J26 n'ont rien montré, mais sans HRLB. Le HRLB
  resservi au boot suivant est celui rendu avant la sonde.
- **Pas de retour arrière** : une copie du store protège d'une erreur de fichier, pas d'un changement d'état du
  SEP. Le vrai filet reste DFU + ré-enrôlement macOS + capture HV.

Sauvegardes avant E1 : `git push` ; dernier store et `state/catacomb-bhv` copiés sur le PC, sha vérifiés (je n'ai
pas pu contrôler que la catacombe y est) ; les 5 corps de la chaîne keybag et le `sep.log` de `~/hv-capture-bit2`
copiés hors du Mac. L'image LUKS à froid n'est utile que si un DFU est envisagé.

**Faut-il attendre le prochain DFU ? Non pour E1 et E2, oui pour un enrôlement réel.** E1 n'a besoin d'aucune
donnée macOS nouvelle et ne touche ni catacombe ni époque. En revanche, si le `0x03` passe, enchaîner les poses
demande la séquence 13.5 (jamais capturée), écrit une catacombe neuve et avance l'époque : à ne tenter qu'après
la capture d'enrôlement 13.5 sous hyperviseur (`besoins_avant_ack.md` §6.2). Y ajouter : tampons A de l'EP 0x12
pendant la demande de mot de passe des Réglages (le 0x8c), et relever la notif lockState qui suit.

## 5. Ce qu'il ne faut pas conclure

- Pas « le mur est tombé » : 0 `0x03` natif accepté à ce jour.
- Pas « le mur tient » : 0 `0x03` natif envoyé dans le bon état.
- Si E1 rend `TAG 0xfc`, cela prouve l'entrée en mode enrôlement, pas l'enrôlement : les poses, `0x08`, le `0x27`
  (qui porte aussi les 16 o, ENR l.6407) et la persistance `0x6c`/`0x37` restent chacun à prouver.
- Corrections à reporter par l'analyste (je n'écris que ce fichier) : journal l.2708 (J6a a bien un code, 1) ;
  journal l.4750 (`verify_secret` 0x8c = Réglages, pas login) ; `match_relay_spec.md` §7.6 point 3 ;
  `ETAT.md` l.32 et `besoins_avant_ack.md` §5 (« mur 0x03/ACM » : hypothèse, pas fait).
