# sbio (EP 0x08) — la séquence RÉELLE de match/enrôlement sur le fil (traces hyperviseur), et le rôle de l'ACM

2026-12-07 — analyste. But : extraire des **captures matérielles** la séquence réelle d'un match Touch ID
« pour déverrouillage » et d'un enrôlement, pour trancher la question décisive du pivot VÉRIFICATION :
**un match-de-déverrouillage exige-t-il un contexte ACM créé dans la session, ou le keybag + un jeton porté
passivement suffisent-ils ?** Lecture seule sur `traces/` ; aucune clé/secret extrait ; rien n'est `vérifié` ici
(aucune expérience native). Source des octets = trace (OOL). Les **noms d'opérations** sont `source: kext`.

**Convention.** `VU` = lu directement dans la trace (fichier `sep.log` + ligne, ou buffer OOL + offset).
`INTERPRÉTÉ` = déduit. `INCONNU` = non déterminable depuis ces captures.

## Sources

| étiq | dossier | SEP | remarque |
|---|---|---|---|
| **ENR** | `traces/20261206-012002_hv-13_7_8-newacct-keybag-enroll` | **13.7.8** | enrôlement complet : compte neuf « anjali » uid 502, keybag, 1 doigt ; marks 00..07 ; OOL présent |
| **F2** | `traces/20261206-015145_hv-13_7_8-2nd-finger` | **13.7.8** | 2e doigt (même uid 502) ; OOL présent |
| **DEL** | `traces/20261206-021229_hv-13_7_8-delete-pwd` | **13.7.8** | suppression doigt 2 ; OOL présent |
| C3 | `traces/20261107-035930_c3-touchid` | 13.5 | 8 déverrouillages doigt + 12 refus (sans OOL) ; référence historique |

> **13.7.8 = la version EXACTE du SEP qu'on pilote en natif.** Les sections A-E privilégient donc ENR/F2.
> C3 (13.5) sert de recoupement.

> **⚠️ LIMITE DE CAPTURE DÉCISIVE (VU dans l'en-tête de `sep.log`) :** le tracer n'a enregistré les buffers OOL
> que pour **EP 0x08 et EP 0x12** (`ool=on(eps=0x08,0x12,…)`). **AUCUN OOL n'existe pour EP 0x0a (scrd/ACM).**
> On dispose des **mots mailbox** 0x0a (sens, TAG, TYPE, DATA — DATA=0 partout) mais **PAS** du contenu du cadre
> SCRD (magic, cat 0x24, UID, handle, audit token). Toute question sur le *contenu* d'un ContextCreate scrd est
> donc **INCONNUE** sur ces traces (voir §F). Les octets de l'armement 0x27 et de l'enroll 0x03 **sont**, eux,
> capturés (EP 0x08) — voir §C/§H/§I.

---

## 0. VERDICT (en tête)

1. **Le match-de-déverrouillage (écran verrouillé → doigt) est du PUR EP 0x08 auto-match.** Dans ENR, les fenêtres
   `06_touchid_unlock` (succès) et `07_touchid_refus` (refus) ne contiennent **AUCUN armement 0x27/0x25** : juste
   `0x23 … 0x09` (VU). Idem C3/C6/C8 (13.5). → **aucun acmContext n'est posé sur le fil au moment du match
   d'unlock.**
2. **Le keybag est VERROUILLÉ avant le match, et c'est le match RÉUSSI qui le fait ouvrir** (VU : notif de
   verrouillage TAG=0x01 en tête de fenêtre, puis notif d'ouverture TAG=0x00 `DATA=0xfffffe0a` juste APRÈS le
   verdict positif ; le refus ne produit jamais l'ouverture). → un match-d'unlock **n'exige pas** un keybag
   pré-déverrouillé ni un ACM en session.
3. **L'armement 0x27 (avec acmContext) N'EXISTE que dans l'auto-vérification de fin d'ENRÔLEMENT**, pas dans
   l'unlock. L'**acmContext** qu'il porte = un **jeton 16 o** identique au jeton de `commandStartEnroll` (0x03) de
   la même session ; il transite d'abord dans une op **keystore EP 0x12 `verify_secret`** (VU). C'est donc
   l'**enrôlement** (pas le match d'unlock) qui est couplé au jeton/keybag.
4. **Correction d'anciens docs** : `j6_enroll_match_protocol.md` §8.1 affirmait « 0x03/0x27 absents du fil ».
   **FAUX en 13.7.8** : 0x03 et 0x27 **sont présents** (phase d'enrôlement), avec OOL lisible (§C/§H/§I).

**Conséquence pour le pivot** : viser un **match-pour-déverrouillage** est le bon choix — sur le fil il ne dépend
que d'EP 0x08 (+ réactions keybag EP 0x12), **sans** échange ACM scrd ni armement acmContext au moment du match.
Le mur ACM se situe en amont, à l'**enrôlement** (jeton + session keystore). Tout ceci reste `hypothèse` tant
qu'aucune expérience native ne l'a reproduit.

---

## A. La sous-séquence de match sur le fil (VU)

**Déverrouillage (ENR fen. `06_touchid_unlock`, succès, uid 502).** Tout sur EP 0x08, `TAG=0xfc`, opcode dans
le champ **TYPE** :

```
0x23  0x06  0x65(×2 frag fe/fd)  0x07  [0x28]  0x09(VERDICT)  0x1f  0x22  …
```

- Armement : **ni 0x27 ni 0x25** (VU négatif : `grep "EP=0x08 TAG=0xfc TYPE=0x27"` = 0 dans la fenêtre unlock ;
  idem 0x25). C'est le chemin **auto-match**.
- Verdict : `> EP=0x08 TAG=0xfc TYPE=0x09` (ENR `sep.log` **L8103**, t=696.487) → réponse
  `< … TYPE=0x09` **L8115** (OOL `004415_08_B.bin`, `match_info_t` total 0x0ca2) :
  - charge `+0x00` u32 = **0x000001f6** (= uid 502) ; `+0x04` 16 o = **id gabarit** `6013adda f73f4aca 8f8ef4ac 38b968d5`.
- Refus (fen. `07`) : même `0x23 … 0x09`, 5 tentatives, réponse `< TYPE=0x09` (ex. **L9036**, OOL `004900_08_B.bin`)
  charge `+0x00` = **0xffffffff**, id gabarit = zéros (VU).
- EP : **tout sur 0x08** (+ notifs EP 0x12/0x08 keybag, §D). Recoupe la séquence `vérifiée` de `messages.md` §SBIO.

**Ordre global confirmé (VU ENR).** Un match = une passe `0x23 0x06 0x65 0x07` (capture image, 0x7200 o en 2
fragments) puis `0x09` (verdict) ; succès = 1 passe, refus = plusieurs passes répétées (5 ici).

---

## B. Trafic EP 0x0a (scrd/ACM) autour du match — PAS de gating ACM au moment du match (VU)

**scrd (0x0a) EXISTE et est actif**, mais **pas comme déclencheur/contexte du match** :

- **Présent partout, y compris sans aucun match** (VU C3, buckets 10 s) : 0x0a est actif au boot, pendant le login
  **mot de passe**, et en idle — des fenêtres où il n'y a **aucune** capture 0x23 ni verdict 0x09. Donc 0x0a ≠
  « créé par/pour le match ». C'est un trafic de fond (motif répétitif `0x0c→0x15`, `0x55→0xb0`, `0x18→0x00`).
- **Dans la fenêtre d'unlock ENR** (`06`, t=680→707) : 16 mots 0x0a (VU). Avant la capture (`0x23` à t=696.49) :
  seulement du polling `0x0c/0x15`, `0x55/0xb0`, `0x18/0x00` à t≈683 (≈13 s avant). Les items plus « substantiels »
  (`0x18→0x09`, `0xd1→0x00`) arrivent **APRÈS** le verdict positif (t≥696.77) — propagation post-unlock, pas un
  pré-requis.
- **Aucun échange scrd ne précède immédiatement le `0x23`** comme le ferait une « création/connexion de contexte ».

**INTERPRÉTÉ :** le match-d'unlock est **indépendant d'un échange scrd 0x0a au moment du match**. S'il existe un
contexte ACM, il est **déjà en main** (établi en amont — login/enrôlement) et **persiste** ; il n'est ni créé ni
rejoué sur le fil au moment de poser le doigt.

**INCONNU (limite de capture) :** le *contenu* des mots 0x0a (OOL non capturé). On ne peut donc pas lire un
éventuel « ContextCreate » scrd ni son handle ici. Ce qui est VU, c'est qu'aucune **rafale** scrd n'encadre la
capture 0x23/0x09 d'un unlock.

---

## C. Contenu de l'acmContext porté par 0x27 (VU — mais 0x27 n'existe qu'en enrôlement)

L'armement **0x27** n'apparaît PAS dans l'unlock (§A). Il apparaît dans l'**auto-vérification de fin
d'enrôlement** (ENR, 1×, `sep.log` **L6407**, t=271.07 ; OOL `003536_08_A.bin`). Cadre `gt_packet_t` : total
`+0x04`=**0x3c** (60 o), opcode `+0x14`=0x27 ; payload à partir du fichier +0x1c :

| offset payload | octets (VU) | interprété |
|---|---|---|
| `+0x00` u32 | `f6 01 00 00` = **0x1f6** | uid 502 |
| `+0x04` 16 o | `6013adda f73f4aca 8f8ef4ac 38b968d5` | **id gabarit** (identique au verdict 0x09, §A) |
| `+0x18` u32 | `10 00 00 00` = **0x10** | longueur de l'acmContext (16) |
| `+0x1c` **16 o** | `8e99 1d23 1aae cfec 8942 dc22 bf9a 83f6` | **acmContext** (jeton) |

- **acmContext = 16 o, NON tout-zéro, d'aspect aléatoire = un jeton/ID** (VU). Il est **précédé d'une longueur 0x10**.
- **Corrélation (VU, décisive) :** ces 16 o `8e99…83f6` sont **exactement** le jeton de `commandStartEnroll` (0x03)
  de la même session (§I) **et** apparaissent d'abord dans une op keystore EP 0x12 (§G). → l'acmContext du match
  d'auto-vérif = le **jeton de session d'enrôlement**.
- **Par-session (VU F2) :** 2e doigt, le jeton vaut `5183691d d1ee4a12 9dc05065 175500f6` — **différent** — alors que
  l'id gabarit (`21565f1a ed4a4d5a 855e832d 82c972d5`, 0x27 `+0x04`) est **par-doigt**. Donc le jeton 16 o change à
  chaque session d'enrôlement ; l'id gabarit identifie le doigt.

Recoupe `sbio_match.md` §1.1/§2 (kext : `match_init_v1_t` porte un acmContext de 0x10 o recopié).

---

## D. Gating keybag observé (VU) — le match RÉUSSI ouvre le keybag ; le keybag n'est pas pré-ouvert

Notifs d'état keybag (EP 0x12, `TAG=0x01`=**verrouillage**, `TAG=0x00`=**déverrouillage** — convention
`messages.md` L660 ; handle `0xfffffe0a` = **-502** = keybag de l'uid 502) :

- **Avant le match, keybag VERROUILLÉ (VU).** En tête de la fenêtre unlock **et** refus, triplet
  `< EP=0x12 TAG=0x01 TYPE=0x00 … DATA=0x6fe7a5d8 / 0xfffffe0a / 0xfffffffa` (ENR unlock L≈ t=692.12 ; refus
  t=788.10) = le keybag -502 vient d'être **verrouillé** (l'écran se verrouille).
- **Succès → ouverture (VU).** Juste après le verdict positif (uid 0x1f6, L8115), triplet
  `< EP=0x12 TAG=0x00 TYPE=0x00 … 0x6fe7a5d8 / 0xfffffe0a / 0xfffffffa` (ENR **L8109**, t=696.73) = le keybag -502
  **s'ouvre**. Puis `fv_unwrap_vek`/`kc_unwrap` (déballage VEK FileVault). Recoupe `j6…md` §8.4.
- **Refus → aucune ouverture (VU).** Fenêtre `07` : verdicts tous `0xffffffff`, **aucune** notif `TAG=0x00`
  `0xfffffe0a` (le seul `0xfffffe0a` du créneau est un `TAG=0x05 TYPE=0x01`, autre op). Keybag reste fermé.

**INTERPRÉTÉ (fort) :** le lockState **au moment où le `0x09` part est « verrouillé »** ; ce n'est **pas** un
keybag déjà ouvert qui autorise le match — c'est le **match réussi** qui déclenche l'ouverture côté SEP. Le match
d'unlock ne présuppose donc **ni** keybag ouvert **ni** ACM en session sur le fil.

---

## E. Verdict sur la question décisive

- **VU :** un match-pour-déverrouillage macOS 13.7.8, sur le fil = **EP 0x08 pur** (`0x23…0x09`), **sans 0x27/0x25**,
  donc **sans acmContext transmis au match**, avec le **keybag verrouillé** avant et **ouvert par le succès**.
- **INTERPRÉTÉ :** le match-d'unlock **n'exige pas** « un contexte ACM créé dans la session » **au moment du match**,
  ni un keybag pré-déverrouillé. Ce qu'il exige est **déjà en place en amont** : un **gabarit enrôlé et lié au keybag
  utilisateur** à l'intérieur du SEP. Ce lien est posé à l'**enrôlement** (jeton 0x03 + `kc_wrap`, §I et `j6…md` §8.4).
- **Donc, pour le natif :** reproduire un match-d'unlock est **plausiblement faisable sans refaire d'ACM au match**,
  **à condition** qu'un gabarit soit déjà enrôlé et lié. Le **mur** reste l'**enrôlement** (le jeton 16 o et la
  session keystore `verify_secret`, §G/§I) — pas le match lui-même.
- **Ce que la trace NE tranche PAS :** (a) si le SEP **refuserait** un `0x09` injecté nativement sans le contexte
  interne (gabarit lié) — non testable en lecture seule ; (b) l'origine/minage du jeton 16 o (OOL scrd non capturé) ;
  (c) si un `0x09` natif sur notre xART frais (sans keybag utilisateur ouvert) produirait l'ouverture. Ces points =
  `hypothèse`, à trancher par expérience (EP 0x08 + EP 0x12).

---

## A-bis. UNLOCK-PAR-TOUCH — relevé exhaustif des passes réelles (VU)

> Contexte macOS des captures (confirmé Albert) : (1) création user, (2) enrôlement doigt 1, (3) enrôlement doigt 2,
> (4) suppression doigt 2, (5) plusieurs unlock Touch + unlock mot de passe. Les passes `0x09` se classent en
> **auto-vérif d'enrôlement** (armées par `0x27`, dans la fenêtre d'enrôlement) vs **unlock-par-touch réel**
> (hors enrôlement). Ci-dessous **uniquement les unlock-par-touch réels** (VU, trace+ligne).

| cas | trace / fenêtre | `>0x09` (L) | verdict (`match_info_t +0x00`) | **0x27 armement ?** | **scrd 0x0a avant la capture ?** | keybag EP 0x12 |
|---|---|---|---|---|---|---|
| **succès** | ENR `06_touchid_unlock` | L8103 | **0x1f6** (uid 502), id `6013adda…68d5` | **NON** (0 sur 60 s) | **AUCUN sur ≥10 s** (silence total 686→696.48) | **verrouillé** avant → **ouvert** après (notif `TAG=0x00 DATA=0xfffffe0a`, L8109) |
| **refus ×5** | ENR `07_touchid_refus` | L9032, L9086, L9140, L9194, L9248 | **0xffffffff** (×5) | **NON** (0) | **aucun pendant les passes** (793→796.7) | reste **fermé** (0 notif d'ouverture) |
| **succès** | F2 (après `02_enroll_finger2_done`) | L5075 | **0x1f6** (uid 502), id `21565f1a…72d5` | **NON** (0) | heartbeat `0c/15,55/b0,18/00` ~1 s avant (voir note) | **ouvert** après (notif `TAG=0x00 DATA=0xfffffe0a`, t=1015.33) |

**Séquence EP 0x08 d'un unlock-par-touch (VU ENR L8103, octet-près des opcodes) :**
```
0x23 → 0x06 → 0x65 ×2(frag fe/fd) → 0x07 → 0x28 → 0x09(VERDICT) → 0x1f → 0x22 → 0x0b → 0x70 → 0x21
```
- **Pas de 0x8001 isolé sur le fil** : la capture interne du kext (0x8001, cf. `sbio_match.md` §1.3) **n'apparaît
  pas** comme transaction mailbox ; côté fil la capture est `0x65` (image). Le `0x09` req a charge **vide**
  (`total=0`) ; la réponse est le `match_info_t` 0xca2.
- **acmContext : sans objet** — aucun `0x27`/`0x25` dans un unlock-par-touch (VU, 3/3 cas + C3 13.5). Donc **aucun
  octet d'acmContext n'est porté** au moment de l'unlock (ni vide ni 16 o : la commande d'armement n'est pas émise).

**La question scrd, réponse nette (VU) :** dans le cas le plus propre (**ENR succès**), il y a **≥10 s de silence
scrd 0x0a** avant la capture, et le **premier** mot 0x0a ne tombe qu'**après** le verdict (t=696.773, après même le
`0x70`). Le trafic 0x0a observé près de F2 est **le même triplet de polling** `0x0c→0x15 / 0x55→0xb0 / 0x18→0x00`
que l'on voit en idle, au boot et au **login mot de passe** — un battement de fond, **jamais** une rafale
spécifique au match (type « ContextCreate »). → **l'unlock-par-touch est indépendant de l'ACM scrd** (VU sur le
fil ; le *contenu* 0x0a reste INCONNU faute d'OOL, mais aucune op 0x0a ne **gate** la capture/le verdict).

### Contraste unlock-par-TOUCH vs unlock-par-MOT-DE-PASSE (VU)

| | unlock-par-touch | unlock-par-mot-de-passe (DEL `01_login_pwd`) |
|---|---|---|
| passe de match EP 0x08 (`0x23…0x09`) | **oui** (capture image + verdict `0x09`) | **non** — 0 capture `0x23`, 0 verdict `0x09` (VU) |
| keystore EP 0x12 `verify_secret` (0x21) | non requis au match | **oui** (1×, le code saisi est vérifié par le SEP) |
| ouverture keybag | déclenchée par le **verdict `0x09` positif** | déclenchée par `verify_secret` OK |
| acmContext / 0x27 | absent | sans objet |

→ **Ce que le Touch remplace** : le `verify_secret` (preuve du code) est remplacé par la **passe de match sbio
`0x23…0x09`**. Dans les deux cas, c'est la **preuve acceptée par le SEP** (match réussi ou code correct) qui
**ouvre le keybag** — pas une étape ACM séparée. (VU ; `hypothèse` pour « le SEP exige strictement l'un ou l'autre ».)

---

## ENRÔLEMENT 13.7.8 — réponses F, G, H, I

### I. La commande 0x03 (commandStartEnroll) et la suite (VU ENR)

- **0x03 PRÉSENT** (corrige `j6…md` §8.1). `> EP=0x08 TAG=0xfc TYPE=0x03` (ENR `sep.log` **L6003**, t=205.01 ;
  OOL `003329_08_A.bin`), réponse `< …0x03` **L6005** (ACK, buffer ~nul). Il **précède** la marque manuelle
  `04_touchid_enroll` (t=240) d'environ 35 s → la fenêtre marquée ne le contenait pas, d'où l'« absent » erroné.
- **`enroll_indata_v2_t` (VU), total `+0x04`=0x44 (68 o), payload :**

  | offset payload | octets | interprété |
  |---|---|---|
  | `+0x00` u32 | `00 00 00 00` | 0 (drapeau/mode = 0) |
  | `+0x04` u32 | `f6 01 00 00` | **uid 502** |
  | `+0x08` u32 | `00 00 00 00` | 0 |
  | `+0x0c` u32 | `10 00 00 00` | **longueur 0x10** du champ suivant |
  | `+0x10` **16 o** | `8e99 1d23 1aae cfec 8942 dc22 bf9a 83f6` | **jeton** (= acmContext du 0x27, §C ; = jeton keystore, §G) |

  → le « mur n°1 » de `j6…md` §4.1 (`enroll_indata` 68 o inconnu) est **en partie levé** : structure VU ; le seul
  champ non trivial est le **jeton 16 o** à `+0x10` (origine non capturée, §G). (Nuance vs `acm_token.md` : ici le
  jeton fait **16 o** avec longueur `0x10` à `+0x0c`, pas 32 o.)

- **Passes d'enrôlement (VU ENR fen. 04)** : chaque pose =
  `0x23 → 0x06(A tot 0x97) → 0x65(×2 frag, A 0x7200) → 0x07(B 0xc0) → 0x28 → 0x08 handleEnrollment(B tot 0xc98) → 0x22`.
  Le **verdict de pose est `0x08`** (progression, `verdict`/`ident` = données d'avancement, pas l'id gabarit),
  **pas 0x09**. **7 poses** (7× `0x08`).
- **Fin d'enrôlement (VU ENR)** : export catacomb `0x6c` (uid 0x1f6) → **`0x27` armement (1×, L6407)** →
  **6× auto-vérif** `0x23 0x65 0x09` toutes `verdict=0x000001f6 ident=6013adda…` (ex. `003567_08_B.bin`, t=272.29).
  → le `0x27` (avec acmContext) arme ces **auto-vérifications post-enrôlement**, PAS l'unlock.

### F. La séquence scrd EP 0x0a (ACM) dans l'enrôlement (mots VU ; OOL INCONNU)

**Impossible de lire le ContextCreate (cadre SCRD, cat 0x24, UID, handle, audit token) : l'OOL 0x0a n'est pas
capturé.** Ce qui est VU = les **mots mailbox** 0x0a (DATA=0 partout), par TYPE de requête sur toute ENR :

| TYPE (>) | n | | TYPE (>) | n |
|---|---|---|---|---|
| 0x18 | 76 | | 0x2e | 9 |
| 0x0c | 54 | | 0xd1 | 8 |
| 0x30 | 19 | | 0x09 | 7 |
| 0x55 | 17 | | 0x42 | 6 |
| 0x2f | 9 | | 0x3b / 0x33 / 0x08 | 2 / 2 / 2 ; 0xc0 ×1 |

Réponses (<) vues : 0x00, 0x15, 0x14, 0xb0, 0x01, 0x09, 0x18, 0xec, 0xc9. **Aucun `TYPE=0x24` au niveau mailbox**
(le « cat 0x24 » attendu est un champ **interne au cadre OOL**, non observable ici). Autour du 0x03 (t≈204.8-205.0)
on voit `0x0c→0x15`, `0x33→0x18`, `0x18→0x00` — du trafic scrd, mais **sans contenu lisible**. → la vérification
de notre erreur 94 (voir ce que macOS envoie *vraiment* dans ContextCreate) **n'est PAS possible sur ces captures** ;
il faudrait une capture avec **OOL activé sur EP 0x0a**.

### G. Ce qui précède le jeton côté keystore EP 0x12 (VU) — op `verify_secret` (0x21)

Le jeton 16 o `8e99…83f6` **apparaît pour la 1re fois sur le fil** dans une requête **EP 0x12** (buf A, AP→SEP) :

- `> EP=0x12 TAG=0x21 TYPE=0xe1 PARAM=0x00 DATA=0x008c0000` (ENR **L5987**, t=204.94 ; OOL `003319_12_A.bin`),
  réponse `< TAG=0xa1 … PARAM=0x00` = **OK** (L5989). Sélecteur `0x21` = **`verify_secret`**
  (nom `source: kext`, via `analysis/sks_tags.py`). Longueur 0x8c (plus grande que les `verify_secret` de login
  mot de passe, len 0x7c — L898/L2067/L3068 — qui **ne portent pas** le jeton).
- **Contenu VU du buffer `003319_12_A.bin`** : `+0x5c` = `0a fe ff ff` (**handle keybag 0xfffffe0a = -502**) ;
  `+0x60` = `06 00 00 00` + `"anjali"` (**nom de compte**, longueur 6) ; `+0x70` = `10 00 00 00` +
  **jeton 16 o** `8e99…83f6` à `+0x74`. (Repère ASCII `"TFA$"` à `+0x3c` — rôle INCONNU.)

**Ordre exact VU : EP 0x12 `verify_secret`(0x21, +jeton, L5987) → EP 0x08 `0x03`(enroll, L6003) → … → `0x6c` export
→ EP 0x08 `0x27`(acmContext, L6407) → auto-vérif `0x09`.** Du scrd 0x0a (0x33/0x18) s'intercale entre le 0x21 et le
0x03. Pour le rattachement gabarit↔keybag en **fin** d'enrôlement (`copy_keybag_uuid` 0x06, `kc_wrap` 0x08×7,
`kc_unwrap` 0x45×6), voir `j6…md` §8.4 (déjà documenté).

**INCONNU :** **qui mine le jeton**. Il est **envoyé par l'AP** dans `verify_secret` (buf A) et n'apparaît dans
**aucun** buffer SEP→AP capturé (recherche exhaustive sur tous les `*_B.bin`). Son origine (un retour scrd 0x0a
non capturé ? une op keystore antérieure ? généré par l'AP ?) **n'est pas observable** sur ces traces. Le candidat
« handle rendu par un ContextCreate scrd » reste **non vérifiable ici** (§F).

### H. L'acmContext du 0x27 == le jeton du 0x03 == le jeton du `verify_secret` (VU)

**Oui, les octets coïncident** (VU, même session ENR) :

```
verify_secret 0x12 (L5987, 003319_12_A +0x74) = 8e99 1d23 1aae cfec 8942 dc22 bf9a 83f6
commandStartEnroll 0x03 (L6003, 003329_08_A +0x10, payload) = 8e99 1d23 1aae cfec 8942 dc22 bf9a 83f6
armement match 0x27 (L6407, 003536_08_A +0x1c, payload)      = 8e99 1d23 1aae cfec 8942 dc22 bf9a 83f6
```

Confirmé par F2 (2e doigt) avec un **autre** jeton `5183691d…00f6`, identique entre son 0x03 (`002165_08_A`) et son
0x27 (`002412_08_A`). → l'acmContext du match d'auto-vérif **est** le jeton de session d'enrôlement, lui-même passé
au keystore. **Lien enroll↔match établi par les octets.** En revanche, l'égalité « acmContext = handle rendu par
ContextCreate scrd » **ne peut PAS être vérifiée** (OOL 0x0a non capturé) : ce qui est VU, c'est l'égalité avec le
jeton `verify_secret`/`enroll`, pas avec un retour scrd.

---

## Points ouverts / expériences qui trancheraient (honnête)

1. **Capturer EP 0x0a en OOL** (refaire une session enrôlement/unlock avec `ool` incluant 0x0a) → seul moyen de
   lire le ContextCreate réel (magic, cat 0x24, UID, handle) et de voir d'où vient le jeton 16 o. **Préalable pour
   l'erreur 94** (§F).
2. **Origine du jeton 16 o** : non observable ici. Déterminer s'il est forgé par le SEP (via scrd/keystore) ou
   généré par l'AP → décide s'il est reproductible nativement.
3. **Le match-d'unlock natif** : tester si, avec un gabarit lié, un `0x09` natif (sans 0x27, keybag verrouillé)
   produit l'ouverture keybag comme macOS — écriture EP 0x08/0x12, `pending/` + go d'Albert.
