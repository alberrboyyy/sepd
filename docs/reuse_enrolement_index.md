# Réutiliser l'enrôlement index EXISTANT (Route B sans réenrôlement) — cadrage

2026-12-08 — reverseur (Opus 4.8, ALARM, hors-ligne). **Fait nouveau décisif** : l'index d'Albert **déverrouille
toujours macOS 13.7.8** → son enrôlement Touch ID est **intact et courant sur le silicium**. On abandonne
l'enrôlement natif (muré, `etat_des_lieux.md §3`) pour viser **matcher l'enrôlement index existant** sous SEP natif.

But de ce doc : cadrer le plan et répondre VU / DÉDUIT / INCONNU aux 5 questions. **Rien envoyé au SEP ; lecture
seule ; aucune clé/secret extrait.** Conventions : **VU** = lu dans une trace (`source: trace`) ou dans le binaire
(`source: kext`) ; **DÉDUIT** = interprété du flot ; **INCONNU** = non tranché. Rien ici n'est `vérifié` matériel.

Sources relues : `route_b_xart.md`, `pivot_match_macos.md`, `handler_0x13.md §6`, `gigalocker.md`,
`xart_native_policy.md`, `sbio_sequence.md`, `voie_nonce.md`. Captures 6/12 (`traces/20261206-012002…enroll`,
`…015145…2nd-finger`, `…021229…delete-pwd`) relues avec `analysis/enroll_match_seq.py`. Store natif actuel
inspecté (`/var/lib/sepd-run-20261122-230441`).

---

## Q1 — Qu'est-ce que « l'enrôlement index » en termes xART/stockage ?

**Il y a DEUX véhicules distincts, tous deux scellés par le SEP, qu'il faut servir ENSEMBLE :**

### A. Le gabarit proprement dit = la **catacombe LTFC** (EP 0x08, côté démon) — VU
- VU trace (`…delete-pwd`, fenêtre `02_delete_finger2`) : supprimer un doigt déclenche **`0x6c` PrepareSaveCatacomb**
  qui **exporte** un blob dont l'en-tête porte la magie **`LTFC`** (`verdict=0x4346544c` = 'L','T','F','C' en LE),
  `tot=0x5768` (~22 Ko) + un 2ᵉ fragment ; ident `0a000000 f6010000…` (0x0a = id de groupe ?, `f6 01` = uid 0x1f6).
- VU trace (`…2nd-finger`, **au boot avant login**) : le SEP **importe** cette catacombe via **`0x6d` LoadCatacomb**
  (multi-fragment `0xfc/0xfe/0xfd`), suivi de **`0x54`** (RequestTopologyOfTemplate). C'est le gabarit re-poussé au SEP.
- DÉDUIT : la catacombe LTFC est **chiffrée par uid**, **stockée par le démon biométrie (biometrickitd) sur le volume
  macOS**, PAS dans le `.gl` xART, PAS servie par `sepd`. Elle est servie au SEP **via EP 0x08 `0x6d`** par le pilote
  sbio au boot. → **elle vit AILLEURS que le store sepd** (voir Q4).

### B. Le keybag utilisateur + la liaison gabarit↔keybag = le **MASTER xART** — VU
- VU trace (`handler_0x13.md §6.1`, fenêtre `04_touchid_enroll`) : l'enrôlement d'un doigt produit **UNIQUEMENT des
  SAVE maître `0x01`** (9 au doigt #1, 6 au doigt #2), **ZÉRO SAVE locker `0x06`**. → l'état d'enrôlement (keybag +
  liaison `kc_wrap`) est scellé **dans le MASTER xART device-global**, PAS dans un gigalocker namespacé.
- VU (`gigalocker.md`) : **deux masters sans UUID** — **USER-xART (type 0x01)** et **SEP-xART (type 0x02)**. Dans le
  `.gl` de la puce : **slot 9 = USER-xART, longueur 0x540 (1344 o)** ; **slot 6 = SEP-xART, longueur 0x352 (850 o)**.
- DÉDUIT : le compteur anti-rejeu / la fraîcheur vivent dans le master SEP-xART (slot 6). L'enrôlement = delta sur le
  master.

### C. Les gigalockers (par UUID) ne portent PAS le gabarit — VU
- VU : l'enrôlement ne touche **aucun** locker (0 SAVE 0x06). Les gigalockers (créés à la **création de compte** :
  `02_create_account` = 8 SAVE maître + 4 SAVE locker) sont des lockers **keystore/credential**, pas les gabarits.
- UUID des gigalockers (VU `gigalocker.md`, **device-stables**, survivent au DFU) : `2438821b…` (slot 0),
  `9133c5d5…` (slot 4), `9af32c69…5edbf51d` (slot 5), `e01e3b5e…` (slot 8), `407e94c4…` (slot 10),
  `8624497a…` (slot 11, « Credential Manager »), + 4 non vus en capture (slots 1,3,7,12).

### Réponse Q1
L'enrôlement index = **(A) la catacombe LTFC** (le gabarit, EP 0x08 0x6c/0x6d, fichier démon ~22 Ko) **+ (B) le
master xART** (keybag + liaison, slots USER-xART 0x540 et SEP-xART 0x352 du `.gl`). **Pas** dans un gigalocker.
Il faut servir **les deux**, cohérents, de la **même époque**.

---

## Q2 — Fraîcheur : les captures du 6/12 sont-elles périmées ?

### Le modèle du compteur (VU)
- VU kext (`route_b_xart.md §1`, `voie_nonce.md §2`) : le nonce de fraîcheur est **généré par la ROM**
  (`AppleSEPBooter::generateROMNonce`), **monotone**, bloc « Lynx/Ocelot » (compteur sécurisé), **aucune API AP
  set/seed**. L'AP ne peut ni fixer ni forger la fraîcheur.
- VU trace (`handler_0x13.md §6.1`) : le **TAG des SAVE est le compteur** et il **avance à chaque SAVE acquitté**
  (0x17→0x3f sur une session). Servir l'époque **que le SEP a scellée en DERNIER** → accepté **sans re-sceller**
  (0 SAVE) — chaînage **vérifié matériel n=2** avec NOTRE store. Servir une époque **antérieure** → re-seal/refus.

### Les captures du 6/12 : périmées ET incomplètes — VU/DÉDUIT
1. **Périmées (DÉDUIT fort)** : depuis le 6/12, le compteur a avancé — nos runs natifs J14→J29 (dont J4 avec 12 SAVE
   frais, et tout enrôlement/keybag) + **les boots macOS d'Albert depuis** (son index déverrouille macOS → il a
   reçu des époques fraîches). Toute époque capturée le 6/12 est donc **derrière le compteur courant → refus attendu**.
2. **Incomplètes (VU)** : les captures 6/12 ont `ool=on(eps=0x08,0x12…)` — **l'OOL de l'EP 0x13 n'est PAS capturé**.
   On a le **mot mailbox** des SAVE/FETCH xART mais **pas le contenu des blobs master**. → même fraîches, on ne
   pourrait pas en extraire le master à servir.
3. **Mauvais enrôlement** : le 6/12 enrôle un **compte neuf uid 502**, pas l'index réel d'Albert (uid réel, celui qui
   déverrouille macOS 13.7.8). L'enrôlement index vit dans l'époque macOS **courante sur disque**, pas dans ces traces.

### Réponse Q2
**NON, on ne peut PAS servir une époque du 6/12.** Elle est **stale** (compteur avancé) **et** son contenu xART
n'est pas capturé. **Il FAUT une capture/extraction FRAÎCHE** où l'enrôlement index est **la dernière chose scellée**
sur le silicium. (DÉDUIT pour « stale » ; VU pour « OOL 0x13 absent ».)

---

## Q3 — Comment capturer une époque fraîche sans casser la fraîcheur

### Les deux méthodes
- **(a) Capture sous hyperviseur m1n1** (`boot_and_trace.sh`) : on trace ce que macOS SERT au SEP. **Contre** : (i) il
  faudrait ré-activer l'OOL **EP 0x13** pour avoir les blobs master (pas fait le 6/12) ; (ii) macOS tournant **re-scelle**
  en continu → l'époque « finale » n'est figée qu'à l'arrêt propre de macOS ; (iii) on capture des **réponses FETCH**
  (ce que macOS sert), pas forcément l'état scellé consolidé. Utile pour comprendre, lourd pour extraire.
- **(b) Lecture RO du disque** (`tools/read_xart.sh`) : lit le **`.gl` consolidé** (volume APFS rôle xART,
  `<UUID>.gl` 6 MiB) + le **fichier catacombe** du démon. **Ne touche PAS le SEP** → **n'avance pas le compteur**.
  C'est l'image de l'époque **réellement scellée** en dernier. **C'est la méthode praticable et la moins risquée.**

### Qui doit être le DERNIER à toucher le SEP ? → **macOS**
L'ordre est la seule chose qui tue tout si violée (`pivot_match_macos.md §3`) :

1. **[Albert]** **macOS est intact** (son index le déverrouille) → **pas de DFU nécessaire** (révision du coût Route B :
   `etat_des_lieux.md §4` supposait macOS cassé ; le fait nouveau le contredit). Albert **boote macOS nativement** et
   **se connecte avec son index** (laisse l'enrôlement existant ; option : re-vérifier/toucher Touch ID pour forcer un
   scellé propre). macOS scelle l'**époque courante K**. **C'est la DERNIÈRE action SEP avant le test.**
2. **[Albert]** Arrêt **propre** de macOS (le dernier seal est persisté sur le `.gl` du disque).
3. **[Linux, Claude, LECTURE SEULE]** `tools/read_xart.sh` → `.gl` (époque K) ; localiser + lire le **fichier catacombe**
   du démon biométrie sur le volume Data macOS ; lire l'**`apfs-preboot-uuid`** de macOS (= l'UUID d'OS à présenter).
   **Aucun contact SEP → compteur inchangé.**
4. **[Claude, hors-ligne]** Construire le store (Q4). **Zéro seal natif entre l'étape 1 et le test (étape 5).**
5. **[Albert]** reboot vers Linux natif servant l'époque K.

Point clé : lire le disque (étape 3) **n'est pas « toucher le SEP »** — donc la lecture ne périme rien. Le seul
interdit est un **SAVE natif acquitté** entre K et le test (il avancerait le compteur → K devient stale).

INCONNU/réserve : un **power-cycle** entre l'arrêt macOS et le boot natif régénère le nonce ROM au boot — le chaînage
VU (n=2) montre que c'est **compatible** tant que l'état servi = dernier scellé ; mais cela n'a **jamais été testé pour
une origine macOS** (verrou 2, Q5).

---

## Q4 — Monter le store natif depuis cette époque

### État du store natif actuel (VU, inspecté ce jour)
`/var/lib/sepd-run-20261122-230441/` contient :
- `master_2.bin` (420 o = 0x11 préfixe + 0x193 charge) = **SEP-xART natif FRAIS**. **PAS de `master_1.bin`**
  (USER-xART absent).
- 4 lockers : `locker_save_2438821b…`, `…407e94c4…`, `…9133c5d5…`, `…e01e3b5e…` — mêmes **UUID** que le `.gl` macOS
  (device-stables) **mais contenu NATIF frais** (scellé par nous en J4).

→ **VU : ce store NE contient PAS les gabarits.** Son master (420 o) est bien plus petit que le SEP-xART macOS
(850 o) ; aucun USER-xART ; lockers frais. C'est un état **vide** côté empreinte.

### Ce qu'il faut ajouter/remplacer (DÉDUIT du format `gigalocker.md`)
Pour servir l'époque AVEC l'enrôlement, **remplacer intégralement** le store par l'époque macOS extraite du `.gl` :
- **`master_1.bin`** = charge du **slot USER-xART (type 0x01, slot 9, 0x540 o)** — **à AJOUTER** (manquant).
- **`master_2.bin`** = charge du **slot SEP-xART (type 0x02, slot 6, 0x352 o)** — **à REMPLACER**.
- **Tous les gigalockers** du `.gl` (10, par UUID : 2438821b, 38adff1d, 276377ed, 9133c5d5, 9af32c69, e01e3b5e,
  7233c4d5, 407e94c4, 8624497a, 52a82f34), charge à +0x22, servis par `sepd` au FETCH 0x05 (keyés par UUID).
- Extraction = parser le `.gl` (format VU `gigalocker.md §Structure` : slots 0x9000 ; en-tête type/UUID/len/CRC à
  +0x01/+0x02/+0x12/+0x16 ; charge à +0x22 ; CRC = `zlib.crc32` de la charge, 12/12 vérifié). Outil déjà écrit :
  `driver/sepreplay/xart.py` (`parse_coffre`).

### La catacombe (LTFC) n'est PAS servie par sepd — DÉDUIT
VU Q1 : la catacombe est importée via **EP 0x08 `0x6d`** par le pilote sbio (sbiod), pas par `sepd` (EP 0x13). Donc :
- `sepd` sert **master1 + master2 + lockers** (EP 0x13).
- le **sbiod natif** doit, au boot, **servir la catacombe macOS** (fichier démon lu à l'étape Q3.3) au SEP via `0x6d`
  (multi-fragment), reproduisant la séquence boot VU de `…2nd-finger` (`0x73 → 0x01 → 0x6d ×N → 0x54`). Ce maillon
  (`0x6d` câblé avec un blob réel) **n'est pas encore codé natif** (`pivot_match_macos.md §3` tableau).

### Réponse Q4
Remplacer le store sepd par l'époque macOS complète (ajouter USER-xART, remplacer SEP-xART, servir les 10 lockers) +
**câbler l'import catacombe `0x6d` dans le sbiod natif** avec le blob LTFC macOS. La catacombe **vit ailleurs** que
sepd (côté sbio/démon). Script neuf → **go d'Albert**.

---

## Q5 — Test d'acceptation SANS doigt, SANS écriture SEP + séquence de match

### Test d'acceptation (verrou 2 de Route B, le trou décisif) — observation pure
Servir l'époque macOS (Q4), booter natif, faire l'init capteur (comme J26, jusqu'au `0x73`), **observer sans poser de
doigt** :

**ACCEPTÉ** (modèle VU au boot de `…2nd-finger`, macOS servant l'époque de l'enrôlement #1) :
- **0 SAVE sur EP 0x13** avant tout client (VU : `…2nd-finger` boot = 0 SAVE 0x01/0x06) → état **restauré par FETCH**,
  pas re-scellé = époque **jugée courante**.
- **sbio vivant** : `0x73` acquitté « référence » + annonce `0x1d 'sbio'`.
- **catacombe importée** : `0x6d` accepté (multi-fragment) + `0x54` (topologie) — VU au boot de `…2nd-finger`.
- **keybag présent** : notifs EP 0x12 d'état keybag (lockState, typiquement 0x0015 = verrouillé + bio bloqué au boot).

**REFUSÉ** :
- le SEP émet un **SAVE (0x01/0x06)** juste après qu'on a servi → **re-seal** = époque jugée stale → **fail-closed**
  (ne PAS acquitter, s'arrêter) ;
- OU `0x73`/annonce sbio absents ; OU `0x6d` rejeté (erreur import catacombe) ; OU FETCH master refusé.

→ **0 SAVE + sbio + catacombe + keybag = Route B OUVERTE** (reste la passe de match). **Re-seal/refus = murée par
fraîcheur ou rejet d'origine macOS.** Ce test **ne pose aucun doigt** et **n'écrit rien** (on sert et on observe ;
on s'arrête avant tout SAVE).

### La séquence de MATCH (si accepté) — VU trace 13.7.8 (`06_touchid_unlock`), NON codée
Micro-séquence d'un unlock-par-doigt réel (une transaction `0xfc` par opcode) :
```
0x23  →  0x06 (tot=0xa7)  →  0x65 (image doigt 0x7200, fragmentée 0xfe/0xfd)  →  0x07 (tot=0xc0)  →  0x28  →  0x09
```
- **`0x09` = le verdict** : réponse `< TAG=0x01 TYPE=0x08 tot=0xca2` (`match_info_t`) ; `+0x00 u32` = **uid `0x1f6`**
  au bon doigt / **`0xffffffff`** au refus ; `+0x04` = identifiant du gabarit (VU : `6013addaf73f…` au succès).
- Puis `0x1f → 0x22 → 0x0b → 0x70` (SaveBioLockoutRecord) `→ 0x21`.
- **Ouverture keybag** : au succès, notif EP 0x12 `TAG=0x00 DATA=0xfffffe0a` (keybag ouvert) — `pivot_match_macos.md §1`.

**Distinction clé VU (corrige l'hypothèse de la consigne)** :
- **MATCH (unlock)** se termine par **`0x09`** (handleMatch) ; `0x03` (commandStartEnroll) n'y est **pas**.
- **ENRÔLEMENT** (fenêtre `04_touchid_enroll`) a la **même** séquence de capture `0x23/0x06/0x65/0x07/0x28` mais se
  termine par **`0x08`** (handleEnrollment, réponse `tot=0xc98`, ident de sous-gabarit incrémenté `…2c0100`,
  `…2c0101`, …), **pas** `0x09`. Le `0x06` diffère aussi : enrôl `tot=0x97`, match `tot=0xa7`.
- Donc pour le **match**, on vise la queue **`…0x28 → 0x09`** (verdict), **jamais** `0x03`/`0x08`.

### Réserve honnête — le gating « passcode après reboot » (INCONNU, DÉCISIF pour Q5)
VU trace : au boot, lockState = **0x0015** (keybag verrouillé + **bio bloqué** jusqu'à « code validé », 0x0228). Côté
macOS, `checkAutoMatchConditions` (kext) **n'arme pas `0x09`** tant que l'utilisateur n'est pas « autorisé au
déverrouillage ». La règle « Touch ID exige le passcode après un reboot » peut donc **bloquer le match au 1ᵉʳ boot**
natif — et notre voie passcode/ACM est **murée** (`etat_des_lieux.md §3`). **INCONNU** : le SEP refuse-t-il `0x09`
sous blocage bio, ou est-ce seulement macOS (côté AP) qui s'abstient d'armer ? Si c'est côté AP, notre pilote peut
**quand même** armer `0x09` (on contrôle l'AP) ; si c'est le SEP, le match natif au boot est gaté. Non tranchable en
lecture seule. `pivot_match_macos.md §3 D2`, `sbio_match.md §3`.

---

## Plan J-suivant

### J30 — Test d'acceptation SANS doigt (tranche le verrou 2 de Route B)
1. **[Albert]** Vérifier que **macOS boote** et que **l'index déverrouille** (fait nouveau → **pas de DFU**). Se
   connecter avec l'index ; laisser (ou re-poser) l'enrôlement → macOS scelle l'**époque K**. **Arrêt propre.**
   **Dernière action SEP = macOS.**
2. **[Claude, lecture seule]** `tools/read_xart.sh` → extraire le `.gl` (époque K) ; localiser+lire le fichier
   catacombe du démon biométrie (volume Data macOS) ; relever l'`apfs-preboot-uuid` macOS. Parser le `.gl`
   (`driver/sepreplay/xart.py`) → master1 (USER), master2 (SEP), les 10 lockers.
3. **[Claude, hors-ligne]** Construire un store sepd servant **verbatim** l'époque K (0 SAVE, fail-closed sur tout
   opcode/retour hors table) + câbler l'import catacombe `0x6d` dans le sbiod. **UUID d'OS = `apfs-preboot-uuid`
   macOS** (pas `LINUX_OS_UUID`). **Script neuf dans `pending/` (en-tête but/risque/résultat) → GO d'Albert.**
4. **[Albert : go + reboot natif]** Boot natif servant l'époque K + import catacombe. **[Claude observe, lecture]** :
   **0 SAVE ?** sbio annoncé ? `0x6d`/`0x54` OK ? keybag présent (notifs EP 0x12) ? **Aucun doigt. On s'arrête avant
   tout SAVE** (si SAVE → fail-closed, pas d'ACK). Verdict : **0 SAVE = Route B ouverte** ; re-seal/refus = murée.

### J31 — Passe de MATCH (si et seulement si J30 = accepté)
5. **[Albert + DOIGT (index)]** Lancer la passe `0x23 → 0x06(0xa7) → 0x65 → 0x07 → 0x28 → 0x09`. **Prédire AVANT** :
   verdict `match_info_t +0x00 = 0x1f6` (ou l'uid réel d'Albert, ≠ 0xffffffff) au bon doigt + notif keybag EP 0x12
   `TAG=0x00 DATA=0xfffffe0a` (ouverture). **D'abord trancher D2** (gating passcode-après-reboot) : si le SEP gate,
   essayer d'armer `0x09` côté AP quand même (on contrôle l'AP) ; si refus ferme → mur passcode (à reposer).
   Transport déjà acquis (init capteur n=5, relais pur) ; seule nouveauté = servir l'époque macOS + poser le doigt.

### Répartition
- **Albert** : boot/login macOS + arrêt propre (J30.1) ; go des scripts `pending/` neufs ; reboot macOS↔Linux ;
  power-cycle ; doigt (J31).
- **Claude** : extraction RO du `.gl` + catacombe + UUID (J30.2) ; construction store + câblage `0x6d` (J30.3) ;
  observation/analyse (J30.4, J31.5).

---

## Points ouverts (honnêtes)
- **INCONNU (verrou 2)** : le SEP accepte-t-il une époque **d'origine macOS** servie par un AP Linux **sans
  re-sceller** ? Plausible (chaînage natif VU n=2 + relais pur + même clé d'appareil), **jamais démontré pour macOS**.
  C'est ce que J30 tranche.
- **INCONNU (D2, décisif pour J31)** : le blocage bio au boot (0x0015, « passcode après reboot ») gate-t-il `0x09`
  côté **SEP** (muré, notre voie passcode est morte) ou seulement côté **AP** (contournable, on arme nous-mêmes) ?
- **INCONNU** : cohérence **catacombe LTFC ↔ époque xART** — si servies désalignées, verdict possible mais **keybag
  non liable** (`pivot_match_macos.md §4.4`).
- **Ingénierie** : parse du `.gl` fait (`driver/sepreplay/xart.py`) ; **câblage `0x6d` catacombe natif = à faire** ;
  localisation exacte du fichier catacombe du démon macOS = à faire (lecture RO).
- **Révision de coût** : `etat_des_lieux.md §4/§5` chiffre Route B avec un **DFU** (macOS supposé cassé). Le fait
  nouveau (macOS intact, index déverrouille) **supprime le DFU** du chemin — à reporter dans l'état des lieux.
- Rien ici n'est `vérifié` matériel pour la piste elle-même ; les briques amont le sont (boot SEPOS, xART natif,
  chaînage n=2, init capteur n=5, relais) — `verification_status.md`.

*Reverseur, 2026-12-08. VU trace 13.7.8 : enrôl = SAVE maître seul ; gabarit = catacombe LTFC (0x6c/0x6d, magie
`LTFC`) ; master USER 0x540 / SEP 0x352 ; boot chaîné macOS = 0 SAVE + 0x6d + 0x54 ; match = `…0x28→0x09`, verdict
`match_info_t` uid `0x1f6`. VU store natif : master_2 seul (420 o), pas d'USER-xART, lockers frais sans gabarit.
VU kext : nonce ROM, pas d'API set/seed. DÉDUIT : 6/12 stale+incomplet ; servir l'époque macOS complète + catacombe.
Liens : `route_b_xart.md`, `pivot_match_macos.md`, `handler_0x13.md §6`, `gigalocker.md`, `sbio_sequence.md`.*
