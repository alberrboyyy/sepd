# Catacombe LTFC — protocole sbio 0x6c / 0x6d (+ 0x5b / 0x5f), fragmentation OOL, import natif

2026-12-09 — reverseur (Opus 4.8). But pratique (J31, Route B → passe de match) :
1. documenter **octet-près** le protocole d'export (`0x6c`) / import (`0x6d`) de la catacombe sur l'EP sbio (0x08),
   la fragmentation OOL `0xfc/0xfd/0xfe`, offsets et longueurs ;
2. dire **où câbler l'import `0x6d`** dans le sbiod natif et **si une catacombe COMPLÈTE est déjà sur disque**
   (réponse : OUI, voir §4) ou s'il faut une capture hardware (réponse : NON pour l'import).

**Protocole uniquement. Aucune clé, aucun gabarit, aucun secret extrait.** Seuls les champs de structure
(magic, uid, longueurs, offsets, en-têtes de fragment) sont lus ; le corps chiffré-par-uid n'est pas interprété.

**Convention.** `VU` = lu directement (fichier OOL + offset, ou désassemblage + adresse). `VÉRIFIÉ` = format déjà
confirmé par comportement reproductible matériel (noté là où ça s'applique). `hypothèse`/`INTERPRÉTÉ` = déduit.
`source: kext` = nom/rôle issu du binaire `macos/kernel.macho` (bundle `AppleMesaSEPDriver`). Rien ici n'est passé
en « vérifié » au sens matériel par cette session (lecture seule).

Sources : traces HV `traces/*/sep.log(.ool)` ; `docs/messages.md` §SBIO, §Formats OOL ; `docs/sbio_sequence.md`,
`docs/sbio_match_trace.md`, `docs/reuse_enrolement_index.md`, `docs/handoff_j30_routeb.md` ; driver natif
`driver/rust/sep-proto/src/daemon.rs`, `driver/rust/kmod/SEP_NATIVE.md`. Outil ad hoc : parse du `gt_packet_t`
(même format que `analysis/sbio_gt_packet.py`).

---

## 0. Résumé en une page

- **0x6c = PrepareSaveCatacomb (EXPORT, SEP→AP)** : le SEP rend le blob `LTFC` (la base de gabarits chiffrée par uid)
  dans le buffer OOL **B**. Déclenché après un changement d'état (fin d'enrôlement, suppression de doigt, parfois
  après un match). `source: kext` pour le nom.
- **0x6d = LoadCatacomb (IMPORT, AP→SEP)** : au boot, l'AP re-pousse ce même blob `LTFC` au SEP dans le buffer OOL
  **A**, avant que le match puisse fonctionner. `source: kext` pour le nom.
- **0x6c et 0x6d transportent la MÊME donnée** (round-trip) : ce que le SEP exporte en `0x6c` à la session N est ce
  que l'AP ré-importe en `0x6d` au boot N+1. **Donc, pour servir la catacombe au boot natif, c'est le blob d'IMPORT
  `0x6d` qu'il faut rejouer** — pas besoin de l'export `0x6c`.
- **Le mot mailbox ne porte RIEN d'utile** : EP=0x08, TAG∈{0xfc,0xfd,0xfe}, TYPE=0x6c/0x6d, PARAM=0, DATA = compteur
  de fragment (`k<<16`) ou 0. Toute la charge est dans l'OOL, en-tête `gt_packet_t` 0x1c o (format **VÉRIFIÉ**).
- **Catacombe COMPLÈTE déjà sur disque (VU, reconstruite octet-près) :** oui — via les **fragments d'import `0x6d`**
  de plusieurs traces (13.5 user 501 ; 13.7.8 user 502, 1 et 2 doigts). **Aucune nouvelle capture n'est nécessaire
  pour l'import.** La troncature « cap 8192 » concernait l'**export 0x6c** (artefact du traceur, pas une limite du
  SEP ni du driver natif) — voir §4 et §6.

---

## 1. Qui envoie quoi — le mot mailbox (VU trace)

Tout se passe sur **EP 0x08** (sbio), TAG famille GenericTransfer. Relevé octet-près (trace `…delete-pwd`,
lignes citées) :

### Export 0x6c (SEP → AP) — « petit ACK » puis « gros blob »
```
> EP=0x08 TAG=0xfc TYPE=0x6c PARAM=0x00 DATA=0x00000000   (L2251  AP demande l'export)
< EP=0x08 TAG=0xfc TYPE=0x6c PARAM=0x00 DATA=0x00000000   (L2253  SEP rend le 1er fragment dans B)
> EP=0x08 TAG=0xfe TYPE=0x6c PARAM=0x00 DATA=0x00000000   (L2255  AP : « fragment suivant »)
< EP=0x08 TAG=0xfd TYPE=0x6c PARAM=0x00 DATA=0x00010000   (L2257  SEP : 2e fragment, compteur 1<<16)
  … (répété tant que offset+flen < total) … puis un < 0xfc final clôt le transfert
```
- **Variante « après »** (l'AP demande, le SEP sert) : c'est le SEP qui remplit B ; l'AP relance avec `> 0xfe`,
  le SEP répond `> 0xfd`. (messages.md §SBIO « fragments après », L470 pour 0x6c.)

### Import 0x6d (AP → SEP) — au boot, « petit blob uid=-1 » puis « gros blob uid utilisateur »
```
> EP=0x08 TAG=0xfc TYPE=0x6d PARAM=0x00 DATA=0x00000000   (L614  AP pousse le 1er fragment dans A)
< EP=0x08 TAG=0xfe TYPE=0x6d PARAM=0x00 DATA=0x00000000   (L616  SEP : « envoie la suite »)
> EP=0x08 TAG=0xfd TYPE=0x6d PARAM=0x00 DATA=0x00010000   (L618  AP : 2e fragment, compteur 1<<16)
< EP=0x08 TAG=0xfe TYPE=0x6d PARAM=0x00 DATA=0x00010000   (L620  SEP ack)
> EP=0x08 TAG=0xfd TYPE=0x6d PARAM=0x00 DATA=0x00020000   (L622  3e fragment, compteur 2<<16)
< EP=0x08 TAG=0xfc TYPE=0x6d PARAM=0x00 DATA=0x00000000   (L630  SEP : transfert complet, ACK final)
```
- **Variante « pendant »** (le SEP tire les fragments de l'AP) : `< 0xfe` puis `> 0xfd` ; le `< 0xfc` final clôt.
  (messages.md L468 pour 0x6d.)
- **Ordre d'import au boot (VU 5 boots, INTERPRÉTÉ)** : un **petit** blob d'abord (uid = 0xffffffff), puis le(s)
  blob(s) **utilisateur** (uid réel). Repris tel quel par `daemon.rs::import_order()`.

**DATA = compteur de fragment, PAS l'offset réel.** Le `k<<16` du mot mailbox est un numéro de séquence GT ; l'offret
octet réel est dans l'en-tête `gt_packet_t` (§2). Les deux coïncident par hasard de taille ici mais ne sont pas la
même chose. (messages.md point « Mot mailbox construit par GT », L208-224.)

---

## 2. Le cadre OOL `gt_packet_t` et la fragmentation (format VÉRIFIÉ ; valeurs VU)

En-tête **0x1c octets** en tête de chaque buffer OOL (A = AP→SEP, B = SEP→AP), format **VÉRIFIÉ** (messages.md §13b,
`sbio_gt_packet.py`) :

| offset | champ | rôle |
|---|---|---|
| +0x00 u32 | `kind` | = 1 (gt_packet valide) |
| +0x04 u32 | `total` | **taille totale du blob** (tous fragments) |
| +0x08 u32 | `offset` | **offset octet réel de ce fragment** dans le blob |
| +0x0c u32 | `flags` | 0 observé |
| +0x10 u32 | (réservé) | 0 |
| +0x14 u32 | `opcode` | = TYPE (0x6c / 0x6d / 0x5b / 0x5f …) |
| +0x18 u32 | `flen` | **longueur de CE fragment** |
| +0x1c … | payload | la charge (pour la catacombe : magic `LTFC` à +0x1c du buffer) |

**Fenêtre OOL = 0x4000 octets** → charge utile maximale par fragment = **0x4000 − 0x1c = 0x3fe4**. Chaque fragment
réutilise la **même** fenêtre OOL (le buffer est ré-écrit à chaque transaction `0xfd/0xfe`) ; l'en-tête `offset`/`flen`
dit où recoller. Les fragments **tuilent `[0, total)`** par pas de 0x3fe4, dernier fragment plus court.

Contrôles à la réception (kext, et répliqués par le driver natif `sbio_gate::check_fragment`, SEP_NATIVE.md) :
`kind==1`, `opcode` attendu, `total` stable et borné, fragments **dans l'ordre**, `flen ≤ 0x3fe4`, **≤ 8 fragments**.

### Exemple octet-près (VU) — import 0x6d complet, catacombe 1 doigt, 13.7.8 (trace `…2nd-finger`)
```
000405_08_A.bin : kind=1 total=0x5768 offset=0x0000 opcode=0x6d flen=0x3fe4   (frag 0)
000407_08_A.bin : kind=1 total=0x5768 offset=0x3fe4 opcode=0x6d flen=0x1784   (frag 1, dernier)
                  0x3fe4 + 0x1784 = 0x5768 = total  → COMPLET
```
### Exemple (VU) — import 0x6d complet, catacombe 2 doigts, 13.7.8 (trace `…delete-pwd`, au boot)
```
000408_08_A : total=0xacef offset=0x0000 flen=0x3fe4
000410_08_A : total=0xacef offset=0x3fe4 flen=0x3fe4
000412_08_A : total=0xacef offset=0x7fc8 flen=0x2d27   → 0x7fc8+0x2d27 = 0xacef = total  → COMPLET
```

---

## 3. La structure LTFC (en-tête ; corps NON interprété) — VU

Payload à +0x1c du buffer. Seuls les premiers u32 (structure) sont lus ; le reste est chiffré-par-uid et **n'est pas
décodé** (ligne rouge).

| offset payload | u32 (VU) | interprété |
|---|---|---|
| +0x00 | `0x4346544c` | magic ASCII **`LTFC`** ('L','T','F','C' en LE) |
| +0x04 | `0x0000000a` | identique 13.5 et 13.7.8 — **id de groupe / version de conteneur** (hypothèse) |
| +0x08 | `0x000001f5` (13.5) / `0x000001f6` (13.7.8) | **uid** du compte (501 / 502) |
| +0x0c… | 0 … puis corps | reste de l'en-tête à zéro, puis corps chiffré (NON lu) |

- `daemon.rs::blob_uid()` lit déjà l'uid à **+0x08** et exige le magic `LTFC` à +0x00 — **recoupe** (VU).
- Le blob d'uid = `0xffffffff` (importé en premier au boot) est un petit conteneur « système » (hypothèse ;
  `UID_NONE` dans `daemon.rs`).

---

## 4. Catacombe COMPLÈTE déjà sur disque — OUI (VU, reconstruite octet-près)

Chaque blob a été **reconstruit** en recollant les fragments d'import `0x6d` (payloads à `offset`, longueur `flen`,
jusqu'à `total`) : `covered == total`, magic `LTFC` présent. Toutes sont des **captures en lecture seule** (`traces/`).

| époque macOS | uid | contenu | total | trace / fragments (import 0x6d, buffers `_08_A`) | complet ? |
|---|---|---|---|---|---|
| **13.5** | 501 | 1+ doigt | **0x9317** (37 655 o) | `traces/20261108-025802_c11-doigt-tranchant/sep.log.ool/000431,000433,000435_08_A.bin` | **OUI** |
| **13.7.8** | 502 | **1 doigt** (id `6013adda…`) | **0x5768** (22 376 o) | `traces/20261206-015145_hv-13_7_8-2nd-finger/sep.log.ool/000405,000407_08_A.bin` | **OUI** |
| **13.7.8** | 502 | **2 doigts** | **0xacef** (44 271 o) | `traces/20261206-021229_hv-13_7_8-delete-pwd/sep.log.ool/000408,000410,000412_08_A.bin` | **OUI** |

Plus : le **petit** blob d'import uid=-1 qui précède (ex. `…2nd-finger/000375_08_A`, total 0x11c ; `…delete-pwd/000375`
total 0x144 et `000387` total 0x68) — complet aussi (un seul fragment).

**En plus, l'EXPORT 0x6c complet existe pour la 13.5** : la trace **C11** avait `0x6c` dans `full_types`
(en-tête `sep.log` : `full_types=…,0x6c,0x6d`), donc ses exports `_08_B` ne sont **pas** tronqués — ex.
`…c11…/002088,002090,002092_08_B.bin` : total 0x92cc, 3 fragments `0x3fe4+0x3fe4+0x1304 = 0x92cc`, **COMPLET**.
(C11 montre plusieurs exports successifs, total variant 0x9218…0x92cc selon la passe de match — le SEP ré-exporte
une catacombe mise à jour après chaque match.)

### Quelle catacombe servir pour la Route B ?
La Route B (J30, `handoff_j30_routeb.md`) sert au SEP natif l'**époque d'enrôlement xART de macOS 13.5** (user 501,
`.gl` lu sur `/dev/nvme0n1p1`). **La catacombe cohérente est donc la 13.5 / uid 501** (ligne 1 du tableau, trace C11).
La catacombe est scellée-par-uid et liée au master xART de la même époque : il faut servir **la paire cohérente**
(master+lockers xART 13.5 **et** catacombe LTFC 13.5). Servir une catacombe 13.7.8 (uid 502) avec un xART 13.5
désalignerait les deux → risque « gabarit présent mais keybag non liable » (voir §7, TROU coherence déjà noté dans
`route_b_xart.md §4`).

> **Pourquoi pas lire la catacombe « live » sur le disque macOS ?** Le fichier biometrickitd vit sur le **volume Data
> macOS**, illisible nativement (mémoire `native-gl-read-no-proxy` : « catacombe Data illisible M1/SEP »). On se rabat
> donc sur la catacombe **capturée** (traces ci-dessus), d'où l'exigence de cohérence d'époque.

---

## 5. 0x5b et 0x5f — mêmes mécanique OOL, pour mémoire (VU / source: kext)

Le task les cite ; ce ne sont **pas** la catacombe mais ils partagent la fragmentation OOL et sont déjà câblés natif.

- **0x5b = `setCalibrationData`** (`source: kext`) — **AP→SEP, fragmenté** (le seul import fragmenté déjà câblé natif).
  Blob fixe `0xfc99` o (4 fragments `0x3fe4×3 + 0x3ced`), en-tête `03 00 00 00 30 82 fc 91`, CRC-32 `0x6f98a221`
  (SEP_NATIVE.md §11 ; `Step::frag_in`). Identique C5–C9. Dans `full_types` partout.
- **0x5f = `LoadPatch`** (`source: kext`) — **SEP→AP** : le patch firmware du capteur **vient du SEP** (buffer B).
  1re passe ~16 Ko ; 2e passe **exactement 0x70ce o** (2 fragments). Déjà câblé natif (relais, borne 2..0x10000).

→ La **machinerie `frag_in`** qui envoie 0x5b (4 fragments AP→SEP, en-tête `1,total,offset,0,0,op,flen`, relance
`> 0xfd DATA (k)<<16` après chaque `< 0xfe`) est **exactement** celle qu'il faut pour `0x6d`. Seules changent : la
valeur d'opcode (0x6d), le blob (catacombe LTFC), le nombre de fragments (2 ou 3).

---

## 6. Plan de câblage de l'import 0x6d dans le sbiod natif

État actuel (SEP_NATIVE.md) : le relais natif s'arrête après les passes de paramètres (`…0x5f…0x63`) ; les opcodes
post-calibration `0x7c, 0x6b, 0x79, 0x6d` sont **« jamais admis »** (hors liste blanche → Halted). `daemon.rs` **modélise
déjà** le round-trip 0x6c→0x6d (`BlobStore`, `init_plan`, `INIT_SEQUENCE` avec deux `0x6d`) mais **n'émet rien**.

Étapes (ingénierie ; aucune écriture SEP tant que le script n'est pas montré à Albert — 1er run d'une classe neuve) :

1. **Fournir le blob** : reconstruire la catacombe **13.5/uid 501** (petit uid=-1 **puis** le gros uid 501) à partir des
   fragments d'import C11 (§4), la stocker dans le store natif à côté de `/home/albert/mac-store-K`
   (ex. `catacomb_ffffffff.bin`, `catacomb_501.bin`). **Reconstruction = recoller par `offset`/`flen` jusqu'à `total`**
   (script de §4, déjà prouvé : `covered==total`, magic OK). **Rien à déchiffrer.**
2. **Étendre la liste blanche** `sbio_gate::RELAY_SEQUENCE` pour accepter, après les passes de params, la sous-séquence
   d'import observée au boot (VU `…2nd-finger`/`…delete-pwd`, et `daemon.rs::INIT_SEQUENCE`) :
   `0x7c, 0x6b, 0x79, 0x6d(petit), 0x39, 0x6b, 0x79, 0x6b, 0x79, 0x6d(gros), 0x2b, …, 0x54, …`
   — **chaque opcode à son rang**, longueur de charge contrôlée, fail-closed sur tout écart (règle « liste des connus
   exhaustive avant de répondre »).
3. **Réutiliser `Step::frag_in` pour 0x6d** : pour chaque import, en-tête A = `1, total, offset, 0, 0, 0x6d, flen` +
   morceau de catacombe ; émettre `> 0xfc DATA 0` (frag 0) puis, tant que `offset+flen < total` : attendre `< 0xfe`,
   émettre `> 0xfd DATA (k<<16)` (frag k) ; le SEP clôt par `< 0xfc DATA 0` (ACK, B vide). Mêmes gardes que 0x5b.
4. **Vérifier l'ACK d'import** : `< 0xfc TYPE=0x6d` final = import accepté. Le boot macOS enchaîne alors `0x54`
   (`RequestTopologyOfTemplate`) — à attendre comme signe « catacombe intégrée » (VU `reuse_enrolement_index.md`).
   **Un `< 0xfe`/`< 0xfd` inattendu, un refus, ou un opcode hors liste → Halted** (fail-closed).
5. **Cohérence d'époque** : servir la catacombe 13.5 **avec** le même xART 13.5 (store K de J30). Ne pas mélanger 502.

---

## 7. Export 0x6c côté natif (post-match) — pas besoin de capture, juste recoller les fragments

Après un match réussi, le SEP peut ré-exporter la catacombe via `0x6c` (template mis à jour). **La « troncature 8192 »
du 2026-12-09 est un artefact du TRACEUR** (ses captures 13.7.8 avaient `full_types=…,0x6d` **sans** `0x6c`, donc les
buffers B de 0x6c étaient plafonnés à `bytes=0x2000`=8192). **Ce n'est ni une limite du SEP ni du driver natif** : en
natif, le driver lit la **vraie** fenêtre OOL (0x4000) et recolle les fragments B comme il le fait déjà pour les
réponses fragmentées (SEP_NATIVE.md : copie de chaque fragment B dans un tampon 0x10000). Donc :

- **Pour l'IMPORT (servir au boot) : AUCUNE capture nouvelle requise** — blobs complets sur disque (§4).
- **Pour l'EXPORT (persister après match) : aucune capture requise non plus** — le driver natif lira le 0x6c complet
  tout seul (recollage des fragments B, `total`/`offset`/`flen`), puis l'écrira dans le store pour le boot suivant,
  exactement comme `daemon.rs::on_export()` le modélise. On n'a jamais eu besoin d'un 0x6c non tronqué pour servir.
- **Si on veut un 0x6c de RÉFÉRENCE complet pour valider le parseur** (confort, pas nécessaire) : refaire une capture
  HV avec `full_types=…,0x6c` (comme C11 l'avait) — mais la 13.5 C11 **en a déjà un complet** (§4).

---

## 8. Points ouverts (honnête)

1. **Cohérence catacombe LTFC ↔ époque xART** (le vrai TROU, déjà listé `route_b_xart.md §4`, `reuse_…index.md`) :
   la catacombe C11 (13.5, uid 501) correspond-elle **exactement** au `.gl` 13.5 lu sur disque à J30 ? Les deux
   viennent de la même install macOS 13.5, mais C11 date du 2026-11-08 et le `.gl` a été lu le 2026-12-09 ; si un
   enrôlement/suppression a eu lieu entre-temps, les époques divergeraient. **À trancher** : comparer l'uid/les
   compteurs, et ne servir que des époques co-datées. Non tranchable en lecture seule au-delà de l'uid.
2. (Version du firmware natif : documents contradictoires, 13.5 selon J39 à J42 ; non tranché.) **Le SEP natif (firmware 13.7.8) accepte-t-il une catacombe 13.5 ?** J30 a prouvé qu'il accepte l'**xART** 13.5 ;
   l'acceptation de la **catacombe** 13.5 associée reste **à tester** (écriture EP 0x08 `0x6d` = classe neuve → go
   Albert). Risque : refus d'import (version de conteneur, +0x04=0x0a) ou keybag non liable.
3. **Ordre/sélection d'import** (petit uid=-1 puis gros) : VU sur 5 boots, mais un seul uid utilisateur testé par
   trace ; comportement multi-utilisateur non observé.
4. **Corps LTFC** non interprété (volontaire) : on ne sait pas si l'import vérifie une signature interne au-delà de
   l'en-tête — si oui, un blob 13.5 servi à un SEP 13.7.8 pourrait être rejeté même époque-cohérent. Hypothèse.
5. **D2 (gating keybag / passcode après reboot)** : orthogonal à la catacombe mais sur le chemin du match
   (`sbio_match.md §3`, `pivot_match_macos.md §3`) — reste le mur après l'import.

---

### Récapitulatif pour l'action (J31)
- **Format** : voir §1-§3. Mot mailbox vide d'info ; charge en OOL `gt_packet_t` (0x1c o : total/offset/opcode/flen) ;
  fragments de 0x3fe4 tuilant `[0,total)` ; en-tête LTFC `magic / 0x0a / uid`.
- **Import 0x6d** : réutiliser `frag_in` (déjà prouvé sur 0x5b), étendre la liste blanche, servir la catacombe
  **13.5/uid 501** reconstruite depuis C11. **Pas de capture hardware nécessaire** (blobs complets sur disque, §4).
- **Export 0x6c** : la troncature 8192 était un plafond du traceur ; sans objet pour l'import, et le driver natif
  lira le 0x6c complet lui-même pour persister. Un 0x6c 13.5 complet existe déjà (C11) si on veut une référence.
