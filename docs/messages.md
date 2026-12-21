# Table des messages SEP

Format d'un message (doc Asahi) : bits 0-7 endpoint, 8-15 tag, 16-23 type, 24-31 param, 32-63 data.
Direction : `>` AP → SEP, `<` SEP → AP.

Statuts : `connu-doc` (doc publique Asahi / code m1n1 publié), `hypothèse`, `vérifié` (confirmé par expérience).
Source : `doc-asahi`, `m1n1` (code public), `trace:<dossier>`, `kext` (phase 2 uniquement).
Dans les colonnes « Vu » : `Lnnn` = numéro de ligne de `sep.log` de la trace citée ; `uart Lnnn` = ligne de `hv_uart.log`
(log noyau macOS de la même capture). C1 = `traces/20261107-033436_c1-boot`. C3 = `traces/20261107-035930_c3-touchid`
(rapport : `analysis/out/c3_report.md`, tentatives : `analysis/out/c3_lock_cycles.txt`).

**Rien n'est `vérifié` dans ce fichier, à deux exceptions près** (consolidation 2026-11-17, voir « SBIO (0x08) —
carte opcode↔opération ») : le **format fil sbio** (`gt_packet_t`) et le **verdict de match 0x09**, marqués `vérifié`
en **report** de `docs/verification_status.md` (décision du sceptique) — l'analyste ne verifie rien lui-même. Tout le
reste reste `hypothèse`/`connu-doc` : les rôles supposés sont des interprétations de logs ou de kext.

## Contrôles de cohérence du découpage de bits (C1, 2026-11-07)

Vu (faits) :
- `uart L776` « EP0 received unsolicited message 0x0000000000290000 » ↔ C1 L35 `< EP=0x00 TYPE=0x29` : la valeur
  64 bits du noyau redonne bien TYPE dans les bits 16-23.
- `uart L1502..L2846` : les 36 lignes « Replied to xART app: 0x… » se rapprochent une à une, par TAG (bits 8-15), d'un
  `> EP=0x13` de C1 (TAG 0x01 → 0x20, croissants). 22/36 sont identiques bit à bit à la valeur reconstruite depuis
  le tracer ; les 14 autres ne diffèrent que sur les bits ≥ 40 (cause inconnue). Script : `analysis/align_uart.py`.
- `uart L1521..L1530` « AppleSEPXART (EP: 19) received unknown SEP request op 29 » ×5 ↔ C1 L106, L111, L115, L119, L120
  `< EP=0x13 TYPE=0x1d` ×5 (0x1d = 29 ; EP 19 = 0x13).
- `uart` « SEP EP n enabled » (L809, 813, 1534, 1539, 1551, 1974, 2168, 2969 : n = 14, 24, 23, 8, 18, 10, 21, 12) ↔ séquences
  CNTL `EP=0x00 TYPE 4/2/5/3 PARAM=n` de C1 (L41, 80, 130, 142, 163, 216, 252, 1554), même ordre (0x13 n'a pas de ligne uart).
Interprété (hypothèse) : le tracer décode correctement les bits 0-39 et le découpage Asahi s'applique à macOS 13.5 ;
le noyau numérote les endpoints en décimal.

## Endpoints

Nom annoncé = DATA ASCII de `< EP=0xFD TYPE=0x00 PARAM=<ep>` (C1 L16-38, L108-124, L161), lu par le tracer (`# epname`).
Tailles CNTL = DATA de `> EP=0x00 TYPE=0x04` / `TYPE=0x05` pour cet endpoint (voir section CNTL).

| EP | Nom annoncé (C1) | FD TYPE 1 DATA (C1) | Tailles CNTL T4 / T5 (C1) | Rôle | Statut | Source | Annoncé sans macOS ? |
|----|------------------|---------------------|---------------------------|------|--------|--------|----|
| 0x00 | `cntl` (L22) | 0x00000000 (L23) | — | propriétés / activation des endpoints | connu-doc (rôle) ; nom : hypothèse | doc-asahi ; trace:C1 | oui (SEP-BOOT 2026-11-09) |
| 0x08 | `sbio` (L108) | 0x01010101 (L109) | 0x4000 / 0x4000 (L142-149) | authentification biométrique (Touch ID) | connu-doc (rôle) | doc-asahi ; trace:C1 | non vu (absent de SEP-BOOT) |
| 0x0a | `scrd` (L123) | 0x01010101 (L124) | 0x4000 / 0x4000 (L216-223) | credentials utilisateur (probable) | connu-doc (rôle) | doc-asahi ; trace:C1 | non vu (absent de SEP-BOOT) |
| 0x0c | `sse ` (L117) | 0x01010101 (L118) | 0x4000 / 0x4000 (L1554-1561, activé seulement à 03:38:07) | NFC / Apple Pay | connu-doc (rôle) | doc-asahi ; trace:C1 | non vu (absent de SEP-BOOT) |
| 0x0e | `hdcp` (L37) | 0x01010101 (L38) | 0x4000 / 0x4000 (L41-48) | HDCP | connu-doc (rôle) | doc-asahi ; trace:C1 | oui (SEP-BOOT 2026-11-09) |
| 0x10 | `xars` (L25) | 0x02020202 (L26) | aucune séquence CNTL vue | xART setup | connu-doc (rôle) | doc-asahi ; trace:C1 | oui (SEP-BOOT 2026-11-09) |
| 0x12 | `sks ` (L161) | 0x02010201 (L162) | 0x8000 / 0x8000 (L163-172) | Secure Key Store | connu-doc (rôle) | doc-asahi ; trace:C1 | non vu (absent de SEP-BOOT) |
| 0x13 | `xarm` (L28) | 0x02020202 (L29) | 0x8000 / 0x8000 (L91-98) | xART manager (noyau : « AppleSEPXART (EP: 19) ») | connu-doc (rôle) | doc-asahi ; trace:C1 | oui (SEP-BOOT 2026-11-09) |
| 0x14 | `hibe` (L16) | 0x01010101 (L17) | aucune séquence CNTL vue | hibernation | connu-doc (rôle) | doc-asahi ; trace:C1 | oui (SEP-BOOT 2026-11-09) |
| 0x15 | `pnon` (L32) | 0x02020404 (L33) | 0x10000 / 0x8000 (L252-259) | boot policy | connu-doc (rôle) | doc-asahi ; trace:C1 | oui (SEP-BOOT 2026-11-09) |
| 0x17 | `skdl` (L113) | 0x01010101 (L114) | 0x4000 / 0x4000 (L130-137) | kext deny list | connu-doc (rôle) | doc-asahi ; trace:C1 | non vu (absent de SEP-BOOT) |
| 0x18 | `stac` (L19) | 0x02020202 (L20) | 0x8000 / 0x8000 (L80-87) | trusted accessory | connu-doc (rôle) | doc-asahi ; trace:C1 | oui (SEP-BOOT 2026-11-09) |
| 0xFD | (découverte) | — | — | liste des endpoints + tailles OOL | connu-doc | doc-asahi ; m1n1 hw/sep.py | — |
| 0xFE | Boot254 | — | — | boot SEPOS / mémoire partagée | connu-doc | doc-asahi ; m1n1 | — |
| 0xFF | Boot255 | — | — | ROM de boot SEP | connu-doc | doc-asahi ; m1n1 | — |

Vu : les 12 noms annoncés dans C1 correspondent exactement aux 12 endpoints listés par la doc Asahi (aucun en plus,
aucun en moins). Les annonces 0xFD sont toutes `<` (SEP→AP) ; aucune requête `> EP=0xFD` n'est tracée.
Interprété (hypothèse, 2 cas discriminants seulement : 0x15 et 0x12) : FD TYPE 1 DATA = 4 octets de tailles en unités
de 0x4000 ; l'octet 1 = taille T4, l'octet 3 = taille T5 (0x15 : octets 04/04/02/02 ↔ 0x10000/0x8000 ; 0x12 :
01/02/01/02 ↔ 0x8000/0x8000). Sens des octets 0 et 2 inconnu.

## Messages

| EP | Dir | Tag | Type | Param | Data | Vu (C1) | Rôle supposé | Statut | Source | Date |
|----|-----|-----|------|-------|------|---------|--------------|--------|--------|------|
| 0x13 | > | — | 0x0 | 0x0 | 0x100 | voir note 0x13 | fetch d'un locker (gigalocker init) | connu-doc | doc-asahi | — |
| 0x13 | < | — | 0x5 | 0x10 | — | L125, L190, L192… | succès fetch/unwrap locker | connu-doc | doc-asahi | — |
| 0x13 | < | — | 0x7 | 0x10 | — | non vu dans C1 | erreur (ex. locker utilisateur introuvable) | connu-doc | doc-asahi | — |
| 0x18 | > / < | 0xfc | 0xf | 0x0 | 0x0 | L88 / L89 | ping / pong (C1 : TAG=0xfc des deux côtés) | connu-doc | doc-asahi ; trace:C1 | 2026-11-07 |

### Boot ROM (0xFF / 0xFE) — C1 L3-L14, 03:34:47–03:34:48

| EP | Dir | Tag | Type | Param | Data | Vu (C1) | Rôle supposé | Statut | Source | Date |
|----|-----|-----|------|-------|------|---------|--------------|--------|--------|------|
| 0xFF | > | 0x00 | 0x1b | 0 | 0 | L3 | inconnu (absent de m1n1 hw/sep.py) | hypothèse | trace:C1 | 2026-11-07 |
| 0xFF | < | 0x00 | 0x7f | 0 | 0 | L4 | réponse à 0x1b (inconnue) | hypothèse | trace:C1 | 2026-11-07 |
| 0xFF | > | 0x01 | 0x02 | 0 | 0 | L5, L9 | GET_STATUS | connu-doc | m1n1 BootRomMsg | 2026-11-07 |
| 0xFF | < | 0x01 | 0x66 | 0 | 1 puis 2 | L6, L11 | STATUS_OK ; DATA = 1 puis 2 (état ?) | connu-doc (type) ; DATA : hypothèse | m1n1 ; trace:C1 | 2026-11-07 |
| 0xFF | > | 0x01 | 0x05 | 0 | 0 | L7 | BOOT_TZ0 | connu-doc | m1n1 | 2026-11-07 |
| 0xFF | < | 0x01 | 0x69 | 0 | 0 | L8 | BOOT_TZ0_DONE (noyau : « SEP accepted Tz0 », uart L587) | connu-doc | m1n1 | 2026-11-07 |
| 0xFF | < | 0x00 | 0xd2 | 0 | 2 | L10 | BOOT_UNK_DONE (m1n1) ; DATA=2 ↔ « SEP status: 2 » (uart L611) ? | connu-doc (type) ; lien uart : hypothèse | m1n1 ; trace:C1 | 2026-11-07 |
| 0xFF | > | 0x01 | 0x06 | 0 | 4 | L12 | BOOT_IMG4 ; DATA=4 (m1n1 met l'IOVA du firmware >> 12) | connu-doc (type) | m1n1 | 2026-11-07 |
| 0xFE | > | 0x01 | 0x1c | 0 | 0x580 | L13 | mémoire partagée : 0x580 << 12 = 0x580000 = « Shmbuf for SEP: slave addr = 0x580000 » (uart L614). m1n1 utilise TYPE 0x18 (SET_SHMEM), macOS 0x1c | hypothèse | trace:C1 ; m1n1 | 2026-11-07 |
| 0xFF | < | 0x01 | 0x6a | 0 | 0 | L14 | BOOT_IMG4_DONE (« SEP accepted IMG4 », uart L669) | connu-doc | m1n1 | 2026-11-07 |

### EP 0xFF / 0xFE (boot ROM) — traces du 2026-11-09 (sans macOS, m1n1 seul)

Traces : SEP-GETRAND = `traces/20261109-212150_sep_getrand` (`getrand.log`) ; SEP-BOOT = `traces/20261109-221029_sep_boot`
(`boot.log`) ; état des registres = `traces/20261109-210517_sep_peek`. Journal : entrées du 2026-11-09 21:05 à 22:20.
Les types et réponses viennent de m1n1 `proxyclient/m1n1/hv/sep.py` / `src/sep.c` (code public) ; `docs/public_linux_state.md` §5.

| EP | Dir | Type | Réponse | Rôle (doc) | Statut | Ce que les traces du 2026-11-09 montrent |
|----|-----|------|---------|------------|--------|------------------------------------------|
| 0xFF | > | 2 GET_STATUS | 0x66 | statut de la ROM | connu-doc | VU : inclus dans la séquence SEP-BOOT, qui se termine par « BOOT OK » (le log ne détaille pas chaque message) |
| 0xFF | > | 5 BOOT_TZ0 | 0x69, puis 0xD2 | amorçage TZ0 | connu-doc | VU : idem (« BOOT OK » = les 4 réponses attendues reçues). 0x69 et 0xD2 non listés individuellement dans boot.log |
| 0xFF | > | 6 BOOT_IMG4 | 0x6A | amorçage de SEPOS (DATA = IOVA firmware >> 12) | connu-doc | VU : idem. Firmware SEPFW déjà en RAM (`sepfw-loaded = 1` dans `adt_sep.txt` du peek) |
| 0xFE | > | 0x18 SET_SHMEM | — | mémoire partagée | connu-doc | VU : envoyé dans la même séquence ; pas de réponse attendue |
| 0xFF | > | 16 GETRAND | 116 | 4 octets aléatoires de la ROM | connu-doc | VU : répondu, 4 octets `6e 0a 78 60` (`getrand.log`), sans macOS. Premier essai (211028) invalide : mauvaise adresse de ma part (journal 21:20) |

VU (faits) :
- GETRAND : une réponse, aucun plantage (212150).
- SEP-BOOT : « BOOT OK » ; endpoints annoncés sur 0xFD : **7 sur 12** (cntl, hdcp, xars, xarm, hibe, pnon, stac).
  **Absents : sbio, sks, scrd, sse, skdl.** Messages restants non lus : 3 sur EP 0x00, 1 sur EP 0x13 (contenu perdu, le script
  ne l'affichait pas).
- Peek (210517) : CPU_CONTROL = 0, boîtes vides, compteurs ≠ 0 avant tout message du PC.
- Effet de bord : après SEP-BOOT, macOS a redémarré normalement mais **Albert a dû se reconnecter à son compte Apple**
  (journal 22:20). Touch ID non testé.

INTERPRÉTÉ (hypothèses, non vérifiées) :
- La ROM répond sans macOS ; cela ne prouve pas à lui seul que SEPOS tourne, mais l'annonce 0xFD de 7 endpoints après le boot
  suggère que SEPOS démarre depuis m1n1 seul.
- Les 5 endpoints absents seraient annoncés plus tard, après des échanges xART/pnon (macOS les fait en premier). Non établi.
- Le message en attente sur 0x13 serait une demande xART. Non lu.
- La reconnexion au compte Apple serait un effet de bord du démarrage du SEP par m1n1 (un état lié aux jetons du compte
  perdu ou invalidé). Non prouvé : un seul cas, ~20 captures sous hyperviseur avant n'avaient rien provoqué. **Pause** :
  pas de nouveau boot SEP par m1n1 ni de réponse xART/pnon sans décision d'Albert.
- Rappel : les lignes C1 ci-dessus (0xFF TYPE 0x1b, 0x1c sur 0xFE, etc.) sont celles de macOS ; les traces d'aujourd'hui ne les revoient pas.

### CNTL (0x00) — C1 L34-L259, L1554-L1561

| EP | Dir | Tag | Type | Param | Data | Vu (C1) | Rôle supposé | Statut | Source | Date |
|----|-----|-----|------|-------|------|---------|--------------|--------|--------|------|
| 0x00 | < | 0x00 | 0x0d | 0 | 0 | L34 (1 fois) | spontané, inconnu | hypothèse | trace:C1 | 2026-11-07 |
| 0x00 | < | 0x00 | 0x29 | 0 | 0 | L35 (1 fois) | spontané ; le noyau le déclare « unsolicited » (uart L776) | hypothèse | trace:C1 | 2026-11-07 |
| 0x00 | < | 0x00 | 0x10 | 0 | 0 | L76 (1 fois) | spontané, inconnu | hypothèse | trace:C1 | 2026-11-07 |
| 0x00 | > / < | 0x08 | 0x14 → 0x01 | 0 | 0 → 3 | L39 / L40 (1 fois) | requête d'info ; réponse DATA=3 (version ?) | hypothèse | trace:C1 | 2026-11-07 |
| 0x00 | > | 0x07 | 0x04 | ep | taille | 9 endpoints (ex. L41, L142) | taille buffer n°1 de l'endpoint `ep` (0x4000/0x8000/0x10000) | hypothèse | trace:C1 | 2026-11-07 |
| 0x00 | > | 0x07 | 0x02 | ep | n | ex. L43 (0x14), L144 (0x64) | adresse buffer n°1 en pages de 4 Kio (voir note CNTL) | hypothèse | trace:C1 | 2026-11-07 |
| 0x00 | > | 0x07 | 0x05 | ep | taille | ex. L45, L146 | taille buffer n°2 | hypothèse | trace:C1 | 2026-11-07 |
| 0x00 | > | 0x07 | 0x03 | ep | n | ex. L47 (0x1c), L148 (0x6c) | adresse buffer n°2 en pages de 4 Kio | hypothèse | trace:C1 | 2026-11-07 |
| 0x00 | < | 0x07 | 0x01 | 0 | = DATA reçu | après chaque 4/2/5/3 (36 fois) | acquittement : renvoie la DATA reçue | hypothèse | trace:C1 | 2026-11-07 |

Note CNTL — vu sur les 9 endpoints : DATA(T3) = DATA(T2) + T4/0x1000 + 4, et DATA(T2 suivant) = DATA(T3) + T5/0x1000 + 4
(0x14→0x1c→0x24→0x30→0x3c→0x48→0x54→0x5c→0x64→0x6c→0x74→0x80→0x8c→0x94→0x9c→0xb0→0xbc→0xc4, sans exception).
Interprété : deux buffers OOL par endpoint, alloués à la suite en pages de 4 Kio avec 4 pages d'écart ; lequel est
« entrée » ou « sortie » : inconnu. La base (page 0x14) n'est reliée à aucune adresse connue.

### SBIO (0x08) — carte opcode↔opération + statut fil (consolidation 2026-11-17, analyste)

Report dans `messages.md` de ce que `docs/verification_status.md` et `docs/kext_sepmanager.md` §13/§13b/§13c établissent
pour l'EP 0x08, afin que le driver puisse **nommer et parser l'opcode de toute transaction sbio**. L'analyste ne passe rien
en `vérifié` lui-même : les deux statuts `vérifié` ci-dessous reprennent une décision du sceptique
(`verification_status.md`, lignes « Mot sbio GT », « En-tête OOL 0x1c o », « 0x09 réponse 0xca2 »).

**Format fil — `vérifié` (contre capture c12).** Source : trace + kext §13b ; outil `analysis/sbio_gt_packet.py`.
Une commande sbio = une transaction mailbox `type=0xfc` (PARAM=0, DATA=0) ; **l'opcode et la charge ne sont PAS dans le
mot mailbox** mais dans le buffer OOL, qui commence par un en-tête `gt_packet_t` de 0x1c o :

| offset | champ |
|---|---|
| +0x00 | `kind` = 1 |
| +0x04 | longueur totale du transfert |
| +0x08 | offset du fragment courant |
| +0x0c | flags |
| +0x10 | 0 (réservé) |
| **+0x14** | **OPCODE** (0x09 match, 0x42 compteur…) |
| +0x18 | longueur du fragment |
| +0x1c | charge (payload de la commande) |

Confirmé sur c12 (`traces/20261108-032454_c12-boot-ho`) : `+0x00=1` sur 14/14 buffers A ; fragmentation vérifiée (opcode
0x5b, total 0xfc99, offsets 0→0x3fe4→0x7fc8→0xbfac) ; les opcodes lus à `+0x14` recoupent octet-à-octet la séquence
d'init déjà `vérifiée`. → le sens « `+0x14` = opcode » est croisé sur la capture, plus seulement lu dans le kext.

**Noms d'opérations — `hypothèse`, `source: kext`.** L'opcode `+0x14` est nommé d'après la fonction `sepTransact`
appelante du kext Mesa (kext §12c). Carte des opérations pertinentes (noms = `hypothèse (source: kext)` ; le **format fil**
qui les porte est, lui, `vérifié`) :

| opcode (`+0x14`) | opération (nom kext) | recoupement trace |
|---|---|---|
| 0x09 | `handleMatch` — l'ordre de match (verdict **vérifié**, voir plus bas) | ✓ `<09` = match, 240-356 ms (C3/C8/C11) |
| 0x08 | `handleEnrollment` | non vu (aucun enrôlement capturé) |
| 0x03 | `commandStartEnroll` | ✓ `…70 03 21` (fin de séquence match) |
| 0x06 | `forceNoMatch` | ✓ `23 06 65…` (début de tentative) |
| 0x07 | `asyncCaptureHandler` | ✓ `…07 09…` |
| 0x22 | `asyncCaptureHandler` | ✓ `…1f 22 70…` |
| 0x15 | `performKeyExchange` | ✓ clé de session capteur (init) |
| 0x1f | `cacheMatchPolicy` | ✓ `…09 1f 22…`, et init |
| 0x42 | `initializeSequenceCounter` | ✓ compteur de séquence (init) |
| 0x5d | `applySensorParams` | ✓ ordre 5d-5c-6a (init) |
| 0x63 | `setCalibrationData` | ✓ à l'init |

Les opcodes 0x03/0x06/0x07/0x09/0x1f/0x22 = exactement la sous-séquence de match `23 06 65 07 09 1f 22 70 03 21` déjà
`vérifiée` en trace. Table complète des opcodes (0x01…0x7e) et détail des entrées/sorties : section « lecture du kext »
ci-dessous et kext §12c/§12d.

**Verdict de match — opcode 0x09 → `match_info_t`, 0xca2 o — `vérifié` (c6/c8/c11).** Source : trace + kext §13c. La réponse
(buffer B) d'une transaction `0xfc` opcode 0x09 porte le verdict en tête :

| charge +off | succès | échec |
|---|---|---|
| +0x00 (u32) | `0x1f5` (= 501, uid utilisateur macOS) | `0xffffffff` |
| +0x04 (16 o) | identifiant du gabarit `fe6003d8cea5414fb48a0338dc7c371b` | zéros |

Reproductible sur 3 captures doigt (c6, c8, c11), ~35 réponses 0x09 : tous les succès portent `0x1f5` + le même
identifiant, tous les échecs `0xffffffff` + zéros, 0 faux positif. C'est le signal « doigt reconnu » que le driver Linux
lira. Détail des ~3200 octets restants du `match_info_t` (métadonnées d'image/score, non décodés) : voir « Formats OOL »
plus bas. `vérifié` = report de `verification_status.md` ligne « 0x09 réponse 0xca2 » (HE) ; décision du sceptique.

### SBIO (0x08) — lecture du kext (phase 2, **source: kext**, 2026-11-08)

Kexts lus (kernelcache macOS 13.5, `macos/kernel.macho`) : `com.apple.driver.AppleMesaSEPDriver` (client sbio) et
`com.apple.iokit.AppleSEPGenericTransfer` (« GT », transport utilisé par Mesa sur l'EP 0x08). Outils :
`analysis/kext/macho_fileset.py`, `analysis/kext/kdis.py` (capstone), `analysis/kext/mesa_cmd_map.py`,
`analysis/kext/mesa_case_reach.py` ; sorties dans `analysis/out/kext/` (non versionné). Rien de ce qui suit n'est
`vérifié` : c'est une lecture de désassemblage. Colonne « Trace » : ce que la lecture du kext recoupe dans nos captures.

**Transport GT (source: kext)** — Mesa n'écrit jamais le mot mailbox lui-même : il appelle une fonction
`sepTransact(commande, entrée, longueur, sortie, longueur, verrou)` qui délègue à GT `transact`.
- Mot mailbox construit par GT : bits 8-15 = « request » (0xfc/0xfd/0xfe/0xff), bits 16-47 = commande (u32 ; en
  pratique < 0x100, donc TYPE = commande et PARAM = 0), bits 48-63 = compteur 16 bits incrémenté à chaque message
  envoyé dans la transaction, remis à zéro au début de chaque transaction. L'octet d'endpoint n'est pas posé par GT
  (par la couche endpoint d'AppleSEPManager, non lue). Trace : explique « 0xfc DATA=0 » et « fragments DATA=k·0x10000 »
  (k = compteur, bits 48-63 = bits 16-31 de DATA) — **recoupe** la section « structures récurrentes ».
- Rôle des valeurs de request (côté récepteur, table de saut de GT) : 0xfc = premier paquet d'un transfert (offset 0) ;
  0xfe = « envoie le paquet suivant » (le récepteur d'un transfert incomplet répond 0xfe) ; 0xfd = paquet suivant ;
  0xff = cas à part, non élucidé. Trace : variante « pendant » = gros envoi AP (`>fc`, `<fe`, `>fd`…, puis `<fc`
  réponse) ; variante « après » = grosse réponse SEP (`<fc`, `>fe`, `<fd`…) — **recoupe**.
- Messages avec request < 0xfc : GT ne les traite pas, il les passe tels quels au client (Mesa `handleSEPMessage`).
- En-tête de paquet dans le buffer OOL (`gt_packet_t`, 0x1c octets, écrit par GT) : `+0x00` u32 version = 1 ;
  `+0x04` taille totale ; `+0x08` offset du morceau ; `+0x0c` u32 recopié d'un champ du contexte de transfert
  (posé par `transact` depuis un de ses arguments, probablement « flags » — lecture incertaine) ; `+0x10` = 0 à
  l'écriture ; `+0x14` commande ; `+0x18` taille du morceau = min(reste, taille buffer − 0x1c) ; charge à `+0x1c`.
  Contrôles à la réception : version = 1, taille totale ≤ max, offset = 0 pour 0xfc, commande et taille totale
  identiques d'un morceau à l'autre. Trace : **recoupe** exactement les invariants d'en-tête observés (C5-C9).
- Buffers : GT tient un buffer d'envoi et un buffer de réception distincts (buffers A et B des analyses OOL ;
  correspondance A = envoi AP, B = réception, cohérente avec les traces, non vérifiée sur les adresses).

**Commandes AP → SEP (TYPE)** — chaque appel `sepTransact`/`sepTransactToIOMD` de Mesa avec une constante en w1, nommé
par la fonction appelante (nom tiré des chaînes `__func__` des logs/asserts) ; pour le répartiteur des commandes
user-client (`performSpecificCommandGated`, commandes de biometrickitd), par le nom de la commande user-client
(table de noms du kext ; case attribué par accessibilité dans le graphe de flot, 27/27 sites non ambigus).
« IOMD » = la sortie va directement dans un tampon fourni par l'espace utilisateur (le kext ne la lit pas).

| TYPE | Nom côté kext (source: kext) | Entrée / sortie (source: kext) | Trace (observé) |
|------|------------------------------|--------------------------------|-----------------|
| 0x73 | `initSbioCommunication` (appel direct GT) | entrée 4 o | 1re commande sbio (C1 L320) — recoupe |
| 0x17 | `prepareSession` | entrée 0x10 o | init, ordre 17-15-16-42-18 — recoupe |
| 0x15, 0x16 | `performKeyExchange` | 0x15 : entrée 4 o, sortie ; 0x16 : entrée 0x28 o (« hostKeyWrapped.size == 40 ») | idem |
| 0x42, 0x18 | `initializeSequenceCounter` | 0x42 : sortie (12 o ou 0x40 o selon assert) ; 0x18 : entrée 0x40 o | idem |
| 0x1b | `prepareNotPairedSession` | entrée 4 o, sortie | non vu |
| 0x5f, 0x01 | `loadPatch` | 0x5f : entrée 2 o (type de patch ?), sortie = patch ; 0x01 : sans charge | 0x5f réponse différente à chaque boot ; 0x01 à l'init — recoupe la place, pas le contenu |
| 0x19, 0x04 | `HandleReset` / `LoadPatch` (gestion de reset capteur) | sans charge | 0x19 vu 1× à l'init |
| 0x5d, 0x5c, 0x6a, 0x6f | `applySensorParams` | 0x5d/0x5c : entrée 4 o ; 0x6a/0x6f : sortie | ordre 5d-5c-6a à l'init — recoupe |
| 0x31, 0x32 | `getSensorModuleSerialNumberRaw` | 0x31 : sortie ; 0x32 : entrée 0x40 o, sortie (18 ou 20 o) | toujours en paire 31→32 — recoupe |
| 0x48 | `sendDeviceSerialNumberToSbio` | entrée 0xc o (numéro de série plateforme) | non vu dans la table |
| 0x61, 0x5b, 0x63 | `setCalibrationData` | 0x61 : entrée 4 o ; 0x5b : entrée = données de calibration ; 0x63 : sortie | 0x5b = gros transfert fixe à l'init (C5-C9 identique) — recoupe |
| 0x63 | `kGTGetCalibrationDataInfo` (nom de constante lu dans un assert de `diagnostics`) ; aussi `getCalibrationDataInfo` | sortie | 0x63 à l'init (C1 L363…) |
| 0x67 | `calibrateSensorFDET` | sortie | non vu |
| 0x1f | `cacheMatchPolicy` | sortie = `match_policy_info_t` (taille vérifiée) | après 0x09 et à l'init — recoupe |
| 0x2b | `cacheProtectedConfigurationSpecific` ; user-client `GetProtectedConfig` (IOMD) | entrée 4 o | 9× (le plus fréquent) |
| 0x39 | `cacheSysProtectedConfigurationSpecific` ; `GetSystemProtectedConfig` (IOMD) | sortie | init |
| 0x2c / 0x3a | `SetProtectedConfig` / `SetSystemProtectedConfig` | entrée 0x3c / 0x44 o | non vu |
| 0x28 | `GetLoggingType` ; `cacheCaptureData` | sortie 1 o (« loggingType.size == 1 ») | 0x28 à l'init (C1 L469) |
| 0x58, 0x5a | `cacheCaptureData` | — | non vu |
| 0x2d | `NoCatacomb` | entrée 4 o | VU 13.7.8 sans fichier catacombe (ENR seq 373 : entrée `ff ff ff ff`, ack vide ; 2nd-finger seq 387 : entrée 0x1f5) ; à la place du 0x6d de ce catacombe — hypothèse (J39, `native_enroll_gate_j39.md`) |
| 0x2e | `GetTemplatesValidity` (IOMD) | entrée 4 o | non vu |
| 0x33 | `GetCatacombId` (IOMD) | entrée 4 o | C1 L442, L1236 |
| 0x36 | `GetCatacombHash` | entrée 4 o, sortie | C1 L444… |
| 0x6b, 0x79 | `GetCatacombState`, `GetCatacombGroupState` (IOMD) | sans entrée | toujours 6b puis 79 — recoupe. 0x6b : liste d'entrées 8 o {id u32, état u32} (VU ENR seq 370/380, 2nd-finger 372/380) ; id 0xffffffff = catacombe système ; état 0x1 avant chargement, 0x3 après 0x6d/0x2d, 0x7 après un enrôlement non encore sauvé (sens des bits : DÉDUIT) |
| 0x6e | `GetIdentitiesList` (IOMD) | entrée de l'utilisateur | init (1×) |
| 0x7a | `GetIdentityRecords` (IOMD) | sans entrée | init (1×) |
| 0x7c | `GetBioDeviceList` (IOMD) | sans entrée | réparti dans la capture |
| 0x7d | `updateOperationDeviceList` | sortie (liste de devices) | C1 L523, L1087 |
| 0x7b | `accessoryAttachDetachHandlerGated` | sans charge | non vu (accessoire Magic Keyboard) |
| 0x40 | `IsXARTAvailable` (IOMD) | sans entrée | C1 L1856 |
| 0x54 | `RequestTopologyOfTemplate` (IOMD) | entrée de l'utilisateur, sortie vers l'utilisateur | réponse 0xbf4 o recopiée dans 0x09 — voir format 0x09 |
| 0x55 | `ReadCatacombSU` | entrée de l'utilisateur | non vu |
| 0x57 | `RemoveTemplate` | entrée 0x14 o | non vu |
| 0x3c | `RemoveUserData` | entrée 4 o | non vu |
| 0x3d | `forceBioLockoutSpecific` | entrée 4 o | non vu (pas de blocage forcé dans C11) |
| 0x6c | `PrepareSaveCatacomb` (version 2 de la commande) | entrée **0x18 o** fournie par l'espace utilisateur ; sortie gardée dans `_catacombData` | `> A` 0x18 o puis gros blob `< B` — recoupe |
| 0x37 | `ConfirmSaveCatacomb` (version 2) | entrée 0x18 o | 0x37 après 0x6c (C1 L1234, L1242) — recoupe |
| 0x38 | `GetFreeIdentityCount` (version 2, IOMD) | entrée | VU ENR seq 3295 : entrée uid 0x1f6 (4 o), réponse 4 o (= 3), 2,7 s avant le 0x03 |
| 0x6d | `LoadCatacomb` | entrée = blob fourni par l'espace utilisateur | `> A 0x6d` d'init = dernier export 0x6c (C12) — recoupe |
| 0x70 | `SaveBioLockoutRecord` (IOMD) | sans entrée ; sortie vers l'utilisateur | blob 0x69 o `HRLB` après login/unlock — recoupe (« BioLockoutRecord ») |
| 0x71 | `LoadBioLockoutRecord` | entrée fournie par l'espace utilisateur | 1× à l'init (C1 L466) — recoupe |
| 0x14, 0x7e, 0x30, 0x24 | `provisionNavajo`/`provisionSandDollar`, `lockRootKeyInSensor` | petites entrées/sorties | non vu (provisionnement capteur) |
| 0x43, 0x44 | `establishDiffieHellmanSession` | 0x44 : entrée 0x84 o (« hostKeyPayload.size == 130 ») | non vu |
| 0x49-0x4f, 0x53, 0x76, 0x77, 0x00 | `seaCookieHandleMessage` | divers | non vu |
| 0x64 | `prepareSerialisedTemplates` | entrée/sortie | non vu |
| 0x03 | `commandStartEnroll` | entrée 0x44 o | non vu (pas d'enrôlement capturé) |
| 0x1e, 0x08 | `handleEnrollment` | 0x1e sans charge ; 0x08 : sortie (`enrollment_info_t`) | non vu en enrôlement |
| 0x27, 0x25 | `commandStartMatch` | entrée 0x3c / 0x44 o | non vu dans la table (à rechercher dans C11) |
| 0x05, 0x0b | `commandCancel` (0x05 aussi : `enrollmentTimeoutHandler`, `enrollmentForceFailHandler`) | sans charge | 0x0b : C1 L566, L1133 — recoupe la place |
| 0x23 | `asyncCaptureHandler`, juste après le log « kImageProcessingInit » | sans charge | 1re commande de chaque tentative (`23 06 65 07…`) — recoupe |
| 0x06 | `asyncCaptureHandler` (aussi `forceNoMatch`, `retryMatchAfterHomeButtonPress`) | entrée = paramètres de traitement d'image courants (`_lastImageProcessingParams`) | charge 0xa7 o — recoupe |
| 0x65 | `asyncCaptureHandler` (aussi retry) | entrée = image capteur ; le kext exige 0x7200 o = 12 × `sensor96112_slice16_t` pour ce type de capteur | 0x7200 o en 12 blocs de 0x980 o — **recoupe** (0x7200/12 = 0x980) |
| 0x07 | `asyncCaptureHandler` (aussi retry) | sans entrée ; sortie = résultat de traitement d'image (`imgProcResFull`, voir format) | réponse 0xc0 o — recoupe |
| 0x74, 0x75 | `asyncCaptureHandler`, branche capture accessoire | 0x74 : entrée image ; 0x75 : entrée 0x21 o | non vu (pas d'accessoire) |
| 0x22 | `kEnableBgOpsUpdate` (nom de constante lu dans un assert) | sans charge ; dernier argument = « !locked » | fin de tentative (abandon et succès) — recoupe |
| 0x0c, 0x1e, 0x09 | `handleMatch` | 0x0c, 0x1e sans charge ; **0x09 : sans entrée, sortie exigée = 0xca2 o** (`match_info_t`) | 0x09 réponse 0xca2 o — **recoupe** ; 0x1e entre 0x07 et 0x09 — recoupe |
| 0x0a | `applyPostponedMatch` | entrée/sortie | non vu |
| 0x3e | `retryMatchAfterHomeButtonPress` | — | non vu |
| 0x21 | `checkBgOpsResult` (déclenché par la notification TAG 0x03, voir plus bas) | sortie (« size == sizeof(*result) ») puis messages « template list updated / not updated » | `<03` puis `>21` en fin d'unlock — recoupe |

Tous les TYPE 0xfc vus dans nos traces (C1-C12) ont un site d'appel dans Mesa ; l'inverse n'est pas vrai (« non vu »
ci-dessus : enrôlement, provisionnement, accessoire, sea cookie…). Le message `> TAG=0x26 TYPE=0 DATA=uid` (C1 L509) est
construit par GT (fonction « message brut » : TAG = 0x26, TYPE = 0, DATA = uid) et appelé depuis Mesa
`dropUnlockToken(userID)` — **recoupe** (DATA=0x1f5).

**Formats OOL (source: kext)**
- **0x09 → `match_info_t`, 0xca2 o** (le kext rejette toute autre taille ; code d'erreur 0x56 traité à part) :
  `+0x00` u32 userID, 0xffffffff = pas de correspondance (le kext teste −1) ; `+0x00..+0x13` (20 o = uid + 16 o
  d'identité) recopiés tels quels dans le résultat envoyé aux clients ; `+0x14` u32 ≠ 0 → le kext lance
  `retryMatchAfterHomeButtonPress` (nouvelle séquence 0x65/0x06/0x07/0x75/0x09) ; `+0x18` u32 conservé localement
  (rôle non lu) ; `+0x20..+0xc27` (0xc08 o) recopiés dans un cache du driver (et réutilisés dans le message client des
  non-correspondances) ; `+0xc28..+0xc89` (0x62 o) recopiés dans un 2e cache ; `+0xc8a` u32 → champ `+0x14` du résultat
  client ; `+0xc8e..+0xca1` (20 o) recopiés dans le résultat client et dans un 3e champ du driver. Trace : uid/identité
  `fe6003d8…` et −1 aux refus — **recoupe** ; la copie de la réponse 0x54 observée à `+0x2c` tombe dans le bloc
  `+0x20..+0xc27` ; le champ `+0xc24` (valeur ordonnée succès < bout < mauvais doigt) est le **dernier u32 de ce bloc
  0xc08** d'après les bornes de copie — le kext ne l'interprète pas (aucune lecture isolée trouvée) : sa signification
  reste à établir côté espace utilisateur.
- **0x07 → résultat de traitement d'image, 0xc0 o** : sur la branche accessoire, le kext fabrique lui-même une structure
  de 0xc0 o qu'il traite ensuite comme la réponse 0x07 : `+0x02` u32 (= 4 quand pas d'image, 0 sinon), `+0x06` et
  `+0x07` = 1 si image présente, `+0x08` = un bit d'état de la capture, `+0x09..+0x6a` = 0x62 o recopiés de la capture,
  `+0x28` bit 0 posé selon un drapeau. Trace : `+0x06..07` = `01 01` → 0x09 direct, `00 00` → abandon ou 0x1e ;
  `+0x02` = 2 aux abandons — **recoupe partiellement** (même emplacement des drapeaux ; la valeur 2 n'est pas expliquée).
  Branche principale (réponse SEP) : voir « Capteur (Mesa) → 0x65 », paragraphe 0x07.
- **0x6c / 0x6d (catacomb = conteneur des gabarits)** : 0x6c reçoit 0x18 o de l'espace utilisateur (commande user-client
  `PrepareSaveCatacomb` v2) ; la réponse (blob `LTFC`) est gardée dans `_catacombData` du kext ; `CompleteSaveCatacomb`
  (sans appel SEP) la recopie vers l'espace utilisateur ; `ConfirmSaveCatacomb` envoie 0x37 (0x18 o). Au boot,
  `LoadCatacomb` envoie 0x6d avec le blob fourni par l'espace utilisateur (log « Catacomb Restore Complete (size = …) »).
- **0x54, 0x70, 0x2b, 0x33, 0x6b, 0x6e, 0x79, 0x7a, 0x7c, 0x40, 0x38, 0x2e, 0x62, 0x66** : passent par
  `sepTransactToIOMD` — la réponse est écrite directement dans la mémoire de l'appelant user-client ; **le kext ne la
  lit pas** : son format est défini entre le SEP et biometrickitd.

**Stockage du blob 0x6c (question 4)** : le kext ne le persiste pas (ni propriété IORegistry, ni fichier) ; il sert de
relais entre le SEP et un client user-client (commandes `PrepareSaveCatacomb`/`CompleteSaveCatacomb`/
`ConfirmSaveCatacomb`/`LoadCatacomb`). L'écriture disque se fait côté espace utilisateur (le log du kext « Template
file exists at boot » / commande `TemplatesExistsAtBoot` indique un fichier de gabarits géré par le daemon ; nom et
chemin hors du kext). Idem pour l'enregistrement de blocage (`SaveBioLockoutRecord` 0x70 / `LoadBioLockoutRecord` 0x71).

#### LoadCatacomb (0x6d) + LoadBioLockoutRecord (0x71) — séquence boot observée (source: trace, 2026-12-16)

Capture HV `~/hv-capture-l6/` (boot macOS 13.5 « L6 », login + Touch ID). Extracteur reproductible :
`analysis/extract_catacomb_trace.py` (lecture seule des OOL, aucune écriture SEP). Les blobs AP→SEP sont les OOL
**buf A** (`dir=>`) des messages **EP=0x08** ; chaque OOL porte l'en-tête `gt_packet_t` de 0x1c o déjà `vérifié`
ci-dessus (+0x00=1, +0x04 longueur totale, +0x08 offset du fragment, +0x14 opcode, +0x18 longueur du fragment,
+0x1c charge). Le corps scellé commence au magic (`LTFC` catacombe / `HRLB` biolockout) à +0x1c. **VU** (lu dans les .bin).

Séquence (ts ≈ 1797447913.8–914.2, juste après l'init sbio, avant l'unlock keybag) :

| seq | mot (`>`) | opcode (+0x14) | total | off (+0x08) | fraglen (+0x18) | charge +0x1c | réponse SEP |
|---|---|---|---|---|---|---|---|
| 390 | `> TAG=0xfc TYPE=0x6d DATA=0` | 0x6d | 236 | 0 | 236 | `LTFC 08.. uid=0xffffffff` | seq391 `< TAG=0xfc TYPE=0x6d` (ACK) |
| 404 | `> TAG=0xfc TYPE=0x6d DATA=0` | 0x6d | 26243 | 0 | 16356 | `LTFC 08.. uid=0x1f5` (début) | seq405 `< TAG=0xfe TYPE=0x6d` (= encore) |
| 406 | `> TAG=0xfd TYPE=0x6d DATA=0x10000` | 0x6d | 26243 | 16356 | 9887 | (suite, pas de magic) | seq407-409 notifs `<01/15`,`<01/55`,`<02/01` DATA=0x1f5 ; seq410 `< TAG=0xfc TYPE=0x6d` (ACK final) |
| 435 | `> TAG=0xfc TYPE=0x71 DATA=0` | 0x71 | 105 | 0 | 105 | `HRLB 01..` | seq436 notif `<01/11` DATA=0x1f5 ; seq437 `< TAG=0xfc TYPE=0x71` (ACK) |

Faits **VU** (lus dans les buffers) :
- Trois imports distincts : `catacomb_uid_none` (0x6d, uid 0xffffffff, 236 o, 1 message) ; `catacomb_uid_501`
  (0x6d, uid 0x1f5=501, 26243 o, **2 fragments**) ; `biolockout` (0x71, `HRLB`, 105 o, 1 message).
- L'uid est à la charge +0x08 (après le magic `LTFC` +0, le groupe `08000000` +4). `HRLB` n'a pas de champ uid.
- Fragmentation (buffer OOL = 0x4000) : uid_501 découpé en off=0 (16356 o, remplit jusqu'à 0x4000) puis off=16356
  (9887 o) ; 16356+9887 = 26243 = total. Réassemblage par (total, offset, fraglen).
- Les gros buf A voisins seq 338/340/342/344 sont **opcode 0x5b** (total 0xfc99, 4 fragments), **pas** de la catacombe
  (pas de magic LTFC/HRLB) — écartés par la sélection sur magic + opcode.
- Les `LTFC`/`HRLB` vus en **buf B** (SEP→AP : seq 688, 693, 1516, 1587, 1597) sont des relectures/retours du SEP,
  **pas** à rejouer (le rejeu `sbiod --catacomb` envoie AP→SEP, donc buf A). → hypothèse « buf A » **confirmée (VU)**.

**INTERPRÉTÉ** (déduit, non prouvé par expérience) :
- TAG `0xfc` = message OOL complet ou 1er fragment ; `0xfd` = fragment de continuation ; réponse `0xfe` = « envoie la
  suite », `0xfc` = ACK final. (Cohérent avec la séquence mais non isolé expérimentalement.)
- Les notifications `<01/..` DATA=0x1f5 pendant/après l'import = états keybag de l'utilisateur 501 (cf. TAG 0x01 plus
  bas), pas un verdict biométrique.

Cohérence de structure avec la référence `~/mac-catacomb-L4/` (époque précédente, extraite des `.cat` disque) :
en-têtes identiques (`LTFC 08000000 ffffffff` / `LTFC 08000000 f5010000` / `HRLB 01000000`), tailles uid_none=236 et
biolockout=105 **identiques** aux deux époques ; uid_501 diffère (24512 L4 vs 26243 L6) — attendu (gabarits d'époque
différente). Le **contenu** (corps scellé) diffère par époque et n'est pas interprété.

Extraction (reproductible = **VU**) vers `~/mac-catacomb-L6/` :
- `catacomb_uid_none.bin` 236 o sha256 `46bb382e9c08b275f05da21193abb68599eda476a978d3058040e34e77ae5948`
- `catacomb_uid_501.bin` 26243 o sha256 `10dc2b7890012e098dcc519c7160fcafdf5fac3346f7d30f2436323ff9874f9f`
- `biolockout.bin` 105 o sha256 `f71455e48e6112a753a0d7eb191c0d69ebb22b40e07d004c49aa531eecea0f67`

**PAS vérifié** (expérience à faire) : que le SEP natif **accepte** ces blobs L6 rejoués par `sbiod --catacomb`
(cohérence avec l'époque xART/keybag L6 du même boot). Rejeu = AP→SEP → relève de la discipline écriture SEP.
→ Partiellement répondu pour une **autre** époque (fraîche, post-DFU) le 2026-12-17 : voir la sous-section suivante.
Les blobs L6 eux-mêmes restent non rejoués (l'époque L6 n'existe plus après le DFU).

#### LoadCatacomb (0x6d) ACCEPTÉ nativement + passe de match complète — run natif (source: trace, 2026-12-17)

Run `logs/20261217-235821_match-probe-L/` (ALARM, SEP **natif** sans hyperviseur, époque **fraîche appariée**
post-DFU : enrôlement Touch ID neuf, uid 0x1f5=501 ; catacombe importée depuis `catacomb-import/`). Fichiers cités :
`sbiod_run.out` (journal sbiod, horodatage epoch ≈ 1797548314–319), `kernel.log` (module `sep_native`, « Dec 17 23:58:35/39 »).
**1re fois que `0x6d` est ACCEPTÉ par le SEP natif** : avant (L5/L6/trace HV) il finissait en Halt `< TAG 0xff`.

**LoadCatacomb (0x6d) — VU** (`sbiod_run.out` L260-268 ; `kernel.log` L395-419) :

| import | mot (`>`) | opcode | uid (charge +0x08) | taille | frags | réponse SEP |
|---|---|---|---|---|---|---|
| #0 | `> TAG=0xfc TYPE=0x6d` | 0x6d | 0xffffffff | 0xec o (236) | 1 | `< TAG=0xfc TYPE=0x6d` vide = **ACQUITTÉ** (`sbiod_run.out` L261-262 ; `kernel.log` L397-399) |
| #1 | `> TAG=0xfc`→`0xfd TYPE=0x6d` | 0x6d | 0x000001f5 | 0x50ff o (20735) | 2 | `< 0xfe` (envoie la suite, `kernel.log` L402), 3 notifs, puis `< TAG=0xfc TYPE=0x6d` vide = **ACQUITTÉ** (`sbiod_run.out` L267-268 ; `kernel.log` L417-419) |

- **VU** : l'import uid 0x1f5 déclenche 3 **notifications SEP** avant l'ACK final (`sbiod_run.out` L264-266 ;
  `kernel.log` L414-416) : `< TAG 0x01 TYPE 0x15 DATA 0x000001f5`, `< TAG 0x01 TYPE 0x55 DATA 0x000001f5`,
  `< TAG 0x02 TYPE 0x01 DATA 0x000001f5`. L'import uid 0xffffffff n'en déclenche aucune.
- **INTERPRÉTÉ** : les notifs `<01/15` et `<01/55` = états keybag (lockState) de l'utilisateur 501 (cf. « Messages
  SEP → AP hors 0xfc », TAG 0x01 = userID+lockState) ; `<02/01` = TAG 0x02 (contexte utilisateur par uid, rôle non lu).
  Pas un verdict biométrique. La taille uid_501 (20735 o) diffère de L6 (26243 o) : attendu, époque différente.

**Passe de match EP 0x08 — VU** (`sbiod_run.out` L285-307 ; image capteur 0x7200 o lue, 12 tranches `80 52`, L283-284) :

| ordre | mot (`>`) | charge émise | réponse SEP |
|---|---|---|---|
| 1 | `> 0x23` | 0 o | `< TAG=0xfc TYPE=0x23` vide (L286-287) |
| 2 | `> 0x06` | 151 o (`00000000000000010000…`, sonde token-less) | `< TAG=0xfc TYPE=0x06` vide (L289-290) |
| 3 | `> 0x65` | 29184 o (relais image, tête `805200800900…`) | `< TAG=0xfc TYPE=0x65` vide (L292-293) |
| 4 | `> 0x07` | 0 o | `< TAG=0xfc TYPE=0x07`, **192 o** `00000000000001010000000100000000…` ; sbiod décode `+0x02=0`, `+0x06..=[01,01]` → **image EXPLOITABLE** (L295-297) |
| 5 | `> 0x28` (cacheCapture) | 0 o | `< TAG=0xfc TYPE=0x28`, 1 o = `01` (L299-300) |
| 6 | `> 0x09` (handleMatch) | 0 o | `< TAG=0xff TYPE=0x09 DATA=0x00000000`, **0 o** → match **refusé** (L302-304) |
| 7 | `> 0x0b` | 0 o | `< TAG=0xfc TYPE=0x0b` vide (fin de passe, L306-307) |

- **VU sur le 0x09** : mot final `< TAG 0xff TYPE 0x09 DATA 0x00000000` (le **DATA du mot est 0**, `sbiod_run.out` L302 /
  `kernel.log` L459) ; réponse de 0 o (ni `match_info_t` 0xca2, ni vide conforme). Le **code d'erreur GT = 0x00000001**
  est lu dans l'OOL à **+0x10**, pas dans le mot (`kernel.log` L470). Le module note aussi « réponse 0xff **viole le
  compteur GT** (`got: 0, want: 1`) : journalisé, pas de Halted » (`kernel.log` L460) → la passe continue (0x0b) au lieu
  de s'arrêter.
- **INTERPRÉTÉ** : TAG 0xff + code 1 sur 0x09 = match refusé car bit2 (preuve passcode macOS) non levé — attendu pour ce
  run (époque fraîche, bit2 non levé). L'enchaînement 0x23→0x06→0x65→0x07→0x28→0x09→0x0b va **au bout** nativement : la
  seule divergence avec un succès attendu est le verdict 0x09. **Rien n'est passé `vérifié` ici** (décision du sceptique).
- **MAJ 2026-12-20 (analyste)** : lecture « bit2 » **réfutée** par le run mk24 (bit2 = 0, même code 1). VU
  (`docs/match_code1_diff.md`, `analysis/match_verdict_scan.py`) : 87/87 `0x09` macOS → TAG 0xfc (jamais 0xff) ; les
  87 partent avec le bit lockState **`0x0200`** posé pour l'uid ciblé (`0x0209`/`0x0208`/`0x0228`), les 2 `0x09` natifs
  sans (`0x0015`, `0x0011`) ; 55/55 `0x06` macOS à verdict portent `acmLen 0x10` + jeton. Hypothèse : code 1 = pas de
  bit `0x0200` (posé par `device_state_transition` 0x18 sur -501) ; concurrente : jeton ACM absent. Statut `hypothèse`.

**Init capteur (1re passe) — VU** (`sbiod_run.out`) : `> 0x5b setCalibration` 64665 o → `< TAG=0xfc TYPE=0x5b` vide =
**ACK** (L120-122) ; `> 0x63 calibrationInfo` 0 o → `< TAG=0xfc TYPE=0x63`, 28 o
`0300000000ac60410040000000000000090000000300000003000000` = **référence macOS** (hors `+0x08`=0x00004000 ignoré ;
L123-127). 0x63 relu ×2 à la 2e passe, même valeur (L251-258). Confirme les opcodes 0x5b/0x63 déjà cartographiés
(section « carte opcode↔opération » : 0x5b/0x63 = `setCalibrationData`), ici observés **nativement** et acquittés.

**Messages SEP → AP hors 0xfc (Mesa `handleSEPMessage`, source: kext)** : le kext lit request = TAG (bits 8-15),
un u16 = bits 16-31 (TYPE + PARAM·0x100), info = DATA (bits 32-63), et répartit sur TAG 1..4 :
- TAG 0x01 : transmis à IOBiometricFamily `sksQueueEnqueue` (u32 DATA + u16) puis traité par `sksQueueProcess`, qui
  logue « userID = %d, lockState = %d » : **DATA = userID, u16 (TYPE + PARAM·0x100) = état de verrouillage SKS (keybag)**.
  Les TYPE 0x08, 0x09, 0x11, 0x15, 0x28, 0x45, 0x55 des notifications 0x01 sont donc des valeurs d'état du keybag de
  l'utilisateur, pas des résultats biométriques ; signification de chaque valeur non lue (dans IOBiometricFamily /
  espace utilisateur). Trace : `<01/08` aux succès et au déverrouillage mot de passe, `<01/09` après chaque lock —
  cohérent avec des états de keybag (déverrouillé / verrouillé), ce qui **contredit** la lecture « résultat de
  correspondance » de `<01/08`.
- TAG 0x02 : le kext cherche un contexte utilisateur par DATA (uid) et y range le u16. Rôle non lu.
- TAG 0x03 : pose le drapeau `_bgOpsResultReady` et réveille `checkBgOpsResult`, qui envoie 0x21 — recoupe la séquence
  `<03` → `>21` (C1 L1143-L1144).
- TAG 0x04 : envoie aux clients le message IOKit 0xe3ff800c (sens non lu) — trace : `<04` pendant 0x73 (C1 L321),
  cohérent avec un signal « SEP prêt ».

### Capteur (Mesa) → 0x65 — chemin des données capteur (phase 2, **source: kext** sauf mention, 2026-11-08)

Kexts lus : `com.apple.driver.AppleBiometricSensor` (classes AppleMesa / AppleSandDollar / AppleSPIBiometricSensor),
`com.apple.driver.AppleMesaSEPDriver`, `AppleSPUMesaDriver` (dans `com.apple.driver.AppleSPU`). Le kernelcache contient
une **table de symboles** (LC_SYMTAB) : les noms de fonctions ci-dessous sont des symboles, pas des déductions
(`analysis/kext/ksyms.py`). Personnalités IOKit lues dans le plist prelink du kernelcache.

**Raccordement (source: kext, personnalités IOKit)**
- `AppleSandDollar` (mesaType 1, famille du capteur de ce Mac : uart « Found SandDollarFamily ») se rattache par
  `IONameMatch = biosensor,mesa` à un `IOProviderClass = AppleARMSPIDevice` (fourni par `com.apple.driver.AppleSPIMC`) :
  **le capteur est un périphérique SPI ordinaire sous un contrôleur SPI de l'AP**, pas un service de l'AOP.
  `AppleMesaSEPDriver` se rattache, lui, à `sep-endpoint,sbio` (AppleSEPDeviceService).
- Public (m1n1, `proxyclient/hv/trace_mesa.py`, commit e2d671d5, 2022, écrit pour M1 — source: m1n1) : nœud ADT de
  compatible `biosensor,mesa` enfant d'un contrôleur `spi-1,spimc` (tracé comme `/arm-io/spi2`), transferts faits par
  le coprocesseur **SIO** (canaux DMA 0x18/0x19), alimentation par une GPIO `mesa_pwr` (pin 0xc4 sur gpio0, M1).
  **Non vérifié sur ce M1 Max** (t6001) : chemin ADT, numéro de spi, pin.
- Propriétés lues par `AppleMesa::start` sur le nœud (source: kext, noms de chaînes) : `function-mesa_pwr`,
  `function-mesa_pwr1v8`, `mesa-drive-1v8`, `function-bb_gpio`, `function-monitor-current-3v0/1v8`,
  `function-over-current`, délais `power-on/off-*delay` (préfixés ou non `mesa-`), `spi-frequency`/`mesa-spi-freq`,
  `mesa-spi-clock-phase`, `mesa-sensor-id`, `function-mesa-reset-ntfy`, interruptions (IOInterruptEventSource +
  minuterie de scrutation).
- **Rôle de l'AOP** : seulement reset/alimentation. Si le nœud a `function-mesa-reset-ntfy`, `AppleMesa::start`
  logue « Looking for AOP driver... » et attend (60 s max) le service `AppleSPUMesaDriver` ; celui-ci se rattache à un
  `IOHIDInterface` de transport SPU (page d'usage 0x20, usage 0x13), envoie à l'AOP les commandes 0x20
  (« kMesaCommandResetBegin ») puis 0x21 après 10 ms autour d'un reset, pilote `function-mesa_reset`, prend une
  assertion PM « mesa-pm-assertion ». AppleMesa suit aussi la veille de l'AOP (« AOP is going to sleep / woke up »).
  **Aucune donnée d'image ne passe par l'AOP** dans le code lu. Trace : uart C11 L702-703, « Looking for AOP
  driver... » suivi aussitôt de « SensorStatus » (pas d'assert `aopMesaDriver`) ; services AOP prêts listés : SPUApp,
  aop-voicetrigger, aop-audio (uart L298-300).

**Trame capteur sur SPI (source: kext ; recoupée par les traces)** : `[0x80][opcode][index][u32 LE longueur totale de
la trame][charge…]`.
- Lecture d'image (`AppleMesa::readSensorData(size)`, size ≤ 65536) : envoi de la trame de 11 octets
  `80 13 00 0b000000 <size u32 LE>`, puis lecture SPI de `size` octets dans un tampon du driver (`_sensorDataMD`).
- Déclenchement (`AppleMesa::handleStateMachine`, appelée sur interruption) : statut capteur lu dans le driver ; si
  octet d'état (statut +7) = 7 = « données disponibles », u32 à statut +0xc = octets disponibles, lus s'ils atteignent
  l'une des deux tailles d'image attendues (champs du driver posés selon le capteur, non lus).
- Contrôle (`AppleSandDollar::_checkImageCRC`) : image = N tranches égales (N = champ du driver) ; dans chaque tranche,
  u32 LE à +3 = longueur de la tranche ; 2 derniers octets = CRC-16 LE sur tout le reste de la tranche, CRC-16/ARC
  (poly réfléchi 0xA001, init 0 : table du kext identique à la table ARC standard).
- **Recoupement trace** (`analysis/slice_crc.py`) : charges `> A 0x65` de C8 (9) et C6 (6) = 15 × 12 tranches de 0x980 :
  **180/180** tranches ont `80 52 NN` en tête, u32 à +3 = 0x980 et un CRC-16/ARC exact. Un hasard est exclu (2^-16 par
  tranche). Le corps de chaque tranche (+0x17..−2) reste à ~8 bits/octet.
- Statut au démarrage (uart, 16/16 traces identiques) : `80 20 00 10000000 00 60 00 00 00 52 33 00 00` (même en-tête,
  longueur 0x10) ; ses 2 derniers octets **ne sont pas** un CRC-16/ARC (0x35de attendu) : format du statut complet non
  élucidé.

**Chemin jusqu'à 0x65 (source: kext)** : lecture SPI → `_checkImageCRC` (appel virtuel dans
`AppleMesa::dispatchCaptureReady`) → recopie (`memmove`) dans un IOBufferMemoryDescriptor neuf par client →
`AppleBiometricSensorEventSource::captureReady` → `AppleMesaSEPDriver::handleCapture` → `getCaptureBufferFromIOMD`
(`OSData::withBytes`, recopie) → `IOMesaCaptureDataLocal` → file `IOMesaCaptureDataQueue` → `asyncCaptureHandler` :
`> 0x23`, `> 0x06` (paramètres), puis `> 0x65` avec les octets et la longueur de l'OSData **tels quels**.
**Aucune transformation** sur l'AP : que des recopies et un contrôle de CRC. Le kext n'a pas de clé capable de
déchiffrer l'image.

**Chiffrement capteur ↔ SEP (interprétation, source: kext + m1n1)** : le corps des tranches est probablement chiffré
par le capteur avec une clé de session connue du seul SEP. Le kext sert de relais pour l'établir ; séquences
vues dans AppleMesaSEPDriver (TYPE SEP / méthode capteur, slots de vtable résolus par symboles) :

| Fonction Mesa | Séquence (SEP = sepTransact TYPE, CAPTEUR = méthode AppleMesa/AppleSandDollar → SPI) |
|---|---|
| `prepareSession` | CAPTEUR GetSerialNumber → SEP 0x17 |
| `performKeyExchange` | SEP 0x15 (réponse = `hostKeyWrapped`, 40 o exigés) → CAPTEUR SessionKeyExchange(40 o → 40 o) → SEP 0x16 (les 40 o du capteur) |
| `initializeSequenceCounter` | SEP 0x42 → CAPTEUR InitializeSequenceCounter → SEP 0x18 |
| `loadPatch` | SEP 0x5f (le patch firmware capteur vient **du SEP**) → CAPTEUR Patch → CAPTEUR GetStatus → SEP 0x01 |
| `applySensorParams` | SEP 0x5d → CAPTEUR SetEncryptedParameters ; SEP 0x5c → idem ; SEP 0x6a → CAPTEUR SendEncryptedCommand ; SEP 0x6f → idem |
| `getSensorModuleSerialNumberRaw` | CAPTEUR GetModuleSerialNumber → SEP 0x31 → CAPTEUR EncryptedGetModuleSerialNumber → SEP 0x32 |
| `establishDiffieHellmanSession` | SEP 0x43 → CAPTEUR DHKeyExchange → SEP 0x44 (non vu en trace) |
| `provisionNavajo` / `seaCookieHandleMessage` | provisionnement / usine (non vu) |

Trace : l'ordre d'init observé 17-15-16-42-18, 5f…01, 5d-5c-6a, 31→32 **recoupe** ces séquences. Public (m1n1
e2d671d5) : « After power on, the command buffer is encrypted by the SEP ». Conséquence : Linux n'a pas à comprendre
ces charges, seulement à les **relayer** octet pour octet entre le SEP (EP 0x08) et le capteur (SPI).

**0x07 — réponse « image traitée » (`image_processing_result_full`, branche principale, source: kext)** : le kext exige
une taille > 0x88 et ≥ 0x89 + u32 à `+0x85` (partie finale de longueur variable à `+0x89`). Champs nommés par le log
« kImageProceessed » : `+0x00` s16 err ; `+0x02` u32 assessment ; `+0x06` u8 imageForMatching ; `+0x07` u8
imageForEnrolling ; `+0x0e` u32 feedback ; `+0x12` u32 purpose ; `+0x18`/`+0x1c`/`+0x20` float contrast/brightness/
featureStrength (logués ×1000 en mV) ; `+0x24` u32 numPxOutliers ; `+0x40` u8 dirtOnSensor ; `+0x51` u8 (statistique
0x24). `+0x09..+0x6a` (0x62 o) recopiés dans un cache du driver. Règles : si assessment ∈ {2,3} (en mode commande 3)
ou = 4, et feedback ∈ {0xc8,0xc9,0xca,0xcc,0xcd} → statut client 0x55/0x56/0x57/0x58/0x62 (table du kext) ; si
assessment ∈ {0,2,3} → statut client 0x5f ; feedback 0xc9 annule un drapeau tiré de `+0x08`.
**0x130 et 0x193 ne sont pas des champs** : ce sont des codes de retour de la transaction 0x07 elle-même
(`sepTransact` ≠ 0) ; 0x130 → `checkSensorState(0)` (et un drapeau), 0x193 → statistique 0x17 ; sens non lu.
Trace (C8 9/9 + C6 6/6, `analysis/out/c{6,8}_payloads/*outB_07.bin`) : `+0x85` = 0x37 (= 0xc0 − 0x89) 15/15 ;
abandons : assessment 2, feedback 0xc9, imageForMatching = imageForEnrolling = 0 (4/4) ; tentatives comparées :
assessment 0, feedback 0 (10/11 ; L2399 C8 : assessment 3, feedback 0xc9, image retenue) ; err = 0 partout ; contrast
plus bas pour les 3 mauvais doigts (0.040-0.048 contre 0.10-0.15) — 3 cas, peut-être une coïncidence (autre doigt =
autre contact). Le `+0x28` = 1 des mauvais doigts n'est pas lu par le kext dans cette branche.

| EP | Dir | Tag | Type | Param | Data | Vu | Rôle supposé | Statut | Source | Date |
|----|-----|-----|------|-------|------|----|--------------|--------|--------|------|
| 0x08 | > | 0xfc/0xfd | 0x65 | 0 | 0 / 0x10000 | 180/180 tranches de 0x980 (C8, C6) : en-tête `80 52 NN`, longueur u32 à +3, CRC-16/ARC final exact | recopie octet pour octet des trames lues sur SPI ; corps chiffré par le capteur (clé de session SEP) | structure (12 × 0x980, en-tête, CRC) : vérifié (comportement observé de macOS, 468/468 tranches, 3 sessions, rejeu 2026-11-09) ; contenu et « le SEP l'exige » : hypothèse | kext ; trace:C8 ; trace:C6 ; m1n1 | 2026-11-08 |
| 0x08 | < | 0xfc | 0x07 | 0 | 0 | `+0x85` = 0x37 15/15 ; abandons assessment 2 / feedback 0xc9 | `image_processing_result_full` (champs nommés ci-dessus) | hypothèse | kext ; trace:C8 ; trace:C6 | 2026-11-08 |

**Ce que Linux doit fournir (déduit, rien de vérifié)**
1. Contrôleur SPI : upstream a `spi-apple` (compatible `apple,spi` ; m1n1 `kboot_t6020_compat.c` publie la
   correspondance `apple,t6020-spi` → `apple,spi`). macOS fait les transferts par DMA SIO (m1n1) ; il reste à voir si le
   mode PIO de `spi-apple` suffit pour 0x7200 o par capture (fréquence et taille FIFO non lues).
2. Un pilote client « mesa » : alimentation (GPIO/fonctions `function-mesa_pwr*` + délais de l'ADT), reset, IRQ,
   trames `0x80` (lecture de statut, `80 13` lecture de données), contrôle CRC-16/ARC, machine d'état capture.
3. Le relais SEP ↔ capteur pour la mise en route (patch 0x5f→01, clé 0x15→0x16, compteur 0x42→0x18, paramètres
   0x5d/0x5c/0x6a/0x6f) puis par tentative 0x23, 0x06, **0x65 (image brute)**, 0x07, 0x09… sur l'EP 0x08. Ce sont des
   **écritures vers le SEP** : hors de portée des agents (pending/ + Albert).
4. Probablement rien côté AOP pour les données ; le reset coordonné par l'AOP (`function-mesa-reset-ntfy`) n'a pas
   d'équivalent connu sous Linux (inconnu : est-il obligatoire ?).
Le format des commandes du capteur en clair (opcodes autres que 0x13/0x20/0x52, statut) n'est connu que partiellement ;
les commandes chiffrées n'ont pas besoin d'être comprises.

**Inconnus** : chemin ADT/numéro spi/pins sur le M1 Max (faire un dump ADT via l'outillage tracer) ; format exact du
statut et des opcodes en clair ; mode de chiffrement de l'image ; le SEP accepte-t-il une image venue d'un hôte non
macOS (rien ne l'indique contre) ; sens de 0x130/0x193 ; rôle exact de l'AOP au reset.

### SBIO (0x08) — structures récurrentes

Vu sur les 224 messages EP 0x08 de C1 (regroupement : `analysis/sbio_transactions.py`) :
- **Paires 0xfc** : chaque `> TAG=0xfc TYPE=X` est suivi de `< TAG=0xfc TYPE=X` (aucune exception, aucune
  commande en suspens). Dans **tous** les messages 0xfc, PARAM=0 et DATA=0 : l'argument et le résultat, s'il y en a,
  ne passent pas par le mot mailbox.
- **Fragments 0xfe/0xfd**, même TYPE que la commande, deux variantes :
  - « pendant » (SEP commence) : `< 0xfe DATA=0`, `> 0xfd DATA=0x10000`, `< 0xfe DATA=0x10000`, `> 0xfd DATA=0x20000`…,
    puis le `< 0xfc` final : TYPE 0x5b (L355-362, 3 tours), 0x6d (L423-431, 2 tours), 0x65 (L1113-1116, 1 tour).
  - « après » (AP commence, après le `< 0xfc` final) : `> 0xfe DATA=0`, `< 0xfd DATA=0x10000`… : TYPE 0x5f (L335-336,
    L379-380, 1 tour), 0x6c (L1230-1233, 2 tours ; finit sur un `< 0xfd` sans 0xfc derrière).
  - Celui qui envoie 0xfe porte k·0x10000, l'autre répond 0xfd avec (k+1)·0x10000.
  Interprété (hypothèse, concurrente de la revue sceptique HA) : transfert en plusieurs morceaux d'un contenu plus grand
  que le buffer OOL, ou simple poignée de main sur un buffer partagé ; rien ne permet de trancher (OOL invisible).
- **Messages hors 0xfc** (TAG 0x01..0x04, 0x26) : listés ligne par ligne ci-dessous. 0x01/0x02 portent DATA=0x1f5.

Interprété : TYPE = numéro de commande sbio (hypothèse ; voir HA dans `docs/hypotheses.md`). DATA=0x1f5 = 501 ; le noyau
écrit `session_uid = 1f5` (uart L2707, L2982) et parle de « special bag -501 » (uart L2677) : 501 est l'uid de l'utilisateur
macOS (hypothèse HB). 0x1f5 apparaît dès L428 (03:35:22), **avant** le login mot de passe (03:36:12, voir c1_report).

### SBIO (0x08) — commandes TAG 0xfc (requête `>` et réponse `<` de même forme : PARAM=0, DATA=0)

Phases (voir `analysis/out/c1_report.md`) : init1 = L320-449 (03:35:22) ; init2 = L466-524 (03:35:25-26) ;
login = L681-710 (03:36:13-14) ; lock→unlock = L1042-1145 (03:36:58–03:37:00) ; post-unlock = L1224-1247 (03:37:15-16).

| EP | Dir | Tag | Type | Param | Data | Vu (C1) | Rôle supposé | Statut | Source | Date |
|----|-----|-----|------|-------|------|---------|--------------|--------|--------|------|
| 0x08 | > / < | 0xfc | 0x73 | 0 | 0 | L320/L322 (1×, 1re commande sbio ; `< TAG=0x04` L321 au milieu) | ouverture / hello | hypothèse | trace:C1 | 2026-11-07 |
| 0x08 | > / < | 0xfc | 0x17, 0x15, 0x16, 0x42, 0x18 | 0 | 0 | L323-332 et L367-376 (2× chacune, même ordre) | init, répétée deux fois (deux capteurs/clients ? noyau : « Found SandDollarFamily » ×2, « loaded patch vers=22 » ×2, uart L910-912, L2275-2276) | hypothèse | trace:C1 | 2026-11-07 |
| 0x08 | > / < | 0xfc | 0x5f | 0 | 0 | L333-334, L377-378 (2×) + fragments « après » | init, lecture d'un bloc ? | hypothèse | trace:C1 | 2026-11-07 |
| 0x08 | > / < | 0xfc | 0x5d, 0x5c, 0x6a | 0 | 0 | L337-342, L382-388 (2× chacune) | init | hypothèse | trace:C1 | 2026-11-07 |
| 0x08 | > / < | 0xfc | 0x31, 0x32 | 0 | 0 | L343-346, L351-354, L391-394 (3× chacune, toujours en paire 0x31 puis 0x32) | init | hypothèse | trace:C1 | 2026-11-07 |
| 0x08 | > / < | 0xfc | 0x01 | 0 | 0 | L347, L395 (2×) | init | hypothèse | trace:C1 | 2026-11-07 |
| 0x08 | > / < | 0xfc | 0x1f | 0 | 0 | L349, L397 (init1) ; L1128 (après 0x09, unlock) | ? (vu à l'init et à l'unlock) | hypothèse | trace:C1 | 2026-11-07 |
| 0x08 | > / < | 0xfc | 0x5b | 0 | 0 | L355-362 (1×, 37 ms, 3 tours de fragments « pendant ») | gros transfert à l'init (patch capteur ? cf. uart L2275 « loaded patch vers=22 », entre ancrages L242 et L452) | hypothèse | trace:C1 | 2026-11-07 |
| 0x08 | > / < | 0xfc | 0x63 | 0 | 0 | L363, L399, L401 (init1) ; L477, L481 (init2) — ~3 ms chacune | ? | hypothèse | trace:C1 | 2026-11-07 |
| 0x08 | > / < | 0xfc | 0x19, 0x6f, 0x39, 0x54, 0x6e, 0x7a | 0 | 0 | L365, L389, L411, L438, L446, L448 (1× chacune, init1) | init (une seule occurrence : coïncidence possible) | hypothèse | trace:C1 | 2026-11-07 |
| 0x08 | > / < | 0xfc | 0x6b, 0x79 | 0 | 0 | 0x6b : L405, 413, 417, 434, 1224 ; 0x79 : L407, 415, 419, 436, 1226 (toujours 0x6b puis 0x79) | lecture d'état / liste ? (init1 et post-unlock) | hypothèse | trace:C1 | 2026-11-07 |
| 0x08 | > / < | 0xfc | 0x6d | 0 | 0 | L409-410 ; L423-431 (fragments « pendant » + notifications L428-430) | init ; la 2e occurrence déclenche les 1res notifications 0x1f5 | hypothèse | trace:C1 | 2026-11-07 |
| 0x08 | > / < | 0xfc | 0x7c | 0 | 0 | L403, L471, L475 (init), L1049 (après lock), L1858 (03:38:43) | ? (réparti dans toute la capture) | hypothèse | trace:C1 | 2026-11-07 |
| 0x08 | > / < | 0xfc | 0x2b | 0 | 0 | 9× : L432, 440, 485, 495, 507 (init) ; L681 (login) ; L1059, 1073, 1105 (après lock) | ? (le plus fréquent) | hypothèse | trace:C1 | 2026-11-07 |
| 0x08 | > / < | 0xfc | 0x33, 0x36 | 0 | 0 | 0x33 : L442, L1236 ; 0x36 : L444, L1057, L1071, L1238 | ? | hypothèse | trace:C1 | 2026-11-07 |
| 0x08 | > / < | 0xfc | 0x71 | 0 | 0 | L466-468 (1× ; notification `< 0x01 TYPE=0x11` L467 au milieu) | ? | hypothèse | trace:C1 | 2026-11-07 |
| 0x08 | > / < | 0xfc | 0x71 | 0 | 0 | hv-capture-bit2 L395 (> t=57.672) / L397 `<01/11 DATA 0x1f5` +9.7 ms / L399 ACK ; **24/24 boots** (C1…C25, L4, L6, bit2) : 1re chute lockState 501 0x15/0x55→0x11 0.1-12.3 ms après le `> fc 0x71`, avant son ACK ; dernière op EP 0x12 avant la chute variable (0x48/0x04/0x32/0x06/0x41/0x19/0x22, 20 ms-10.8 s) | LoadBioLockoutRecord (`HRLB`) ; la notif bit2=0 est émise pendant son traitement — lève bit2 OU ne fait que ré-émettre un état changé plus tôt (0x32/0x44/0x41 toujours présents avant : confondu) ; cf. `hv_bit2_capture_analyse.md` §2 | hypothèse | trace:hv-capture-bit2 ; C1-C25 ; L4 ; L6 | 2026-12-19 |
| 0x08 | > / < | 0xfc | 0x28 | 0 | 0 | L469 (1×) | ? (même valeur que la notification 0x01/0x28, lien non établi) | hypothèse | trace:C1 | 2026-11-07 |
| 0x08 | > / < | 0xfc | 0x7d | 0 | 0 | L523 (init2), L1087 (après lock) | ? | hypothèse | trace:C1 | 2026-11-07 |
| 0x08 | > / < | 0xfc | 0x0b | 0 | 0 | L566 (03:35:32), L1133 (unlock) | ? | hypothèse | trace:C1 | 2026-11-07 |
| 0x08 | > / < | 0xfc | 0x70 | 0 | 0 | L701, L708 (login, chacune juste après une notif 0x01/0x28) ; L1137-1142 (unlock, 194 ms, suivie de `< TAG=0x03` L1143) | réaction à un passage « déverrouillé » ? (vu aux 2 déverrouillages, 3 occurrences) | hypothèse | trace:C1 | 2026-11-07 |
| 0x08 | > / < | 0xfc | 0x23, 0x06, 0x65, 0x07 | 0 | 0 | L1109, L1111, L1113 (+fragments), L1117 (1× chacune, unlock ; 0x23 = 6 ms, 0x07 = 19 ms) | préparation de la comparaison doigt ? | hypothèse | trace:C1 | 2026-11-07 |
| 0x08 | > / < | 0xfc | 0x09 | 0 | 0 | L1119→L1126 (1×, 241 ms ; notif `0x01/0x08` L1125 avant la réponse, une 2e L1127 après) ; le message SKS « handle -501 » (L1124) tombe pendant | candidat principal « comparaison Touch ID » ; **C3 : 20 occurrences**, 240-245 ms quand suivie d'un UNLOCKED (8×), 296-356 ms sinon (12×) — voir section C3 | hypothèse | trace:C1 ; trace:C3 | 2026-11-07 |
| 0x08 | > / < | 0xfc | 0x22, 0x21 | 0 | 0 | L1131, L1144 (1× chacune, unlock) | fin de séquence d'authentification ? | hypothèse | trace:C1 | 2026-11-07 |
| 0x08 | > / < | 0xfc | 0x6c | 0 | 0 | L1228 (+fragments « après » L1230-1233), L1240 (post-unlock, 03:37:15) | transfert après unlock (mise à jour de gabarit ?) | hypothèse | trace:C1 | 2026-11-07 |
| 0x08 | > / < | 0xfc | 0x37 | 0 | 0 | L1234 (6 ms), L1242→L1247 (382 ms) (post-unlock) | ? (la plus longue commande sbio vue) | hypothèse | trace:C1 | 2026-11-07 |
| 0x08 | > / < | 0xfc | 0x40 | 0 | 0 | L1856 (1×, 03:38:43, suivie de 0x7c) | ? | hypothèse | trace:C1 | 2026-11-07 |

### SBIO (0x08) — messages hors 0xfc

| EP | Dir | Tag | Type | Param | Data | Vu (C1) | Rôle supposé | Statut | Source | Date |
|----|-----|-----|------|-------|------|---------|--------------|--------|--------|------|
| 0x08 | < | 0x04 | 0x00 | 0 | 0 | L321 (1×, pendant la 1re commande 0x73) | événement « prêt » ? | hypothèse | trace:C1 | 2026-11-07 |
| 0x08 | < | 0x01 | 0x15 | 0 | 0x1f5 | L428 (1×, pendant 0x6d) | notification liée à l'uid 501 | hypothèse | trace:C1 | 2026-11-07 |
| 0x08 | < | 0x01 | 0x55 | 0 | 0x1f5 | L429 (1×, pendant 0x6d) | idem | hypothèse | trace:C1 | 2026-11-07 |
| 0x08 | < | 0x02 | 0x01 | 0 | 0x1f5 | L430 (1×, pendant 0x6d) | idem (TAG 0x02 : autre classe ?) | hypothèse | trace:C1 | 2026-11-07 |
| 0x08 | < | 0x01 | 0x11 | 0 | 0x1f5 | L467 (pendant 0x71), L510 (juste après `> TAG=0x26`), L693 (login) — 3× | notification d'état pour 501 | hypothèse | trace:C1 | 2026-11-07 |
| 0x08 | > | 0x26 | 0x00 | 0 | 0x1f5 | L509 (1×, seul message AP→SEP hors 0xfc/0xfe/0xfd) | l'AP signale l'uid 501 au SEP ? (entre ancrages L454 et L550 ; même fenêtre que « BIO DROPPED … forcedBioRestrictionReason=2 », uart L2296) | hypothèse | trace:C1 | 2026-11-07 |
| 0x08 | < | 0x01 | 0x28 | 0x02 | 0x1f5 | L699, L705 (login, chacune suivie de `> 0xfc 0x70`) | « session/keybag 501 déverrouillé » ? | hypothèse | trace:C1 | 2026-11-07 |
| 0x08 | < | 0x01 | 0x09 | 0x02 | 0x1f5 | L1042 (1×, 03:36:58.35, ~2-3 s après le lock, pendant l'écran verrouillé) | événement après lock (armement ?) ; **reproduit 10/10 verrouillages dans C3**, sans doigt (voir section C3) ; **source: kext** : notification TAG 0x01 = changement d'état SKS (keybag) pour DATA=uid, u16 lockState = TYPE + PARAM·0x100 = 0x0209 (voir section kext) | hypothèse | trace:C1 ; trace:C3 | 2026-11-07 |
| 0x08 | < | 0x01 | 0x08 | 0x02 | 0x1f5 | L1125 (pendant 0x09), L1127 (après) — 2× | résultat « correspondance » ? **C3 : 2× dans chacun des 8 succès, 0 dans les 12 échecs** ; mais aussi 1× au déverrouillage mot de passe après blocage (C3 L5724) ; **source: kext** : notification TAG 0x01 = changement d'état SKS (keybag) pour DATA=uid, u16 lockState = TYPE + PARAM·0x100 = 0x0208 (voir section kext) — contredit « résultat de correspondance » | hypothèse | trace:C1 ; trace:C3 | 2026-11-07 |
| 0x08 | < | 0x03 | 0x00 | 0 | 0 | L1143 (1×, fin de 0x70 à l'unlock) | fin d'opération ? | hypothèse | trace:C1 | 2026-11-07 |

### SBIO (0x08) — C3 : lock, tentatives doigt, déverrouillage (C3 = `traces/20261107-035930_c3-touchid`)

Vu : macOS a verrouillé 10 fois après le login (uart L3032 … L4978) et déverrouillé 8 fois au doigt, 2 fois au mot de passe.
Les marques de `marks.txt` sont décalées par rapport aux actions (voir rapport §0) : les lignes ci-dessous sont rattachées aux
états `LOCKED/UNLOCKED now=` de hv_uart, pas aux marques. Notation : `xx` = paire `> 0xfc TYPE=xx` / `< 0xfc TYPE=xx`
(PARAM=0, DATA=0).

| EP | Dir | Tag | Type | Param | Data | Vu (C3) | Rôle supposé | Statut | Source | Date |
|----|-----|-----|------|-------|------|---------|--------------|--------|--------|------|
| 0x08 | < puis > / < | 0x01 puis 0xfc | `<01/09` puis `2b 2b 7d 2b` | 0x02 / 0 | 0x1f5 / 0 | 10/10 verrouillages, `<01/09` à [−0.3 ; +2.3] s du `now=` (L1362, 2024, 2292, 2510, 2760, 3176, 3918, 4362, 4608, 5173), `2b…` ~0.6 s après (1er lock : `2b 36 2b 7d 2b`, L1405-1452) ; 2e `<01/09` à +10.6 s si l'écran reste verrouillé (L1464, L4714, L3462) ; C1 L1042 + L1049-1106 | « écran verrouillé, capteur armé » ; **reproduit 10 fois dans c3**, sans doigt (fenêtre 616-646 sans 0x23) | hypothèse | trace:C3 ; trace:C1 | 2026-11-07 |
| 0x08 | > / < | 0xfc + notifs | `23 06 65(<fe 0, >fd 0x10000) 07 09 [<01/08 P2] <fc09 [<01/08 P2] 1f 22 0b 70 <03 21` | — | — | 25 messages identiques bit à bit (dir/TAG/TYPE/PARAM/DATA) : L2147, 2391, 2602, 2861, 3553, 4109, 4461, 4966 et C1 L1109 ; chacun suivi d'UNLOCKED ≤ 2 s ; notif SKS `TAG=0x00 DATA=0xfffffe0b` pendant 0x09 (L2160, 2404, 2622, 2874, 3567, 4122, 4474, 4980) | déverrouillage Touch ID réussi ; **reproduit 8 fois dans c3** (+1 C1) ; absent des 2 déverrouillages mot de passe (L1675-1729, L5721-5760) et de 30 s de lock sans doigt | hypothèse | trace:C3 ; trace:C1 | 2026-11-07 |
| 0x08 | > / < | 0xfc + notifs | `23 06 65 07 09 <fc09 1f 22 70 <03 21` | — | — | 12× : L3281, 3340, 3495, 3526, 4861, 4888, 4927, 5264, 5338, 5363, 5394, 5418 ; jamais suivi d'UNLOCKED. Diffère du succès par : pas de `<01/08`, pas de `0b`, 0x09 = 296-356 ms, pas de notif SKS -501, `<03` ~0.3-0.4 s après la fin de 0x70 | tentative doigt rejetée ; **reproduit 12 fois dans c3** ; doigt utilisé inconnu (marques peu fiables) | hypothèse | trace:C3 | 2026-11-07 |
| 0x08 | > / < | 0xfc | `23 06 65 07 22` | 0 | 0 | 2× : L4915, L4954 (28-29 ms, pas de 0x09), suivis 80 ms après d'une tentative complète | tentative abandonnée (acquisition inexploitable ?) | hypothèse | trace:C3 | 2026-11-07 |
| 0x08 | < | 0x01 | 0x45 | 0x00 | 0x1f5 | L5432, L5433, L5435 (pendant 0x09 du 5e échec consécutif, à la place des `<01/08`), L5504 (1111.2, +10.6 s après le `<01/09` L5173) ; 4× dans **un seul** cycle de verrouillage | « trop d'échecs, biométrie bloquée » ? (un seul cycle : coïncidence possible) ; déverrouillage ensuite au mot de passe ; **source: kext** : notification TAG 0x01 = changement d'état SKS (keybag) pour DATA=uid, u16 lockState = TYPE + PARAM·0x100 = 0x0045 (voir section kext) | hypothèse | trace:C3 | 2026-11-07 |
| 0x08 | > / < | 0xfc | `6b 79 6c(2 tours) 37 33 36 6c 37` | 0 | 0 | ~15-16 s après chaque unlock doigt resté déverrouillé (L2734, 2998, 3758, 4334, 4582 : 5/5) ; L5813 6 s après l'unlock mot de passe post-blocage (s'arrête après 0x33) ; absent après pw_unlock ; C1 L1224 | tâche post-déverrouillage (mise à jour de gabarit ?) ; **reproduit 5 fois dans c3** | hypothèse | trace:C3 ; trace:C1 | 2026-11-07 |
| 0x08 | < puis > / < | 0x01 puis 0xfc | `<01/28 P2` → `70`, deux fois | 0x02 | 0x1f5 | login L701-713, pw_unlock L1677-1711, pw_after_bad L5723-5760 ; aussi dans les succès doigt via `70` | réaction au déverrouillage (commun mot de passe / doigt) ; **reproduit 3 fois dans c3** (+ C1 login) | hypothèse | trace:C3 ; trace:C1 | 2026-11-07 |
| 0x08 | — | — | aucun message | — | — | fp_prelogin (457.7-472.1) et idle1 : 0 message EP 0x08 de L585 à L683 ; fp_noprompt (1163.8-1193.8) : 0 message après L5826 | doigt sans demande de macOS → aucun trafic mailbox SBIO | hypothèse | trace:C3 | 2026-11-07 |

### SBIO (0x08) — C8 : contenu OOL des tentatives doigt (C8 = `traces/20261108-004657_c8-doigt-ool`)

Capture : SEP_OOL_EPS=0x08, lectures 0x400 (types complets 0x09,0x21,0x45,0x54,0x5b,0x5f,0x65,0x6d), `>` lit le buffer A,
`<` lit le buffer B (split_dir=1). Résultats rapportés par Albert (notes.txt) : fp_good_1/2/3 déverrouillé, fp_bad_1/2 refusé.
Sorties : `analysis/out/c8_attempts.txt` (séquences vs C3), `c8_ool_attempts.txt` (comparaison octet par octet),
`c8_ool_index.txt` (lecture OOL ↔ message), `c8_latency.txt`, `c8_payloads/` (charges recollées) ; C6 refait avec le même
outil : `c6_ool_attempts.txt`, `c6_payloads/` (C6 = `traces/20261107-043828_c6-doigt-ool`, 5 tentatives 0x09 bon doigt
**refusées**). Offsets ci-dessous = offsets dans la **charge** (après l'en-tête de 0x1c octets), sauf mention.
Rappel : chaque dump est un instantané pris quand le tracer voit le mot mailbox ; l'association A = AP→SEP, B = SEP→AP
reste une hypothèse (cohérente avec tout C8).

**En-tête OOL — VU** sur les 480 lectures EP 0x08 de C8 (et C5/C6/C7) : u32 LE `+0x00`=1 (0 si buffer remis à zéro),
`+0x04` = longueur totale, `+0x08` = offset du morceau (0, 0x3fe4, 0x7fc8, 0xbfac = k·0x3fe4, seulement dans les
`0xfd`), `+0x0c`=`+0x10`=0, `+0x14` = TYPE du mot mailbox (**430/430** lectures 0xfc/0xfd/0xfe non nulles, 0 exception),
`+0x18` = longueur du morceau (≤ 0x3fe4 = 0x4000−0x1c), charge à `+0x1c`. Fin du contenu non nul = 0x1c + longueur, sans
exception. Les 14 `< B 0xfe` (0x5b, 0x6d, 0x65) voient B **entièrement nul**. Les 35 notifications EP 0x08 (`<01/xx`, `<02/01`,
`<03/00`, `<04/00`) n'ont **pas** de contenu propre visible : B y est nul (24), égal au début de la réponse 0xfc qui suit (5 :
L325, L538, L584, et `<01/08` L2426→L2428, L2997→L2999), égal au B précédent (5 : 2e `<01/08` L1733, L2430, L3001 et `<03/00`
L2481, L3049, juste après `<fc 0x09`/`<fc 0x70`) ou à l'en-tête de la commande en cours (1 : L536, 0x6d).
**Correction 2026-11-08** (revue sceptique) : une version précédente annonçait « 7 exceptions » d'en-tête (`<fe 0x65` avec
l'en-tête 0x06, `> A 0x70` L3836/L3866 avec l'en-tête 0x21) et plus de cas « B identique au précédent » : artefact de
`analysis/ool_index.py`, qui rattachait les lignes `changed=none` au dernier .bin du buffer au lieu du dernier .bin de même
(buffer, longueur) comme le tracer ; 15 lignes de C8 étaient concernées (0 dans C5/C6/C7/C9). Corrigé et contrôlé par sha :
0 rattachement faux sur C5-C9. Les charges des tentatives (`c8_ool_attempts.txt`) sont inchangées. Note tracer : les
notifications `<01/09` sont lues en entier (0x4000) parce que SEP_OOL_FULL_TYPES filtre sur TYPE sans regarder TAG.
Interprété : enveloppe commune de la couche de transport sbio ; les 0xfe/0xfd sont des morceaux d'une même charge.

| EP | Dir | Tag | Type | Param | Data | Vu (C8, OOL) | Rôle supposé | Statut | Source | Date |
|----|-----|-----|------|-------|------|--------------|--------------|--------|--------|------|
| 0x08 | > / < | 0xfc+notifs | séquence 25 messages | — | — | identique bit à bit à C3 L2147 (dir/TAG/TYPE/PARAM/DATA) pour fp_good_2 (L2399-2485) et fp_good_3 (L2968-3054) ; fp_good_1 (L1698-1784) : mêmes 25 mots, `<03/00` (L1750) arrivé **avant** `<fc 70` (L1780) au lieu d'après | succès Touch ID (C3 : 8× ; C8 : 3/3) | hypothèse | trace:C8 ; trace:C3 | 2026-11-08 |
| 0x08 | > / < | 0xfc | `23 06 65 07 22` | 0 | 0 | 3× avant un succès : L1674 (fp_good_1), L2351 et L2375 (fp_good_2), 38-44 ms, pas de 0x09 ; C6 L1791 | tentative abandonnée par l'AP après 0x07 | hypothèse | trace:C8 ; trace:C6 ; trace:C3 | 2026-11-08 |
| 0x08 | > / < | 0xfc | `23 06 65 07 09 1f 22 70 [2b] <03 21` | 0 | 0 | 3 essais mauvais doigt : L3621, L3687 (fp_bad_1), L4217 (fp_bad_2) ; = séquence échec de C3, avec en plus `2b` entre `<fc 70` et `<03` dans 2/3 (L3675, L4271) ; pas de `<01/08`, pas de `0b`, pas de notif SKS `TAG=0 DATA=0xfffffe0b` (présente pendant 0x09 dans les 3 succès : L1728, L2424, L2995) | refus | hypothèse | trace:C8 | 2026-11-08 |
| 0x08 | > | 0xfc | 0x06 | 0 | 0 | A : charge 0xa7 octets (9/9). `+0x40..+0x4b` différent à chaque tentative et **recopié** dans la réponse 0x07 à `+0x44` (9/9) ; `+0x97..+0xa6` (16 octets, entropie haute) identiques dans toutes les tentatives d'un même verrouillage, différents d'un verrouillage à l'autre (5 verrouillages) ; `+0x40` u32 différent à chaque tentative (croissant dans C6, pas dans C8) ; `+0x44` u32 = 4 (6 tentatives lock_g*) / 5 (3 tentatives lock_b*) ; C6 : 1 (6/6) ; `+0x48` u32 = nombre d'abandons depuis la dernière tentative complète du même verrouillage (C8 : 0,1 / 0,1,2 / 0 / 0,0 / 0 ; C6 : 0,1,0,0,0,0 — 15/15) et `+0x07` = 1 si `+0x48`=0, 0 sinon (15/15) | paramètres de session de capture (nonce par verrouillage ?) ; fixés par l'AP **avant** la comparaison | hypothèse | trace:C8 | 2026-11-08 |
| 0x08 | > | 0xfc/0xfd | 0x65 | 0 | 0 / 0x10000 | A : 0x7200 octets en 2 morceaux (0x3fe4 + 0x321c), 9/9 ; 12 blocs de 0x980 octets, chacun = 0x17 octets d'en-tête `80 52 NN 80 09 00 00 3a 80 00…00 22 33 15 06 SS SS 00 09 57` + 0x969 octets à entropie ~8 bits/octet (sur 0x7200 : 7.99). NN = index de bloc qui continue après un abandon (0x00-0x0b puis 0x0c-0x17, 0x18-0x23) et repart à 0 après une tentative complète (C8 6/6, C6 4/4) ; SSSS (big-endian) +1 par bloc sur toute la capture, aucun saut après un abandon (C8 3/3, C6 1/1), saut après chaque tentative complète : +0xd dans C8 (6/6), +0x18 dans C6 (4/4) ; corps incompressible (zlib 9 : ratio 1.001) | données capteur AP→SEP ; corps **chiffré ou compressé** (non interprété) | hypothèse | trace:C8 | 2026-11-08 |
| 0x08 | < | 0xfc | 0x07 | 0 | 0 | B : 0xc0 octets (9/9 + C6 6/6). `+0x06..+0x07` = `01 01` dans les 11 tentatives suivies de 0x09 (C8 6, C6 5), `00 00` dans les 4 abandons (C8 L1692, L2369, L2393 ; C6 L1791) ; `+0x02` = 2 dans 4/4 abandons, 0 dans 10/11 autres (3 pour L2417) ; `+0x18..` : groupes de 4 octets qui, lus en float32 LE, donnent 0.014-0.16 (et +inf `0000807f` 2× dans C6) ; `+0x28` = 1 dans les 3 mauvais doigts, 0 ailleurs (C8+C6) ; recopie de `+0x18..+0x5f` dans la réponse 0x09 à `+0xc37` (8/8 échecs C8+C6 ; quelques octets diffèrent dans les 3 succès) | résultat de l'acquisition (qualité ?) qui décide abandon/comparaison ; `+0x28` = indice lié au doigt (3 essais seulement : coïncidence possible) | hypothèse | trace:C8 ; trace:C6 | 2026-11-08 |
| 0x08 | < | 0xfc | 0x09 | 0 | 0 | B : 0xca2 octets dans les 6 tentatives (et C6 5/5). **Succès (3/3)** : `+0x00` u32 = 0x1f5 ; `+0x04..+0x13` = 16 octets `fe6003d8 cea5414f b48a0338 dc7c371b` (identiques 3/3) ; `+0x1c`=1 ; `+0x2c..+0xc1f` (0xbf4 octets) = **la réponse 0x54 de l'init** (L556), 0 octet différent pour fp_good_1, 20 octets différents (mêmes offsets) pour fp_good_2/3. **Échec (3/3 C8 + 5/5 C6)** : `+0x00` = 0xffffffff, `+0x04..+0x1f` = 0, `+0x24` u16 = 0xffff, `+0x40..+0xbff` entièrement nul. Commun : `+0x20` u32 = 0x00040c08, `+0xc20` = 0xffffffff, `+0xc8e` = 0x1f5. `+0xc24` u32 : succès 2, 2, 1 ; mauvais doigt 0x2e ×3 ; C6 bon doigt refusé 5, 5, 0x1b, 6, 0x1b. Entropie faible partout (≤ 3.3 bits/64 o) | résultat de la comparaison : uid + identifiant (16 o) + enregistrement 0x54 si correspondance, -1 et zéros sinon ; `+0xc24` = code/raison ou score (pas un simple booléen : 1 et 2 pour des succès) | hypothèse | trace:C8 ; trace:C6 | 2026-11-08 |
| 0x08 | < | 0xfc | 0x21 | 0 | 0 | B : 0xc8e octets (6/6). = préfixe 12 o (`01 00 | 01 00 | f5010000 | 0` succès ; `01 00 | 00 00 | ffffffff | 0` échec) + `0x09[0x00:0x14]` + `0x09[0x1c:0xc8a]` décalé de +4, à 48-62 octets près (succès) ou 10 (échec, autour de `+0x20` et `+0xc20`) ; `+0x3a` deux u16 égaux qui varient entre succès (1, 0x12, 0x10) | récapitulatif de fin de tentative (même résultat que 0x09) | hypothèse | trace:C8 | 2026-11-08 |
| 0x08 | < | 0xfc | 0x70 | 0 | 0 | B : 0x69 octets, 12/12 (6 tentatives + login L860/L872 + pw_unlock L3838/L3868/L4388/L4424) ; `HRLB` (`48524c42`) + u32 2 + zéros jusqu'à `+0x20`, `+0x20`=0x3a, `+0x2d..+0x2f`=`00 00 29` ; `+0x21..+0x2c` et `+0x30..+0x68` différents à chaque fois, entropie ~5.2 bits/64 o (proche du max pour cette taille) ; aucun octet ne sépare succès et échec | blob opaque à magic `HRLB` (signé/chiffré ? non interprété) | hypothèse | trace:C8 | 2026-11-08 |
| 0x08 | < | 0xfc | 0x1f | 0 | 0 | B : 2 octets `05 05` dans 6/6 tentatives (succès et échecs) | ? (constant) | hypothèse | trace:C8 | 2026-11-08 |
| 0x08 | > / < | 0xfc | 0x54 (init) | 0 | 0 | `>` A L554 : charge 0x14 = `f5010000` + les 16 octets `fe6003d8…371b` ; `<` B L556 : 0xbf4 octets, **identiques** dans C5, C6, C7, C8 (4 boots) ; les mêmes 16 octets dans `<` B 0x6e (L572) et 0x7a (L576) | l'AP demande au SEP l'enregistrement associé à (uid 501, identifiant 16 o) ; l'identifiant est stable entre boots (gabarit/utilisateur enrôlé ?) | hypothèse | trace:C8 ; trace:C5 ; trace:C6 ; trace:C7 | 2026-11-08 |
| 0x08 | > / < | 0xfc | 0x54 (init), C9 | 0 | 0 | C9 = `traces/20261108-010915_c9-boot-ool-persist` (boot sans humain après C8). `>` A L554 : identique à C5-C8 (uid 501 + 16 o). `<` B L556 (0xbf4 o) : **24 octets différents** de l'init C5/C6/C7/C8 (offsets 0x3a-0x3f, 0x42, 0x8a, 0x8c, 0x8e, 0x90, 0xd0, 0xd2, 0xd4-0xd5, 0xe4, 0xe6, 0xe8-0xea, 0xbea-0xbeb, 0xbee-0xbef) ; **0 octet différent** de la copie dans la réponse 0x21 de fp_good_3 (C8 L3054, `0x21[0x30:]`, offsets 0x06-0x2d non comparables) ; 6 octets différents de la copie dans 0x09 de fp_good_3 (0xd0, 0xd2, 0xd4-0xd5, 0xbea, 0xbee). Chaîne VU dans C8 (hors 0x06-0x2d) : 0x21 de fp_good_1 (L1784) = 0x09 de fp_good_2 (L2428) ; 0x21 de fp_good_2 (L2485) = 0x09 de fp_good_3 (L2999) ; 0x21 de fp_good_3 = 0x54 de C9. Les 3 essais mauvais doigt (après fp_good_3) n'ont rien changé. Chaque succès modifie un groupe d'offsets différent (0x3a/0x8a, puis 0xe4, puis 0xd0) + 0xbea/0xbee (u8 : 0x1c → 0x18 → 0x17 → 0x2a). `< B 0x6e` L572 (0x14 o) et `0x7a` L576 (0x28 o) : identiques à C5-C8 | enregistrement persistant côté SEP (l'AP envoie la même requête) mis à jour à chaque succès : 0x09 renvoie l'état avant mise à jour, 0x21 l'état après ; conservé au reboot **via l'AP** : l'import `> A 0x6d` de C9 est le dernier export `< B 0x6c` de C8 (voir section 0x6c/0x6d, HO) ; rôle des champs modifiés (gabarit adaptatif ?) inconnu | hypothèse (HI : prédiction confirmée par 1 boot) | trace:C9 ; trace:C8 ; trace:C5 ; trace:C6 ; trace:C7 | 2026-11-08 |
| 0x08 | < | 0x01 | 0x09 | 0x02 | 0x1f5 | 2e occurrence par verrouillage : L2209, L2840, L3493, L4089, 1-4 ms après les 3 `< EP=0x12 TAG=0x01` (verrouillage volume/-501/-6) déclenchés par `> EP=0x12 TAG=0x2f` ; 4/4 dans C8 ; C3 3/4 à +1 ms (L1464, L4714, `<01/45` L5504) et 1/4 à +243 ms (L3462) | écho sbio du verrouillage du keybag 501 (le « 2e `<01/09` à +10.6 s » de C3) ; le 1er `<01/09` suit `> EP=0x12 TAG=0x18 DATA=0x00740000` de < 10 ms (5/5) | hypothèse | trace:C8 ; trace:C3 ; lecteur-logs C8 | 2026-11-08 |
| 0x08 | > / < | 0xfc | 0x23, 0x22, 0x0b, 0x09 (`>`), 0x07 (`>`), 0x70 (`>`), 0x21 (`>`) | 0 | 0 | charge vide (longueur 0) dans 100 % des lectures C8 | commandes sans argument | hypothèse | trace:C8 | 2026-11-08 |

Latence (VU, `analysis/out/c8_latency.txt`, `> 0xfc X` → `< 0xfc X`) : médiane 1.59 ms sur 200 paires ; moyenne des paires
< 50 ms (définition qui redonne C3 2.35 / C6 7.36 / C7 2.47) = **3.62 ms** ; restreinte aux TYPE présents dans C7 : 2.17 ms
(C7 2.21). Le chiffre 3.62 vient de la composition (0x07 ~20 ms, 0x23 ~6.6 ms absents de C7), pas d'un ralentissement :
TYPE par TYPE C8 ≈ C7 (plancher ~1.4 ms par paire contre ~0.05 ms en ASYNC dans C3). 0x09 : succès 250, 247, 235 ms,
échecs 277, 298, 303 ms (comme C3 : 240-245 / 296-356). `# ool_stats` L4480 : 480 lectures, 0.45 ms en moyenne (max 1.50),
216 ms au total, 1.95 Mo, 9 traductions ; 0 `ool_error`.

### SKS (0x12) — structure (aperçu, C1)

| EP | Dir | Tag | Type | Param | Data | Vu (C1) | Rôle supposé | Statut | Source | Date |
|----|-----|-----|------|-------|------|---------|--------------|--------|--------|------|
| 0x12 | > | t | n | 0 | 0xLLLL0000 | 579 requêtes, L174… | TAG = commande ; TYPE = compteur de transaction (+1 à chaque requête, 3 écarts sur 579) ; bits 48-63 = longueur ? — recompté 2026-11-22 (`sks_native_plan.md` §1.3) : TYPE déroulé = 1..n sans trou ni doublon (c1 579, c3 1955, c8 1390, c12 90), les « écarts » = permutations locales ; TAG à longueur stable (0x19 = 0x68 ×1128) | hypothèse | trace:C1 | 2026-11-07 |
| 0x12 | < | t\|0x80 | n | s | 0xLLLL0000 ou 0 | 579 réponses, toutes appariées (TAG\|0x80, même TYPE) | réponse ; PARAM≠0 (0xfd ×53, 0xfb ×5, 0xff, 0xfe, 0xed) toujours avec DATA=0 → code d'erreur ? Réponses TAG 0x84/0x86 : PARAM=0xfd avant le 1er login, 0x00 après, sans exception (C1 L251→L695 ; C2a L247→L681 ; C3 12/12 0xfd L247-L688 puis 290/290 0x00 dès L697, bascule au UNLOCKED now=1794020513, uart L2748) — **reproduit dans 3 captures** | hypothèse | trace:C1 ; trace:C3 | 2026-11-07 |
| 0x12 | < | 0x00 | v | p | handle (int32) | L550, L639, L641, L697, L1124, L1624 | notification de changement d'état d'un keybag : DATA = « handle » du noyau, 5/5 correspondances (L550 ↔ uart L2332-2333 ; L639 ↔ L2615-2616 ; L641 (-6) ↔ L2619 ; L697/L1124 (-501) ↔ L2679 / L2784 ; L1624 ↔ L2987-2988) ; PARAM=1 pour les volumes (« Unlock notification for volume »), 0 sinon ; TYPE=1 en L697, 0 ailleurs | hypothèse | trace:C1 | 2026-11-07 |
| 0x12 | < | 0x09 | 0 | 0 | 0 | L640, L1619 (2×, chaque fois à côté d'une notification de volume) | ? | hypothèse | trace:C1 | 2026-11-07 |

### SBIO (0x08) — 0x6c / 0x6d / 0x5b / 0x5f : blobs exportés et réimportés (C5-C9, test HO)

Sortie : `analysis/out/c5_c9_ool_invariants.txt` ; comparaisons faites avec `ool_index.load_index` (contrôle sha OK sur
toutes les lectures). C9 = `traces/20261108-010915_c9-boot-ool-persist`. Entre C8 et C9 : aucun boot natif macOS
(coordinateur) ; C8 terminé par `reboot()` du shell HV.

| EP | Dir | Tag | Type | Param | Data | Vu | Rôle supposé | Statut | Source | Date |
|----|-----|-----|------|-------|------|----|--------------|--------|--------|------|
| 0x08 | > / < | 0xfc + 0xfe/0xfd « après » | 0x6c | 0 | 0 / k·0x10000 | après chaque succès doigt C8, deux exports : (1) `> A` 0x18 o commençant par `f5010000` → `< B` blob de **0x9461** (L1908), **0x939e** (L2639), **0x9317** (L3226) octets en 3 morceaux (lus tronqués à 0x400 : 0x3e4 o de charge) ; (2) `> A` 0x18 o commençant par `ffffffff` → `< B` blob de **0xf4** o (L1932, L2663, L3250 ; sha f38ec0c4, 02e5021b, 5965c621, tous différents). Les deux blobs commencent par `4c544643` (« LTFC ») + u32 0x0a + uid (0x1f5 / 0xffffffff) + zéros jusqu'à `+0x20`, puis haute entropie | export par le SEP d'un blob chiffré par uid (501, et « -1 » = global ?) après chaque succès | hypothèse | trace:C8 | 2026-11-08 |
| 0x08 | > | 0xfc / 0xfd | 0x6d (init) | 0 | 0 / k·0x10000 | à l'init, deux imports `> A` : petit (0xf4 o, uid -1) puis gros (uid 501). **C5, C6, C7, C8 : identiques** (0xf4 sha 141f12db ; 0x948e o sha d523fc74). **C9 : changés** : petit = sha **5965c621 = l'export 0xf4 de C8 L3250 (dernier succès)** ; gros = **0x9317** o, la longueur exacte de l'export L3226 de fp_good_3, et ses 0x3e4 premiers octets lisibles dans C8 sont **identiques** (0 octet différent ; 960-961 différents contre les exports L1908/L2639 et contre l'init C8). Corps 7.995 bits/o, zlib 1.001 | réimport au boot par macOS du dernier blob exporté par le SEP via 0x6c (HO) ; la 0x54 d'init (enregistrement, HI) en dérive | hypothèse | trace:C9 ; trace:C8 ; trace:C5 ; trace:C6 ; trace:C7 | 2026-11-08 |
| 0x08 | > | 0xfc / 0xfd | 0x5b (init) | 0 | 0 / k·0x10000 | 0xfc99 o en 4 morceaux, **identique** dans C5-C9 (sha d5a6117d) ; commence par `03000000 3082fc91 1604 636f6d62 3082` (structure de type DER, chaîne ASCII « comb ») | donnée fixe chargée à chaque boot (patch / config capteur ? cf. « loaded patch vers=22 ») ; non modifiée par les succès | hypothèse | trace:C5..C9 | 2026-11-08 |
| 0x08 | < | 0xfc / 0xfd | 0x5f (init) | 0 | 0 / k·0x10000 | 2 réponses par boot, 0x568e et 0x70ce o, contenu **différent à chaque boot** (C5-C9, sha tous distincts), en-têtes `8c563a00…` / `cc703a00…` | données produites par le SEP à chaque boot (non persistantes) | hypothèse | trace:C5..C9 | 2026-11-08 |

Invariants d'en-tête (VU, `ool_invariants.py`, C5-C9, 1695 lectures dont 1389 avec `+0x00`=1) : `+0x00` ∈ {0,1} et
`+0x00`=0 ⇔ buffer entièrement nul ; TYPE en-tête = TYPE mot mailbox ; longueur du morceau = min(0x3fe4, total − offset) ;
`+0x0c` = `+0x10` = 0 : **0 violation**. Octets non nuls au-delà de la fin du morceau : 51 cas, tous dans le dernier
morceau (plus court) d'un transfert ou dans une notification, et tous égaux à la lecture précédente du même buffer :
le buffer n'est pas effacé entre deux morceaux (reste du morceau précédent), à ignorer.

### SBIO (0x08) — C11 : session doigt « tranchante » (C11 = `traces/20261108-025802_c11-doigt-tranchant`)

Config OOL = C8 + 0x6c en lecture complète. Résultats : notes.txt (Albert). Sorties : `analysis/out/c11_attempt_fields.txt`
(une ligne par tentative), `c11_lock_cycles.txt`, `c11_transfers.txt` + `c11_transfers/` (blobs 0x5b/0x5f/0x6c/0x6d),
`c11_uart_timeline.txt`. 24 tentatives : 12 correspondances, 6 refus complets, 6 abandons. Lignes = sep.log de C11.

| EP | Dir | Tag | Type | Param | Data | Vu (C11) | Rôle supposé | Statut | Source | Date |
|----|-----|-----|------|-------|------|----------|--------------|--------|--------|------|
| 0x08 | < | 0xfc | 0x09 | 0 | 0 | Règle de C8 **sans exception sur 18 tentatives à 0x09** : `+0x00`=0x1f5 + identifiant `fe6003d8…` dans les 12 notées réussies ou suivies d'UNLOCKED (fp_good_1/2/3, 3 effleurements, fp_good_locked, invite session ouverte L6261 et fp_app_good L6871), 0xffffffff + zéros dans les 6 refus (fp_bad_1 L1903, fp_tip_1 L4747, série L5376/L5442/L5490, fp_app_bad L7155). **Invite session ouverte** (keybag déjà déverrouillé) : 0x1f5 sans notif SKS -501 et sans `<01/08` (L6261, L6871), -1 pour fp_app_bad | verdict de la comparaison, **indépendant** du déverrouillage du keybag (alternative 1 du sceptique réfutée sur 2 cas) | hypothèse (candidat `vérifié`) | trace:C11 ; trace:C8 ; trace:C6 | 2026-11-08 |
| 0x08 | < | 0xfc | 0x09 `+0xc24` | 0 | 0 | succès : 1, 2, 2, 1, 1, 1, 1, 3, 1, 4, 2, 1 (max 4 ; C8 : 2, 2, 1) ; mauvais doigt : 0x2d (début de session), 0x29 ×3 (série), 0x2e (session ouverte) ; bout du doigt : 0x1e ; C6 bon doigt refusé : 5, 5, 6, 0x1b, 0x1b | pas un code par type d'échec (mauvais doigt = 0x29/0x2d/0x2e) ; valeurs ordonnées succès < bout < mauvais doigt, seuil entre 4 et 5 sur 29 tentatives à 0x09 (C6 5 + C8 6 + C11 18) → **score / distance** probable | hypothèse | trace:C11 ; trace:C8 ; trace:C6 | 2026-11-08 |
| 0x08 | > / < | 0xfc | `23 06 65 07 1e 09 …` | 0 | 0 | nouvelle commande **0x1e** entre 0x07 et 0x09 : 4× (L3108, L3478, L3786, L4200), exactement les 4 tentatives continuées dont la réponse 0x07 a `+0x02`=2 et `+0x06..07`=`00 00` ; toutes réussies | l'AP « relance » après un 0x07 défavorable au lieu d'abandonner | hypothèse | trace:C11 | 2026-11-08 |
| 0x08 | < | 0xfc | 0x07 `+0x06..07` | 0 | 0 | abandons (`… 07 22`) : `00 00` 6/6 (fp_bad_1 ×2, fp_tip_1 ×4) → C6+C8+C11 10/10 ; mais `00 00` aussi suivi de `1e 09` 4× ; `01 01` → 0x09 direct 14/14 (une fois avec `+0x02`=2, L4747) | `00 00` = acquisition insuffisante ; l'AP abandonne **ou** envoie 0x1e : `+0x06..07` ne décide pas seul (HG forte réfutée) | hypothèse | trace:C11 ; trace:C8 ; trace:C6 | 2026-11-08 |
| 0x08 | > | 0xfc | 0x06 `+0x44` | 0 | 0 | même valeur pour mauvais puis bon doigt dans le même verrouillage (L1903 / L1991 : 1) ; 1, 2, 2, 3, 4, 5 au fil de la session ; `+0x48` = abandons précédents (0..4 pour fp_tip_1) ; réponse 0x07 `+0x28` = 0 partout dans C11 (y compris 6 refus) | `+0x44` = compteur de session, pas lié au doigt ; `+0x28`=1 de C8 n'était pas lié au doigt | hypothèse | trace:C11 | 2026-11-08 |
| 0x08 | < | 0xfc | 0x21 / 0x09 (chaîne) | 0 | 0 | 0x54 d'init C11 = C9 (0 octet différent ; 0x6e, 0x7a idem) ; 0x09 du 1er succès = 0x54 d'init ; puis 0x09 du succès N+1 = copie 0x21 du succès N : **12/12** (hors offsets 0x06-0x2d) ; chaque succès modifie 5-16 octets (un groupe d'offsets + 0xbea/0xbee), **y compris en session ouverte** | enregistrement mis à jour à chaque correspondance (pas à chaque déverrouillage) | hypothèse | trace:C11 ; trace:C8 | 2026-11-08 |
| 0x08 | > / < | 0xfc+frag | 0x6c / 0x6d | 0 | — | `> A 0x6d` d'init C11 = C9 (sha 5965c621 / 88a99564 : aucun succès entre C9 et C11). 7 exports `< B 0x6c` lus en entier (L2365, L3640, L4312, L5051, L5778, L6349, L6959) : gros 0x9218-0x92cc o (uid 0x1f5) + petit 0xf4 o (uid -1), magic `LTFC`, corps 7.995 bits/o ; d'un export au suivant ~1/256 octets égaux (= hasard) ; 7 exports pour 12 succès (un par rafale post-unlock, y compris après fp_app_good) | blob chiffré renouvelé à chaque export ; **prédiction C12** : `> A 0x6d` d'init = L6959 (0x9245 o, sha 83613e39) et L6983 (0xf4, sha 5e58a78d) | hypothèse | trace:C11 ; trace:C9 | 2026-11-08 |
| 0x08 | — | — | blocage | — | — | série mauvais doigt : 3 tentatives à 0x09 (L5376, L5442, L5490 ; 0x09 = 333-366 ms, tentatives ~1 s contre ~0.5 s ailleurs), aucune pendant fp_bad_s2 (0 `> 0x23` entre L5442 et L5490) ; **aucun `<01/45`** (C3 : au 5e échec) ; fp_good_locked L5538 = correspondance normale (0x1f5, `+0xc24`=4, -501, 2×`<01/08`) suivie d'UNLOCKED (uart L4985) | pas de blocage biométrique côté SEP après 3 échecs ; le « mot de passe demandé » noté par Albert est côté interface macOS | hypothèse | trace:C11 | 2026-11-08 |

Remarques C11 : (1) les « effleurements » ont tous été reconnus (0x1f5) et ont déverrouillé : ils n'ont pas produit d'abandon,
les abandons viennent de fp_bad_1 et fp_tip_1. (2) L3108 : correspondance avec notif -501, mais UNLOCKED publié seulement
après la correspondance suivante (L3270, uart L3828) : correspondance ≠ déverrouillage écran (1 cas). (3) Règle « lock change »
(section SKS ci-dessous) : 33/33 valeurs, mais un triplet de verrouillage (L4515-4517) dans un ordre différent du log noyau
(30/33 rang à rang). (4) HN : GeneratedUID macOS = FF7F7F3C-32F6-4064-B61F-0EA0AD2E5E6C ≠ `fe6003d8…` (notes.txt) :
l'identifiant 16 o n'est **pas** le GeneratedUID ; `id -u` = 501 confirme 0x1f5 = uid.

### SKS (0x12) et xART (0x13) — C8 : alignement avec le log noyau (source : lecteur-logs, C8 ; recoupé par l'analyste)

Rapport source : `analysis/out/c8_uart_align.md` (lecteur-logs, outil `analysis/uart_timeline.py`, chronologie
`analysis/out/c8_uart_timeline.txt`). Recompté par l'analyste (2026-11-08) : la règle « lock change » (29/29, 34/34, 6/6),
les comptes « Saving USER-xART » / `< EP=0x13 TYPE=0x01 PARAM=0x9c` (C8 18/18, C3 52/52, C1 4/4) et « Saving SEP-xART
[Locker] » (4 + 2 dans C1, C3, C8), les lignes `> EP=0x12 TAG=0x2f/0x41/0x18` citées. Correction : le 2e déverrouillage
mot de passe commence à L4287 (`> TAG=0x41`), pas L4288 (qui est la notif volume). uart Lnnn = `traces/<C8>/hv_uart.log`.

| EP | Dir | Tag | Type | Param | Data | Vu (C8) | Rôle supposé | Statut | Source | Date |
|----|-----|-----|------|-------|------|---------|--------------|--------|--------|------|
| 0x12 | < | 0x00 / 0x01 | V (0 ; 1 une fois, au login L851) | 1 = volume, 0 sinon | handle int32 | k-ième uart « Sending lock change X for handle H value V » ↔ k-ième `< EP=0x12 TAG=X TYPE=V DATA=H` : **C8 29/29, C3 34/34, C1 6/6** (même ordre, mêmes valeurs) ; ex. L1728 ↔ uart L3056 (« … 0 for handle -501 value 0 ») ; L2205 ↔ uart L3307 (« … 1 for handle -832618891 value 0 ») | notification de changement d'état de verrou de keybag : TAG = sens (0 = déverrouillage, **1 = verrouillage**), TYPE = « value », DATA = handle (-501 utilisateur, -6, handle volume) ; complète la ligne `< 0x00 v p handle` de C1 ci-dessus | hypothèse | trace:C8 ; trace:C3 ; trace:C1 ; lecteur-logs C8 | 2026-11-08 |
| 0x12 | < | 0x00 | 0 | 0 | 0xfffffe0b (-501) | pendant sbio 0x09 dans les 3 succès doigt (L1728, L2424, L2995), jamais dans les 3 échecs (analyste, section C8 SBIO) ; aussi aux 2 déverrouillages mot de passe (L3831, L4381, ~2 ms avant `<01/28`) ; uart « Sending lock change 0 for handle -501 value 0 » | déverrouillage du keybag utilisateur 501, commun doigt / mot de passe ; côté doigt, non précédé d'une requête AP 0x12 (notif spontanée pendant 0x09) | hypothèse | trace:C8 ; trace:C3 ; lecteur-logs C8 | 2026-11-08 |
| 0x12 | > / < | 0x2f / 0xaf | n | 0 | 0x00600000 / 0x006c0000 ou 0x006c0001 | 6× ; 4× (L2204, L2835, L3488, L4084, 12.4-14.6 s après le verrouillage écran) suivies de 3 `< TAG=0x01` (volume, -501, -6) puis réponse `DATA=0x006c0001` ; 2× (L1828, L4283) sans notification, réponse `DATA=0x006c0000` ; uart « Lock notification for volume … » / « apfs is being LOCKED! » | requête AP « verrouiller keybag/volume si délai écoulé » ? bit 0 de la réponse = verrouillage effectué (6/6) | hypothèse | trace:C8 ; lecteur-logs C8 | 2026-11-08 |
| 0x12 | > | 0x41 | n | 0 | 0x01c80000 | 3× : login L789, pw_unlock_1 L3737, pw_unlock_2 L4287, chacune suivie de `< TAG=0x09 DATA=0` (L791, L3739, L4289) et des notifs volume/-6 ; les 35 autres `> TAG=0x41` ont un autre DATA (surtout `0x01c00000`) | déverrouillage par mot de passe, 1re étape (volume, -6) ; absent des déverrouillages doigt | hypothèse | trace:C8 ; lecteur-logs C8 | 2026-11-08 |
| 0x12 | > | 0x18 | n | 0 | 0x007c0000 / 0x00740000 | `DATA=0x007c0000` : 6× par paires (login L850/L862, pw L3830/L3840, L4380/L4390), la 1re suivie de la notif -501 ; `DATA=0x00740000` : 9× dont une < 0.1 s avant chaque 1er `<01/09` de verrouillage (L1524, L2068, L2673, L3278, L3930) | 0x007c… = déverrouillage -501 par mot de passe (2e étape) ; 0x0074… = autre opération au verrouillage (?) ; bits 16-31 de DATA = longueur ? (cf. ligne SKS C1) | hypothèse | trace:C8 ; lecteur-logs C8 (0x007c) ; analyste (0x0074) | 2026-11-08 |
| 0x13 | < | t | 0x01 | 0x9c | CRC<<16 \| 0x0007 | 18× ; uart « Saving USER-xART with CRC: 0xNNNN » (ex. L1722 ↔ uart L3050) ; 2 par tentative doigt atteignant 0x09 (1 pendant sbio 0x09, 1 pendant sbio 0x70), **succès et échecs**, 6/6 ; 0 dans les 3 abandons ; 2 pendant le 2e 0x37 de chaque rafale post-unlock (3×) ; C3 : 2 dans 19/20 tentatives à 0x09, 1 dans L5363, 0 dans les abandons | sauvegarde d'un état utilisateur à chaque comparaison effectuée (compteur d'essais ?) — marqueur « comparaison faite », pas du résultat | hypothèse | trace:C8 ; trace:C3 ; lecteur-logs C8 | 2026-11-08 |
| 0x13 | < | t | 0x01 / 0x06 | 0x53 / 0x2f, 0x50 | CRC<<16 \| 0x0103 / 0x0101, 0x0100 | 4× / 2× dans chacune de C1, C3, C8 ; uart « Saving SEP-xART with CRC » / « Saving SEP-xART Locker with CRC » | sauvegardes xART côté SEP (boot/login) | hypothèse | trace:C8 ; trace:C3 ; trace:C1 ; lecteur-logs C8 | 2026-11-08 |

Chemins SKS, VU dans C8 (résumé) : **doigt** = aucune requête AP 0x12 avant le succès ; pendant 0x09 le SEP émet seul
`< TAG=0x00 … DATA=-501` (et, si le volume était verrouillé, volume puis -6 : L2423-2425, L2994-2996), puis macOS publie
UNLOCKED. **Mot de passe** = `> TAG=0x41 DATA=0x01c80000` → `< TAG=0x09` + notifs volume/-6, puis `> TAG=0x18
DATA=0x007c0000` → notif -501 → `<01/28` → sbio `70`, deux fois. **Échec doigt** = rien sur 0x12, aucune ligne noyau
(ni erreur biométrique, ni keybag) : côté log, l'échec n'est visible que par l'absence. Interprété : le verdict doigt
déclenche le déverrouillage du keybag dans le SEP lui-même ; l'AP en est informé par la notif SKS -501 et par la réponse
OOL 0x09 (section C8 SBIO, HE).

### xART (0x13) — remarque sur la table doc-asahi

Vu (C1) : sous macOS 13.5, les échanges 0x13 commencent côté SEP : `< TAG=t TYPE=op …` puis `> TAG=t TYPE=0x00 …`
(ex. L125/L129 ; L237/L238). Le noyau les traite comme des requêtes du SEP (« _handle_sep_driven_msg … Replied to xART
app »). Pour `TYPE=0x01 PARAM=0x53|0x9c` et `TYPE=0x06`, DATA>>16 = CRC affiché par le noyau « Saving … with CRC »
(L237 ↔ uart L1992 ; L1122 ↔ L2781 ; L1140 ↔ L2791 ; L1243 ↔ L2841 ; L1245 ↔ L2844…). `TYPE=0x1d` (op 29) porte un nom
d'endpoint en ASCII (PARAM + DATA, ex. L106 `sbio`). Les lignes doc-asahi (`> TYPE 0`, `< TYPE 5/7 PARAM 0x10`) décrivent
donc un sens qui n'est pas celui observé ici : à revoir (hypothèse : la doc décrit l'usage depuis m1n1/Linux).

### xART (0x13) — réponse FETCH locker en boot CHAÎNÉ natif : SANS UUID — VÉRIFIÉ (2026-11-23, Claude, session ALARM)

| EP | sens | TAG | TYPE | PARAM | DATA | contenu A | statut | source | date |
|---|---|---|---|---|---|---|---|---|---|
| 0x13 | < | n | 0x05 | 0x10 | 0x0100 | B = UUID 16 o du locker demandé (chaque locker demandé 2× de suite) | vérifié (n=2 + 4 runs antérieurs) | logs J7b 2026-11-23 | 2026-11-23 |
| 0x13 | > | n | 0x00 | len & 0xff | 0x0100 \| len>>8 | **A = B[16..] du SAVE-locker (op 0x06) de cet UUID**, sans préfixe ni UUID | **vérifié (n=2, prédiction écrite avant)** | logs `20261123-000245/001026_j7b-*` | 2026-11-23 |

- Servi AVEC l'UUID (B entier, J3b/J3d/J7a) = même effet qu'ABSENT (J3) : le SEP s'arrête après le 1er locker, sks jamais
  annoncé, 0x73 muet. Servi sans UUID : les 4 lockers (+ op 0x07 au TAG 0x09, comme macOS c12) puis FD sks, 0 SAVE, sbio VIVANT.
- Lève le « point ouvert » ci-dessous pour les lockers appris d'un SAVE ; cohérent avec seq133 (A gigalocker macOS = charge
  sans UUID) et le slot `.gl` de 9133c5d5… (0x28 = 56 − 16). Kext op 0x05/0x06 non relu (`source: kext` absente).

### xART (0x13) — format de la réponse FETCH DÉCODÉ + coffre lu sur disque (2026-11-17, Claude Opus 4.8)

Deux acquis nouveaux, détaillés dans **`docs/gigalocker.md`** (décodage complet) ; résumés ici pour la table canonique.

**1. Longueur de la réponse FETCH (op 0x00 maître, op 0x05 gigalocker) = `PARAM | (DATA[octet0] << 8)`** — VU
(corrélation sur c24). C'est la taille totale écrite par l'AP dans le tampon A. Recoupé :
- SEP-xART : `PARAM=0x64 DATA0=0x03` → **0x364** = 0x11 (préfixe) + 0x353 (charge du `.gl`) ; cf. ligne 704 ci-dessus.
- USER-xART : `PARAM=0x14 DATA0=0x08` → **0x814** = 0x11 + 0x803.
- gigalocker : `PARAM=0x0c DATA0=0x0c` → **0xc0c**.

`DATA[octet1]` = sélecteur SEP/USER (bit 0), ré-émis tel que reçu. `DATA[octet2,3]` = 0. Le **CRC n'est PAS dans le
message** : il est dans le blob (`.gl` à +0x16), le SEP le revérifie. → un responder doit **recalculer** PARAM/DATA0
depuis la taille du blob servi (la valeur capturée n'est pas rejouable, le blob diffère).

**Octet-près non tranché** : préfixe maître = 0x11 octets nuls (VU seq94/96) mais gigalocker commence à l'offset 0
sans préfixe (VU seq133) — incohérence non levable sans capture de la puce actuelle (hyperviseur 13.5 perdu).
Reste `hypothèse` pour un code garanti ; voir `gigalocker.md §« Point ENCORE ouvert »`.

**2. Le coffre (fichier `<UUID>.gl`) se lit directement sur le disque, sans macOS** (lecture SEULE, `tools/read_xart.sh`)
→ **12 lockers** (2 maîtres type 0x01/0x02 + 10 gigalockers type 0x03/0x04, chacun avec un UUID 16 o). UUID **stables au
DFU** (6/10 retrouvés dans c21/c23/c24 pré-DFU) → liés à l'appareil, pas à l'état scellé. Table complète dans `gigalocker.md`.

**Essai SERVE_GL (écriture SEP → `pending/`, Albert lance)** : `pending/sep_xart_replay.sh` mode `SERVE_GL=1`
(lanceur `pending/serve_gl_go.sh`) sert ce coffre réel à la puce démarrée par m1n1 (op 0x0e acquitté, op 0x13 = UUID d'OS,
op 0x00 = maître du slot 6/9, op 0x05 = gigalocker par UUID lu en B). **Fail-closed** : n'acquitte JAMAIS un SAVE
(0x01/0x06) → compteur non avancé → pas de brick (sceptique CONFIRMÉ). Un SAVE au lancement **ne tranche pas** entre
emballage faux (non concluant) et vrai anti-rejeu. But : voir si la puce accepte son dernier état scellé et va jusqu'à
réveiller sbio (0x08). `hypothèse`, jamais testé avant (on n'avait pas de coffre qui colle). Voir `gigalocker.md`
et `voie-c-xart-fraicheur` (mémoire).

### xART au boot — traces (analyste, 2026-11-10, hors ligne, aucune écriture SEP)

Sources : les 19 `sep.log` de `traces/` (C1 = `20261107-033436_c1-boot`, référence pour les numéros `Lnnn`) et leurs `hv_uart.log` (noyau).
Scripts : `analysis/xart_boot.py` (fenêtre complète par trace → `analysis/out/xart_boot.txt`), `analysis/xart_cntl.py`
(CNTL → `xart_cntl.txt`), `analysis/xart_boot_crc.py` + `analysis/xart_chain.py` (CRC noyau, enchaînement d'un boot au suivant →
`xart_boot_crc.txt`, `xart_chain.txt`). Tout statut ci-dessous reste `hypothèse` ; les valeurs sont des faits lus.

**Échange en 3 temps (C1, identique en structure dans 19/19)**

| # | Ligne C1 | Dir | EP | TAG | TYPE | PARAM | DATA | Remarque (vu / interprété) |
|---|----------|-----|----|-----|------|-------|------|----------------------------|
| 0 | L16-L38 | `<` | 0xFD | 0 | 0/1 | ep | nom / tailles | annonces de 7 EP : hibe, stac, cntl, xars, xarm, pnon, hdcp (ordre variable : l'ordre de L16-L38 n'est pas le même dans toutes les traces) |
| 1 | L30 | `<` | 0x13 | 0x02 | 0x0e | 0 | 0 | 1er message de xarm, 0,3 ms après son annonce ; **personne ne répond pendant 2,8 à 3,8 s** (tableau plus bas) |
| 2 | L34, L35 | `<` | 0x00 | 0 | 0x0d, 0x29 | 0 | 0 | spontanés, juste après l'annonce de pnon, dans cet ordre (19/19) ; 0x29 = « unsolicited » pour le noyau |
| 3 | L39-L40 | `>`/`<` | 0x00 | 7 ou 8 | 0x14 → 0x01 | 0 | 0 → 3 | requête d'info de l'AP, réponse DATA=3 (19/19) |
| 4 | L41-L98 | `>`/`<` | 0x00 | 8 ou 7 | 4,2,5,3 → 0x01 | ep | taille / page | activation CNTL de 0x0e, 0x18, 0x13 (+ échanges 0x0e/0x18 hors sujet) ; ordre des 3 EP varie, voir plus bas |
| 5 | L76 | `<` | 0x00 | 0 | 0x10 | 0 | 0 | spontané, 1 fois, avant la 1re réponse AP sur 0x13 (19/19) ; position exacte variable |
| 6 | L99 | `>` | 0x13 | 0x02 | 0x00 | 0 | 0x00000100 | 1re réponse de l'AP (à la requête TAG 2 / TYPE 0x0e) |
| 7 | L100-L101 | `<`,`>` | 0x13 | 0x01 | 0x13 ; 0x00 | 0 ; 0 | 0 ; 0 | requête SEP TYPE 0x13, réponse AP TYPE 0 DATA 0 (noyau : `Replied … 0x…0113`) |
| 8 | L102-L103 | `<`,`>` | 0x13 | 0x03 | 0x00 ; 0x00 | 0 ; **0x64** | 0x100 ; **0x103** | noyau : « Fetched **SEP-xART** with CRC » juste avant (CRC variable) ; réponse noyau `0x0000010364000313` |
| 9 | L104-L105 | `<`,`>` | 0x13 | 0x04 | 0x00 ; 0x00 | 0 ; **0xad** | 0 ; **0x07** | noyau : « Fetched **USER-xART** with CRC » (CRC variable) ; réponse `0x00000007ad000413` |
| 10 | L106 | `<` | 0x13 | 0x00 | 0x1d | 0x6f | 0x00736269 | « sbi »+« o » = **sbio** ; annonce 0xFD de sbio 0,1 ms après (L107-L109) ; **0,122 s après la réponse TAG 4** (0,122 à 0,134 s sur 19) |
| 11 | L110 | `>` | 0x13 | 0x00 | 0x16 | 0 | 0x00736200 | acquittement de l'AP : 2 premiers caractères (« sb »). Même schéma pour skdl (`sk`), sse (`ss`), sks (`sk`), scrd (`sc`) : L111-L128, 5 annonces `<` 0x1d / 5 acquittements `>` 0x16 |
| 12 | L125-L159 | `<`,`>` | 0x13 | 5…0x0b | 5 ; 0 | 0x10 ; voir ci-dessous | 0x100 ; voir ci-dessous | 7 premières demandes « fetch locker », après les annonces sks/scrd |

Sbio est annoncé en 6e (messages 0x13 de L99 à L106) ; les 4 autres (skdl L111, sse L115, sks L119, scrd L120) suivent dans les 14 lignes qui
suivent. Dans les 19 traces l'annonce 0xFD de sbio, sks, scrd, sse, skdl vient **après** la 1re réponse AP sur 0x13 (19/19), et l'activation CNTL
(`> EP=0x00 TYPE=4 PARAM=ep`) de chacun de ces 5 EP vient **après** son annonce (19/19). Les 7 EP du « sans macOS » (SEP-BOOT 2026-11-09) sont
donc ceux annoncés avant tout échange AP→SEP sur 0x13.

**Questions/réponses de type « fetch » (requête SEP `TYPE=5 PARAM=0x10`, réponse AP `TYPE=0`)** — valeurs lues dans C1 et identiques dans 19/19
(ordre et valeurs, au jitter de quelques ms près) ; lien avec le noyau (`hv_uart.log` C1 L1502-L1545) :

| TAG | Requête SEP (`<`) | Réponse AP (`>`) PARAM / DATA | Noyau (uart C1) | CRC noyau, 19 boots |
|-----|-------------------|------------------------------|-----------------|---------------------|
| 5, 6 | TYPE 5 P 0x10 D 0x100 | 0x82 / 0x10a | « Fetched SEP-xART Locker » ×2 | 0xc70f, constant |
| 7, 8 | idem | 0xb6 / 0x100 | idem ×2 | 0xe0aa, constant |
| 9 | **TYPE 7** P 0x10 D 0 | 0x00 / 0x00 | « USER_XART_LOCKER with uuid D15BC8DA-… **not found** » | — (uuid identique, 19/19) |
| 0x0a, 0x0b | TYPE 5 P 0x10 D 0x100 | 0x01 / 0x102 | idem ×2 | 0xcf1d, constant |
| 0x0c, 0x0d | idem | 0x28 / 0x100 | idem ×2 | 0x9ae7, constant |
| 0x0e, 0x0f | TYPE 5 P 0x10 **D 0** | 0x7c / 0x00 | « Fetched USER-xART » **sans CRC** (×2) | — |
| 0x10-0x12 | TYPE 5 P 0x10 D 0x100 | 0x1f / 0x101 | « Fetched SEP-xART Locker » ×3 | **variable** (0x88b6, 0x250e, 0x9ef0…) |

Les 6 requêtes de type 5 ne contiennent **aucun identifiant** du locker demandé (header identique) : l'identité est donc ailleurs (mémoire
partagée), non tracée. Les lockers 0xc70f, 0xe0aa, 0xcf1d, 0x9ae7 sont demandés dans le même ordre, avec les mêmes réponses, dans 19/19.
Après TAG 0x12 viennent (C1) les 3 « Saving » (TAG 0x13, 0x14, 0x15 : `< TYPE 1 P 0x53 D CRC<<16|0x0103`, `< TYPE 6 P 0x2f D CRC<<16|0x0101`,
`< TYPE 1 …`) ; la réponse AP **recopie le CRC** (DATA>>16 identique, 84/84 « Saving » SEP et 168/168 « Saving » USER, boot comme session) et met DATA bas à 0x0100
(requêtes 0x0103/0x0101 → 0x0100 ; requête USER `…0007` → `…0000`, 168/168) ; PARAM de la réponse = 0.

**Ce qui varie d'un boot à l'autre (vu)**
- Horodatages ; **durée d'attente de l'AP** entre `<TAG2/0x0e` et `>TAG2` : 2,81 s à 3,82 s (19 boots) ; délai TAG 4 → 1er 0x1d : 0,122 s (17×), 0,133 s, 0,134 s.
- **Contenu (CRC noyau) de « SEP-xART » (fetch TAG 3) : différent à chaque boot** (22f, ce9b, 4db8, a4b4, da74, 41fe, 328, 7a75, 706, f3c3, 23b9, 2713,
  72c6, 2620, 36f3, 4ba, a01, 208d…). **« USER-xART » (TAG 4)** : change de temps en temps (6178, 1f75, 530d, 4add, 1275, 2505, c466…),
  stable sur plusieurs boots entre deux. **Locker variable (TAG 0x10-0x12)** : différent à chaque boot.
- Les 3 CRC des « Saving » de boot (TAG 0x13-0x15 en C1) : différents à chaque boot.
- Entête de CNTL : TAG 7 ou 8 (l'un pour la requête 0x14, l'autre pour les 4/2/5/3 ; permuté d'un boot à l'autre, c10b et c15 mélangent les deux) ;
  ordre d'activation CNTL des EP 0x0e/0x18/0x13 ; page de départ du buffer xarm (T2 = 0x14, 0x1c, 0x24, 0x2c ou 0x3c selon son rang d'activation ;
  T4 = T5 = 0x8000 toujours). `xart_cntl.txt`.
- Entrelacement local (quelques ms) des annonces 0x1d et des acquittements 0x16 (rangs 8-17 de l'échange) et d'un couple TAG5/acquittement (c5, c6, c8, c9…).
- Trace C11 : 8 messages de plus avant le 1er `> EP=0x08` (TAG 0x16-0x19 : 4 fetch, réponses `P 0x14 D 0x120` ×2 et `P 0xb2 D 0` ×2) — fenêtre plus longue (sbio activé L348), pas une différence de boot.

**Ce qui est identique (vu, 19/19)** : la suite des 46 premiers messages 0x13 (TAG, TYPE, PARAM, DATA, direction) hors jitter ; les 4 lockers constants ;
les deux entêtes de réponse PARAM/DATA à SEP-xART (0x64/0x103) et USER-xART (0xad/0x07), **qui ne changent pas quand le CRC du contenu change** ;
les noms (5 annonces) ; `0x0d` puis `0x29` puis requête `0x14` (réponse 3) puis `0x10` ; les 7 EP annoncés avant, les 5 après.

**Dépendance à l'état du disque (contenu OOL/shmem) — vu**
- Le noyau lit un « Gigalocker » : `init_data_protection: Gigalocker file (/System/Volumes/xarts/<UUID>.gl) exists`, volume `xART` monté juste avant
  (hv_uart C1 L1463-L1501), puis « OS UUID is EFF3C698-… » puis les `Replied to xART app`.
- **Enchaînement d'un boot au suivant** (`xart_chain.txt`) : le CRC « Fetched SEP-xART » d'un boot est égal au dernier « Saving SEP-xART » du boot tracé précédent
  dans 15/15 paires consécutives (exceptions explicables : 1er boot, boots non tracés entre h2-notrace-2 et c8, c10 sans uart) ; « Fetched USER-xART » = dernier « Saving USER-xART »
  précédent dans 16/16. Locker variable (TAG 0x10-0x12) = un des « Saving SEP-xART Locker » du boot précédent dans toutes les paires (le dernier seulement dans 7/16 :
  ce n'est donc pas « le dernier » pour celui-là).
- Conclusion de lecture : ce que l'AP renvoie dans ces 3 cas est **ce que le SEP lui avait fait enregistrer au boot précédent** (état persistant sur le disque macOS), pas une constante.
  Les 4 lockers constants sont aussi relus du disque (fichiers fixes). L'entête de réponse (PARAM/DATA) ne porte que de la métadonnée (taille ? flags ?) : rôle non établi.
- **Non tracé** : le contenu des buffers xarm (A = T2, B = T3 en CNTL, 0x8000 chacun) ; aucun `ool=` sur EP 0x13 dans les 19 traces (OOL capturé seulement pour 0x08).
  Seuls les CRC 16 bits (DATA>>16 des « Saving », texte noyau des « Fetched ») sont connus. Tailles de blobs : inconnues (PARAM 0x64 = 100, 0xad = 173 : peut-être des tailles, hypothèse).
- Remarque sur la table d'alignement noyau (début du fichier, « 14/36 diffèrent sur les bits ≥ 40 ») : pour les acquittements `TYPE 0x16`, le tracer lit DATA=`0x0073_6200`
  (« sb ») alors que le noyau imprime `0x…6200…` (1 seul caractère, 'b'). Cause : le noyau n'affiche que le 2e caractère (vu sur les 5) ; hypothèse non vérifiée.

**Un « rejeu » après un boot SEP par m1n1 est-il envisageable ? (jugement de l'analyste, hypothèse)**
- Partie mécanique : **oui en principe**. Le SEP ne répond qu'une fois les 7 EP annoncés, il attend 3-4 s l'AP ; les entêtes de réponse sont des constantes lues
  dans 19 boots (tableaux ci-dessus), l'ordre des demandes est fixe, et ces seules réponses ont suffi (dans les traces) à faire annoncer sbio, sks, scrd, sse, skdl 0,12 s plus tard.
- Ce qui manque pour que ça marche : (1) le **contenu** des 6 blobs (SEP-xART, USER-xART, 4 lockers + 1 locker variable) à déposer dans la mémoire partagée xarm
  avant chaque réponse — jamais capturé ; (2) savoir où et comment le SEP les lit (buffer A ou B, offsets, taille) ; (3) la source des blobs : fichier `.gl` du volume xART de macOS,
  dont le SEP exige la version écrite au boot précédent (chaînage observé) — un rejeu avec un vieux contenu est un cas non testé ; (4) la **sauvegarde** : le SEP émet des
  « Saving » (TAG 0x13-0x15 + ceux de la session) à stocker sur le disque, sinon le boot suivant (macOS ou m1n1) lira un état périmé ; la perte d'état est
  un risque pour le Mac (le 2026-11-09 la session iCloud avait sauté après SEP-BOOT, cause non établie) ; (5) le comportement du SEP en cas de « not found » (TAG 9) et de TYPE 7 inconnus.
- **Toute réponse sur EP 0x13 est une écriture vers le SEP : ligne rouge.** Si jamais tenté : script dans `pending/`, lancé par Albert, après décision sur ses données (backup non existant).
- Capture manquante, en lecture seule, qui fermerait le point (1)-(2) : OOL sur EP 0x13 (tampons xarm), en sachant que les blobs xART contiennent probablement du
  matériau sensible (jetons de keybag) : à décider avant de les écrire dans `traces/`. Non fait.

### xART — contenu OOL et lockers variables (T-45 à T-47, 2026-11-11, lecture seule)

Première lecture du contenu OOL de l'EP 0x13, sur 3 boots macOS sous hyperviseur (c21/c23/c24).
Scripts : `analysis/diff_xart_ool.py`, `analysis/count_sensor_vs_sep_images.py` (non lié), scratchpad `diff3.py` / `lockers_variables.md`.

- Buffers de 0x8000 ; contenu utile plus petit. Lockers adressés par UUID de 16 octets passé dans un buffer B quasi vide
  juste avant le fetch ; UUID constants sur les 3 boots (ex. USER_XART « not found » = `d15bc8da05932ea3a9c2d0d0e924b264`).
- Sur le bloc de boot (seq 090..222) : 10 lockers rendus (A), **8 identiques octet pour octet sur les 3 boots**, 2 variables.
  Les 2 variables : `000094` = TAG 0x03 = **SEP-xART** (blob nommé, pas d'UUID, ~0x363 o utiles) ; `000222` = TAG 0x10 =
  **locker Credential Manager** (UUID `8624497a…`, contexte ACMTRM, ~0x307c o utiles). **USER-xART (TAG 0x04, `000096`) est STABLE** (CRC 0xfcf1 constant).
- Pas de compteur en clair : zones variables entièrement renouvelées (aspect chiffré), aucun octet monotone.
- **Chaînage prouvé octet pour octet** : corps A094(c23)=B231(c21), A094(c24)=B231(c23) ; A222(c23)=B229(c21) (après 16 o d'UUID),
  A222(c24)=B229(c23). Donc `save(N) = fetch(N+1)`, confirmé sur le contenu (avant : seulement sur le CRC du log noyau, 15/15 SEP-xART, 16/16 USER-xART).
- Save SEP-xART = 16 octets variables par save (aspect nonce/MAC) + corps chiffré constant au sein d'un boot.
- Interprétation (hypothèse) : fraîcheur anti-rejeu portée par le préfixe 16 o + corps renouvelé. Rejeu de la dernière sauvegarde = exactement
  ce que le SEP attend au boot suivant ; reste à voir par écriture si l'état interne l'accepte quand Linux boote le SEP.

### xART — fraîcheur FETCH : constant vs variable par boot (analyste, 2026-11-12, lecture seule, 4 boots)

Question tranchée **côté traces** pour la voie C : les octets que le SEP valide au FETCH (avant d'accepter) sont-ils **constants**
(rejouables à l'identique) ou **variables par boot** (non rejouables à l'identique) ? Boots comparés = **4 captures macOS complètes**
avec OOL EP 0x13 (`SEP_OOL_EPS=0x13`, buffers 0x8000) : `c21` (`traces/20261111-010323_c21-xart-ool`), `c23` (`…011447_c23…`),
`c24` (`…013303_c24…`), `snew-reel` (`…113919_snew-reel`). **`c22` inexploitable** (0 fichier OOL, boot avorté). Scripts :
`analysis/diff_xart_ool.py` + scratchpad `xart5.py`/`bmap.py`/`bdiff.py` (appariement par rôle TAG/TYPE/PARAM, hash SHA-256, byte-diff).

- **Réponse AP à l'op 0x13 = UUID d'OS (tampon A, fichier `000092_13_A.bin`, 16 o) : CONSTANT 4/4.** Valeur lue identique sur les
  4 boots : `eff3c698 a7404f41 ab8699c8 5c0eb880` = **EFF3C698-A740-4F41-AB86-99C85C0EB880** = le groupe de volumes macOS (`OS UUID is …`
  dans hv_uart ; = `apfs-preboot-uuid`). **VU** : confirme la prédiction « constant pour une même install ».
- **Coffre rendu au SEP (tampons A, FETCH) = 10 blobs ; 8 CONSTANTS octet pour octet sur les 4 boots, 2 VARIABLES à chaque boot.**
  - VARIABLE 1 — **SEP-xART maître** (`000094_13_A.bin`, réponse op 0x00 à `< TAG=0x03`, PARAM 0x64, ~0x363 = 867 o utiles) :
    **4 SHA distincts** (c21 `24e824f0`, c23 `f62a3eeb`, c24 `83948264`, snew `adf83d7b`). Byte-diff : **~846 o/867 diffèrent** entre
    deux boots ; les **17 premiers octets (0x00..0x10) = 0x00** (pas un nonce en clair) ; le corps (0x11→0x363) entièrement renouvelé (aspect chiffré).
    **Fetché AVANT l'annonce sbio** (c21 : seq 94 vs sbio `< TYPE=0x1d PARAM=0x6f` à seq 97).
  - VARIABLE 2 — **locker Credential Manager** (`000222_13_A.bin` / snew `000214`, UUID `8624497a…`, ctx ACMTRM, ~0x307c o utiles) :
    **4 SHA distincts** (`16bfaf55`, `18b8691a`, `e60b7b2c`, `97dcd7ee`). Fetché **après** sbio.
  - CONSTANTS (8, mêmes SHA 4/4) : **USER-xART** (`000096`, `cccee08a`) ; lockers `000133` (`fe5ca890`), `000138` (`c2d5cc61`),
    `000144` (`3c4ee0d9`), `000164` (`da9324d1`), `000182` (`63e8087f`) ; 2 gros lockers de session `000533` (`7ac4ba15`, 8182 o nz) et
    `000603` (`1f141cf5`, 8183 o nz). **Précision vs T-47** : sur ces 4 boots **USER-xART est bien STABLE** ; les 2 seuls variables sont
    SEP-xART maître + Credential Manager.
- **Tampons B (SEP→AP).** Les 16 o non nuls des `< TYPE=0x05` (seq 104/137/141/143/160/181/221) sont des **UUID d'adressage** de locker,
  **CONSTANTS** 4/4 (ex. `8624497a…` = Credential Manager ; `d15bc8da…` = USER_XART « not found ») — des identifiants, **pas** des nonces.
  Les **SAVE** `< TYPE=0x01/0x06` (seq 227/229/231, ~849 o) sont **variables à 100 %**, haute entropie dès l'octet 0.
- **Chaînage prouvé octet pour octet (boots traçés consécutifs)** : dernier SAVE SEP-xART de c21 (`000231_13_B.bin`, tête `78147638 176cd341
  357725cb c5f976…`) = FETCH SEP-xART de c23 (`000094_13_A.bin`, corps à 0x11 après 17 o de zéro : `78147638 176cd341 357725cb c5f976…`).
  Donc **`fetch(N) = save(N-1)`** sur le contenu (pas seulement le CRC du log noyau). Idem c21→c23→c24 (déjà en T-47).
- **pnon EP 0x15** : non capturé en OOL (trace filtrée sur 0x13) et **aucun message 0x15 dans la fenêtre 0x13**. Le `nonce-seeds (size 0x203)`
  vu dans `hv_uart.log` est une **écriture NVRAM** de macOS (nonce de boot), **pas** une valeur échangée sur le FETCH 0x13.

**Conclusion factuelle (VU, 4 boots) — statut `hypothèse`** (aucune expérience d'écriture ne l'a confirmée) :
- La fraîcheur que le SEP valide **avant d'accepter** (avant d'annoncer sbio) est portée par des octets **VARIABLES à chaque boot** : le
  blob **SEP-xART maître** (fetché en seq 94, 867 o dont ~846 changent). Elle n'est **pas** portée par des octets constants. Donc un rejeu
  **statique** (resservir toujours le même blob capturé) présenterait un SEP-xART **périmé** → **non rejouable à l'identique**.
- Mais ce blob variable **est exactement le dernier SAVE du boot précédent** (chaînage prouvé). La voie C n'est donc pas un rejeu statique
  mais un **relais du dernier SAVE** : resservir ces octets-là, c'est resservir ce que le boot suivant attend.
- **INTERPRÉTÉ / indécidable en lecture** : savoir si l'état scellé interne du SEP est **seulement** la clé qui déchiffre/authentifie ces
  blobs (alors relayer le dernier SAVE suffit) **ou** aussi un **compteur monotone / graine de session** interne que le SEP incrémente au
  SAVE et vérifie au FETCH (invisible, chiffré). L'absence de compteur **en clair** ne prouve pas l'absence de compteur **scellé**. Recoupe
  `kext_sepmanager.md` §8 (symboles `nonce_*`, `setup_OS_UUID`, `erase_session_seeds_for_UUID`) : seul un test en **écriture** tranche.
- **Support** : 4 boots comparables pour constant/variable ; chaînage sur paires consécutives (c21→c23→c24). Suffisant pour les faits
  d'octets (VU) ; insuffisant pour conclure que le relais sera accepté (reste `hypothèse`, dépend d'un essai en écriture — voie C).

### SKS (0x12) + SBIO (0x08) — CRÉATION de keybag & ENRÔLEMENT Touch ID (2026-12-06, analyste)

Trace : `traces/20261206-012002_hv-13_7_8-newacct-keybag-enroll/` (HV, macOS 13.7.8, 1er boot sans panic rootvp).
Outil : `analysis/sks_tags.py` (EP 0x12 par TAG=opération, appariement req↔resp). Convention : **VU** = lu en trace
(TAG/TYPE/PARAM/longueur, ordre, OOL) ; **noms d'opération = `source: kext`** (table `applekeystored_identity.md` §2) ;
tout est `hypothèse` tant qu'une XP ne tranche pas. Format EP 0x12 (confirmé ici) : TAG = op, TYPE = compteur,
DATA bits 16-31 = longueur (`0xLLLL0000`), réponse `TAG|0x80` même TYPE, **PARAM = code d'erreur** (0x00 = OK,
0xff=−1, 0xfd=−3, 0xf3=−13).

**A. create_keybag réussi — VU (réponse n°1 de la mission).** Fenêtre 03 (1re connexion au nouveau compte local,
short name « ffffff » lu dans l'OOL). C'est la **1re fois qu'on voit `create_keybag` rendre OK** (nos essais natifs :
J10 −0xd, J13 −0xb « mur keybag »). Ici c'est **macOS** qui le pilote → la référence byte-connue qui manquait.

| EP | Dir | TAG(op) | TYPE | PARAM | DATA | Vu | Rôle (hyp., source: kext) | Statut | Source | Date |
|---|---|---|---|---|---|---|---|---|---|---|
| 0x12 | > | 0x01 `create_keybag` | compteur | 0 | 0x00780000 | L3136, req OOL 0x78 o (`001759_12_A.bin`) : en-tête IPC u32=0x50, champ 0xffffffff, blob {len=6,"ffffff"} | créer un keybag à neuf (pas de blob stocké en entrée) | hypothèse | trace:ce dossier (fen.03) | 2026-12-06 |
| 0x12 | < | 0x81 (`create_keybag` reply) | = | **0x00 OK** | 0x005c0000 | L3139, **PARAM=0x00**, handle 0x5c o | succès : le SEP rend un handle de keybag | hypothèse | trace (fen.03) | 2026-12-06 |
| 0x12 | > / < | 0x02 `copy_keybag` | = | 0x00 | 0x00640000 → 0x05dc0000 / 0x06540000 | L3142/L3229/L3261/L3269 ; réponses 0x5dc puis 0x654 o (nz~1132) | l'AP relit le keybag FRAIS pour le persister sur disque | hypothèse | trace (fen.03) | 2026-12-06 |
| 0x12 | > / < | 0x0d `make_system_keybag` | = | 0x00 | 0x006c0000 → 0x00580001 | L3146, OK, 0x58 o ; **présent aussi fen.01** | lie l'identité d'appareil au keybag (étape finale, VU dans les 2 fenêtres) | hypothèse | trace (fen.03, fen.01) | 2026-12-06 |
| 0x12 | > / < | 0x03 `load_keybag` | = | 0x00 | 0x06780000 → 0x005c0000 | **fen.01 seulement** L924 ; req 0x678 o = le blob keybag stocké relu du disque | ouvrir un keybag EXISTANT (le pendant de create) | hypothèse | trace (fen.01) | 2026-12-06 |

Discriminant création vs ouverture — **VU** : fen.03 (compte neuf) = `create_keybag`(0x01)+`copy_keybag`(0x02), **aucun**
`load_keybag`. fen.01 (login admin, keybag existant) = `load_keybag`(0x03) avec un blob d'entrée 0x678 o, **aucun**
`create_keybag`. Les deux terminent par `make_system_keybag`(0x0d). Cohérent : le CREATE+copy produit un bag ~0x654 o,
le LOAD en resservira ~0x678 o au boot suivant. Autres op fen.03 (toutes PARAM=0x00) : `set_configuration`(0x24),
`unload_keybag`(0x05), `create_signing_key`(0x27), `sign_remote_signing_key`(0x28), `copy_keybag_uuid`(0x06),
`verify_secret`(0x21) (1er appel PARAM=0xff=−1 avant mot de passe, comme fen.01 L898, puis OK L5987 après).

**B. Enrôlement Touch ID — VU (réponse n°2).** Fenêtre 04 : 299 msg EP 0x08 + 62 EP 0x12. EP 0x08 = transactions
mailbox `TAG=0xfc`, **TYPE = opcode sbio** (réponse TAG 0xfc/0xfe/0xfd/0xff ; charge dans l'OOL, en-tête `gt_packet_t`,
opcode recopié à +0x14). Séquence ordonnée (run-length de `analysis/sks_tags` + dump brut) :

| phase | séquence opcodes (TYPE) `>` | n | opcode clé | note |
|---|---|---|---|---|
| Capture | `23 06 65×2 07 28 08 22` | **7×** | **0x08 `handleEnrollment`** — 1re fois capturé (table SBIO ci-dessus : « non vu ») | req OOL ~2 o, resp OOL ~690 o (feedback/qualité) ; 7 passes = placements de doigt |
| Store/finalize | `2b 39 22 54 6b 79 6c 37 33 36 6c 37 70 6c 27 7d 37 33 36 6c 37` | 1 | **0x6c export gabarit** | resp OOL **8102 o** = le template FRAIS exporté vers l'AP (persistance disque, cf. 0x6c/0x6d HO) |
| Vérif | `23 06 65×2 07 28 09 1f 22 70` | **6×** | **0x09 `handleMatch`** | revalidation du doigt fraîchement enrôlé ; resp OOL ~729 o |
| Final | `0b 70 6b 79 6c×2 37 33 36 6c 37` | 1 | 0x0b, 0x6c | persistance finale |

Lien keybag↔biométrie (EP 0x12 pendant la fen.04) — **VU** : `copy_keybag_uuid`(0x06) au début (L6365, OK, rend l'uuid
0x6c o), puis rafale `kc_wrap`(0x08)×7 + `kc_unwrap`(0x45)×6 (L6735-6847, tous PARAM=0x00) pendant le store/finalize.
**Interprété (hyp.)** : la clé protégée par biométrie est (dé)emballée dans/depuis le keybag — c'est le rattachement du
gabarit Touch ID au keybag utilisateur. Les noms `handleEnrollment`/`handleMatch`/`kc_wrap` = `source: kext` ; ce qui
est VU = les opcodes/longueurs/ordre et que ces transactions répondent sans erreur.

**C. VERDICT du match Touch ID — bon doigt vs mauvais doigt — VU (réponse n°3).** Fenêtres 06 (déverrouillage RÉUSSI,
doigt enrôlé) et 07 (REFUSÉ, doigt non enrôlé, ~5 tentatives). **L'en-tête mailbox du match 0x09 est IDENTIQUE** dans les
deux cas (`> fc 09 PARAM=0x00 DATA=0x00000000` / `< fc 09 PARAM=0x00 DATA=0x00000000`) → le résultat n'est PAS dans le
mot mailbox. Il est dans l'**OOL de réponse (buffer B, `match_info_t`, taille totale 0xca2 o)** : en-tête `gt_packet_t`
0x1c o (`+0x00` version=1, `+0x04`/`+0x18` taille 0xca2, `+0x14` opcode 0x09), puis **verdict au début de la charge
(= fichier offset 0x1c, u32)** :

| charge +0x00 (fichier 0x1c) | +0x04 (16 o, id gabarit) | nz buf B | cas |
|---|---|---|---|
| **`0x000001f6` = 502** (uid du compte « ffffff ») | `6013adda f73f4aca 8f8ef4ac 38b968d5` | ~738 | **succès** (fen.06 seq 4415 ; = enrôlement fen.04 seq 3567/3587) |
| **`0xffffffff` = −1** | zéros | ~85 | **refus** (fen.07 seq 4900/4929/4958/4987/5020, 5/5) |

VU, reproductible : 1 succès + 5 refus dans cette capture, plus l'id `6013adda…` **identique** entre enrôlement (fen.04)
et déverrouillage (fen.06) → c'est l'identifiant du gabarit du doigt enrôlé (uid 502). **Confirme** le format verdict déjà
documenté sur c6/c8/c11 (`0x1f5`+id / `0xffffffff`+0) **sur un enrôlement FRAIS avec un nouvel uid (502) et un nouvel id**.
Discriminants secondaires VU : succès = **1** transaction 0x09 ; refus = **5** (retries macOS). Conséquence côté keybag
(EP 0x12, SEP→AP notif `< TAG=0x00`) : **succès** → 3 notifs de déverrouillage, dont **DATA=0xfffffe0a (handle −502) =
le keybag utilisateur s'ouvre**, suivies de `fv_unwrap_vek`(0x41)×6 + `kc_unwrap`(0x45)×2 (VEK FileVault) ; **refus** →
**0 notif**, aucun `kc_unwrap`, le keybag reste verrouillé (seulement `fv_unwrap_vek`×4 sans effet). Le signal « doigt
reconnu » que lira le driver Linux = **`match_info_t+0x00 == uid` (≠ 0xffffffff)**.

**C-bis. Précisions octet-près (2026-12-06, formalisation protocole pour relais J5/J6).** Totaux `gt_packet_t`
(`+0x04`) lus dans les OOL (et non les comptes `nz` tronqués) :
- **Enrôlement `0x08` `handleEnrollment`** : req A total `+0x04 = 0` (aucune entrée, `003393_08_A.bin`) ; resp B total
  `0x0c98` (3224 o) = `enrollment_info_t` (recoupe `sbio_enroll.md`). La 7e passe (celle qui complète) déclenche des
  notifs SEP→AP (`< TAG=0x01/0x02 TYPE=0x04/0x01/0x15/0x00/0x08`, `003490..` ) au lieu de la réponse `0xfc` simple.
- **Export gabarit `0x6c` `PrepareSaveCatacomb`** : la req A (`003508_08_A.bin`) porte en charge `+0x00` (fichier 0x1c)
  l'**uid demandé** `0x000001f6` (502) ; resp B total réel **`0x2cb4` (11444 o)** — le « 8102 o » du tableau B est le
  `nz` dans la fenêtre OOL tronquée à 0x2000, pas la taille. Charge B : fichier `+0x1c` = magic **`4c 54 46 43` « LTFC »**,
  `+0x20` u32 `0x0a` (version/compte), `+0x24` u32 uid `0x000001f6`, puis zéros jusqu'à `+0x3c`, puis haute entropie
  (blob scellé). **Deux saveurs** par cycle d'export : uid 502 → `0x2cb4` o ; uid `0xffffffff` → `0x11c` o (catacomb
  « global/vide »). **Interprété (hyp.)** : `LTFC` = conteneur catacomb ; l'id de gabarit (`6013adda…`) n'est PAS en
  tête — il est enfoui dans la partie chiffrée (VU : zéros entre `+0x28` et `+0x3c`).
- **match_info_t `0x09`** : offsets FICHIER exacts (en-tête `gt_packet_t` 0x1c) — `0x1c` u32 = verdict (uid 502 =
  `0x000001f6`, succès ; `0xffffffff`, refus) ; `0x20`..`0x2f` (16 o) = id gabarit (`6013adda f73f4aca 8f8ef4ac 38b968d5`
  succès ; zéros refus). Total `0x0ca2` (3234 o) VU identique succès et refus (`003567`/`004900_08_B.bin`).

### SBIO (0x08) — MULTI-TEMPLATE, persistance au reboot & ouverture du panneau Touch ID (2026-12-06, run-2)

Trace : `traces/20261206-015145_hv-13_7_8-2nd-finger/` (reboot de l'invité puis reconnexion au MÊME compte uid 502,
enrôlement d'un 2ᵉ doigt, déverrouillage avec ce 2ᵉ doigt). Marks : `00_at_login_run2`→`01_login_test_run2`→
`02_enroll_finger2`→`02_enroll_finger2_done`→`03_unlock_finger2_done`. Convention VU / INTERPRÉTÉ, noms d'op
`source: kext`, statut `hypothèse`.

**D. Deux gabarits distincts sous un même uid — VU (réponse n°1).** Le `match_info_t` (buffer B, 0xca2 o, verdict u32
au début de charge = fichier +0x1c, id 16 o à +0x20) :

| doigt | contexte | match_info_t +0x1c (verdict) | +0x20 (id gabarit, 16 o) | bins |
|---|---|---|---|---|
| #1 | run-1 enrôlement + unlock | 0x000001f6 (uid 502) | `6013adda f73f4aca 8f8ef4ac 38b968d5` | (run-1) 004415_08_B |
| #2 | run-2 enrôlement (6× 0x09) + unlock | 0x000001f6 (uid 502) | `21565f1a ed4a4d5a 855e832d 82c972d5` | 002791_08_B (unlock), seq 2465…2585 (enroll verif) |

**VU : même uid (502), id de gabarit DIFFÉRENT** → le SEP tient 2 gabarits distincts pour un utilisateur ; le `match_info_t`
rend l'**id du gabarit qui a matché**. L'unlock #2 ouvre bien le keybag (notif `< EP=0x12 TAG=0x00 DATA=0xfffffe0a`,
handle −502). **Interprété (hyp.)** : `+0x20` = identifiant par-doigt (slot), stable entre enrôlement et usages d'un même
doigt, unique par doigt. C'est la boucle multi-gabarit.

**E. Persistance du gabarit au reboot — VU + INTERPRÉTÉ.** Observation notable (`hv_uart.log` : « no-effaceable-storage
is ON » au boot) : le gabarit #1 **survit** au reboot HV. VU : l'id #1 `6013adda…` n'apparaît sur le fil, dans tout run-2,
**que dans la phase de boot pré-login** — `> EP=0x08 TYPE=0x54` (AP→SEP, `000418_08_A.bin`) et réponses `< 0x6e`/`< 0x7a`
(`000427`/`000429_08_B.bin`) — jamais pendant l'enrôlement #2 ni l'unlock #2 (on n'a utilisé que le doigt #2). L'id #2
n'apparaît QUE à partir de l'enrôlement #2. **Interprété (hyp.)** : le gabarit est stocké **côté AP (disque)** et
**re-poussé dans le SEP au boot** via `0x54` (record/topologie du gabarit) ; l'état anti-rejeu associé passe par xART
(6 échanges `EP=0x13 < TYPE=0x01 PARAM=0x35` / `> TYPE=0x00` pendant l'enrôlement #2 = SAVE). ⇒ la survie au reboot
s'explique par un stockage AP + ré-import, **indépendant** de l'effaceable-storage du SEP (cohérent avec le flag ON).

**F. Ouverture du panneau Réglages→Touch ID — VU (réponse n°2), PAS une énumération de gabarits sur le fil.** Fenêtre
`01→02` (ouverture du panneau) : **52 messages EP 0x08** (pas de flux de liste de gabarits). Opcodes `>` : `GetBioDeviceList`
(0x7c)×7, `IsXARTAvailable`(0x40)×5, `cacheProtectedConfigurationSpecific`(0x2b)×4, `updateOperationDeviceList`(0x7d)×1,
0x0b×2, 0x36×1, 0x70×3 (noms `source: kext`). **VU décisif : AUCUN id de gabarit (#1 ni #2) ne traverse le fil dans cette
fenêtre** (scan de tous les OOL de la fenêtre = 0 occurrence). La réponse `0x7c` est une charge de **0x2c o** (compteurs /
liste de **devices**, PAS d'ids de gabarits). **Interprété (hyp.)** : l'ouverture du panneau = **ré-initialisation de la
session bio + requêtes d'état device/xART**, pas une énumération per-gabarit côté SEP ; **la liste des doigts affichée dans
Réglages est une métadonnée AP** (disque), pas une lecture SEP. (Corrige la formulation « list/enumerate enrolled templates »
de la consigne : rien de tel sur le fil ici.)

**G. Opcode 0x7c `GetBioDeviceList` — VU structure, rôle INTERPRÉTÉ.** Réponse buf B : en-tête `gt_packet_t` 0x1c o puis
charge 0x2c o `01 00.. | .. | 01 00.. | 06 00..` (petits compteurs). Vu ×7 à l'ouverture du panneau, ×9 pendant
l'enrôlement #2 (polling). **Interprété (hyp.)** : énumère les **devices/capteurs** bio et leur état, pas les slots de
gabarits — le nom kext (`GetBioDeviceList`) et la charge (liste de devices, pas d'ids) concordent. L'hypothèse « gestion
multi-slot » n'est **pas** soutenue par la charge (aucune liste de slots/ids). Reste `hypothèse` (lecture de trace + nom kext).

---

## EP 0x12 (SKS) — séquence de CRÉATION DE KEYBAG RÉUSSIE sous HV — 2026-12-06 (agent reverseur, Opus 4.8)

Trace : `traces/20261206-012002_hv-13_7_8-newacct-keybag-enroll/` (macOS **13.7.8** sous HV m1n1), fenêtre
`03_login_newaccount` (compte local neuf « ffffff », **uid 502**). Décodage **octet-à-octet** des OOL
(`sep.log.ool/*.bin`). `source: trace` = octets lus dans le dump ; `INTERPRÉTÉ` = sens déduit. En-tête IPC AP = 0x54 o
(mot longueur 0x50 @0x00, condensé SHA-256/16 @0x04, version=2 @0x14, horodatage @0x18, drapeaux=0 @0x1c, bloc
processus/cdhash) ; le **corps** commence à OOL **0x54** (= ctx+0x50). **Longueur utile = DATA>>16** : tout octet
au-delà de cette longueur dans le buffer est du **résidu** (le tracer diffe les 0x2000 o entiers — les `changed`
au-delà de la longueur sont des restes de l'op précédente, à ignorer).

**DÉCOUVERTE MAJEURE (source: trace) : ce `create_keybag` 13.7.8 est de VARIANTE 1 (disc @0x54 = 1), PAS variante 4.**
Il contredit directement le reverse 27.2.1 `applekeystored_identity.md` §8.3/§8.5 (« variante 4, const 04 »). Cause des
refus natifs J10→J13 (-0xb/-0xd) : mauvaise variante + mauvaise classe + **blob1 vide** (le create exige un blob non
vide, cf. §9.4 — confirmé ici : blob1 = le **short name** du compte).

### Requête `create_keybag` — seq 1759, `> EP=0x12 TAG=0x01 TYPE=0x61 PARAM=0x00 DATA=0x00780000` (len 0x78)
Fichier `001759_12_A.bin`. Corps (après en-tête, petit-boutien) — **source: trace** :

| OOL off | taille | octets VU | sens |
|---|---|---|---|
| 0x54 | 4 | `01 00 00 00` | **discriminant/variante = 1** (PAS 4) |
| 0x58 | 8 | `50 e7 a8 4f bb b3 b5 2d` | handle_y u64 = **RÉSIDU** (non dans `changed` ; ignoré par le create) |
| 0x60 | 4 | `00 00 00 00` | field1 = **0** (CORRIGÉ 2026-12-07 : la table avait 0x60/0x64 PERMUTÉS ; relu dans `001759_12_A.bin` offset 0x60 = `00 00 00 00`. Le kmod `sks_keybag.rs` CKB_0X60=0 était, lui, correct.) |
| 0x64 | 4 | `ff ff ff ff` | **0xffffffff (-1)** — INTERPRÉTÉ : « aucune classe/parent » (keybag utilisateur par défaut). (CORRIGÉ 2026-12-07 : était à tort noté 0 ici / 0xffffffff en 0x60.) |
| 0x68 | 4 | `06 00 00 00` | **blob1 : longueur = 6** |
| 0x6c | 6 | `61 6e 6a 61 6c 69` = "ffffff" | **blob1 données = short name du compte** (uid 502), bourrage jusqu'à 0x74 |
| 0x74 | 4 | `00 00 00 00` | blob2 : longueur = 0 (vide) → fin |

→ corps variante 1 = disc + handle_y(u64) + classe(u32) + field2(u32) + blob1{len,data} + blob2{len=0}. **Pas** de
3e blob ni fv_data ni u64 de fin (contrairement à la variante 4 du reverse). len totale **0x78**.

### Réponse `create_keybag` — seq 1761, `< EP=0x12 TAG=0x81 TYPE=0x61 PARAM=0x00 DATA=0x005c0000` (len 0x5c)
Fichier `001761_12_B.bin`. PARAM=0 = succès. Corps — **source: trace** : `0x54 = 01 00 00 00` (disc écho=1),
**`0x58 = 01 00 00 00` = HANDLE rendu = 1**. Reste à zéro. → **le handle est à l'offset 0x58**, PAS 0x6c.
**Correction : `OFF_RESP_HANDLE = 0x58`** (le code natif lisait 0x6c).

### `copy_keybag` — seq 1763/1764 (TAG 0x02)
Req `001763_12_A.bin` `> TAG=0x02 TYPE=0x62 DATA=0x00640000` (len 0x64) : `0x54`=0 (disc), `0x58`=résidu,
**`0x60`=`01 00 00 00` = handle du keybag (=1)**. Réponse `001764_12_B.bin` `< TAG=0x82 DATA=0x05dc0000` (len **0x5dc**,
1132 o non nuls) = **le blob keybag complet relu** (source: trace). INTERPRÉTÉ : lit/exporte le keybag fraîchement créé.

### `make_system_keybag` — seq 1765/1766 (TAG 0x0d) — lie l'identité d'appareil
Req `001765_12_A.bin` `> TAG=0x0d TYPE=0x63 DATA=0x006c0000` (len 0x6c). Corps — **source: trace** :

| OOL off | octets VU | sens |
|---|---|---|
| 0x54 | `00 00 00 00` | state/disc = **0** (le reverse/natif disait 1 ; 13.7.8 = 0) |
| 0x58 | résidu | handle_y u64 (ignoré) |
| 0x60 | `01 00 00 00` | **handle du keybag = 1** (celui rendu par create ; résidu de 1763 mais valeur = handle) |
| 0x64 | `0a fe ff ff` | **type du keybag = 0xfffffe0a = -502 = -(uid)** (uid 502) ; satisfait la contrainte VU ≤ -10 |
| 0x68 | `00 00 00 00` | blob = **vide (len 0)** → fin ; **AUCUN uuid 16 o** dans ce message (contredit §6.3) |

Réponse `001766_12_B.bin` `< TAG=0x8d TYPE=0x63 PARAM=0x00 DATA=0x00580001` (len 0x58, **flag=1**), corps à zéro =
succès (pas de handle rendu). **DÉCOUVERTE (source: trace) : le « type » de keybag utilisateur = -(uid)** — cohérent
avec les keybags -501 (user) / -6 (volume) déjà documentés (`sks_protocol.md` §3). Le kext 27.2.1 le dérivait
dynamiquement (§7.1) ; ici la valeur VU = **-uid**.

### Suite (TAG 0x04 et au-delà) — aperçu (source: trace)
Après make_system, rafale de **TAG 0x04** (set/get_configuration par keybag, nom non mappé) : 1767 (`0x60`=-502,
`0x64`=-1), 1769 (`0x60`=-502, blob "ffffff" @0x68, len 0x74), etc. — toutes référencent le keybag par **type -502**
et parfois le short name. Intercalées : notifications SEP non sollicitées `< TAG=0x00/0x04 TYPE=0x01 DATA=0xfffffe0a`
(= -502, notification de (dé)verrouillage du keybag -502, cf. §1.2 `sks_protocol.md`). Les ops nommées par la consigne
(set_configuration 0x24, unload_keybag 0x05, create_signing_key 0x27, sign_remote_signing_key 0x28, copy_keybag_uuid
0x06) apparaissent **plus loin** dans la trace (après l'enrôlement, seq 2465+) — non décodées octet-à-octet ici.

### Corps EXACT à émettre nativement (synthèse pour le driver) — source: trace
- **create_keybag (TAG 0x01)** : `0x54`=**1** ; `0x58`=0 (handle_y don't-care) ; `0x60`=**0xffffffff** ; `0x64`=0 ;
  `0x68`=**len(nom)** ; `0x6c`=**octets du nom** (bourrage 4) ; puis u32 **0** (blob2 vide). len = 0x54 + 4+8+4+4 +
  (4+align4(len_nom)) + 4. Pour nom 6 o → **len 0x78, DATA=0x00780000**. Recalculer le condensé d'en-tête.
- **Handle rendu** : réponse, **OOL 0x58** (u32).
- **make_system_keybag (TAG 0x0d)** : `0x54`=**0** ; `0x58`=0 ; `0x60`=**handle** (rendu par create) ; `0x64`=**-uid**
  (i32, p.ex. -502) ; `0x68`=**0** (blob vide). len **0x6c, DATA=0x006c0000**. Pas d'uuid.

**Points ouverts** : (a) sens exact de classe=-1 vs field2 (INTERPRÉTÉ) ; (b) le SEP lie-t-il l'enrôlement au short
name / à -uid (politique, matériel, INCONNU) ; (c) ops 0x04/0x24/0x05/0x06/0x27/0x28 non décodées octet-à-octet.

---
## AJOUT 2026-12-09 — EP 0x08 TAG 1-4 (notifs SEP→AP, côté Mesa) et champs du 0x06 (`source: kext`, 13.7.8)
Reverse statique `AppleMesaSEPDriver::handleSEPMessage@0xfffffe000979723c`, table de saut base `0x97972ec` sur TAG∈[1..4] (hors plage → assert). Ces notifs sont ÉMISES PAR LE SEP ; l'AP les reçoit.
- `< EP=0x08 TAG=0x01` lockState : construit `lock_state_data_v1_t{ +0x00 u32 userID=DATA, +0x04 u16 lockState=bits16-31 }` → `sksQueue*` → `strh lockState,[ctx+0x18]` (`@0xa4552fc`). **bit 2 du u16 = blocage bio** (testé `tbnz #2`). Ré-émis aux clients via vtable Mesa (`sendLockStateToClients@0x97a56c0`).
- `< EP=0x08 TAG=0x02` nb gabarits : `getCachedContextForUser(uid,create=1)` → `strh u16,[ctx+0x10]`. = **nombre de gabarits bio de l'uid** (hypothèse de sens ; VU = écriture à +0x10).
- `< EP=0x08 TAG=0x03` : pose `[this+0x1e4c]=1` + event-source (template-list-updated, lié opcode 0x21). VU flot / hypothèse rôle.
- `< EP=0x08 TAG=0x04` : branche notifier interne. hypothèse.
- Contexte user bio (`CachedUserContext`, array 20 slots `this+0xb0..0x150`) : `+0x14 userID`, `+0x10 u16 gabarits`, `+0x18 u16 lockState`. Gate éligibilité = bit2(+0x18)=0 ET (+0x10)>0.

Champs du message `> EP=0x08 … 0x06` (`_lastImageProcessingParams`, construit par capture dans `asyncCaptureHandler@0x9785f10`) : +0x00 u32 matchFlags (0x89 en trace unlock) ; +0x04 postpone ; +0x05 chargerOn ; +0x07 firstImage ; +0x08 lastImageEnroll ; +0x09 lastImageMatch ; +0x40 u64 handle ; +0x48 assessment ; +0x93 u32 longueur ACM ; **+0x97 16 o jeton ACM** (présent ssi matchFlags bit3=1 → taille 0xa7, sinon 0x97 sans jeton). Le jeton vient de `matchInit->data.acmContext` (macOS), jamais d'une réponse SEP (VU sur tous les référenceurs de `this+0x1d70/0x1d8c/0x1dac`). Token match noLockout 16 o : armement `0x25`(inLen 0x44)/`0x27`(0x3c) via `commandStartMatch@0x9790d8c` ; auto-match = `commandStartMatch(NULL,0)` → matchFlags=0, pas de jeton.

### scrd (0x0a) — commandes ACM jouées par macOS autour du verify_secret 0x8c (driver, 2026-12-21, **source: kext** + trace ENR)

Enveloppe (VU trace ENR, J37) : `> EP 0x0a TAG 1 longueur16 (bits 16-31) DATA 0`, réponse écho `TAG 1`, `info` (DATA) =
code retour. Cadre OOL = `44 52 43 53 <cat> 00 00 01` + charge (`acm_token.md` §11.0). Catégories = `_cmdTable`
d'AppleCredentialManager (`docs/native_enroll_gate_j38.md` §2.1).

| cat | nom (`_cmdTable`) | requête | réponse | vu chez macOS | statut |
|---|---|---|---|---|---|
| 0x0a | kCmdSetLoggingLevel (INIT) | 8 o | écho | 1× | vu matériel n=1 (J37, écho TAG 1) |
| 0x24 | kCmdContextCreateWithTracking | 12 o = en-tête + uid u32 | 21 o : handle 16 o + statut + u32 | 46× `0x0c → 0x15` | vu matériel n=1 (J37 : info 0, 21 o) ; hypothèse |
| 0x03 | kCmdVerifyPolicy | 51 o = en-tête + handle 16 + `TouchIdEnrollment\0` + preflight u8 + u32 + 0 paramètre | 24 o : satisfied u32 + exigence 20 o | 2× `0x33 → 0x18` (−74 ms et +38 ms du 0x8c) | hypothèse (forme `source: kext`, nom DÉDUIT de la taille ; preflight/u32 macOS inconnus) |
| 0x13 | kCmdExternalizeContext | 24 o = en-tête + handle 16 | 0 o | `0x18 → 0` (−6 ms et +42 ms du 0x8c) | hypothèse (`source: kext` + `acm_token.md` §9.1) ; serveur : sans externalisation, `handleExists` rend −1 |

Joués en natif depuis J38 : contexte, politique, externalisation et `0x8c` acceptés. Statuts : `verification_status.md`.

### sbio (0x08) — enrôlement après le 0x03 (driver, 2026-12-21, source: trace ENR/2F 13.7.8)

| opcode | requête | réponse | vu chez macOS | statut |
|---|---|---|---|---|
| 0x06 (Enroll) | 0x97 o : `+0x07 = 1`, `+0x13 = 1`, `+0x40` u64 corrélation, `+0x4f = 1`, rien d'autre | vide | 17/17 captures de phase A | VU 13.7.8 ; accepté en natif depuis J41, n=3 enrôlements |
| 0x08 handleEnrollment | vide | `enrollment_info_t` 0xc98 o : `+0x00` u16 (0 pendant, 1 fini), `+0x02` u16 erreur, `+0x04` u16 progression, `+0xbfe` u32 complete, `+0xc02` u32 uid, `+0xc06` 16 o id du gabarit | 17/17, seulement après un 0x07 exploitable | hypothèse |
| 0x54 | 0x14 o = uid + id du gabarit | 0xbf4 o | 2 (fin de phase A) | hypothèse |
| 0x27 (extend-enroll) | 0x3c o = uid, id du gabarit, u32 0, 0x10 à +0x18, credential du 0x03 à +0x1c, 16 o nuls | vide | 2 | hypothèse |
| 0x06 (phase B) | 0xa7 o : `+0x00 = 2`, `+0x12 = 1`, uid à +0x67 et +0x6b, id du gabarit à +0x6f, `+0x93 = 0x10`, credential du 0x03 à +0x97 | vide | 12/12 | hypothèse |

Détail, SAVE associés et choix de J41 : `docs/native_enroll_j41.md` §1-§2.
