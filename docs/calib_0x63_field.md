# 0x63 `calibrationInfo` — le mot payload +0x08 (natif 0x4000 vs macOS 0) est-il un signal de calibration ?

2026-12-11 — agent reverseur (hors-ligne : `macos/kernel.macho` 13.7.8 + traces). But : trancher si la garde sbiod
peut ignorer le SEUL mot qui diffère dans la réponse 0x63 (payload +0x08), pour poursuivre vers l'import 0x6d.

Marquage : **VU** = lu dans le binaire / les octets d'une trace ; **hypothèse** = interprété ; rien n'est `vérifié`
matériel. `source: kext` = désassemblage de `com.apple.driver.AppleMesaSEPDriver` ; `source: trace` = OOL `*_08_B.bin`.

## VERDICT : BÉNIN — on peut ignorer le mot +0x08 et poursuivre

Le mot payload +0x08 de la réponse 0x63 n'est **lu, comparé ou testé nulle part dans le kext**, et il est **constant
(toujours 0) dans 44 réponses 0x63 réparties sur deux versions de firmware et tous les états d'enrôlement**. Ce n'est
pas un verdict de qualité/état de calibration. Relâcher la garde sbiod sur ce seul mot (en gardant les 6 autres) est sûr.

## Structure de la réponse 0x63 (payload de 28 = 0x1c octets, 7 mots LE)

VU (trace c12 `000344_08_B.bin`, en-tête gt 0x1c o puis payload) ; le driver appelle ça `calDataInfo` (source: kext,
assert `calDataInfoSize == sizeof(*calDataInfo)`).

| offset payload | mot | macOS (réf) | natif (run L) | lu par le kext ? |
|---|---|---|---|---|
| +0x00 | 0x00000003 | 3 | 3 | non (jamais chargé) |
| +0x04 | 0x4160ac00 (float ≈ 14.04) | idem | idem | non |
| **+0x08** | **0x00000000** | **0** | **0x00004000** | **NON — jamais chargé (c'est LE seul champ qui diffère)** |
| +0x0c | 0x00000000 | 0 | 0 | non |
| +0x10 | 0x00000009 | 9 | 9 | **OUI — logué comme « version » (voir plus bas)** |
| +0x14 | 0x00000003 | 3 | 3 | non |
| +0x18 | 0x00000003 | 3 | 3 | non |

Le seul champ que macOS lit (+0x10 = 9) est **identique** en natif. Le champ qui diffère (+0x08) n'est jamais lu.

## Preuve 1 — le handler 0x63 est un pur relais (source: kext)

`AppleMesaSEPDriver::getCalibrationDataInfo(IOMemoryDescriptor*, uint*, bool)` @ **0xfffffe0009792654** :
- émet l'opcode 0x63 (`mov w1, #0x63` @ 0x9792710 ; data0=data1=0, `mov x2/x3,#0`), passe `outData` (x4) et `outSize`
  (x5) au transport SEP, `blraa` @ 0x9792730 ;
- au retour, teste **uniquement** le code d'erreur : `cbnz w0` @ 0x9792738 (succès → `ret`, sinon log `err == 0`).
- **Ne lit aucun octet du payload.** Le tampon OOL part tel quel vers l'appelant.

Appelant = `performSpecificCommandGated` @ 0xfffffe000978c04c, site d'appel @ **0xfffffe000978cb00** : après le `bl`,
`cbz w0` @ 0x978cb10 (test d'erreur seul) ; le tampon `outData` est un `IOMemoryDescriptor` fourni par l'espace
utilisateur (biometrickitd) et relayé tel quel. **Aucune lecture de champ, aucune porte.**

## Preuve 2 — le seul consommateur interne lit +0x10, jamais +0x08 (source: kext)

`AppleMesaSEPDriver::setCalibrationData(...)` @ **0xfffffe00097927f4** refait lui-même un transact 0x63
(`mov w1, #0x63` @ 0x9792d90) pour récupérer `calDataInfo`. Juste après le retour :

```
0x9792db0  cbnz w0, …          ; err == 0 (sinon erreur)
0x9792db4  ldr  x8, [sp,#0x58] ; x8 = calDataInfo (pointeur payload)
0x9792db8  cbz  x8, …          ; assert calDataInfo != NULL
0x9792dbc  ldr  x9, [sp,#0x50] ; x9 = calDataInfoSize
0x9792dc0  cmp  x9, #0x1c      ; assert taille == 28  (« calDataInfoSize == sizeof(*calDataInfo) »)
0x9792ddc  ldr  w8, [x8,#0x10] ; lit SEULEMENT le mot +0x10 (=9)
0x9792df0  …                   ; log os_log « Calibration data version is %u » (valeur purement journalisée)
0x9792f58  ldr  x0, [sp,#0x58] ; reprend le pointeur
0x9792f60  ldr  x1, [sp,#0x50] ; + la taille
0x9792f64  bl   0x8a7966c      ; libère le tampon (free) — rien d'autre n'est lu
```

Grep exhaustif des accès au pointeur `calDataInfo` dans la fonction : seules lectures = `[x8,#0x10]` (version) ;
**aucun accès à `[x8,#0x08]`** (ni `#8`). Les seules portes sur la réponse 0x63 sont donc : `err==0`,
`ptr != NULL`, `taille == 0x1c`, et la lecture de `+0x10`. **Le champ +0x08 n'intervient dans aucune décision.**
Les erreurs « Serial number in calibration doesn't match » / « Calibration data signature is not valid » portent sur
l'ENTRÉE de calibration (0x5b) via le code d'erreur du SEP (0x9792ba4-bc4), pas sur le payload 0x63.

## Preuve 3 — +0x08 est TOUJOURS 0 dans toutes les captures, quelle que soit la situation (source: trace)

Extraction automatique (toutes les `*_08_B.bin` dont l'en-tête gt op=0x63, len=0x1c), 44 réponses :

- **44/44 payloads identiques octet-pour-octet** : `03 / float 14.04 / 0 / 0 / 9 / 3 / 3`, **+0x08 = 0x00000000 partout**.
- Couvre c5…c12, c20 (HV macOS 13.5) **ET** les captures HV 13.7.8 du 2026-12-06 :
  `newacct-keybag-enroll`, `2nd-finger`, `delete-pwd`. Donc constant à travers : boots, version de firmware, et états
  d'enrôlement (avant/après enrôlement, 2e doigt, suppression de mot de passe).

Conséquence : la structure 0x63 ne varie PAS avec la qualité ni l'état de la calibration. Un champ « vrai signal d'état
de calibration » varierait au moins entre « calibré » et « non calibré » ; celui-ci est figé. Ce n'est pas un signal.

## Preuve 4 — d'où vient 0x4000 en natif (hypothèse)

- Natif (run `logs/20261211-100944_serve-import-L/sbiod_run.out` L125-126) : payload +0x08 = `0x00004000`.
- `0x4000` = **exactement** `SBIO_OOL_SIZE` (driver/rust/sep-proto/src/sbio_gate.rs:27 ; aussi `discovery.rs` OOL_PAGE),
  la taille de la région OOL de réception que notre transport provisionne pour l'EP 0x08.
- La requête 0x63 ne transporte aucune donnée (data0=data1=0, VU kext + trace « 0x63 … 0 o »), donc 0x4000 n'est pas
  un écho d'argument de requête.
- **Hypothèse** (non prouvable hors-ligne) : soit le SEP écrit à +0x08 un écho de la taille de la région OOL de
  réception négociée (0x4000 côté natif, 0 dans la capture HV où elle valait/était lue autrement), soit c'est un résidu
  du tampon de réponse que le SEP n'écrase pas à ce mot. Dans les deux cas = artefact de plomberie transport, PAS un
  verdict SEP sur la calibration. Le mot mailbox final du SEP était `TAG 0xfc TYPE 0x63 DATA 0x00000000` (succès), et le
  0x5b avait été acquitté (`< fc 5b`, en-tête B8 total 0).

## Sûreté du relâchement (le point demandé)

Ignorer le SEUL mot +0x08 de `CAL_INFO_REF` (driver/rust/sbiod/src/lib.rs:65) en gardant les 6 autres mots comparés
est sûr parce que :
1. le seul champ que macOS exploite réellement (+0x10 = version = 9) est identique en natif ;
2. aucun chemin du kext ne décide quoi que ce soit à partir de +0x08 (relais pur + unique lecture = +0x10 pour un log) ;
3. le SEP a déjà accepté la calibration (0x5b acquitté, mot final DATA=0) et renvoyé une structure bien formée dont
   toutes les constantes (3, 14.04, 9, 3, 3) matchent la référence macOS ;
4. l'étape suivante (import 0x6d) est une commande sbio relayée par le même kext-relais, pas une décision prise
   côté AP à partir de la réponse 0x63 ; le payload 0x63 (+0x08) n'est jamais renvoyé au SEP.

Recommandation : dans sbiod, comparer les 6 mots en excluant +0x08 (mot d'index 2), et JOURNALISER la valeur de +0x08
(pour garder une trace si elle changeait un jour). Alternative plus propre mais côté transport : pré-zéroter la région
OOL de réception du 0x63 pour coller exactement à macOS — non nécessaire pour avancer.

## Points indéterminés (dits, pas inventés)

- **Sémantique SEP exacte de +0x08** : écho de taille OOL vs résidu de tampon — indéterminé hors-ligne (firmware SEP
  non lisible). Sans effet sur le verdict : macOS ne le lit pas.
- **Espace utilisateur** (biometrickitd/coreauthd) : son interprétation éventuelle de la réponse 0x63 n'est pas dans le
  kext et n'a pas été lue. Mais l'import 0x6d ne dépend pas de cette lecture (commande sbio directe), et +0x08 ne
  repart pas vers le SEP.
- **Sens de +0x10 = « version »** : VU que c'est logué comme version ; on ne sait pas si une autre version serait
  refusée (aucune comparaison vue, seulement un log). Natif = 9 = macOS, donc non bloquant ici.

## Adresses (source: kext, macos/kernel.macho, bundle AppleMesaSEPDriver, 13.7.8)

- `getCalibrationDataInfo` : 0xfffffe0009792654 (émet 0x63 @ 0x9792710 ; teste err seul @ 0x9792738).
- `performSpecificCommandGated` : 0xfffffe000978c04c ; appel 0x63 @ 0x978cb00 ; test err seul @ 0x978cb10.
- `setCalibrationData` : 0xfffffe00097927f4 ; transact 0x63 @ 0x9792d90 ; lecture +0x10 @ 0x9792ddc ; free @ 0x9792f64 ;
  assert taille==0x1c @ 0x9792dc0 ; chaînes `calDataInfo` / `calDataInfoSize == sizeof(*calDataInfo)` /
  `Calibration data version is %u`.
