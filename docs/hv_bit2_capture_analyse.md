# hv_bit2_capture_analyse.md — capture HV bit2/media-key (macOS 13.5) vs run natif mk23

Analyste, 2026-12-19. Lecture seule, aucun accès matériel. Rien ici n'est `vérifié`.
Aucun octet de blob scellé (corps 0x32 @0x64-0x8b, 0x44 @0x64+) ni de buffer B n'est reproduit : sha8 / longueurs / offsets seulement.

**Sources**
- Capture : `~/hv-capture-bit2/sep.log` (sha256 `9d10a785eed7f317…`), buffers `~/hv-capture-bit2/ool/<seq>_12_A.bin`
  (requêtes EP 0x12 seulement). En-tête de trace : `eps=0x08,0x12` → **seuls EP 0x08 et 0x12 sont tracés** ;
  tout autre EP (xART 0x13/0x10, 0x15, …) est **invisible** dans cette capture.
- Run natif : `logs/20261219-004248_mk23-bit2-probe/` (`kernel.log`, `kernel_lockstate.log`, `sks_setenv.log`,
  `sbiod_run.out`, `sks_*_request.bin`).
- Corps offline : `/home/albert/apfs-keybag-20261218-153900/unwrap_media_key_0x32_body.bin` (148 o).
- Comparaison 24 boots macOS : `~/hv-capture-l4/`, `~/hv-capture-l6/`, `traces/*/sep.log` (C1…C25).
- Outils (neufs, lecture seule) : `analysis/hv_chrono.py` (chronologie appariée, noms d'op EP 0x12 via la table
  `sks_ipc_negotiation.md` §2), `analysis/sks_body_diff.py` (diff champ par champ, zones scellées en sha8).
  Repro : `python3 analysis/hv_chrono.py ~/hv-capture-bit2/sep.log --t0-line 43 --tmax 61`.

t0 = ts de la ligne 43 (1er `unwrap_media_key`, 1797718349.757410). Noms d'op EP 0x12 = `sks_ipc_negotiation.md` §2 /
`sks_protocol.md` §1 / `bit2_lift_spec.md` §A (`source: kext`). Noms sbio EP 0x08 = `messages.md` / `sbio_sequence.md`.

---

## 1. Chronologie t = -0.09 s → 60 s (VU)

Convention : `Lnnn t op [TYPE=compteur txn] len=corps → réponse +ms PARAM rlen`. EP 0x12 : réponse = TAG|0x80, même TYPE
(appariement 100 % sur la fenêtre). EP 0x08 : `> 0xfc TYPE=op` ↔ `< 0xfc/0xfe` même TYPE.

### 1a. Bring-up keystore (avant toute activité sbio)
| L | t (s) | sens | op EP 0x12 | TYPE | len | réponse | PARAM | rlen |
|---|---|---|---|---|---|---|---|---|
| 23 | -0.085 | > | 0x4d get_capabilities | 01 | 0x64 | L25 +5.5 ms | 0x00 | 0x64 |
| 27 | -0.072 | > | 0x2a set_env | 02 | 0x470 | L29 +4.1 ms | 0x00 | 0x58 |
| 31 | -0.064 | > | 0x22 perform_operation | 03 | 0x8c | L33 +10.6 ms | 0x00 | 0x14c |
| 35 | -0.048 | > | 0x22 perform_operation | 05 | 0x90 | L37 +14.2 ms | 0x00 | 0xc0 |
| 39 | -0.030 | > | 0x0a null_d_key | 04 | 0x60 | L41 +5.0 ms | **0xff** | 0 |
| **43** | **0.000** | > | **0x32 unwrap_media_key** (seq 175, blob sha8 `a0ef2dcc`) | 06 | 0x94 | L45 +4.5 ms | **0x00** | 0xb4 |
| 47 | 0.012 | > | 0x48 fv_get_blob_state | 07 | 0x230 | L49 | 0x00 | 0x104 |
| 51 | 1.828 | > | 0x41 fv_unwrap_vek | 08 | 0x240 | L53 +27 ms | 0x00 | 0xa0 |
| 55 | 1.862 | > | 0x48 fv_get_blob_state | 09 | 0x230 | L57 | 0x00 | 0x104 |
| 59 | 1.883 | > | 0x47 fv_set_protection | 0a | 0x244 | L61 | 0x00 | 0x60 |
| 63 | 1.909 | > | 0x10 new_pfk_data | 0b | 0xb8 | L65 | **0xfe** | 0 |
| 67 | 1.917 | > | 0x10 new_pfk_data | 0c | 0xb8 | L69 | 0x00 | 0xec |
| 71 | 9.974 | > | 0x48 fv_get_blob_state | 0d | 0x230 | L73 | 0x00 | 0x104 |
| 75 | 12.169 | > | 0x32 unwrap_media_key (seq 223, `93971c78`) | 0e | 0x94 | L77 | 0x00 | 0xb4 |
| 79 | 12.185 | > | 0x48 fv_get_blob_state | 0f | 0x1dc | L81 | 0x00 | 0x104 |
| 83 | 12.273 | > | 0x32 unwrap_media_key (seq 227, `e6eb1b41`) | 10 | 0x94 | L85 | 0x00 | 0xb4 |
| 87 | 12.285 | > | 0x48 fv_get_blob_state | 11 | 0x1dc | L89 | 0x00 | 0x104 |
| 91 | 21.141 | > | 0x32 unwrap_media_key (seq 233, `93971c78`) | 12 | 0x94 | L93 | 0x00 | 0xb4 |
| 95 | 21.156 | > | 0x48 fv_get_blob_state | 13 | 0x1dc | L97 | 0x00 | 0x104 |
| 99 | 32.889 | > | 0x04 change_lock_state | 14 | 0x6c | L101 | **0xfd** | 0 |
| 103 | 33.715 | > | 0x22 perform_operation | 15 | 0x90 | L105 +98 ms | 0x00 | 0xa0 |
| 107 | 43.148 | > | 0x19 get_device_state | 16 | 0x68 | L109 | **0xfd** | 0 |

Aucun message EP 0x08 avant L111 (t=43.455).

### 1b. Init sbio (2 passes) + fv_get_size — t = 43.45 → 44.21
- L111-L235 : 1re passe sbio `0x73` (kick, `< TAG 0x04`) → `0x17 0x15 0x16 0x42 0x18 0x5f`(+`<fd 5f`) `0x5d` →
  **EP 0x12 L149 t=43.597 `0x48` fv_get_blob_state (TYPE 17, PARAM 0)** → `0x5c 0x6a 0x31 0x32 0x01 0x1f 0x31 0x32 0x5b`
  (calibration, fragments fd/fe) `0x63` → 2e passe `0x19 0x17 0x15 0x16 0x42 0x18 0x5f`(+`<fd 5f` L235 t=43.996).
- **L237 t=44.057 `0x44` fv_get_size TYPE 18 len 0x80 → c4 PARAM 0 rlen 0x60** ;
  **L241 t=44.065 `0x44` fv_get_size TYPE 19 len 0x80 → c4 PARAM 0 rlen 0x60**.
- L245-L279 : `0x5d 0x5c 0x6a 0x6f 0x31 0x32 0x01 0x1f 0x63` (fin de la 2e passe).

### 1c. Import catacombe + apparition de bit2 — t = 44.16 → 44.29
| L | t | message | note |
|---|---|---|---|
| 285-319 | 44.165-44.214 | sbio `0x7c 0x6b 0x79 0x6d 0x39 0x6b 0x79 0x6b 0x79` | 0x6d #1 = catacombe uid-none (cf. messages.md §LoadCatacomb) |
| 321 | 44.218 | EP 0x12 `0x06` copy_keybag_uuid TYPE 1a len 0x64 → 86 **PARAM 0xfd** | |
| 325/329 | 44.230/44.235 | sbio `> fc 6d` → `< fe 6d` ; `> fd 6d DATA 0x10000` (2e fragment) | 0x6d #2 = catacombe uid 501 |
| **331** | **44.239** | `< 08 TAG 01 TYPE 0x15 DATA 0x1f5` | lockState uid 501, bit2=1 |
| **333** | **44.241** | `< 08 TAG 01 TYPE 0x55 DATA 0x1f5` | bit2=1 |
| 335 | 44.244 | `< 08 TAG 02 TYPE 01 DATA 0x1f5` | |
| 337 | 44.246 | `< fc 6d` | ACK final import |
| 339-373 | 44.248-44.291 | sbio `0x2b 0x6b 0x79 0x54 0x2b 0x33 0x36 0x6e 0x7a` | requêtes clients |

### 1d. Fenêtre bit2=1 → 0x11 — t = 44.29 → 57.70
| L | t | message | réponse |
|---|---|---|---|
| 375 | 44.391 | > 0x12 `0x32` unwrap_media_key TYPE 1b (seq 407, blob `a0ef2dcc`) | L377 +8.9 ms **PARAM 0**, rlen 0xb4 |
| 379 | 44.539 | > 0x12 `0x41` fv_unwrap_vek TYPE 1c len 0x1c0 | L381 **PARAM 0xfb** |
| 383 | 44.862 | > 0x12 `0x41` fv_unwrap_vek TYPE 1d len 0x1c0 | L385 **PARAM 0xfb** |
| 387 | 46.897 | > 0x12 `0x32` unwrap_media_key TYPE 1e (seq 413, blob `e6eb1b41`) | L389 PARAM 0, rlen 0xb4 |
| 391 | 46.912 | > 0x12 `0x48` fv_get_blob_state TYPE 1f len 0x1dc | L393 PARAM 0, rlen 0x104 |
| — | 46.919 → 57.672 | **TROU de 10.75 s : aucune ligne EP 0x08 ni EP 0x12** (les autres EP ne sont pas tracés) | |
| **395** | **57.672** | **> 0x08 `fc` TYPE `0x71` LoadBioLockoutRecord** (seq 425) | ACK `< fc 71` L399 +12.5 ms |
| **397** | **57.681** | **`< 08 TAG 01 TYPE 0x11 DATA 0x1f5`** (bit2=0) — **entre** la requête 0x71 et son ACK, +9.7 ms | |
| 401/405 | 57.691/57.704 | sbio `0x28`, `0x7c` | |
| 409-435 | 57.72-57.80 | 0x12 `0x19` get_device_state ×6 → PARAM 0xfd | |

**Réponses aux questions de la consigne (VU)** :
- Dernière op **AP→SEP EP 0x12** avant 0x11 = **`0x48` fv_get_blob_state L391, t=46.912 (10.77 s avant)** ; le 0x32 L387
  précède de 10.78 s.
- Dernière op **AP→SEP tous EP tracés** avant 0x11 = **sbio `0x71` LoadBioLockoutRecord L395, 9.7 ms avant**, et la
  notification arrive **avant l'ACK de ce même 0x71** (L395 → L397 → L399).
- Oui, trou de 10.75 s (L393 → L395) sans aucun message sur 0x08/0x12. Ce qui se passe sur les autres EP pendant ce
  trou est **inconnu** (non tracé).

### 1e. Après (t = 57.8 → 60)
- L469 t=58.708 `> 08 TAG 0x26 TYPE 0 DATA 0x1f5` → L471 `< 08 TAG 01 TYPE 0x11 DATA 0x1f5` (re-notif bit2=0).
- L473 0x48 (PARAM 0), 0x19 ×3 (0xfd), sbio 0x7d, 0x0b. `load_keybag` (0x03) n'arrive qu'à **L679 t≈104** ; 0x21
  verify_secret L627 t≈93.7. Les deux sont **après** la chute de bit2.

## 2. Récurrence sur 24 boots macOS (VU, scanner `scan` en annexe)

Pour chaque trace contenant une transition lockState uid 0x1f5 0x15/0x55 → 0x11 (1re occurrence) :

| trace | dernier `> EP 0x08` avant 0x11 | Δt | dernier `> EP 0x12` avant 0x11 | Δt |
|---|---|---|---|---|
| hv-capture-bit2 | `fc 0x71` | 9.7 ms | 0x48 | 10.77 s |
| hv-capture-l4 | `fc 0x71` | 6.8 ms | 0x04 | 7.55 s |
| hv-capture-l6 | `fc 0x71` | 3.0 ms | 0x32 | 0.05 s |
| C1 … C25 (21 traces) | `fc 0x71` (21/21) | 0.1 – 12.3 ms | 0x06 / 0x41 / 0x48 / 0x04 / 0x19 / 0x22 (varie) | 0.02 – 4.38 s |

- **24/24** : la chute 0x55→0x11 suit **`> 0xfc TYPE 0x71`** de 0.1 à 12.3 ms ; 0x71 apparaît **exactement 1×** par
  trace avant la chute.
- La dernière op EP 0x12 **varie** (7 ops différentes) et son écart va de 20 ms à 10.8 s.
- **Mais** dans les 24 traces, `0x32`, `0x44` et `0x41` ont tous eu lieu avant la chute, et `0x03 load_keybag` jamais
  → la corrélation ne peut **pas** séparer « 0x71 seul » de « 0x71 + 0x32/0x44 préalables » (confondu, pas de témoin
  macOS sans 0x32).

**INTERPRÉTÉ (hypothèse)** : la notification bit2=0 est émise **pendant le traitement de `LoadBioLockoutRecord` (0x71,
blob `HRLB` userland, 105 o en L6 — messages.md §LoadCatacomb)**, pas en réponse à `unwrap_media_key`. Deux lectures
non départagées : (a) bit2 = « biolockout record non chargé » et c'est 0x71 qui le lève ; (b) bit2 est levé en interne
plus tôt (0x32/0x44…) et 0x71 n'est que l'événement qui provoque la ré-émission de l'état. La note du journal
2026-12-16 (« bit2 levé par 0x44+0x32 », fenêtre L6) ignorait le 0x71 situé 3 ms avant le 0x11 ; elle est
**affaiblie** par cette capture (10.8 s entre le dernier 0x32 et la chute).

## 3. Run natif mk23 (VU, `logs/20261219-004248_mk23-bit2-probe/`)

Ordre des ops natives :
1. sbio (relais `sbiod`) : 2 passes `0x73`, `0x17 0x15 0x16 0x42 0x18 0x5f 0x5d 0x5c 0x6a 0x31 0x32 0x01 0x1f 0x31 0x32
   0x5b 0x63` puis `0x19 0x17 0x15 0x16 0x42 0x18 0x5f 0x5d 0x5c 0x6a 0x6f 0x31 0x32 0x01 0x1f 0x63 0x63`
   (`sbiod_run.out`) = macOS L111→L279 **à l'identique, et rien après** (pas de 0x7c/0x6b/0x79/0x6d/0x39/…/0x71/0x28).
2. EP 0x12 (kernel.log l.421-509, kernel ts 48.72) :
   - `0x4d` get_capabilities TYPE 01 → `cd` PARAM 0 (négocié v2) ;
   - `0x2a` set_env TYPE 02 → `aa` PARAM 0 ;
   - `0x32` unwrap_media_key TYPE 03, 0x94 o → **`b2` PARAM 0xf5 (-11), DATA 0** (B12 inchangé = reste de la réponse set_env).
3. **Aucune notification lockState uid 0x1f5** (`EP 0x08 TAG 0x01`) dans `kernel.log` ni `kernel_lockstate.log` :
   ni T0 ni T1. Sous macOS, la 1re notification n'apparaît qu'à l'import catacombe 0x6d (L331). ⇒ **dans ce run, l'état
   de bit2 n'a pas été observé** ; « bit2 resté à 1 » n'est pas soutenu par ces logs (seulement « pas de 0x11 vu »).

## 4. Corps 0x32 : natif vs macOS vs offline (VU, `analysis/sks_body_diff.py 0x94 …`)

Champs 0x00-0x63 (grille `sks_protocol.md` §1.6) ; 0x64-0x8b = sha8 seulement.

| champ | natif (envoyé) | offline | m175 (t=0) | m407 (t=44.4) | m413 | m223/227/233/524/539 |
|---|---|---|---|---|---|---|
| 0x00 hdr_len | 0x50 | 0x50 | 0x50 | 0x50 | 0x50 | 0x50 |
| 0x04 condensé 16 o | ≠ (propre à chaque msg) | ≠ | ≠ | ≠ | ≠ | ≠ |
| 0x14 version | 2 | 2 | 2 | 2 | 2 | 2 |
| 0x18 µs boot | 0x2ea6bdd | 0x5b92482 | 0x5e41aab | 0x8819bee | 0x8a77bef | var. |
| 0x20 / 0x24 | 0 / 0 | 0 / 0 | 0 / 0 | 0 / 0 | 0 / 0 | 0 / 0 |
| 0x2c proc_uniqueid | **0x0** | 0x71 | 0x1 | 0x6d | 0x65 | 0x65 / 0x148 / 0x155 |
| 0x34 cred | **0x1f5** | 0x186a1 | 0x186a0 | 0x186a1 | 0x186a1 | 0x186a1 |
| 0x38 cdhash 20 o | **SHA-1(uniqueid)** `05fe4057…` | `62fa199e…` | `a6055b6a…` | `62fa199e…` | `6b567487…` | `6b567487…` / `6f6258da…` |
| 0x4c / 0x50 | 0 / 0 | 0 / 0 | 0 / 0 | 0 / 0 | 0 / 0 | 0 / 0 |
| 0x54 | 1 | 1 | 1 | 1 | 1 | 1 |
| **0x58 u64** | **0x0** | **1** | **1** | **1** | **1** | **1 (8/8)** |
| 0x60 blob_len | 0x28 | 0x28 | 0x28 | 0x28 | 0x28 | 0x28 |
| 0x64-0x8b sha8 | `a0ef2dcc` | `a0ef2dcc` | `a0ef2dcc` | `a0ef2dcc` | `e6eb1b41` | `93971c78`/`e6eb1b41` |
| 0x8c / 0x90 | 0xffffffff / 0xe | idem | idem | idem | idem | idem |

Observations (VU) :
- **0x58 : les 8 corps 0x32 macOS ET le corps offline portent 1 ; le corps natif réellement envoyé porte 0**
  (`sks_setenv.log` : « handle_y 0x0000000000000000 » ; `sep_native.rs` l.4031 : handle_y choisi par userland, défaut 0).
  Le « rejoué verbatim, en-tête reconstruit » a donc **écrasé** le 1 du corps offline. Le diff offline↔seq407 noté au
  journal (0x04-0x13, 0x18-0x1b, 0x2c) est exact, mais ce n'est pas ce corps-là qui est parti.
- Précédent (journal 2026-12-06 J15, n=1) : `create_keybag` même corps, **handle_y=0 → PARAM 0xf5 (-0xb) ; handle_y=1 →
  PARAM 0**. Même code -11 que notre 0x32.
- Le même blob `a0ef2dcc` est accepté (PARAM 0) par le SEP sous macOS à t=0 et t=44.4 (seq 175, 407).
- 0x34 : macOS met 0 dans getcap/set_env (seq 161/163, contexte noyau) et 0x186a0/0x186a1 dans les 0x32 ; le natif met
  0x1f5 partout. 0x2c/0x38 : macOS = processus réel (cdhash non nul), natif = « pas de processus » (uniqueid 0,
  SHA-1 de l'uniqueid) — forme acceptée par getcap/set_env natifs.
- **set_env** (natif vs seq 163) : en-tête idem hors 0x34/0x38 ; blob 0x64-0x470 identique **sauf +0x68
  `cpx-encryption-mode` : macOS = 2, natif = 0** (`/proc/device-tree/defaults/cpx-encryption-mode` absent → 0).

## 5. Ce que macOS fait et que le natif ne fait pas (candidats « contexte manquant »)

VU (présence/absence) ; le rôle causal est **INTERPRÉTÉ** et classé par coût de test.

**A. Différences dans des messages que le natif envoie déjà**
1. **0x32 @0x58 = 1 (macOS, 8/8) vs 0 (natif)** — précédent J15 : 0 → -11, 1 → OK sur create_keybag. Candidat n°1 au -11.
2. set_env `cpx-encryption-mode` = 2 (macOS) vs 0 (natif).
3. En-tête appelant 0x2c/0x34/0x38 (processus réel vs noyau) — moins probable : getcap/set_env natifs passent avec la
   forme natif.

**B. Ops EP 0x12 macOS avant le 1er 0x32 accepté (t=0), absentes du natif** : `0x22` perform_operation ×2 (PARAM 0),
`0x0a` null_d_key (PARAM 0xff). C'est **tout** ce qui précède le 1er 0x32 PARAM 0 sur EP 0x12 : ni 0x44, ni keybag, ni
catacombe, ni sbio. ⇒ 0x44 et keybag ne sont **pas** des prérequis du 0x32 côté macOS (VU au niveau ordre).

**C. Ops EP 0x12 macOS avant le 0x32 de t=44.4, absentes du natif** : 0x32 ×4 antérieurs, 0x48 ×7, 0x41 fv_unwrap_vek
(t=1.8, PARAM 0), 0x47 fv_set_protection, 0x10 new_pfk_data ×2, 0x04 change_lock_state (0xfd), 0x19 (0xfd),
**0x44 fv_get_size ×2** (t=44.06), 0x06 copy_keybag_uuid (0xfd).

**D. EP 0x08 macOS absents du natif** : après le 2e 0x63, `0x7c 0x6b 0x79 0x6d(uid-none) 0x39 …`, **0x6d catacombe
uid 501** (seule source vue des notifications lockState), `0x2b 0x54 0x33 0x36 0x6e 0x7a`, puis **`0x71`
LoadBioLockoutRecord** (24/24 juste avant la chute de bit2), `0x28`, `0x7c`.

**E. Invisible** : tout ce qui se passe sur les EP non tracés (xART 0x13/0x10, 0x15…) — en particulier pendant le
trou de 10.75 s.

## 6. Expériences proposées (pour le sceptique ; écritures SEP → règles CLAUDE.md)

1. **0x32 avec @0x58 = 1** (seul changement vs mk23, même époque servie) : PARAM 0 ⇒ le -11 était l'argument, pas le
   master (contredirait `bit2_lift_spec.md` §F.0 Q2 « master mismatch fort ») ; PARAM -11 ⇒ candidat A1 écarté.
2. Si 1 OK : idem + catacombe 0x6d (pour **voir** T0 lockState) + **0x71** (blob `HRLB` du `.cat` B_hv biolockout,
   même boot) avec puis sans 0x32 → départage lectures (a)/(b) de §2.
3. Variante : set_env cpx=2.
Toutes = écriture SEP ; classe 0x71 = jamais émise natif (`j31_plan.md` l.61) → go Albert.

## Annexe — scanner 24 traces

Logique (script jetable, scratchpad) : pour chaque `sep.log`, mémoriser le dernier `> EP 0x08` et le dernier
`> EP 0x12` ; à la 1re `< EP 0x08 TAG 0x01 TYPE 0x11 DATA 0x1f5` précédée d'un 0x15/0x55, imprimer les deux et leur Δt ;
compter `> fc 0x71` et la présence de 0x32/0x44/0x03/0x41 avant la chute. Reproductible avec `analysis/hv_chrono.py`
trace par trace.
