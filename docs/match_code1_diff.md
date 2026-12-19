# match_code1_diff.md — passe de match macOS (verdict 0xca2) vs passe native (0x09 → TAG 0xff code 1)

2026-12-20 — analyste (PC, lecture seule, aucun matériel). Rien ici n'est `vérifié`.
Aucun jeton, aucune clé, aucun octet de gabarit ni d'image : jeton = longueur + sha8, corps scellés non lus.

**Question** : qu'est-ce qui différencie une passe de match macOS qui rend un `match_info_t` (0xca2) de la passe native
du run mk24 (`logs/20261220-000320_mk24-bit2-match/`), qui reçoit `< TAG 0xff TYPE 0x09`, code GT `0x00000001` ?

**Outil** (nouveau) : `analysis/match_verdict_scan.py <capture>… [--seq]` — pour chaque `> EP 0x08 TYPE 0x09` : TAG de
la réponse, `match_info_t +0x00` ou code OOL `+0x10` si TAG 0xff, champs du `0x06` qui précède (total, matchFlags, uid
`+0x67`, acmLen `+0x93`, jeton en sha8), et la dernière notif lockState (`< EP 0x08 TAG 0x01`, valeur = `PARAM<<8 | TYPE`)
par uid avant le `0x09`. Reconstitue les buffers OOL (le tracer n'écrit un `.bin` que si le contenu change).

Captures parcourues (toutes celles où `> EP=0x08 TAG=0xfc TYPE=0x09` apparaît) :
C1 `20261107-033436_c1-boot`, C3 `20261107-035930_c3-touchid`, C6 `…043828_c6-doigt-ool`, C8 `20261108-004657_c8-doigt-ool`,
C11 `…025802_c11-doigt-tranchant`, C15 `…181424_c15-ke1`, C16 `…183948_c16-ke1`, C20 `20261110-003201_c20-doigt-spi`
(macOS 13.5) ; ENR `20261206-012002_hv-13_7_8-newacct-keybag-enroll`, 2F `20261206-015145_hv-13_7_8-2nd-finger`
(macOS 13.7.8) ; L4 `~/hv-capture-l4`, L6 `~/hv-capture-l6` (13.5). `~/hv-capture-bit2` : **aucun** `0x09` (login seul).

---

## 1. Toutes les réponses macOS au `0x09` (VU)

| capture | n `0x09` | réponse | verdicts lisibles (OOL B) | uid@`+0x67` du `0x06` |
|---|---|---|---|---|
| C1 | 1 | TAG 0xfc | pas d'OOL | — |
| C3 | 20 | TAG 0xfc ×20 | pas d'OOL | — |
| C6 | 5 | TAG 0xfc ×5 | 0xca2 : 0 match / 5 `0xffffffff` | 0x1f5 |
| C8 | 6 | TAG 0xfc ×6 | 3 match (0x1f5) / 3 refus | 0x1f5 |
| C11 | 18 | TAG 0xfc ×18 | 12 match / 6 refus | 0x1f5 |
| C15 / C16 | 7 / 3 | TAG 0xfc ×10 | pas d'OOL | — |
| C20 | 6 | TAG 0xfc ×6 | 4 match / 2 refus | 0x1f5 |
| ENR | 12 | TAG 0xfc ×12 | 7 match (0x1f6) / 5 refus | 0x1f6 |
| 2F | 7 | TAG 0xfc ×7 | 7 match (0x1f6) | 0x1f6 |
| L4 | 1 | TAG 0xfc | pas d'OOL | — |
| L6 | 1 | TAG 0xfc | 1 match (0x1f5) | **0xffffffff** |
| **total** | **87** | **TAG 0xfc 87/87** | **55 lisibles : 34 match, 21 `0xffffffff`, tous `total = 0xca2`** | |

- **VU : macOS n'a JAMAIS reçu de TAG 0xff au `0x09` (0/87), donc jamais de code 1.** Un doigt refusé (mauvais doigt,
  C11 « tranchant », ENR fen. `07_touchid_refus`) donne toujours `TAG 0xfc` + `match_info_t` 0xca2 avec `+0x00 = 0xffffffff`.
- **VU : seul TAG 0xff EP 0x08 de toutes les captures macOS** (scan de tous les `traces/*/sep.log` + 3 captures HV) = **`0x28` → code `0x16`**, 40× en
  13.7.8 (ENR 20, 2F 19, delete-pwd 1) + 1 sans OOL (rootvp-kmutil). Aucun en 13.5.
- **VU : après 5 refus, macOS arrête d'émettre des `0x09`** : la notif lockState passe à `0x0045` (C3 L5432, C6 L2163,
  ENR L9254) et aucun `0x09` ne suit avant le mot de passe. On n'a donc **aucune** observation macOS de la réponse du SEP
  à un `0x09` émis dans un état où macOS ne l'émettrait pas.
- **Conséquence** : la question « dans quel contexte macOS reçoit-il un code 1 » n'a pas de réponse dans le corpus. Le
  code 1 n'est pas « mauvais doigt » (ça, c'est `0xffffffff`). Il faut le chercher dans un état que macOS évite.

## 2. L'état SEP au moment du `0x09` : la différence nette (VU)

Dernière notif lockState de l'uid ciblé avant chaque `0x09` (`match_verdict_scan.py`, colonne `lockState avant 0x09`) :

| état lockState (uid ciblé) | nb de `0x09` macOS | captures |
|---|---|---|
| `0x0209` (écran verrouillé) | 65 | C1, C3, C6, C8, C11, C15, C16, C20, L4, ENR + 2F (`0x1f6`) |
| `0x0208` (déverrouillé) | 18 | C11, C15, ENR (`0x1f6`), 2F (`0x1f6`) |
| `0x0228` | 4 | C11 (3), L6 (1) |
| **sans le bit `0x0200`** | **0** | — |
| **natif mk24** | (1) | **`0x0011`** (après `0x71`, `bit2.log` T2) |
| **natif 17/12** | (1) | **`0x0015`/`0x0055`** |

- **VU : 87/87 `0x09` macOS partent avec le bit `0x0200` posé pour l'uid ciblé. Les 2 `0x09` natifs (17/12, 20/12) partent
  sans ce bit, et ce sont les 2 seuls code 1.** Natif : aucune notif `PARAM 0x02` dans aucun log de `logs/` (28 notifs
  lockState natives au total : `0x15`, `0x55`, `0x11` seulement).
- **VU : d'où vient le bit `0x0200` sous macOS** (premier passage, toutes captures où il apparaît) :
  - 15/17 captures où le bit apparaît (13.5 et 13.7.8) : `load_keybag`(0x03) → `make_system_keybag`(0x0d) → `unload_keybag`(0x05) →
    `change_lock_state`(0x04, PARAM 0) → **`device_state_transition`(0x18, PARAM 0)** → `< EP 0x12 TAG 0x00 TYPE 0x01
    DATA 0xfffffe0b` (keybag -501 ouvert) → `< EP 0x08 TAG 0x01 TYPE 0x28 PARAM 0x02` 20–40 ms après la requête 0x18.
    Exemple L6 L1027-L1051 ; `~/hv-capture-bit2` L679-L703 (même époque que `state/store-bhv`, corps `ool/000619…000628_12_A.bin`).
  - C20 : `0x0239` juste après `verify_secret`(0x21) PARAM 0 (L929).
  - ENR (compte neuf 0x1f6) : `0x0004` → `0x0200` (L6331), 30 s après le dernier op EP 0x12.
- **VU : le bit `0x0200` disparaît au verrouillage bio** (`0x0045` après 5 refus : C3, C6, ENR) et **revient après le mot
  de passe** (C3 L5723 : `0x0228` juste après `change_lock_state` + `device_state_transition`).
- **VU : historique de bit2** : `0x0015/0x0055` (boot, import 0x6d) → `0x0011` (`0x71`, 24/24) → `0x0228` (login). Le
  natif mk24 a atteint `0x0011`, l'état macOS « après `0x71`, avant login ». **macOS n'émet jamais de `0x09` à `0x0011`.**

## 3. Séquence sbio macOS entre la fin de l'import catacombe et le 1er `0x09` à verdict (VU, L6, t0 = ACK `0x6d` #2 L591)

Tailles : `A` = charge AP→SEP, `tot` = charge réponse (`+0x04` du buffer B). Tous TAG 0xfc sauf mention.

| L | t (s) | op | A → réponse | natif mk24 |
|---|---|---|---|---|
| 539-589 | import | `0x7c`(→0x2c) `0x6b`(→0x8) `0x79`(→0) **`0x6d` #1** `0x39`(→0x1c) `0x6b`(→0x10) `0x79` `0x6b`(→0x10) `0x79` puis EP12 `copy_keybag_uuid` (PARAM 0xfd) | autour/entre les 2 imports | **n'envoie que `0x6d` ×2** |
| 593-625 | 0.003-0.047 | `0x2b`(4→0x20) `0x6b`(→0x10) `0x79`(→0) `0x54`(0x14→0xbf4) `0x2b` `0x33`(4→0x10) `0x36`(4→0x20) `0x6e`(4→0x14) `0x7a`(→0x28) | après import | **absent** |
| 629-637 | 0.18-0.21 | EP12 `fv_get_size`(0x44)×2, `unwrap_media_key`(0x32), PARAM 0 | | 0x32 seul (PARAM 0) |
| 641-643 | 0.254 | `0x71`(0x69→0) + notif `0x0011` | | **présent** (même effet) |
| 647 | 0.264 | **`0x28` → TAG 0xfc, 1 o `01`** | 1×/boot, juste après `0x71` (13.5 : C8, C11, C20, L6, bit2 = 5/5) | envoyé **dans la passe** entre `0x07` et `0x09` (→ `01`) |
| 651-701 | 0.28-0.65 | `0x7c` `0x2b` `0x2b` `0x7c` `0x63`(→0x1c) `0x63` | | absent |
| 725-731 | 1.08-1.10 | `0x2b`, **`> EP 0x08 TAG 0x26 TYPE 0 DATA 0x1f5`** (hors 0xfc) → notif `0x0011` | | absent |
| 751, 767 | 1.7, 7.9 | `0x7d`(→0x1c), `0x0b` | | absent |
| 783-1045 | 19-65 | EP12 login (`fv_unwrap_vek`, `kc_unwrap`, `verify_secret` PARAM 0xff, `unwrap_media_key`, `unwrap_pfk_data`…), puis **`load_keybag` → `make_system_keybag` → `unload_keybag` → `change_lock_state` → `device_state_transition`** (tous PARAM 0) | | **absent** (aucun op keybag) |
| 1047-1051 | 65.07 | `< EP12 TAG 0x00 DATA 0xfffffe0b` ; **`< EP08 lockState 0x0228`** | | **jamais vu** |
| 1060, 1090 | 65.2, 65.7 | `0x70` SaveBioLockoutRecord (→0x69) ×2 | | absent |
| 1100-2530 | 66-700 | EP12 seul : `get_device_state` ×98, `unwrap_pfk_data` ×82, `kc_unwrap` ×69, `client_terminate` ×60, `change_lock_state` ×19, `device_state_transition` ×5, `kc_wrap` ×6… ; **aucun `0x27`/`0x25` EP 0x08** | | absent |
| 2532-2606 | 702-705 | `0x7c` `0x36` `0x2b` `0x2b` `0x7d` | | absent |
| 2612-2632 | 717 | **`0x23` → `0x06`(0xa7) → `0x65`(0x7200, fe/fd) → `0x07`(→0xc0) → `0x09`(→0xca2, uid 0x1f5)** | | `0x23 0x06(0x97) 0x65 0x07 0x28 0x09` → TAG 0xff |
| 2636-2662 | | notif `0x0208`, `0x1f`(→2) `0x22` `0x0b` `0x70`(→0x69), notif `TAG 0x03`, `0x21`(→0xc8e) | | `0x0b` seul |

**Forme de la passe elle-même (VU)** :
- 13.5 (C6, C8, C11, C20, L6 : 36 passes) : `0x23 0x06 0x65 0x07 [0x1e] 0x09`. **`0x28` jamais dans la passe** en 13.5.
  `0x1e` apparaît 5× (C11 ×4, C20 ×1), chaque fois que `0x07 +0x06..+0x07 = 00 00`.
- 13.7.8 (ENR, 2F : 19 passes) : `0x23 0x06 0x65 0x07 0x28 0x09`, et `0x28` y répond **TAG 0xff code 0x16**.
- Natif : forme 13.7.8 (`0x28` dans la passe) ; le SEP natif y répond comme un 13.5 au boot (TAG 0xfc, `01`).
  **DÉDUIT** : le SEPOS natif se comporte en 13.5 (journal : `asahi,os-fw-version` = 13.5) ; on lui envoie un op qu'un
  13.5 ne voit qu'une fois par boot, à un autre moment.

**Réponse `0x07` (VU)** : les 12 premiers octets natifs (`00000000 00000101 00000001`) sont **identiques** au motif
macOS majoritaire, y compris dans les passes à verdict positif. `+0x02` (assesment) = 0 dans **48/55** passes macOS à
verdict (≠ 0 seulement : C8 L2419 = 3 ; C11 ×5 et C20 ×1 = 2, dont 5 avec `0x1e`). ⇒ **`assesment = 0` est normal** ;
corrige `match_code1.md` §2 (« en unlock réel `assesment` vaut 2 » : non).

## 4. Le `0x06` des passes à verdict (VU, 55 passes lisibles)

| groupe | n | total | matchFlags | uid `+0x67` | acmLen `+0x93` | jeton `+0x97` | autres octets non nuls (hors `+0x40` handle) |
|---|---|---|---|---|---|---|---|
| unlock 13.5 (C6, C8, C11, C20) | 35 | 0xa7 | 0x89 (32) / 0x88 (3, C11) | 0x1f5 | 0x10 | 16 o, sha8 variable (ex. C8 `85430a88`, `e497eb6a`…) | `+0x07`=1 ou `+0x48`=1/2, `+0x12`=1, `+0x4f`=1 |
| unlock L6 13.5 | 1 | 0xa7 | 0x89 | **0xffffffff** | 0x10 | 16 o, sha8 `6ea06a3a` | idem |
| unlock 13.7.8 (ENR, 2F) | 7 | 0xa7 | 0x89 | 0x1f6 | 0x10 | 16 o | idem |
| vérif d'enrôlement 13.7.8 (ENR, 2F) | 12 | 0xa7 | **0x02** (bit3 = 0) | 0x1f6 | 0x10 | 16 o (sha8 constant par session : `ff38cd2f`, `7f2f7d40`) | + bloc identité `+0x6b..+0x7e` |
| **natif mk24** | 1 | **0x97** | **0x00** | 0x1f5 | **0** | **absent** | `+0x07`=1, `+0x12`=1, `+0x4f`=1 (`build_match_params`) |

- **VU : aucune passe macOS avec `acmLen = 0` ne rend de verdict (0/55)**, et dans les captures avec OOL aucun `0x06`
  sans jeton ne précède un `0x09`. Les seuls `0x06` à `0x97` du corpus (ENR, 7×, `mf = 0`, `+0x13 = 1` mode Enroll) alimentent `0x08`, pas `0x09`.
- **VU : bit3 n'est pas nécessaire** : les 12 vérifs d'enrôlement ont `mf = 0x02` (bit3 = 0) et rendent un verdict, mais
  avec jeton (bit1 l'embarque). Le point commun des 55 = **`acmLen = 0x10` + jeton 16 o**.
- **VU : le uid cible n'est pas exigé** : L6 met `+0x67 = 0xffffffff` et obtient `uid 0x1f5`.
- Hors `mf`, `+0x93` et le jeton, le `0x06` natif a **les mêmes octets non nuls** que l'unlock macOS 13.5 (`+0x07`,
  `+0x12`, `+0x4f`, `+0x67`) ; manque seulement `+0x68 = 01` ⇔ c'est l'octet haut du même uid 0x1f5 (pas un champ à part).

## 5. Réponse native au `0x09` (VU, `kernel.log` L600-L613)
Mot `0x000000000009ff08` (DATA 0). Buffer B : en-tête `kind (+0x00) = 0`, `total (+0x04) = 0`, **`+0x10 = 1`** ; la
suite (`+0x1c` = `01`, `+0x20` = `00 00 01 01`…) est **le résidu** des réponses `0x28` et `0x07` (non réécrit). Le SEP
n'a écrit que l'en-tête d'erreur.

---

## 6. Synthèse : macOS fait / natif ne fait pas

| # | écart | VU | lien au verdict (INTERPRÉTÉ) |
|---|---|---|---|
| A | **lockState uid ciblé avec bit `0x0200`** (posé par la chaîne keybag `0x03→0x0d→0x05→0x04→0x18`) | 87/87 macOS ; 0/2 natif | **fort** : seul état jamais vu côté natif, et c'est la classe d'état que macOS exige (il cesse les `0x09` quand le bit tombe) |
| B | `0x06` avec jeton ACM (`acmLen 0x10`, total 0xa7) | 55/55 ; natif 0x97 sans jeton | fort mais **confondu avec A** (toutes les passes macOS ont A et B) |
| C | `0x28` hors passe (1×/boot après `0x71`) au lieu de dans la passe | 13.5 : 36/36 passes sans `0x28` | faible ; test pas cher |
| D | ops sbio post-import `0x2b 0x6b 0x79 0x54 0x33 0x36 0x6e 0x7a`, `0x7c`, `0x63`×2, `TAG 0x26`, `0x7d`, `0x0b`, `0x70` | présents dans les 5 boots 13.5 lisibles | faible : lectures/cache (tailles de réponse fixes), aucune n'a d'effet de lockState observé sauf `TAG 0x26` (re-notif `0x0011`) |
| E | `0x39`, `0x6b/0x79` intercalés entre les 2 `0x6d` | idem | faible (les 2 `0x6d` natifs sont acquittés, gabarit `TAG 0x02` reçu) |

## 7. Meilleure hypothèse sur le code 1 (INTERPRÉTÉ, `hypothèse`)

**Le SEP refuse de former un verdict tant que l'uid n'a pas le bit lockState `0x0200`**, posé à l'ouverture du keybag
utilisateur (`device_state_transition` 0x18 sur le handle -501, après `load_keybag`) et effacé par le verrouillage bio.
Ce serait l'équivalent SEP de « mot de passe requis pour activer Touch ID après redémarrage ».
Faisceau : 87/87 vs 0/2 (§2) ; macOS cesse les `0x09` quand le bit tombe (§1) ; le code 1 n'est pas « mauvais doigt »
(§1) ; ni bit2 (mk24) ; ni l'image ou `assesment` (§3, réponse `0x07` identique à macOS).
**Concurrente sérieuse** : le jeton ACM absent (§4, B). Impossible à séparer de A en lecture seule : dans le corpus,
A et B sont toujours ensemble.

**Expérience qui tranche (écriture EP 0x12, classe jamais testée → `pending/` + go d'Albert ; doigt = Albert)** :
même run que mk24 (catacombe → 0x32 → 0x71, `0x0011`), puis rejouer la chaîne keybag macOS de **la même époque**
(`~/hv-capture-bit2/ool/000619` `load_keybag`, `000621` `make_system_keybag`, `000624` `unload_keybag`, `000626`
`change_lock_state`, `000628` `device_state_transition` handle `0xfffffe0b` ; @0x58 non nul comme macOS) ; **observer**
`< EP 0x08 TAG 0x01 … PARAM 0x02 DATA 0x1f5`, puis la **même** passe token-less (sans `0x28`, ou en gardant `0x28` pour
ne changer qu'une variable).
- Pas de `0x02xx` → le bit `0x0200` exige ce que le replay ne donne pas (ex. session `fv_unwrap_vek`) ; nouveau mur, nommé.
- `0x02xx` puis `match_info_t` 0xca2 → A confirmé, et le jeton n'est pas exigé.
- `0x02xx` puis code 1 encore → A réfuté comme cause unique ; reste B (jeton ACM).
Risques à préparer : le J32 (keybag natif uid 501) a fini sur un **SAVE master → Halt** (`save_ack=0`) ; un `load_keybag`
peut déclencher un SAVE xART. Variante moins chère si le replay `0x03` échoue : chemin natif déjà éprouvé (create +
make_system + change_lock_state sur -501, J32) + `device_state_transition` 0x18 seul.
**Test annexe pas cher** (re-run mk24 sans `0x28` dans la passe, une seule variable) : écarte C.

Rien de ce document n'est `vérifié` ; A et B restent `hypothèse` jusqu'au run.
