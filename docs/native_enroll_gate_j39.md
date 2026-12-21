# native_enroll_gate_j39.md — J39 : pourquoi le 0x03 de J38 rend encore code 1 (comparaison ENR ↔ J38) et le run suivant

2026-12-21 — driver (ALARM, Opus 5.5, hors matériel). Protocole uniquement : aucune valeur de handle, de credential, de
secret ni de gabarit n'est recopiée ici (longueurs, offsets, ids de catacombe, états, constantes). Légende : **VU** (lu
dans une trace, un log ou un binaire), **DÉDUIT**, **INCONNU**, **JAMAIS TESTÉ**. « ENR » =
`traces/20261206-012002_hv-13_7_8-newacct-keybag-enroll/sep.log` (0x03 = L6003, seq 3329). « 2F » =
`traces/20261206-015145_hv-13_7_8-2nd-finger/sep.log`. J38 = `logs/20261221-180609_j38-native-enroll-gate/`.
Rien n'est `vérifié`. Script : `pending/j39_native_enroll_gate.sh` (1er run = go Albert). Niveau noyau : `allow_sks=30`.
Binaires : `~/kbuild/j39` (`SHA256SUMS.j39`).

---

## 1. Verdict (en tête)

La moitié keystore/ACM est désormais identique à macOS (J38 : 0x8c PARAM 0, VerifyPolicy satisfied 1). Ce qui reste
différent se trouve côté sbio et côté keybag. Classement, du plus probable au moins probable :

| # | différence ENR ↔ J38 | confiance | J39 |
|---|---|---|---|
| 1 | **Domaine catacombe jamais initialisé** : chaque boot macOS joue, juste après la 2e passe, `0x6d` LoadCatacomb **ou** `0x2d` NoCatacomb ; J26 et J38 n'ont joué ni l'un ni l'autre | **moyenne-forte** | **comblée** |
| 2 | **Pas de `device_state_transition` 0x18** sur le keybag −1000 : l'uid n'est probablement pas « déverrouillé depuis le boot » pour sbio (bit lockState 0x0200), alors que le même code 1 du 0x09 tombait avec ce bit | moyenne | non (J40) |
| 3 | SAVE master non acquitté au moment du 0x03 | faible pour le code 1 ; forte pour la suite | non (option B, §4) |
| 4 | Ops EP 0x12 du 1er login macOS absentes : 0x23/0x24 (get/set_configuration), 0x05 unload, 0x02 copy final | faible | non |
| 5 | Requêtes sbio en lecture absentes : 0x7c, 0x79, 0x39, 0x2b(uid), 0x33, 0x36, 0x6e, 0x28, 0x38(uid) | faible | 0x6b seulement (diagnostic) |

Ce qui **n'est pas** une différence (VU) : pas de `0x71` LoadBioLockoutRecord dans ENR non plus (installation neuve,
aucun HRLB) ; pas de `0x6d` dans ENR (aucun fichier catacombe) ; aucune notification lockState EP 0x08 avant le 0x03 dans
ENR, ni pour 0x1f6 ni pour 0x1f5 (rien d'observable dans les deux cas) ; le keybag « system » : au 1er login du nouveau
compte, macOS joue lui aussi `create_keybag` 0x01 → `copy_keybag` 0x02 → `make_system_keybag` 0x0d → `change_lock_state`
(ENR L3136-L3154, notif déverrouillage −502 L3156), la même forme que J35-J38.

## 2. Ce qui est lu, et où

### 2.1 Séquence EP 0x08 de macOS, de l'init capteur au 0x03 (VU, ENR)

Après la 2e passe (L366-L530, identique à celle de J38 mot pour mot, 0x6f compris) :

| L | op | entrée (A8 +0x1c) | réponse (B8, après l'en-tête 0x1c) |
|---|---|---|---|
| 532 | 0x7c GetBioDeviceList | — | 0x2c o |
| 536 | **0x6b GetCatacombState** | — | 8 o : `{0xffffffff, 1}` |
| 540 | 0x79 GetCatacombGroupState | — | 0 o |
| 544 | **0x2d NoCatacomb** | **`ff ff ff ff`** | ack vide (total 0) |
| 548 | 0x39 GetSystemProtectedConfig | — | — |
| 552 | 0x2b GetProtectedConfig | uid 0x1f5 | — |
| 556 | **0x6b** | — | 16 o : `{0xffffffff, 3}, {0x1f5, 3}` |
| 560-574 | 0x79, 0x6b, 0x79, 0x2b(0x1f5) | | |
| 576-584 | 0x33 / 0x36 / 0x6e (uid 0x1f5) | | |
| 588 | 0x28 GetLoggingType | | TAG 0xff code 0x16 (toléré) |
| 592-606 | 0x7c ×2, 0x63 ×2 | | |
| 1999 | 0x7c | | |
| 5943, 5947 | 0x7c, **0x38 GetFreeIdentityCount** uid 0x1f6 | 4 o | 4 o (= 3) |
| 5995-5998 | 0x7c ×2 | | |
| **6003** | **0x03** uid 0x1f6, credential 16 o | 0x44 o | `< fc`, en-tête total 0 |
| 6007 | 0x7d updateOperationDeviceList | | 0x1c o |

Aucun `0x6d`, aucun `0x71`, aucune notification `TAG 0x01` entre L366 et L6003. Aucun mot EP 0x13 autour du 0x2d (le
premier, L693, arrive 9 s plus tard et c'est une lecture 0x05).

J38 (VU `kernel.log`) : la 2e passe, puis plus rien sur EP 0x08 jusqu'au 0x03 (seule notif : `TAG 0x04` après le 0x73).

### 2.2 0x2d / 0x6d : une alternative stricte, à chaque boot (VU, 27 traces)

Comptage `> EP=0x08 TAG=0xfc TYPE=0x2d` / `TYPE=0x6d` sur toutes les traces de `traces/` qui ont de l'EP 0x08 :
23 boots 13.5 (C1-C25) : 0 × 0x2d, 2 × 0x6d ; 13.7.8 rootvp et ENR : 1 × 0x2d, 0 × 0x6d ; 2F : 1 × 0x2d (entrée
uid 0x1f5) + 2 × 0x6d (uid −1 puis 0x1f6) ; delete-pwd : 3 × 0x6d. **Aucun boot sans l'un des deux.** 2F montre la
règle par catacombe : 0x6d pour les catacombes qui existent (−1, 0x1f6), 0x2d pour celle qui n'existe pas (0x1f5, admin
sans empreinte).

### 2.3 États rendus par 0x6b (VU ; sens des bits DÉDUIT)

| trace | moment | entrées {id, état} |
|---|---|---|
| ENR seq 370 | avant 0x2d | {−1, 0x1} |
| ENR seq 380 | après 0x2d(−1) | {−1, 0x3}, {0x1f5, 0x3} |
| ENR seq 3505 (L6355) | fin d'enrôlement, juste avant la 1re série 0x6c/0x37 (L6361) | {−1, 0x7}, {0x1f5, 0x3}, {0x1f6, 0x7} |
| ENR seq 3679 (L6689) | après la 1re série 0x6c/0x37, avant la 2e (L6695) | {−1, 0x3}, {0x1f5, 0x3}, {0x1f6, 0x7} |
| 2F seq 372 | avant 0x6d | {−1, 0x1} |
| 2F seq 380 | après 0x6d(−1) | {−1, 0x3}, {0x1f5, 0x1}, {0x1f6, 0x1} |
| 2F seq 392 | après 0x2d(0x1f5) | {−1, 0x3}, {0x1f5, 0x7}, {0x1f6, 0x1} |

DÉDUIT : bit 0x1 = catacombe connue, bit 0x2 = chargée (par 0x6d) ou déclarée vide (par 0x2d), bit 0x4 = modifiée (hypothèse la
plus fragile : la catacombe −1 repasse à 0x3 après la 1re sauvegarde, 0x1f6 reste à 0x7). Un SEP natif comme J38 reste donc à {−1, 0x1} : catacombe système « attendue mais pas chargée ». Un 0x03 qui doit
écrire un gabarit dans cette catacombe est refusé avant toute lecture du credential. C'est cohérent avec les trois
`code 1` natifs identiques (J6a sans keystore, J26 credential bidon, J38 credential accepté) : le refus ne dépend pas du
credential. L'uid enrôlé (0x1f6) n'a pas besoin d'entrée avant le 0x03 : il apparaît après l'enrôlement (seq 3505).

### 2.4 Kext (`source: kext`, `macos/kernel.macho` 13.7.8)

- `commandStartEnroll` lit seulement le bit 0 des drapeaux puis relaie 0x44 o ; aucune vérification du credential ni de
  l'état catacombe côté AP (VU, `native_enroll_sensor.md` §7.2). Le code 1 est le statut brut du SEP lu à OOL +0x10 (VU,
  §7.1). Le firmware SEP n'est pas dans ce binaire : la condition exacte derrière le code 1 reste INCONNUE.
- `NoCatacomb`, `GetCatacombState`, `GetCatacombGroupState`, `GetFreeIdentityCount` sont des noms de commandes du
  user-client Mesa (chaînes VU) : l'ordre 0x6b / 0x2d / 0x6b vient de biometrickitd, le kext ne fait que relayer.
- Aucun contrôle préalable « catacombe chargée » trouvé côté kext. Je n'ai pas désassemblé au-delà de ce qui est déjà au
  dossier ; ce point reste ouvert.

### 2.5 Différence n° 2 : device_state_transition (VU, DÉDUIT)

- ENR, 1er login du nouveau compte : create (L3136) → copy → make_system → change_lock_state 0x74 (notif −502, L3156)
  → … → `0x05` unload → **`0x18` device_state_transition, 0x7c o (L3265)** → copy.
- J35-J38 s'arrêtent au change_lock_state : jamais de 0x18 sur le keybag −1000.
- Match (journal 2026-12-20) : le bit 0x0200 de l'uid apparaît 20-40 ms après le 0x18 de la chaîne de login ; sans lui le
  0x09 rend code 1, avec lui (et SAVE acquittés) il rend un verdict. Même code, même canal que notre 0x03.
- La trame 0x18 est connue (`sks_keybag.rs` §mk25 : 0x7c o, @0x60 = −uid, @0x64/68/6c = 0, blob {len @0x70, 6 o
  @0x74} = le même secret de 6 o que le create, cf. `native_keybag_passcode.md` §2). Elle a été jouée en natif pour −501
  (corps capturés, mk25-mk30), jamais construite pour −1000. Pas dans J39 : une seule variable à la fois.

## 3. J39 : ce que fait le run

J38 à l'identique (EP 0x12 + scrd, mêmes 10 enregistrements, `j38_level` couvre 29 et 30), plus, côté sbio, **juste
après la 2e passe et avant la chaîne EP 0x12 différée** (ordre ENR) :

1. `0x6b` GetCatacombState, charge vide → liste {id, état} journalisée (noyau et sbiod).
2. `0x2d` NoCatacomb, charge **exactement** `ff ff ff ff` → ack vide exigé.
3. `0x6b` → liste journalisée ; « VERDICT sbio J39 init catacombe : catacombe système X → Y ; bit 0x2 POSÉ/ABSENT ».
4. Le noyau lance alors la chaîne J38 (keybag uid 1000, passcode de test, 0x7c, scrd ContextCreate, VerifyPolicy,
   Externalize, 0x8c, VerifyPolicy, Externalize).
5. Le 0x03 (uid 1000, handle scrd) part si tout est accepté, comme en J38. Écoute seule, aucune pose.

Portes (fail-closed) :
- `sbio_gate::check_j39` : après la 2e passe, seulement 0x6b (vide), 0x2d (`ff ff ff ff`), 0x6b (vide), puis le 0x03
  J36/J37 ; tout autre opcode, ordre ou charge → Halted. Rien après le 0x03.
- Réponse 0x6b bornée à 0x100 o (multiple de 8, liste vide tolérée et journalisée) ; 0x2d : réponse vide exigée. Une
  erreur GT 0xff sur ces trois commandes → Halted (pas de 0x03, rien sur EP 0x12).
- La chaîne EP 0x12 ne démarre qu'après les trois commandes (`next >= LIMIT_PASS2 + 3`).
- Un état inchangé après le 0x2d est journalisé mais ne bloque pas : le 0x03 reste la mesure.
- Aucun 0x6d : la catacombe macOS (`state/catacomb-*`) n'est ni lue ni servie. Le 0x2d agit en RAM SEP (reboot =
  remise à zéro) ; aucun mot xART autour dans ENR.
- xART : `xart_save_policy=1`, `allow_xart_save_ack=0`, copie servie, store de production lu seulement avec manifeste.

Bonus (outil) : `sks_setenv` effaçait le 10e enregistrement (résumé scrd `J38S`) avec l'assainisseur des réponses EP 0x12,
d'où « résumé J38 : magie absente » et rc=2 en J38. Corrigé : `sanitize_j38_summary_record` réencode le résumé depuis ses
seuls champs non secrets (test `j38_summary_survives_sanitizer`). Les lignes « J38 scrd … » et « J38 VERDICT » sortiront.

## 4. Ce qui demanderait un ACK (option B, pas dans J39)

Le SAVE master émis ~100 ms après le 0x7c reste différé en J39 comme en J35-J38. Il ne semble pas expliquer le code 1 :
en mk26, un SAVE en attente rendait le 0x09 **silencieux** (pas de réponse en 6 s), alors que le 0x03 de J38 a reçu son
`TAG 0xff` immédiatement. Il deviendra probablement bloquant si le 0x03 passe : macOS acquitte des SAVE pendant les poses
et à la sauvegarde 0x6c/0x37.

Option B (décision d'Albert) : acquitter ce SAVE. Un ACK n'est cohérent que dans le **store de production**
`/var/lib/sepd-epoch` : acquitter dans une copie ferait avancer les compteurs SEP sans que l'époque servie au boot suivant
les suive, d'où une désynchronisation (cause connue des DFU, `dfu-cause-is-save-not-kmutil`). Même dans le store de
production, il avance l'époque Linux pour un keybag de test uid 1000 que le service n'utilise pas. Effet sur le match
quotidien : INCONNU. Filet : backup + DFU. Rien de tout cela n'est dans J39.

## 5. Commande et lecture des résultats

```
pending/j39_native_enroll_gate.sh --selftest          # ne touche rien
sudo pending/j39_native_enroll_gate.sh                # juste après un reboot, sans mk30 ; go Albert
```
Après le run : reboot (Albert), puis le service comme d'habitude.

| observation | lecture | suite |
|---|---|---|
| système `0x1 → 0x3` POSÉ, puis `VERDICT sbio 0x03 … ACCEPTÉ (ack 0xfc)` | **mur levé** : il manquait l'init catacombe (n=1) | J40 : 0x7d, poses, 0x08, puis sauvegarde 0x6c/0x37 → question des SAVE (option B) |
| `0x1 → 0x3` POSÉ, 0x03 `REFUSÉ code=0x00000001` | la catacombe ne suffit pas | J40 = J39 + `device_state_transition` 0x18 sur −1000 (différence n° 2) |
| `0x1 → 0x3`, 0x03 avec un **autre code** | la condition a changé : nouveau mur, à analyser | lire le code, comparer |
| `0x1 → 0x3`, **aucune réponse** au 0x03 en 6 s | suspendu derrière le SAVE différé, comme le 0x09 de mk26 | option B devient le sujet |
| état système inchangé (`bit 0x2 ABSENT`) | le 0x2d n'a pas l'effet vu sous macOS sur ce SEPOS | lire quand même le 0x03 |
| Halted sur 0x6b / 0x2d (TAG 0xff, longueur) | commande refusée par ce SEPOS (13.5) : lire le code dans dmesg | reboot ; rien n'a été envoyé sur EP 0x12 |
| `0x6b` vide ou entrées inattendues | noter les ids et états | à analyser |

À relever aussi : les deux listes 0x6b complètes, les temps de réponse, le nombre de SAVE différés au moment du 0x03,
et les lignes `J38 scrd …` (résumé désormais lisible).

## 6. Code (niveau 30)

- `sep-proto/src/sbio_gate.rs` : `OP_GET_CATACOMB_STATE`, `OP_NO_CATACOMB`, `NO_CATACOMB_SYSTEM`, `GET_CATACOMB_STATE`,
  `NO_CATACOMB`, `J39_PRE_STEPS`, `check_j39`, `catacomb_state_count/entry/of`, `CATACOMB_LOADED_BIT` (+ tests `j39_*`).
- `sep-proto/src/xart_gate.rs` : `SAVE_DEFER_J39_LEVEL = 30`.
- `kmod/sep_native.rs` : 30 ajouté à tous les ensembles et `match` qui contenaient 29 (`sks_full_identity`,
  `defer_keystore`, `sks_unlock_level`, `scrd_context_level`, `enroll_level`, `j37_level`, `j38_level`,
  `pinned_pass_level`, enregistrements `/dev/sep_sks`, `ready`, identité de `write_iter`, message d'outil, gardes du
  probe) ; `j39_level`, `j39_pre`, branche `check_j39` dans `relay_cmd`, attente de la chaîne et du 0x03 décalée de 3,
  `log_j39_step`. Écritures SKS (0x12) et scrd (0x0a) toujours derrière `allow_sks` (défaut 0) ; aucun ACK xART possible.
- `sbiod` : `--upto enroll-gate-j39`, `j39_catacomb_init`, `catacomb_state_line` (+ test).
- `sks-setenv` : `sanitize_j38_summary_record` (+ test). Mode inchangé : `run --enroll-gate-j38`.
- Tests : sep-proto lib 138, sbiod 25 + 18, sks-setenv 18 + 4, sepd 7 verts ; `tests/replay.rs step5_57` rouge avant ce
  travail. `.ko` `05379132…` (vermagic 7.3.7-1-1-ARCH), `sbiod` `f8f92046…`, `sks_setenv` `096d3d80…`.
