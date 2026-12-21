# native_enroll_gate_j36.md — J36 : verify_secret 0x8c (passcode + credential de test) puis 0x03 commandStartEnroll

2026-12-21 — driver (ALARM, Opus 5.5, hors matériel). Protocole uniquement : aucune valeur de secret ni de credential
macOS n'est recopiée ici (longueurs, offsets, égalités d'octets seulement). Légende : **VU** (lu dans une trace ou un log),
**DÉDUIT** (raisonnement), **JAMAIS TESTÉ**. « ENR » = `traces/20261206-012002_hv-13_7_8-newacct-keybag-enroll`.
Rien n'est `vérifié`. Script : `pending/j36_native_enroll_gate.sh` (1er run = go Albert). Niveau noyau : `allow_sks=27`,
`allow_sbio_bio=3`, `xart_save_policy=1`. Binaires : `~/kbuild/j36` (`SHA256SUMS.j36`).

---

## 1. Verdict (en tête)

- **Le credential 16 o est fabriqué côté AP, jamais rendu par le SEP** (sur 0x08/0x12). Il apparaît pour la 1re fois dans
  la requête `verify_secret` 0x8c (ENR `003319_12_A.bin` +0x74), puis à l'identique dans le 0x03 (`003329_08_A.bin`
  +0x2c), le 0x27 et les 0x06 ; **aucun** tampon B (SEP→AP) de la trace ne le contient (§2, VU). J36 utilise donc une
  valeur de TEST épinglée par le noyau, `J36-ENROLL-GATE!`, la même dans le `verify_secret` et le 0x03.
- **xART : option (a), SAVE DIFFÉRÉ (`xart_save_policy=1`), store de production jamais touché.** L'option (b) (ACK dans
  `/var/lib/sepd-epoch`) n'est pas retenue : le SAVE de J35 persisterait l'état de notre keybag uid 1000 dans le master
  de production, servi ensuite à chaque boot mk30, avec un effet inconnu (§4).
- **Ordre différé** : capteur d'abord (2 passes), chaîne EP 0x12 ensuite, 0x03 aussitôt après le `verify_secret`. Le SAVE
  ne tombe donc jamais pendant l'init capteur, et le 0x03 part comme chez macOS (72 ms après le `verify_secret`), avant
  le délai de ~1,2 s observé en J35 pour le SAVE.

## 2. Ce que fait macOS juste avant le 0x03 (VU, ENR)

| sep.log | seq | mot | rôle |
|---|---|---|---|
| L5961–L5986 | 3305–3318 | `> EP 0x12 TAG 0x19` ×6 | `get_device_state` (lecture) |
| L5981–L5982 | — | `> / < EP 0x0a TAG 0x01` | scrd (OOL non capturé) |
| L5987 / L5989 | 3319 / 3320 | `> EP 0x12 TAG 0x21 DATA 0x008c0000` / `< TAG 0xa1 PARAM 0` | **verify_secret 0x8c accepté** |
| L5991–L5994 | — | `EP 0x0a TAG 0x01` ×4 (longueurs 0x33/0x18, 0x18/0) | scrd (OOL non capturé) |
| L5995–L6002 | 3325–3328 | `> / < EP 0x08 TYPE 0x7c` ×2 | GetBioDeviceList (sans entrée) |
| L6003 / L6005 | 3329 / 3330 | `> EP 0x08 TAG 0xfc TYPE 0x03` / `< TAG 0xfc TYPE 0x03` | **0x03 accepté** (4,5 ms) |

Égalités calculées sur les fichiers OOL (valeurs jamais affichées) :
- `003319` blob#1 (+0x68, 6 o) == blob1 du `create_keybag` `001759` (+0x6c) ; blob#2 len 16 ; blob#2 (+0x74) ==
  CredentialSet du 0x03 (`003329` +0x2c). VU.
- 0x03 : userID 502, tokenLength 16 ; `verify_secret` neg_uid 0xfffffe0a (= −502). Le 0x03 vise donc le keybag que le
  `verify_secret` vient de valider. VU.
- Le credential figure dans 9 tampons A (`003319`, `003329`, `003536`, `003556`…) et dans **0** tampon B. VU.
- Aucun mot EP 0x13 entre L5987 et L6383 (premier SAVE 65 s plus tard, à la frontière des poses). VU.

Origine du credential : `ACMCredentialSetProperty` recopie 16 o fournis par l'appelant (`acm_token.md` §8.1, `source:
kext`), et la valeur n'est jamais dans une réponse 0x08/0x12 (ci-dessus). Les échanges scrd (EP 0x0a) encadrant le
`verify_secret` ne sont pas capturés : qu'une réponse scrd porte ces 16 o n'est pas exclu. DÉDUIT (fort) : valeur AP.

## 3. Écarts J36 / macOS (JAMAIS TESTÉ)

- Pas d'échanges scrd (EP 0x0a), ni de `get_device_state`, ni des deux 0x7c avant le 0x03 : la porte n'admet que le 0x03.
- Keybag uid 1000 marqué « system » par `make_system_keybag` (J35), pas un keybag de session chargé au login (−502).
- Credential = valeur de test fixe ; chez macOS, frais par session (`docs/journal.md` L4768, 2026-12-15, VU 3 boots).
- Init capteur avant la chaîne EP 0x12 (ordre de 23, éprouvé : J32/mk23-mk26) ; chez macOS le capteur est vivant depuis
  le boot, donc l'ordre relatif est le même.

## 4. Le SAVE de J35 et le choix xART

VU :
- J35 (`logs/20261221-144543_j35-native-keybag-passcode/kernel.log`) : L305 `verify_secret` PARAM 0 à 46.192 ; L317
  `> sbio 0x73` à 47.222 ; L318 `SAVE xART` (TYPE 0x01, PARAM 0x59, 857 o, mot `0xee6f010359011513`) à 47.380 → Halt.
- J22 (`logs/20261207-123526_j22-native-enroll-nocs/kernel.log`, verify_secret −5) et J26
  (`logs/20261208-013915_j26-native-enroll-probe/kernel.log`, unlock + 0x73, sans verify_secret) : 0 SAVE.
- mk26 (`docs/journal.md` L5090-L5093, `xart_save_policy=1`) : avec un SAVE master en attente, le SEP a répondu
  0x23/0x06/0x65/0x07/0x28 ; seul le 0x09 est resté muet (il attendait l'ACK, confirmé par mk27, L5114).

DÉDUIT : le SAVE suit le premier `verify_secret` accepté sur un keybag jamais persisté (macOS avait persisté −502 à sa
création, L2167-L2194, et n'a pas de SAVE après 003319). Ce SAVE ajoute l'état de notre keybag au master.

Choix (a) : le SAVE est différé (ni ACK ni réponse, pas persisté, pas de Halt, 9e SAVE = Halt). Coût nul pour la prod.
Risque : si le 0x03 attend lui aussi l'ACK (comme le 0x09 de mk26), il restera muet → rien de conclu, et il faudra (b).
Option (b) rejetée pour ce run : un ACK dans `/var/lib/sepd-epoch` ferait entrer un keybag uid 1000 avec passcode dans
le master de production ; effet au boot mk30 suivant JAMAIS TESTÉ (chargement de ce keybag, état bio de 501). Ne
jamais ACK dans une copie jetable (désynchro = DFU).

## 5. Lecture des résultats

| observation | lecture |
|---|---|
| `J36 VERDICT verify_secret 0x8c : PARAM 0` puis `VERDICT sbio 0x03 (bio level 3) : ACCEPTÉ (ack 0xfc)` | **mur J26 levé** : le gate accepte un credential AP lié par `verify_secret` au keybag natif. Suite (autre run, go) : poses |
| verify_secret PARAM 0 puis `0x03 … REFUSÉ (erreur GT 0xff) code=0x00000001` | même refus que J26 : le `verify_secret` ne suffit pas ; suspects suivants = scrd/ACM (§3), keybag system vs session |
| verify_secret PARAM 0 puis 0x03 `REFUSÉ code≠1` | refus d'une autre nature (progrès possible) : à analyser |
| `AUCUNE réponse au 0x03 en 6 s (silence ; N SAVE xART différé(s))` avec N ≥ 1 | le 0x03 attend probablement l'ACK du SAVE (cas mk26) : rien de conclu ; passer à (b) avec go |
| verify_secret PARAM ≠ 0 (`VERDICT sbio 0x03 (J36) : NON ENVOYÉ`) | le credential change la réponse (J35 sans credential : 0) ; 0x03 jamais envoyé |
| init capteur incomplète / Halted avant la chaîne | incident de transport, rien de conclu |

## 6. Code (niveau 27)

- `sep-proto/src/sbio_gate.rs` : `J36_ENROLL_UID` (1000), `J36_ENROLL_CRED`, `ENROLL_GATE`, `build_enroll_gate`,
  `check_next` bio level 3 → `check_enroll_indata` (uid 1000 + credential de test, rien d'autre).
- `sep-proto/src/sks_keybag.rs` : `check_j36_vs_against_cls` (passcode de test, credential de test, neg_uid de l'uid
  1000, mêmes neg_uid/handle_y que l'unlock accepté).
- `sep-proto/src/xart_gate.rs` : `xart_save_policy=1` admis aussi à `allow_sks=27`.
- `kmod/sep_native.rs` : 27 ajouté à `sks_full_identity`, `defer_keystore`, `sks_unlock_level`, `enroll_level`, aux
  enregistrements/lecture/écriture de `/dev/sep_sks` ; `pinned_pass_level` (26|27) pour l'épinglage et le caviardage ;
  déclencheur différé = fin de la 2e passe ; le 0x03 attend `verify_secret` Done et n'est admis que si PARAM 0 +
  notif de déverrouillage ; probe : 27 exige relais, params 3, bio 3, catacombe 0, match 0, save_ack 0, policy 1.
- `sks-setenv` : `run --enroll-gate`, `check-j36` (hors ligne) ; `sbiod` : `run --upto enroll-gate`.
- Écritures SKS (0x12) : derrière `allow_sks=27` (défaut 0). Aucun ACK xART possible à ce niveau.
