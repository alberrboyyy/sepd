# native_keybag_passcode.md — J35 : keybag natif créé AVEC un passcode, puis verify_secret de ce passcode

2026-12-20 — driver (ALARM, Opus 5.5, hors matériel). Protocole uniquement : aucune valeur de secret n'est recopiée ici
(longueurs, offsets, égalités d'octets seulement). Légende : **VU** (lu dans une trace ou un log, octets comparés),
**DÉDUIT** (raisonnement), **JAMAIS TESTÉ**. `source: trace` = `traces/20261206-012002_hv-13_7_8-newacct-keybag-enroll`
(ci-dessous « ENR ») ; `source: userland` / `source: kext` = reverse déjà au dossier. Rien n'est `vérifié`.
Script : `pending/j35_native_keybag_passcode.sh` (1er run = go Albert). Niveau noyau : `allow_sks=26`.

---

## 1. Verdict (en tête)

- **La piste « create_keybag porteur du passcode » (§9.6(a) de `sks_keybag_unlock.md`) n'est pas réfutée : elle a été
  mal posée.** Le blob1 du `create_keybag` est le `data` de `aks_create_bag(data, len, type, handle)`, recopié tel quel
  (VU `source: userland`, §3). Tous nos keybags natifs ont donc DÉJÀ été créés avec un blob1 de 6 o (« albert ») ;
  ce qui n'a jamais été fait, c'est présenter **ce même blob** au `verify_secret`.
- **Chez macOS, la même valeur de 6 o occupe les trois emplacements** : blob1 du `create_keybag`, blob du
  `change_lock_state`, blob#1 de chaque `verify_secret` (VU ENR, égalité octet pour octet, §2). Nos J21/J22 ont créé
  avec « albert » puis vérifié un AUTRE secret → −5 (VU, §4). Le −5 est donc compatible avec « mauvais passcode ».
- **J35 = la chaîne J22 (prouvée n=7 jusqu'à l'unlock) avec le même passcode de test dans les trois emplacements**, et
  le `verify_secret` sous la forme macOS SANS credential (0x7c, PARAM 0 dans ENR). Une seule mesure : le PARAM du
  `verify_secret`. Confiance sur la forme : haute (VU sur 4 requêtes macOS + 7 runs natifs). Confiance sur le résultat :
  aucune (JAMAIS TESTÉ).
- **Correction à porter au dossier (DÉDUIT, à confirmer par Albert)** : §6, §9.6.1 et §13 de `sks_keybag_unlock.md`
  lisent ce blob de 6 o comme « le short name du compte ». Or il est **identique** dans le keybag −501 (login admin,
  000600) et dans le keybag −502 (compte neuf, 001759/001769). Deux comptes ne partagent pas un short name ; ils peuvent
  partager un mot de passe. <!-- QUESTION ALBERT : la valeur uniformisée par le commit 5f1fe2b dans les OOL EP 0x12 de
  cette trace était-elle ton mot de passe (identique sur les deux comptes) ou un nom ? Je n'ai PAS lu l'historique. -->

## 2. Ce que fait macOS (VU, `source: trace` ENR)

Égalités calculées sur les fichiers OOL (valeur jamais affichée). Les OOL EP 0x12 de cette trace ont été uniformisés
par le commit `5f1fe2b` (« Uniformisation de valeurs ») : les égalités ci-dessous sont celles des fichiers actuels.

| seq (OOL) | sep.log | op | handle @0x60 | blob de 6 o | blob#2 | réponse |
|---|---|---|---|---|---|---|
| 000576 | L898/L900 | `verify_secret` 0x7c | −501 | @0x68, = blob1 de 001759 | len 0 | PARAM 0xff (−1) |
| 000600 | — | `device_state_transition` 0x18 | −501 | @0x74, = blob1 de 001759 | — | (unlock) |
| 001179 | L2067/L2069 | `verify_secret` 0x7c | −501 | @0x68, = blob1 de 001759 | len 0 | **PARAM 0** |
| 001723 | L3068/L3070 | `verify_secret` 0x7c | −502 | @0x68, = blob1 de 001759 | len 0 | PARAM 0xff (−1) |
| 001759 | L3136 | `create_keybag` 0x78 | (0 @0x60 = type) | blob1 @0x6c | len 0 | PARAM 0, handle |
| 001769 | — | `change_lock_state` 0x74 | −502 | @0x6c, = blob1 de 001759 | — | notif unlock |
| 003319 | L5987/L5989 | `verify_secret` 0x8c | −502 | @0x68, = blob1 de 001759 | len 0x10 (credential) | **PARAM 0** |

- Les deux −1 sont émis **avant** que le keybag visé existe : 000576 avant le `load_keybag` −501 (000592), 001723 avant
  le `create_keybag` −502 (001759). Lecture DÉDUITE : −1 = keybag introuvable.
- `verify_secret` 0x7c, grille VU (000576/001179/001723) : en-tête IPC v2 0x54 ; op u32 = 1 @0x54 ; u64 @0x58 ;
  handle keybag u32 @0x60 ; blob#1 {len 6 @0x64, 6 o @0x68, bourrage 2 o nul} ; blob#2 {len 0 @0x70} ; u64 nul @0x74 ;
  total 0x7c, mot `> EP 0x12 TAG 0x21 … DATA 0x007c0000`. C'est le 0x8c (§13.5 de `sks_keybag_unlock.md`) sans le
  credential de 16 o.
- Le u64 @0x58 diffère entre 001759 et 003319 (processus différents) ; il est identique dans les requêtes d'un même
  processus (VU mk25, `sks_keybag.rs` KBC). J35 met donc la même valeur (1, comme J22) partout.

## 3. D'où vient le blob1 (VU reverse, déjà au dossier)

- `aks_create_bag(data, len, type, handle)` → `__create_bag` assemble `{type, -1, data_ptr, data_len, 0, 0, 0}` et
  l'envoie au sélecteur 2 = `create_keybag`, **sans aucune transformation** (`applekeystored_identity.md` §11.1
  l.608-627, `source: userland`). Le mapping struct → codec place `data` dans le blob1 (§11.1 l.626-627, DÉDUIT fort).
- Côté kext, le paramètre de `change_lock_state` qui porte ce blob s'appelle `secret` (`sks_keybag_unlock.md` §6.2
  l.238-241, `source: kext`).
- Rien n'est dérivé côté AP pour le create : la valeur part brute. **Inconnu** : ce que l'appelant userland de macOS met
  dans `data` (mot de passe tapé ? autre ?) — le démon est strippé (§11.7). Le credential de 16 o du `verify_secret`
  0x8c, lui, est dérivé côté userland (ACM), dérivation INCONNUE (§6.3) ; J35 ne s'en sert pas.

## 4. Ce que nos runs natifs ont réellement envoyé (VU, octets des requêtes sauvegardées)

| run | create blob1 | unlock blob | autre op | résultat |
|---|---|---|---|---|
| J22 (`logs/20261207-123526_j22-native-enroll-nocs`) | « albert » (6 o) | « albert » | `verify_secret` 0x8c, secret ≠ blob1 | unlock OK, **−5** |
| J27 (`logs/20261208-025135_j27-native-setpass`) | « albert » | — | `change_secret` ancien = vide | **−13** |
| J28-P1 (`logs/20261208-050250_j28-native-setpass-p1`) | « albert » | — | `change_secret` ancien = 6 o ≠ blob1 | **−13** |

- L'unlock avec le blob = blob1 a réussi à chaque fois (n=7, J19-J25). Un unlock avec un blob ≠ blob1 : JAMAIS TESTÉ.
- Aucun run n'a présenté le blob1 du create comme secret (`verify_secret`) ni comme ancien secret (`change_secret`).

## 5. J35 : ce qu'on envoie et comment lire le résultat

Chaîne (= J22, `allow_sks=14`, sauf les valeurs et la dernière trame) : getcap → set_env → `create_keybag` (type 0,
blob1 = **J35PRB**) → `copy_keybag` → `make_system_keybag` (neg_uid uid 1000 = 0xfffffc18) → `change_lock_state`
(cible 0, blob = **J35PRB**) → `verify_secret` 0x7c (TYPE 7, handle 0xfffffc18, u64 = 1, secret = **J35PRB**, pas de
credential). « J35PRB » = passcode de TEST, épinglé par le noyau (`sks_keybag::J35_PROBE_PASS`) : le niveau 26 refuse
toute autre valeur dans ces trois emplacements, et le `verify_secret` doit viser le même neg_uid / u64 que l'unlock
accepté (`check_j35_vs_against_cls`).

| observation | lecture |
|---|---|
| `verify_secret` **PARAM 0** | le SEP reconnaît le passcode donné à la création. Avec J22 (secret ≠ blob1 → −5) comme témoin, le blob1 est bien le passcode du keybag. 2e temps possible : `verify_secret` 0x8c (credential) puis `0x03` |
| **−5** (0xfb) | même refus que J21/J22 malgré secret = blob1 : le blob1 n'est pas (ou pas seul) le passcode vérifié ; la voie « passcode à la création » est close sous cette forme |
| **−1** (0xff) | keybag introuvable (comme macOS avant chargement) : handle / neg_uid à revoir, rien de conclu sur le passcode |
| **−13** (0xf3) / **−11** (0xf5) / **0xfe** (−2) | codes déjà vus ailleurs (`change_secret`, `load_keybag`, `kc_wrap` avant 1er login) : refus de politique, à analyser, rien de conclu |
| unlock non obtenu (pas de notif `< TAG 0x00`) | le passcode de test change quelque chose à l'unlock (J19-J25 : toujours OK avec « albert ») : à analyser |
| Halt sur SAVE xART | une op de la chaîne veut persister sous l'époque Linux ; aucun ACK envoyé, rien d'avancé ; rien de conclu |
| SILENCE / NON ENVOYÉ | incohérence → fail-closed, rien de conclu |

## 6. Sécurité xART et secret (rappel du script)

- `/var/lib/sepd-epoch` (production) : `sepd store verify` en lecture seule, manifeste sha256 avant/après, jamais servi
  ni écrit. sepd sert une **copie** (`/var/lib/sepd-j35-<horodatage>`, supprimée si inchangée).
- `allow_xart_save_ack=0`, `xart_save_policy=0` imposés par le noyau au niveau 26 : tout SAVE = Halt sans ACK.
- Réponses EP 0x12 de la chaîne keybag caviardées (longueur déclarée, octets lus, non nuls, sha256/8 ; handle pour le
  create seulement), dans les enregistrements et dans dmesg.
- Pas de capteur, pas de `0x03`, pas de match, pas de chaîne keybag macOS (uid 501 jamais touché).

## 7. Inconnu

- Si `verify_secret` 0x7c PARAM 0 suffit à rendre le keybag « passcode validé » pour le `0x03 commandStartEnroll`
  (mur J26 code 1) : JAMAIS TESTÉ (2e temps).
- Le sens SEPOS de −5 / −13 : non lisible hors matériel (`sks_keybag_unlock.md` §9.1, §14.2).
- Le contenu réel du blob de 6 o chez macOS (mot de passe ou nom) : voir la QUESTION ALBERT du §1.
