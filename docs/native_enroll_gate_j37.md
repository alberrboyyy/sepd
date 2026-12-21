# native_enroll_gate_j37.md — J37 : le −1 de J36, le credential 16 o, et l'expérience qui tranche

2026-12-21 — driver (ALARM, Opus 5.5, hors matériel). Protocole uniquement : aucune valeur de secret, de credential ni
de handle n'est recopiée ici (longueurs, offsets, égalités d'octets, timings). Légende : **VU** (lu dans une trace, un log
ou un binaire), **DÉDUIT** (raisonnement), **JAMAIS TESTÉ**. « ENR » = `traces/20261206-012002_hv-13_7_8-newacct-keybag-enroll`.
Rien n'est `vérifié`. Script : `pending/j37_native_enroll_gate.sh` (1er run = go Albert). Niveau noyau : `allow_sks=28`,
`allow_sbio_bio=3`, `xart_save_policy=1`. Binaires : `~/kbuild/j37` (`SHA256SUMS.j37`).

---

## 1. Verdict (en tête)

- **Le −1 de J36 n'est pas un refus de passcode.** −1 est le code SEP « erreur générique » (table `_err_sks_to_aks` :
  −1 → `kIOReturnError`, `docs/bit2_lift_spec.md` §point 3, `source: kext`), distinct du −5 des secrets faux (J21/J22)
  et du −11 « argument invalide ». Il est arrivé **515 ms** après l'envoi, et un **SAVE master** (857 o, même forme que
  celui de J35) est parti **276 ms** après l'envoi, AVANT la réponse (VU `logs/20261221-152158_j36-native-enroll-gate/
  kernel.log` L555-L558). Le SAVE ne suit que les verify_secret au bon passcode (J35 : oui ; J22, passcode faux : 0 SAVE).
  DÉDUIT : le SEP a accepté le passcode, puis a échoué sur le credential.
- **Les −1 de macOS (000576, 001723) sont d'une autre nature** : réponse en 2 ms, sur un keybag que `get_device_state`
  (`< TAG 0x99 PARAM 0xfd` = −3, juste avant, ENR L898 et L3068) déclare absent. Avant 003319, au contraire,
  `get_device_state` rend PARAM 0 (ENR L5961-L5986). VU.
- **Le credential 16 o est très probablement le contexte ACM du client (forme externe 16 o, rendue par scrd), pas un
  nonce libre.** Confiance : moyenne-forte (DÉDUIT de 4 faits VU, §2). Ce n'est pas prouvé : l'OOL scrd n'est pas
  capturé, donc l'égalité « handle rendu par ContextCreate == credential » n'est pas observée. Le §18 de `acm_token.md`
  (« jeton AP-choisi ») reposait sur `ACMCredentialSetProperty`, qui recopie 16 o fournis par l'appelant sans dire d'où
  l'appelant les tient ; J36 affaiblit fortement cette lecture.
- **macOS envoie ses commandes scrd avec TAG 1, pas TAG 3** (VU ENR, §2.3). J20-A avait envoyé ContextCreate en TAG 3
  et reçu l'erreur 94. Le TAG est donc un suspect neuf pour le 94, à côté de la « session ».
- **J37** joue les deux pistes en un run lisible sans ambiguïté (§3) : 0x7c → scrd ContextCreate (TAG 1) → 0x8c avec
  le handle (b) si ContextCreate réussit, sinon avec le credential de test (a) → 0x03 si PARAM 0.

## 2. Le credential : ce que montrent la trace, le kext et J36

### 2.1 Ordre macOS avant 003319 / 003329 (VU, ENR sep.log)

| t (s, relatif à 003319) | mot | lecture |
|---|---|---|
| −1,554 | `> EP 0x0a TAG 1 longueur 0x0c` → `< TAG 1 longueur 0x15 DATA 0` | ContextCreate (12 o → 21 o, info 0) |
| −0,135 | `> EP 0x0a TAG 1 longueur 0x0c` → `< TAG 1 longueur 0x15 DATA 0` | 2e ContextCreate |
| −0,074 | `> EP 0x0a TAG 1 longueur 0x33` → `< TAG 1 longueur 0x18` | inconnu (51 o → 24 o) |
| −0,054…−0,004 | `> EP 0x12 TAG 0x19` ×6 (le 6e après la ligne suivante), PARAM 0 | get_device_state |
| −0,006 | `> EP 0x0a TAG 1 longueur 0x18` → `< TAG 1 longueur 0` | inconnu (24 o = 8 + 16 o → rien) |
| 0 | `> EP 0x12 TAG 0x21 DATA 0x008c0000` → `< PARAM 0` en 29 ms | **verify_secret 0x8c** (003319) |
| +0,038 / +0,042 | `0x33 → 0x18` puis `0x18 → 0` | même paire scrd qu'avant |
| +0,051 / +0,057 | `> EP 0x08 0x7c` ×2 | GetBioDeviceList |
| +0,072 | `> EP 0x08 TAG 0xfc TYPE 0x03` → ack en 4,5 ms | **0x03** (003329) |

Il n'y a **pas** de verify_secret 0x7c réussi sur le keybag −502 avant le 0x8c : le seul 0x7c sur −502 (001723, au login
du compte) a rendu −1. L'hypothèse « macOS fait 0x7c puis 0x8c » n'est donc pas VUE pour ce keybag. VU.

### 2.2 Quatre faits qui pointent vers « credential = contexte ACM »

1. Dans le 0x27 d'auto-vérification (003536), le champ acmContext est `{u32 longueur = 0x10 @+0x34, 16 o @+0x38}` et
   ces 16 o sont le credential (égalité d'octets, `acm_token.md` §7.2). Le contexte ACM passé par biometrickitd fait
   donc exactement 16 o. VU.
2. La forme externe d'un contexte ACM est un handle de 16 o, et sa ré-importation (`CreateWithExternalForm`, sel 0x25)
   exige 16 o (`acm_token.md` §9.1, `source: dyld` ; §10.4, `source: kext` 13.7.8). VU.
3. Le credential n'apparaît dans **aucun** tampon SEP→AP capturé (EP 0x08 / 0x12) ; les seules réponses SEP non
   capturées de la fenêtre sont celles de scrd, dont un ContextCreate (réponse 21 o = handle 16 o + statut + u32,
   `acm_token.md` §13.3) 135 ms avant le 0x8c. VU (absence + timing).
4. J36 : un credential arbitraire, avec le bon passcode, donne −1 après acceptation du passcode (§1). VU.

DÉDUIT : le verify_secret 0x8c rattache « passcode validé » à un contexte ACM désigné par ces 16 o ; un contexte qui
n'existe pas côté SEP donne −1. Non exclu : que le credential soit une autre valeur dérivée du contexte (la paire scrd
0x33 → 0x18 rend 24 o juste avant), ou que le SEP exige un état du contexte posé par ces échanges.

### 2.3 Enveloppe scrd de macOS (VU ENR, 425 mots EP 0x0a)

- Les 212 commandes `> EP 0x0a` portent toutes **TAG 0x01, DATA 0** ; les réponses aussi (TAG 1, DATA 0 = info 0).
- Couples (requête → réponse, longueurs) : 0x08 → 0 (INIT, ×1), 0x0c → 0x15 (×46, ContextCreate), 0x18 → 0 (×75),
  0x18 → 0x09 (×1, forme de `CreateWithExternalForm`), 0x30/0x2e/0x2f → 0x14, 0x55/0x42 → 0xb0, 0x33 → 0x18 (×2),
  0x3b → 0xec (×2), 0xd1 → 0, 0x09 → 0x01, 0x0c → 0/0x01. Délai médian 1,3 ms. VU (comptage, `scratchpad`).
- J20-A (`acm_token.md` §12.4, lecture `csinc` du kext : « sortie présente ⇒ TAG 3 ») envoyait TAG 3 → écho TAG 3,
  longueur 0x4000, info 94. La trace contredit cette lecture : macOS met TAG 1 même quand une réponse de 21 o revient.
  DÉDUIT : la condition du `csinc` n'est pas « sortie présente ». Le 94 de J20-A peut venir du TAG, de la session, ou
  des deux.

## 3. J37 : ce que fait le run

Ordre (différé comme J36, `allow_sks=28`) :
1. 0x73 et les 2 passes capteur (éprouvé).
2. Chaîne EP 0x12 de J35 : getcap, set_env, create_keybag (uid 1000, passcode de test J35PRB), copy, make_system,
   change_lock_state → notification de déverrouillage (J35/J36 : n=2).
3. **verify_secret 0x7c** (7e transaction, = J35). Seulement si PARAM 0 :
4. attente bornée (2,5 s, sur événement) du SAVE qu'il déclenche (différé, jamais acquitté) ;
5. **scrd INIT** (TAG 1, 8 o, son écho est exigé) puis **ContextCreate uid 1000** avec l'enveloppe macOS : mot
   `0x00000000000c010a` (EP 0x0a, TAG 1, longueur 12, DATA 0), cadre `44 52 43 53 24 00 00 01` + uid u32 LE ;
6. **verify_secret 0x8c** (8e transaction) : passcode de test + credential =
   - **(b)** le handle 16 o rendu par ContextCreate si `info` = 0 et longueur ≥ 0x15 (le noyau le substitue et recalcule
     le condensé ; il n'est jamais journalisé ni rendu à l'espace utilisateur : sha256/8 et compte d'octets seulement) ;
   - **(a)** sinon le credential de test de J36 ;
7. seulement si ce 0x8c rend PARAM 0 sous déverrouillage : **0x03** uid 1000 avec le même credential (substitué de même
   par le noyau), écoute seule. Aucun doigt.

Les deux branches ne se mélangent pas : la branche est fixée par le résultat du ContextCreate avant le 0x8c. Un échec
du ContextCreate ne touche pas l'EP 0x12 (endpoint séparé), donc (a) reste une mesure propre de « 0x7c puis 0x8c ».

Écarts restants avec macOS (JAMAIS TESTÉS) : keybag « system » uid 1000 au lieu d'une session −502 ; paire scrd
0x33 → 0x18 / 0x18 → 0 absente (forme inconnue, OOL non capturé) ; ContextCreate sans session d'audit ; credential (b)
= handle brut du ContextCreate, pas forcément la forme externe exacte (§2.2).

## 4. xART

Même filet que J36 : `xart_save_policy=1`, `allow_xart_save_ack=0`, copie du store servie, store de production lu
seulement (manifeste sha256 avant/après). J35 et J36 ont chacun produit 1 SAVE ; J37 en attend 1 ou 2 (plafond 8, le
9e arrête le pilote). Le contexte ACM éventuellement créé vit en RAM SEP et disparaît au reboot.

## 5. Lecture des résultats (sortie de `sks_setenv`, puis dmesg / sbiod)

| observation | lecture |
|---|---|
| `J37 VERDICT : (b) TRANCHÉ` puis `VERDICT sbio 0x03 … ACCEPTÉ (ack 0xfc)` | **mur J26 levé** : credential = contexte ACM rendu par scrd ; suite (autre run, go) : poses |
| `(b) TRANCHÉ` puis 0x03 `REFUSÉ … code=0x00000001` | le verify_secret suffit côté keystore mais le 0x03 veut plus (forme externe ? paire scrd 0x33/0x18 ? session) |
| `(b) 0x8c −1 MÊME avec un handle frais` | le handle brut ne suffit pas : manque la paire scrd 0x33 → 0x18 / 0x18 → 0, ou une session ; ContextCreate sous TAG 1 est en tout cas ACQUIS |
| scrd `ERREUR SEP info=94` + `(a) 0x8c −1` | TAG 1 ne lève pas le 94 (précondition de session) et l'ordre 0x7c → 0x8c n'aide pas ; reste la session (`acm_token.md` §15-16) |
| scrd `info=N` (N ≠ 94) | le TAG change la réponse : nouveau code à analyser |
| `(a) TRANCHÉ` (0x8c PARAM 0 avec le credential de test) | l'ordre 0x7c → 0x8c suffisait, le credential est libre ; lire le 0x03 |
| 0x7c ≠ 0 | incohérent avec J35 (n=1) : à analyser, rien d'autre n'est joué |
| `scrd ContextCreate : NON ENVOYÉ` + « pas d'écho de l'INIT » | l'INIT n'a pas répondu sous TAG 1 : rien de conclu sur le credential ; (a) quand même joué |
| 0x8c SILENCE, ou 0x03 muet avec SAVE différé(s) | rien de conclu (cas mk26 : le SEP attend l'ACK) |

Timings à relever dans dmesg (`réponse en N ms`) : J36 0x8c −1 = 515 ms ; J35 0x7c = 14 ms ; macOS 0x8c = 29 ms.

## 6. Code (niveau 28)

- `sep-proto/src/scrd.rs` : `TAG_CMD_MACOS` (1, VU trace), `is_scrd_reply_tag`.
- `sep-proto/src/sks_keybag.rs` : `VS_TXN_J37_FIRST/SECOND` (7/8), `check_vs_cred_against_cls`, `set_vs_credential`.
- `sep-proto/src/sbio_gate.rs` : `with_enroll_token` (substitution contrôlée du credential dans le 0x03).
- `sep-proto/src/xart_gate.rs` : `xart_save_policy=1` admis à `allow_sks=28`.
- `kmod/sep_native.rs` : 28 dans `sks_full_identity`, `defer_keystore`, `sks_unlock_level`, `enroll_level`,
  `pinned_pass_level`, `scrd_context_level` et les `matches` de `/dev/sep_sks` (identité, 9 enregistrements, fin de voie) ;
  `j37_chain` ; `vs_txn(core)` / `vs_nocred(core)` ; scrd sous TAG 1 avec écho d'INIT exigé ; handle gardé dans le noyau,
  B0a et enregistrement scrd caviardés ; porte du 0x03 sur `j37_done` + `j37_vs2_ok` ; probe : 28 exige la combinaison
  de 27. Écritures SKS (0x12) et scrd (0x0a) : derrière `allow_sks=28` (défaut 0). Aucun ACK xART possible.
- `sks-setenv` : `run --enroll-gate-j37`, `check-j37` (hors ligne, handle synthétique) ; `sbiod` : `--upto enroll-gate`
  inchangé (le noyau substitue).
- Tests : sep-proto 133, sks-setenv 16, sbiod 24 + 18, sepd verts ; `tests/replay.rs step5_57` échouait déjà avant.
  `.ko` `682b11f2…` (vermagic 7.3.7-1-1-ARCH).
