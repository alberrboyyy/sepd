# native_enroll_j41.md — J41 : enrôlement complet d'un doigt en natif, puis match dans la même session

2026-12-21 — driver (ALARM, Opus 5.5, hors matériel). Protocole uniquement : aucun gabarit, aucune image, aucun
credential, aucun identifiant de gabarit n'est recopié ici (longueurs, offsets, octets de structure, égalités).
Légende : **VU** (lu dans une trace ou un log), **DÉDUIT**, **INCONNU**, **JAMAIS TESTÉ**. Rien n'est `vérifié`.
Script : `pending/j41_native_enroll.sh` (1er run = go Albert, doigt = Albert). Niveau noyau : `allow_sks=32`.
Binaires : `~/kbuild/j41` (`SHA256SUMS.j41`).

Sources : ENR = `traces/20261206-012002_hv-13_7_8-newacct-keybag-enroll` (1er doigt de l'uid 0x1f6, L6003-L6725) ;
2F = `traces/20261206-015145_hv-13_7_8-2nd-finger` (2e doigt du même uid, L3897-L4760) ; J40 =
`logs/20261221-192822_j40-native-enroll-gate-ack` ; `sbio_enroll.md` §5/§10, `native_enroll_sensor.md` §1,
`catacombe_0x6c_0x6d.md`, `native_enroll_gate_j40.md`. Outil de lecture : script Python hors dépôt (en-tête
`gt_packet_t`, champs de structure, sha256/8 et égalités pour tout le reste).

---

## 1. Ce que macOS joue après le 0x03 (ENR, 1er doigt d'un uid) — VU

```
0x03 → ack ; 0x7d → 0x1c o                                    (L6003-L6009, 53 s avant la 1re pose)
PHASE A, 7 captures, toutes acceptées (L6107-L6335) :
  0x23 ∅ → ∅ | 0x06 0x97 o → ∅ | 0x65 0x7200 o (2 frag) → ∅ | 0x07 ∅ → 0xc0 o | 0x28 ∅ → TAG 0xff
  | 0x08 ∅ → enrollment_info_t 0xc98 o | 0x22 ∅ → ∅                         (~1,3 à 1,8 s entre deux 0x23)
  7e 0x08 : notifs < TAG 0x01 0x0004 (0x1f6), < TAG 0x02 (0x1f6), < TAG 0x01 (0x1f5), < TAG 0x01 0x0200 (0x1f6),
            puis la réponse 0x08 (« complete »), puis < TAG 0x01 0x0208 (0x1f6)
FINALISATION (L6337-L6437) :
  0x2b(uid) 0x39 0x22 | 0x54(uid + id gabarit) → 0xbf4 o | 0x6b 0x79
  | 0x6c(uid) → LTFC 0x2cb4 o | [EP 0x12 copy_keybag_uuid] | 0x37(uid) | 0x33 0x36
  | 0x6c(-1) → 0x11c o [2 SAVE] | 0x37(-1) [2 SAVE] | 0x70 → HRLB [1 SAVE] | 0x6c(uid)
  | 0x27 (uid, id gabarit, credential) | 0x7d | 0x37(uid) 0x33 0x36 | 0x6c(-1) | 0x37(-1) [2 SAVE]
PHASE B, 6 passes (L6439-L6673) : 0x23 0x06(0xa7, credential) 0x65 0x07 0x28 0x09 → uid 0x1f6 | 0x1f | 0x22 | 0x70
FIN (L6675-L6725) : 0x0b → < TAG 0x02 ×2 | 0x70 | 0x6b 0x79 | 0x6c(uid, fragmenté) 0x37 0x33 0x36 | 0x6c(-1) 0x37 [2 SAVE]
```

- **9 SAVE xART** pendant cette séquence, **tous** pendant un `0x6c`/`0x37` de la catacombe système (−1) ou le 1er
  `0x70` ; **aucun** pendant la phase A. VU.
- 2F (2e doigt, catacombes déjà chargées) : même phase A (10 captures, 9 intégrées), finalisation plus longue
  (0x7c, 0x7d, 0x2b ×2, scrd, EP 0x12, 0x40…) ; SAVE pendant les `0x37`. VU. J41 suit ENR (1er doigt de l'uid).

### 1.1 Formes lues (VU, octets de structure)

| message | forme | n |
|---|---|---|
| `0x06` phase A | 0x97 o : `+0x07 = 1`, `+0x13 = 1` (mode Enroll), `+0x40` u64 de corrélation (u32 croissant + `+0x44 = 5`), `+0x4f = 1` ; tout le reste à 0 : pas d'uid (`+0x67 = 0`), pas de jeton (`+0x93 = 0`) | 7/7 ENR, 10/10 2F |
| `0x07` | 0xc0 o ; image intégrée seulement si `+0x02 = 0` et `+0x06/+0x07 = 01 01` ; `+0x44` = écho du `+0x40` du 0x06 | 17/17 + 1 refus |
| image refusée (2F L4084) | `+0x02 = 2`, `00 00` → `0x28`, puis `0x22`, **pas de 0x08** ; la capture suivante repart du `0x23` | 1 |
| `0x08` réponse | 0xc98 o ; `+0x00` u16 = 0 pendant, 1 à la fin ; `+0x02` u16 = 0 (erreur, jamais ≠ 0 vu) ; `+0x04` u16 progression (0x3c…0xff, peut stagner : 2F 0xf0, 0xf0, 0xf5 ×3) ; `+0xbfe` u32 = 0 puis 1 ; `+0xc02` u32 = uid ; `+0xc06` 16 o = id du gabarit | 17/17 |
| `0x54` | 0x14 o = uid u32 + id du gabarit (= `0x08 +0xc06`) | 2 |
| `0x27` | 0x3c o = uid, id du gabarit (16 o, = `0x08 +0xc06`), u32 0, longueur 0x10 à `+0x18`, credential 16 o à `+0x1c` (= celui du 0x03), 16 o nuls | 2 |
| `0x06` phase B | 0xa7 o : `+0x00 = 2`, `+0x07 = 1`, `+0x12 = 1` (Match), `+0x67` et `+0x6b` = uid, `+0x6f` = id du gabarit, `+0x93 = 0x10`, `+0x97` = credential du 0x03 | 12/12 |
| `0x6c` / `0x37` | entrée 0x18 o = uid (ou 0xffffffff) puis 0 ; 0x6c rend le blob LTFC (uid 0x2cb4 o, −1 0x11c o) | ENR, 2F |
| `0x70` | 13.7.8 : HRLB **0x7e** o (natif 13.5 : 0x69 o, mk27-mk30) | — |

Note firmware : ENR/2F sont des traces **13.7.8** ; le SEP natif tourne le firmware de l'époque **13.5** (HRLB 0x69 au
lieu de 0x7e). Le 0x03 de 0x44 o (forme 13.7.8) a été accepté en natif (J40) ; pour 0x06 Enroll / 0x08, aucune trace 13.5
n'existe (aucun enrôlement capturé sous 13.5). Une différence de forme est possible. INCONNU.

## 2. Ce que J41 joue (allow_sks=32)

J40 à l'identique jusqu'à la réponse au 0x03. Puis, si elle est l'ACK 0xfc, porte `sbio_gate::J41Gate` (même code dans
le noyau, qui fait autorité, et dans sbiod, qui pré-contrôle) :

1. **Poses d'enrôlement** (au plus 24 captures) : `0x23`, `0x06` forme Enroll (corrélation = n° de capture),
   `0x65` image vivante, `0x07`, `0x28`, `0x08` **seulement** si l'image est exploitable, `0x22`. Entre deux poses :
   trame capteur de fin de capture (`0x41`) et retour au repos (`rest_after_pose`, mk28). Fin quand le `0x08` rend
   `+0x00 = 1`, `+0xbfe ≠ 0` et `+0xc02 = 1000`.
2. **Passes de match** (au plus 3, arrêt au 2e refus) : `0x23`, `0x06` forme mk30 (`build_match_params(1000, …)`,
   token-less, `+0x12 = 1`, uid 1000), `0x65`, `0x07`, puis `0x28` `0x09` `0x1f` si l'image est exploitable,
   puis `0x22` (reprise directe si refusée, règle mk30). Le `0x23` n'est admis que si la dernière notification
   lockState de l'uid 1000 est en 0x02xx sans bit de verrouillage bio (`pass_lock_ok`, même règle que mk28 pour 501) ;
   sinon le noyau refuse **sans rien envoyer ni Halted**.
3. **Clôture** : un `0x0b`.

**Jamais** : `0x27`, `0x7d`, `0x2b`, `0x39`, `0x54`, `0x6b`/`0x79` (après le 0x03), `0x6c`, `0x37`, `0x33`, `0x36`,
`0x70`, `0x71`, `0x6d`, EP 0x12 après le 0x03. Rien de l'enrôlement n'est exporté ni sauvegardé côté AP.

Fail-closed : `0x07` vide (TAG 0xff), `0x08` hors forme / en erreur / complet pour un autre uid, `0x09` non conforme ou
uid inattendu → seule la clôture `0x0b` reste admise. Toute autre commande hors ordre → Halted (porte noyau).

### 2.1 Pourquoi ces choix (et ce qui n'est pas VU)

| choix | base | statut |
|---|---|---|
| `0x06` Enroll sans uid | 17/17 captures macOS | VU (13.7.8) ; JAMAIS TESTÉ en natif |
| corrélation `+0x40` = n° de capture | macOS : valeur différente à chaque capture ; le SEP la recopie au 0x07 ; mk30 : 1 constant accepté en match | DÉDUIT |
| `0x28` puis `0x22` sur image refusée en enrôlement | 2F L4084 (n=1) | VU |
| passe de match token-less juste après « complete », sans 0x6c/0x37/0x27 | macOS passe par la sauvegarde et le 0x27 avant sa phase B ; le gabarit est compté avant la sauvegarde (< TAG 0x02 à la 7e pose) | **DÉDUIT, JAMAIS TESTÉ** |
| pas de `0x0b` entre la dernière pose et la 1re passe | ENR : aucun `0x0b` entre phase A et phase B | VU (contexte différent) |
| pas de `0x70` dans la fin de passe | évite un SAVE et un HRLB neuf (le HRLB du store sert à mk30) | choix |
| budget 24 SAVE | 3 (J40) + 0 pendant les poses (ENR) + 4 par passe (budget mk30) + marge | DÉDUIT |

## 3. Messages SEP à attendre (lecture du run)

- Pendant les poses : aucun SAVE (ENR). Un SAVE pendant les poses est acquitté (fenêtre J40) et compté.
- À la pose « complete » : notifications EP 0x08 `TAG 0x01` / `TAG 0x02` pour l'uid 1000 (`DATA 0x000003e8`) ; le
  noyau journalise « J41 : lockState uid 1000 = 0x0200 / 0x0208 ». Sans elles, la passe de match est refusée sans envoi.
- Au 0x09 : `match_info_t` 0xca2 o, uid 0x3e8 attendu (« Match { uid: 1000 } »).

## 4. Nombre de poses, doigt levé / reposé

- Le SEP décide (`+0xbfe`), pas l'AP : 7 captures en ENR, 10 en 2F. VU. J41 borne à 24.
- macOS enchaîne une capture toutes les ~1,5 s ; le capteur attend que le doigt soit levé (`0x41`) avant de se réarmer
  (`0x40`). sbiod affiche « POSE LE DOIGT » (fenêtre 90 s à la 1re pose, 30 s ensuite) puis « RETIRE LE DOIGT ».

## 5. Question 1 — persistance : que garde macOS, comment il recharge, que ferait J41

**Ce que macOS persiste (VU / DÉDUIT)** :
- la **catacombe** : les blobs LTFC rendus par `0x6c` (uid et −1), stockés par le démon userland, réimportés au boot
  par `0x6d` (−1 d'abord, puis l'uid ; `catacombe_0x6c_0x6d.md`) ; `0x37` confirme chaque sauvegarde ;
- le **HRLB** (`0x70` → fichier → `0x71` au boot ; mk27-mk30) ;
- le **keybag utilisateur** : macOS rejoue au login un `load_keybag` (0x03) de 1656 o lu sur disque
  (`keybag_replay_analysis.md` §2), blob produit à la création par `copy_keybag` (VU J35-J40 : 0x5dc o, caviardé
  par le noyau, jamais remis à l'userland) ;
- **l'état scellé xART** : les 9 SAVE de la finalisation tombent pendant les `0x6c`/`0x37` de la catacombe −1 et le
  `0x70` → DÉDUIT : le SEP scelle dans xART une empreinte de la catacombe système et du HRLB (cohérent avec la règle VU
  « catacombe + xART + keybag du même boot, sinon 0x6d refusé », mémoire `catacombe-epoque-coherence`).

**Pour qu'un gabarit natif serve aux boots suivants**, il faudrait au boot : `load_keybag`(blob uid 1000 persistant)
→ déverrouillage par le passcode → `0x6d`(−1) + `0x6d`(1000) → `0x71`(HRLB) → match. Donc J41 devrait jouer la
finalisation (0x6c/0x37 pour 1000 et −1, 0x70) et écrire, **avant d'acquitter les SAVE qui suivent**, dans un dossier
root 0700 à côté du store d'époque (proposition : `/var/lib/sepd-enroll/`, même discipline intent → fichier durable →
ACK que `store_persistant.md`) : `keybag-1000.bin` (sortie de `copy_keybag`, nouvelle remise noyau → userland),
`catacomb-ffffffff.bin`, `catacomb-000003e8.bin`, `hrlb.bin`, plus un manifeste sha256. Rien de tout cela dans les
journaux (longueur + sha256/8 seulement). JAMAIS TESTÉ : `load_keybag` d'un keybag natif, import d'une catacombe −1 native.

**Proposition : J41 ne persiste RIEN** (c'est ce que fait le code). Raison : §7 (la finalisation réécrit la catacombe
système et le HRLB scellés dans xART, ce qui casserait très probablement le match uid 501 de mk30). J41 mesure d'abord
si le SEP enrôle et reconnaît un doigt natif ; la persistance sera J42, avec la décision d'Albert.
<!-- QUESTION ALBERT : J42 (persistance) peut-il sacrifier le service mk30 uid 501, ou faut-il d'abord enrôler l'uid 1000 PAR-DESSUS la catacombe macOS importée (chemin 2F, plus long, jamais joué) ? -->

## 6. Question 2 — passcode

J41 garde le passcode de **test** J35PRB : rien de l'enrôlement n'est persisté (§5), le keybag uid 1000 de test est déjà
dans l'état scellé depuis J40. Un vrai passcode n'a de sens qu'avec la persistance (J42), où il protégera le keybag
rechargé à chaque boot. Proposition pour J42 : passcode lu sur stdin (`read -s`), passé à `sks_setenv` par un tube
(jamais en argument, jamais dans un fichier, jamais journalisé ; le noyau caviarde déjà les corps EP 0x12) ; la
mémoire du processus est effacée après l'envoi.
<!-- QUESTION ALBERT : pour J42, ton vrai passcode (lu au clavier, jamais écrit) ou un passcode dédié au Touch ID Linux ? -->

## 7. Question 3 — coexistence avec l'uid 501 de mk30

- J41 ne touche ni au keybag macOS ni à la catacombe macOS ni au HRLB du store ; uid 501 n'apparaît dans aucune trame.
- Ce qui change l'état scellé : les SAVE acquittés (comme J40 : keybag de test uid 1000 dans le master xART) ; pendant les
  poses, ENR n'en montre aucun. **Effet sur mk30 : INCONNU** (déjà vrai après J40 ; mk30 n'a pas tourné depuis J40).
- Ce que J41 évite exprès : `0x37` (confirmation de catacombe) et `0x70`. D'après ENR, ce sont eux qui scellent l'état
  bio dans xART (§5). Les jouer réécrirait l'empreinte de la catacombe −1 : au boot suivant, mk30 importe la catacombe
  −1 de macOS (`state/catacomb-bhv`) → DÉDUIT : refus du `0x6d` (cas VU de la règle de cohérence) → plus de match 501.
- Le `0x2d` NoCatacomb(−1) de J39/J40/J41 n'a déclenché aucun SAVE (VU J39, J40).
- Recommandation : un run mk30 de contrôle **avant** J41 (il dira si J40 a déjà cassé quelque chose), sinon on ne saura
  pas attribuer un échec mk30 à J40 ou à J41.
<!-- QUESTION ALBERT : un mk30 de contrôle avant J41 (un reboot de plus), ou J41 tout de suite ? -->

## 8. Lecture des résultats

| observation | lecture | suite |
|---|---|---|
| `0x08 POSE INTÉGRÉE` ×k puis `ENRÔLEMENT COMPLET` | le SEP enrôle sous keybag natif (n=1) | passes de match |
| `VERDICT passe de match 1 : Match { uid: 1000 }` | **Touch ID 100 % natif : enrôlé et reconnu** (n=1) | J42 persistance |
| `ENRÔLEMENT COMPLET` puis `0x23 REFUSÉ … lockState uid 1000 None` | pas de notification lockState pour 1000 | lire les notes sbio ; variante : 0x09 sans lockState (question) |
| verdict `NoMatch` ×2 | gabarit pas reconnu sans sauvegarde / sans `0x27` | variante : finalisation + phase B (credential au 0x06) |
| `0x08 → NonConforming` / `Error(n)` | forme 13.5 ≠ 13.7.8, ou refus | lire la réponse (longueur), analyse |
| `0x07 → image Error` dès la 1re pose | 0x06 Enroll refusé | analyse |
| 24 captures sans « complete » | progression bloquée | lire les progressions (`+0x04`) dans dmesg |
| `budget de SAVE atteint` | > 24 SAVE : comportement neuf | analyse avant tout re-run |

Après le run : reboot (Albert). Le service mk30 repart du store avancé ; noter s'il marche encore (§7).

## 9. Code (niveau 32)

- `sep-proto/src/sbio_gate.rs` : `J41_LEVEL`, `OP_HANDLE_ENROLL`, `ENROLL_INFO_*`, `build_enroll_params`,
  `check_enroll_params`, `decode_enroll_info` / `EnrollFold`, `J41Gate` (`admit`, `on_reply`), `J41Event`,
  `J41_HANDLE_ENROLL`, `is_j41_step`. Tests `j41_enroll_params_form`, `j41_enroll_info_decode`, `j41_full_session`,
  `j41_fail_closed`.
- `sep-proto/src/xart_gate.rs` : `SAVE_ACK_J41_LEVEL = 32`, `J41_MAX_SAVES = 24`, `j40_save_admit(…, max)`, 32 admis
  là où 31 l'est (policy 2 + save_ack 1 obligatoires).
- `kmod/sep_native.rs` : 32 ajouté à **tous** les ensembles et `match` qui contenaient 31 ; `j40_level` = 31 | 32 ;
  `j41_level`, `j40_budget` ; `on_bio_answer` ouvre la porte J41 sur l'ACK (sinon écoute, comme J40) ; champs relais
  `j41`, `lock1000` ; porte J41 dans la chaîne d'admission ; `0x23` refusé = EPERM sans Halted ; `j41_reply` (journal
  sans contenu) ; tolérance TAG 0xff étendue au `0x08` ; délai de verdict pour `0x08`/`0x09`. Écritures SKS (0x12) et
  scrd derrière `allow_sks` (défaut 0) ; ACK xART derrière `allow_xart_save_ack` (défaut 0).
- `sbiod` : `--upto enroll-j41`, `enroll_j41`, `j41_capture`, `j41_match_pass`, `Verdict::EnrollJ41` ; tests
  `j41_enroll_then_match_frames_pass_the_kernel_gate`, `j41_kernel_refusals` (la porte noyau rejoue chaque trame).
- Tests : sep-proto lib 143, sbiod 27 + 18, sks-setenv 18 + 4, sepd verts ; `tests/replay.rs step5_57` rouge avant ce
  travail (inchangé). `.ko` `2a86ecd7…` (vermagic 7.3.7-1-1-ARCH), sbiod `a881c79d…`.
