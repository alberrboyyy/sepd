# besoins_avant_ack.md — avant d'acquitter les SAVE (mk27) : que faut-il encore prendre à macOS ?

2026-12-20 — sceptique (ALARM, lecture seule : aucun matériel, aucun sudo, aucun outil lancé, rien de commité).
Convention : **VU** = lu dans une trace ou un log du repo (fichier + ligne) ; **DÉDUIT** ; **INCONNU**. Rien ici n'est `vérifié`.
Limite de méthode : je n'ai que la lecture de fichiers texte. Aucun sha de binaire n'a été recalculé ; les contrôles
de ce type sont listés « à faire » (§7).

## 0. Verdict (en tête)

**(a) Lancer mk27 sans session HV préalable.** Il n'y a **rien d'indispensable à prendre à macOS** avant de brûler.

Trois raisons, toutes appuyées sur le repo :
1. **La référence 13.5 avec EP 0x13 pendant login + match existe déjà.** `~/hv-capture-l6/sep.log` (13.5, 16/12,
   `eps=all`, OOL 0x08 + 0x12) et C20/C8/C3/C1 (13.5, `eps=all`) montrent les SAVE, leur ordre par rapport au verdict
   et la forme de l'ACK (§3). La prémisse « on n'a que du 13.7.8 pour l'EP 0x13 » est fausse.
2. **Aucun match sans SAVE n'existe sous macOS.** Chaque `0x09` qui rend un verdict contient un SAVE USER-xART entre
   la requête et la réponse (L6 L2632-2638 ; C20 6/6 ; C8 6/6 ; C3 19/20). Une capture de plus ne fera pas apparaître
   une voie « verdict sans avancer l'époque ». Brûler est le passage obligé, pas un raccourci.
3. **Tout ce qu'une capture donnerait encore est du protocole**, indépendant de l'installation, donc obtenable
   **après** le DFU, pendant la session macOS qui sera de toute façon obligatoire (ré-enrôlement + chaîne keybag).
   Ce qui est propre à cette installation (époque, catacombe, corps keybag) n'a de valeur que pour le rejeu, et on l'a.

À l'inverse, **booter macOS maintenant a un coût certain et un risque** : l'époque B_hv devient périmée (trio + chaîne
keybag + ré-épinglage des sha du script à refaire), et macOS a déjà cessé de booter deux fois après des sessions
natives à SAVE refusé (DFU n° 5 et 6, `dfu_log.md`). Depuis le dernier boot macOS il y a eu 1 SAVE refusé (00:44) et
1 SAVE différé (01:04). On peut perdre l'époque en main sans rien obtenir.

**Ce qui est réellement à faire avant le go** n'est pas côté macOS : sauvegarde (§6.1) et quatre contrôles du
pilote (§7).

---

## 1. Ce que mk27 consomme : tout est-il du même boot ?

| donnée | chemin | origine | même boot B_hv (19/12 23:12) ? |
|---|---|---|---|
| époque xART | `state/store-bhv` (os_uuid 375ac68e, masters 70e938bd / f6d6f5fd) | `state/epoch-20261219-233838`, lu à 23:38 après la capture | oui. Servie 5 fois depuis (23:43, 00:03, 00:17, 00:44, 01:04) : 0 SAVE au boot à chaque fois (journal l.5039-5092) |
| catacombe | `state/catacomb-bhv` (uid_none d8403efc, uid_501 93004f60) | `.cat` copiées sur EFI p8 pendant la session HV | oui. ACK 0x6d à chaque run |
| biolockout | `state/catacomb-bhv/biolockout.bin` (22b758ff) | idem | oui. 0x71 → 0x11 à chaque run |
| chaîne keybag | `~/hv-capture-bit2/ool/000619, 621, 624, 626, 628_12_A.bin` | capture HV, sep.log L679-L703 | oui. 5/5 PARAM 0 aux runs 00:44 et 01:04 |
| corps 0x32 | `~/apfs-keybag-20261218-153900/unwrap_media_key_0x32_body.bin` | **disque, 18/12 — avant B_hv** | non, mais sans conséquence : le blob `a0ef2dcc` est celui que macOS envoie dans B_hv (seq 175 et 407, `hv_bit2_capture_analyse.md` §4), et le 0x32 n'est pas requis pour bit2 (run 00:17) |

Corrige `ETAT.md` (« toutes du même boot ») sur un point : le corps 0x32 date du 18/12. C'est sans effet.

**Il ne manque aucune donnée macOS pour ce run.** Les cinq classes de trames ont déjà été acceptées sur matériel avec
ces fichiers. La seule variable nouvelle de mk27 est l'ACK.

## 2. Ce que mk27 doit attendre — lu dans L6 (13.5, même SEPOS), pas deviné

`~/hv-capture-l6/sep.log`, login puis un match Touch ID réussi :

| moment | L6 | mot | lecture |
|---|---|---|---|
| login | L1045 `> 0x18` → L1051 `0x0228` → L1060 `> 0x70` | | |
| | L1070 | `< 0x13 TYPE 0x01 PARAM 0x59 DATA …0103` | SAVE SEP-master, **0x359 = 857 o : la longueur exacte du SAVE de mk25/mk26** |
| | L1076 | `< 0x13 TYPE 0x06 PARAM 0x7f DATA …0100` | SAVE **locker** (B préfixé d'un UUID 16 o) |
| | L1082 | `< 0x13 TYPE 0x01 PARAM 0x59 DATA …0103` | 2e SAVE SEP-master |
| | L1084 | `< fc 0x70` | la réponse du 0x70 n'arrive qu'après les 3 ACK |
| match | L2632 `> 0x09` | | |
| | L2634 (+143 ms) | `< 0x13 TYPE 0x01 PARAM 0x72 DATA …0004` | SAVE USER-master (0x472 o) **pendant** le 0x09 |
| | L2636, L2638 (+75 ms après) | `< 01/08 PARAM 02`, `< fc 0x09` | notif 0x0208 puis verdict |
| | L2652 `> 0x70` → L2656 SAVE USER → L2658 `< fc 0x70` | | 2e SAVE USER pendant le 0x70 |
| +16 s | L2736-2766 `0x6c 0x37 0x6c 0x37` | 2 SAVE USER dans le 2e `0x37` (L2762, L2764) | ré-export de la catacombe |

Même motif dans C20 (13.5, autre install) : triples L245-249 et L1010-1014 ; match L1721 `> 0x09` → L1723 SAVE →
L1724 ACK → L1728 `< fc 0x09` ; 0x70 L1759-1771 ; `0x6c/0x37` L2143-2181.

Conséquences :
- **Le SAVE du déverrouillage n'est pas un artefact natif** : macOS 13.5 le reçoit au même endroit et à la même
  taille. Cela répond à la question ouverte (c) du journal l.5088, et contredit pour 13.5 la note « login mot de passe
  seul = 0 SAVE » de `j33_savemaster_design.md` §3.
- **Prévision mk27** : après le 0x18, **trois** SAVE (master SEP 857 o, locker TYPE 0x06, master SEP), puis à la passe
  un SAVE USER ~140 ms après `> 0x09`, puis le verdict ~80 ms après l'ACK. Si un 0x70 est envoyé, un SAVE USER de plus.
- **Piège de lecture** : dans DATA, l'octet 1 est le sélecteur (1 = SEP, 0 = USER) et l'octet 0 est l'octet haut de la
  longueur. « Famille …0007 » (C8) et « …0008 » (C20), « …0004 » (L6) sont le même message USER à trois tailles. Ne
  jamais épingler `0x0007`. Le code actuel teste bien `sel & 1` (`sepd/src/lib.rs:34`).
- **Deux explications du silence de mk26 restent confondues**, et mk27 ne les sépare pas (sans importance) : (E1) le
  0x09 émet lui-même un SAVE USER que le SEP ne peut pas envoyer tant que le SAVE n° 1 est en attente ; (E2) le fil
  xART est bloqué. La troisième, « le match dure plus de 6 s », est peu crédible : 220-245 ms sous macOS (L6, C20).
- **Ce qui réfuterait** : tous les SAVE acquittés et `0x09` → `TAG 0xff` (code à noter) ou silence sans SAVE émis.
  Alors le suspect est le jeton ACM (hypothèse B de `match_code1_diff.md`). macOS serait brûlé pour ce résultat ;
  aucune capture préalable n'aurait évité cela (le jeton est lié à la session, non rejouable, hors périmètre).
- Un `match_info_t` à `0xffffffff` (non reconnu) est un **succès de protocole**. Limiter à 2 poses par run : 5 refus
  mènent au verrouillage bio `0x0045` (C3 L5432, C6 L2163).

## 3. Runs suivants, une fois l'époque devenue « Linux »

À chaque boot natif : resservir le store de travail, réimporter la catacombe, 0x71, chaîne keybag, passe.

| donnée | reste valable après l'avance ? | appui | dépend de macOS ? |
|---|---|---|---|
| store xART | oui si `sepd` persiste chaque B avant l'ACK | chaînage natif n=2 (`xart_native_policy.md` J3) sur état vide ; persistance atomique tmp + fsync + rename (`sepd/src/lib.rs:54-63`). Avec un vrai état enrôlé : vu seulement côté macOS (13.7.8, `handler_0x13.md` §6.3) | non |
| catacombe uid 501 | **DÉDUIT oui**, tant qu'aucun `0x37` n'est envoyé | `user_000001f5.cat` identique le 17/12 et le 19/12 (journal l.5015) alors que les masters ont changé (2d2d9329/3d605f15 → 70e938bd/f6d6f5fd) : la catacombe survit à l'avance des masters. Les SAVE liés au ré-export tombent dans le `0x37` (L6 L2760-2766), pas avant | non pour la garder ; **oui pour en créer une** (enrôlement, §5) |
| biolockout HRLB | **INCONNU** | macOS le réécrit à chaque login (0x70 ×2, L6 L1060/L1090) et à chaque match ; le fichier a changé entre le 17/12 et le 19/12. Personne n'a servi un HRLB ancien | non : le 0x70 n'a pas d'entrée, la réponse (0x69 o) est sur EP 0x08 |
| chaîne keybag | **DÉDUIT oui** | aucun `copy_keybag` (TAG 0x02) dans tout `~/hv-capture-bit2/sep.log` : macOS ne réexporte pas le keybag au login, il recharge donc le même fichier au boot suivant alors que les masters ont avancé. Non contrôlé au sha (§7) | non pour la rejouer. Le fichier lui-même vient du volume Data (illisible depuis Linux) : s'il devenait invalide, seule une capture HV le redonnerait. Repli natif déjà joué : keybag créé nativement (J32) |
| corps 0x32 | oui (disque, stable) ; facultatif | run 00:17 | non |

Points durs :
- **Le premier match réussi change l'état USER-xART sans retour.** Si le HRLB servi au boot suivant est refusé (bit2
  non levé, ou 0x71 en erreur), on ne sait pas rattraper. Parade proposée : dans mk27, après le verdict, jouer la suite
  macOS `0x1f 0x22 0x0b 0x70 0x21` et **enregistrer la réponse du 0x70** pour le 0x71 du boot suivant. C'est une trame
  jamais émise en natif (classe neuve, donc go d'Albert) et une variable de plus après le verdict, pas avant. À
  l'appelant de trancher entre « une seule variable » et « continuité ».
- **Ne pas envoyer `0x6c/0x37` tant qu'on ne sait pas persister la catacombe rendue.** Le format existe en 13.5
  (C11, `0x6c` en lecture complète ; entrée 0x18 o, uid en tête d'après `messages.md` l.1053).
- Après le premier ACK, `state/store-bhv` est mort (périmé). Le store avancé est l'**unique** copie valable : copie
  datée après chaque run, et une copie hors du Mac.

## 4. Ce qu'on ne sait pas du match, et ce qu'une capture macOS apporterait

| question | déjà dans le repo ? | une capture de plus aide ? |
|---|---|---|
| SAVE/ACK pendant login et match en 13.5 (ordre, nombre, forme) | **oui** : L6, C20, C8, C3, C1 (§2) | non |
| contenu B des SAVE | non (OOL 0x13 jamais tracé pendant un match) | non : scellé, opaque, propre à l'époque |
| match réussi avec jeton, suite `0x1f/0x22/0x0b/0x70/0x21` | **oui** : 34 verdicts positifs, dont L6 et C20 en 13.5 | non ; le jeton n'est pas rejouable |
| écart 13.5 / 13.7.8 (`0x28` dans la passe) | **oui** : 36 passes 13.5 sans `0x28` (`match_code1_diff.md` §3) | non. Le 13.7.8 ne sert de référence que pour l'enrôlement |
| auto-match sans jeton, opcode `0x0A` | **non** : 0 occurrence, 87 `0x09` tous clients | peut-être. C'est le seul vrai trou. Mais on ne sait pas le provoquer (à l'écran verrouillé, le match client `0x89` tourne déjà et l'auto-match ne démarre pas, `match_relay_spec.md` §8.3), et son utilité dépend d'un échec de mk27. Les variantes natives existent déjà (`M06_POSTPONE`, `M06_UID` de mk25) et ne demandent pas macOS |
| déverrouillage d'app | non en 13.5 | faible : autre jeu de flags, toujours avec jeton |
| enrôlement 13.5 | non (13.7.8 seulement : ENR, 2F, reuse-enroll-fresh) | oui pour l'ordre des opcodes 13.5 ; non pour le mur ACM (§5). Gratuit au prochain DFU |

## 5. Enrôlement sans macOS

- Mur connu : `0x03 commandStartEnroll` exige un CredentialSet ACM de 16 o non nul, sans chemin token-less
  (`match_relay_spec.md` §7.6 point 3). Côté keystore la voie est ouverte (`kc_wrap` classe 7 accepté, mémoire
  `native-kcwrap-enroll-open`). Créer le jeton demande une session de login macOS (mémoire `acm-wall`).
- Une capture d'enrôlement 13.5 donnerait la séquence 13.5 et le nombre de SAVE ; elle **ne donne pas** de jeton
  réutilisable. Elle ne lève donc pas le mur.
- Conséquence à dire franchement : **tant que ce mur tient, Touch ID sous Linux dépend d'un enrôlement fait sous
  macOS**, donc d'un cycle DFU → macOS → capture → natif à chaque fois que la chaîne native casse ou qu'on veut un
  autre doigt. mk27 ne change rien à cela.
- La capture d'enrôlement 13.5 est **gratuite au prochain DFU** : l'enrôlement est à refaire sous macOS de toute
  façon ; il suffit de le faire sous hyperviseur (déjà fait en 13.7.8).

## 6. Coût d'une capture, et la session HV unique (à faire APRÈS le prochain DFU, pas avant mk27)

Coût d'un boot macOS aujourd'hui : époque + catacombe + chaîne keybag périmées ; `.cat` par EFI p8 ;
`dump_apfs_ro.py` ; `build_epoch_store` ; rapatriement ; ré-épinglage de 12 sha dans le script (donc script modifié) ;
bascule de configuration m1n1 (Albert) ; plus le risque que macOS ne boote plus (§0).

### 6.1 Indispensable avant mk27 (pas côté macOS)
- `git push` (les `logs/2026121x…` sont non suivis : décider ce qui est gardé).
- **Image LUKS à froid depuis Fedora + sha256 identiques** (`dfu.md` §1). Après un SAVE acquitté, le sélecteur de
  démarrage a déjà cessé de fonctionner deux fois (DFU n° 1 et 6) : il peut ne plus être possible de démarrer Fedora
  pour faire l'image. Passer par le sélecteur ne périme pas l'époque (5 boots ALARM par ce chemin depuis B_hv, 0 SAVE
  au boot). Je ne peux pas voir d'ici si une image récente existe sur le PC : à contrôler. La dernière citée au
  journal date du 09/12, avant la reconstruction de `~/kbuild`.

### 6.2 EXPÉRIENCE HUMAINE — session HV unique, au prochain DFU
À fusionner avec l'étape 7 de `dfu.md` §5 (ne pas enrôler dans l'assistant macOS ; enrôler sous HV).

```
RUN_GUEST_EXTRA="-C 02" SKIP_CHAINLOAD=1 M1N1TIMEOUT=60 \
SEP_EPS=0x08,0x12,0x13 SEP_OOL_EPS=0x08,0x12 SEP_OOL_BYTES=0x8000 SEP_OOL_SPLIT_DIR=1 \
TRACE_TIMEOUT=2700 LIVE_EPS=0x08 ./tools/boot_and_trace.sh hv-13_5-finale
```
`0x13` en mots seulement (pas d'OOL : B scellé, inutile). `tools/mark.sh` à chaque étape.

| t | action (Albert) | ce qu'on en tire |
|---|---|---|
| 0 | boot jusqu'à la fenêtre de login | init sbio, imports |
| +3 min | login mot de passe ; **attendre 90 s** | chaîne keybag `0x03…0x18` de l'époque, triple SAVE |
| +5 | Réglages → Touch ID : enrôler 1 doigt ; attendre 30 s | **enrôlement 13.5** (jamais capturé), SAVE associés |
| +9 | verrouiller (Ctrl-Cmd-Q), bon doigt ; attendre 30 s | match 13.5 de l'install, `0x6c/0x37` |
| +11 | verrouiller, mauvais doigt ×2 (pas 5), puis bon doigt ; attendre 30 s | refus puis succès |
| +13 | verrouiller, laisser l'écran s'éteindre, **appuyer** sur le bouton Touch ID avec le doigt enrôlé | tentative d'auto-match : chercher `TYPE=0x0a` et un `0x06` de 0x97. Résultat incertain |
| +15 | un déverrouillage d'app (panneau Mots de passe) | flags hors unlock |
| +17 | **attendre 60 s après le dernier match**, puis copier `/Library/Catacomb/<UUID>/*.cat` vers EFI p8, démonter l'EFI | la `.cat` est réécrite ~16 s après chaque match réussi (L6 L2736) : copier trop tôt donne une catacombe périmée |
| +20 | `tools/stop_capture.sh` ; ne plus booter macOS | |

Ensuite sous ALARM : `sudo tools/dump_apfs_ro.py`, `analysis/build_epoch_store.py --capture … --catacomb …`.
À rapatrier : `sep.log`, buffers EP 0x08 (A et B), buffers **A** EP 0x12. **Ligne rouge : aucun buffer B (réponse)
EP 0x12** (clés en clair possibles). Les `0x06` contiennent le jeton ACM : hors repo, jamais affiché (longueur + sha8).

Si mk27 donne un verdict sans jeton, les lignes +13 et +15 deviennent inutiles.

## 7. Contrôles avant le go (hors matériel, pour le driver ou l'analyste)

1. **Fenêtre d'ACK.** N'acquitter qu'après `LOCKSTATE T3 = 0x0228`. Un SAVE avant (au boot, avant l'import 0x6d)
   signifie époque périmée : l'acquitter fabriquerait une époque neuve où la catacombe serait refusée, et macOS serait
   brûlé pour rien. Dans ce cas : Halt sans ACK, comme aujourd'hui.
2. **Liste des connus sur 0x13 sous ACK** (règle « protocole avant de répondre ») : SAVE master SEP, **SAVE locker
   TYPE 0x06** (UUID possiblement absent du store : L6 montre des lockers de 0x150, 0x15d, 0x17f o), SAVE master USER,
   plus FETCH, `0x07`, `0x1d` déjà servis. Rien d'autre dans L6 ni C20.
3. **Ré-entrance.** Le SAVE USER arrive **entre** `> 0x09` et `< 0x09`. Vérifier dans `sep_native.rs` que l'EP 0x13
   est servi (remise à `sepd`, écriture, ACK) pendant qu'une transaction GT est en attente, et que le délai de 6 s
   couvre l'écriture disque. Idem pendant le 0x70. Je ne l'ai pas vérifié dans le code.
4. **Store de travail** = copie de `store-bhv`, jamais l'original ; copie datée du store avancé en fin de run.
5. Contrôle de confort : comparer le blob keybag (@0x64, 0x5cc o) des `load_keybag` de `~/hv-capture-l4` et
   `~/hv-capture-l6` (même install, deux boots) avec `analysis/sks_body_diff.py`. Identiques ⇒ le corps `0x03` survit
   à l'avance des masters (§3). Ne change pas la décision.

## 8. Classement

| besoin | classe |
|---|---|
| image LUKS à froid + sha, push | **indispensable avant de brûler** |
| contrôles 1 à 4 du §7 | **indispensable avant de brûler** |
| décision sur le 0x70 après verdict (§3) | utile, peu cher |
| contrôle 5 du §7 ; diff des deux `.gl` déjà sur disque (`state/epoch-20261217-233508` vs `-20261219-233838`) pour l'étape A de `xart_save_writeback.md` | utile, peu cher, sans macOS |
| enrôlement 13.5 sous HV, auto-match `0x0A`, déverrouillage d'app | utile, **gratuit au prochain DFU**, pas avant |
| nouvelle trace 13.5 avec EP 0x13 (login, match) | **inutile** : L6, C20 |
| match réussi sous HV pour le jeton ou la suite post-verdict | **inutile** : 34 dans le corpus, jeton non rejouable |
| capture pour l'écart 13.5 / 13.7.8 | **inutile** : 36 passes 13.5 |
| recapture de la chaîne keybag ou du trio | **inutile** : en main, cohérents, éprouvés |
| deux boots macOS propres pour le diff `.gl` | **inutile** : deux époques de la même install sont déjà sur disque |
| buffers de réponse EP 0x12 | exclus (ligne rouge) |

## 9. Ce qu'on perd en choisissant (a)

- Toute observation de macOS sur cette installation jusqu'au DFU. Perte réelle : seulement l'essai d'auto-match
  (`0x0A`), qui se reporte.
- La propriété « macOS intact » (Route B). C'est la décision prise ; et le §0 point 2 montre qu'aucun verdict n'était
  possible en la gardant.
- Le filet en cas de casse de la chaîne native au boot suivant (HRLB ou catacombe refusés, store abîmé) : il n'y aura
  pas de retour par macOS sans DFU complet et ré-enrôlement (une demi-journée, `dfu.md` §5).
- Une donnée de plus sur la cause des DFU (macOS boote-t-il après un SAVE refusé puis un SAVE différé ?). Accessoire.
