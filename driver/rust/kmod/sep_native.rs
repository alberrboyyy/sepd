// SPDX-License-Identifier: GPL-2.0
//! sep_native : pilote plateforme Rust hors arbre du SEP (j314c / t6001), option (b) de
//! `docs/driver_rust_design.md` §2 : il se lie au nœud distinct `j314c,sep-native` créé à chaud par
//! `driver/linux/sep_native_ovl.ko`, jamais au nœud `apple,sep` (qui reste `disabled`, donc `apple_sep`
//! intégré au noyau ne se lie pas).
//!
//! Au probe : prend la mailbox `mbox`, la région réservée `sepfw`, les manifestes du nœud `apple,sep`
//! d'origine, construit la shmem (DMA cohérent, DART du SEP via `iommus`), journalise tout ce qu'il a
//! trouvé, et **s'arrête là** tant que le paramètre `allow_boot` vaut 0 (défaut).
//!
//! Avec `allow_boot=1` : séquence de boot de m1n1 `proxyclient/m1n1/hw/sep.py` `SEP.boot()` (la séquence
//! éprouvée, et non celle de `drivers/soc/apple/sep.rs`) : GET_STATUS→0x66, BOOT_TZ0→0x69 puis 0xD2,
//! GET_STATUS→0x66, BOOT_IMG4 + SET_SHMEM→0x6A, démapping du firmware. Puis il **écoute seulement** :
//! annonces de découverte 0xFD (table nom→EP) et messages spontanés connus. Tout message inattendu → état
//! `Halted` définitif.
//!
//! Avec `allow_xart=1` (exige `allow_boot=1`) : ouverture de l'EP 0x13 `xarm` par le CNTL (SECMODE 0x14, puis
//! tampons A/B de 0x8000 : 0x04/0x02/0x05/0x03, chacun attendant son ack), comme `pending/sep_native_persist.sh`,
//! puis `/dev/sep_native` : le démon `sepd` lit les requêtes 0x13 (avec la copie du tampon B) et soumet des
//! réponses typées ; le noyau ne garde AUCUN store ni politique, il vérifie chaque réponse contre la requête en
//! attente (`xart_gate::check_reply` : même TAG, TYPE/PARAM/DATA permis, longueurs) avant de l'envoyer.
//! Les SAVE (0x01/0x06) ne sont acquittés que si `allow_xart_save_ack=1` ; sinon un SAVE reçu → `Halted`.
//!
//! Avec `allow_sbio=1` (exige `allow_xart=1`) : une fois `sbio` annoncé en 0x08 (après le scellement xART) et le
//! xART calme (aucune requête en attente, aucun trafic 0x13 depuis 2 s), ouverture de 0x08 par le CNTL (A8/B8 de
//! 0x4000 : 0x04/0x02/0x05/0x03, PARAM 0x08, sans 2e SECMODE), puis UNE poignée `> EP 0x08 TAG 0xfc TYPE 0x73`
//! (gt_packet capturé sous macOS, embarqué à la compilation), écoute 6 s, dump de B8 et verdict VIVANT/MUET
//! (`docs/j3_sbio_open.md`). Rien d'autre n'est jamais envoyé à 0x08 ; rien n'est jamais envoyé à 0x12 (sks).
//!
//! Avec `allow_sks=1` (J7a, exige `allow_sbio=1 sbio_open=1 allow_sbio_relay=0`, `docs/sks_native_plan.md` §4) : après
//! l'ouverture précoce de 0x08, ouverture CNTL SEULE de skdl (0x17, A=B=0x4000), sks (0x12, A=B=0x8000) et scrd (0x0a,
//! A=B=0x4000), dans cet ordre (c12), chacun seulement une fois annoncé en 0xFD au bon numéro avec les tailles attendues
//! ET son annonce 0x1d acquittée ; puis écoute passive 10 s (mots journalisés, dumps de B, jamais de réponse), puis le
//! 0x73. **Aucun mot n'est jamais envoyé AUX EP 0x17/0x12/0x0a** (porte d'envoi) : ni ping skdl, ni RPC sks.
//!
//! Avec `allow_sks=2` (J9a, mêmes exigences que 1, `docs/sks_native_plan.md` §6) : comme 1, mais une fois skdl, sks
//! et scrd ouverts, `/dev/sep_sks` (créé au probe) accepte UNE requête `get_capabilities` de 0x64 o écrite par l'espace
//! utilisateur (`sks_getcap`), contrôlée par `sks_ipc::check_getcap` (champs constants, condensé SHA-256/16 recalculé,
//! cdhash = zéros ou SHA-1 de l'uniqueid) ; elle est copiée dans A12 et UN SEUL mot part vers 0x12 :
//! `TAG 0x4d TYPE 0x01 PARAM 0 DATA 0x00640000` (porte `sks_ipc::GetcapGate`). Écoute 10 s : la réponse (TAG bit 7,
//! TYPE 0x01) est journalisée avec un instantané de B12 (0x80 o), jamais répondue ; « VERDICT sks getcap : RÉPONDU /
//! SILENCE / ERREUR / NON ENVOYÉ » ; `read` de /dev/sep_sks rend ce résultat. Puis le 0x73 comme 1. Aucun autre mot
//! vers 0x12, aucun vers 0x17/0x0a.
//!
//! Avec `allow_sks=3` (J9b, mêmes exigences que 1, `docs/sks_native_plan.md` §7) : comme 2, puis une SECONDE
//! transaction SKS, `set_env` (TAG 0x2a), seulement une fois que la réponse 0xcd du get_capabilities est arrivée et a
//! négocié la v2 (theirs = 2). /dev/sep_sks accepte alors une 2e écriture de 0x470 o (`sks_setenv`, en-tête v2),
//! contrôlée par `sks_setenv::check_setenv` (constantes d'en-tête et de blob — version de structure 1, mode 4, 0x400 o
//! réservés nuls, état 0, u64 1 ; `cpx-encryption-mode` contextuel ; condensé SHA-256/16 v2 recalculé ; forme du
//! cdhash) ; copiée dans A12, relue, puis UN SEUL mot `TAG 0x2a TYPE 0x02 PARAM 0 DATA 0x04700000` (porte
//! `sks_setenv::SetenvGate`). Écoute : la réponse (TAG bit 7, TYPE 0x02) → instantané de B12, verdict « VERDICT sks
//! setenv : ACCEPTÉ (état …) / ERREUR / SILENCE / NON ENVOYÉ ». `read` de /dev/sep_sks rend alors l'enregistrement
//! get_capabilities SUIVI de l'enregistrement set_env. Puis le 0x73 comme 1. Aucun autre mot vers 0x12/0x17/0x0a.
//!
//! Avec `allow_sks=4/5/6` (après getcap+set_env, en SAUTANT les perform_operation) : 4 (J9c) = UN `null_d_key` ;
//! 5 (J10, `docs/sks_native_plan.md` §9) = `create_keybag` (TAG 0x01, TYPE 0x03) PUIS `make_system_keybag` (TAG 0x0d,
//! TYPE 0x04), le noyau insérant dans le 2e le handle rendu par le 1er ; 6 (J11 PIVOT, §10) = UN SEUL
//! `make_system_keybag` STANDALONE (TAG 0x0d, **TYPE 0x03**, 3e transaction), en sautant AUSSI `create_keybag` : le
//! `loaded_handle` (0x60) et `handle_y` (0x58) deviennent des entrées userland (pas de handle préalable à insérer —
//! INCONNU, testé à 0), aucun `finalize` ni recalcul de condensé côté noyau. Verdict « marqué system (PARAM 0) / REFUS
//! (PARAM …) / handle si rendu ». Dans tous ces cas, `read` de /dev/sep_sks rend la suite des enregistrements et rien
//! d'autre n'est envoyé à 0x12/0x17/0x0a ; puis le 0x73.
//!
//! Avec `allow_sks=7` (J12, `docs/sks_native_plan.md` §11) : comme 5 (getcap+set_env, en SAUTANT perform_operation,
//! null_d_key ET create_keybag), mais on émet `load_keybag` (TAG fil 0x03, TYPE 0x03, 0x74 o, uuid 16 o à OOL 0x64)
//! à la place de create_keybag ; si la réponse est TAG 0x83 PARAM 0, on lit le handle rendu à OOL B +0x58 (DÉDUIT)
//! et on le pose dans `make_system_keybag` CHAÎNÉ (TAG 0x0d, TYPE 0x04, le noyau `finalize` + recalcule le condensé),
//! exactement comme allow_sks=5. Sinon (PARAM ≠ 0) on s'arrête : verdict REFUS load_keybag, rien d'autre vers 0x12.
//! Verdicts : « load_keybag : handle=0x… (PARAM 0) / REFUS (PARAM …) » et « make_system_keybag : marqué system / REFUS ».
//!
//! Avec `allow_sbio_bio=1` (exige `allow_sbio_params=3`) : E-ENROLL-START (J6a, `docs/j6_enroll_match_protocol.md`
//! §6) — après la dernière étape de la 2e passe (2e 0x63), UN seul `0x03` commandStartEnroll, charge FIXE de 68 octets
//! à zéro (`sbio_gate::ENROLL_INDATA_MIN`, contenu réel inconnu), puis ÉCOUTE seule : la réponse au 0x03 (quelle
//! qu'elle soit) et tout mot sbio ultérieur sont remis tels quels (mot + instantané de B8) à /dev/sep_sbio, sans
//! jamais répondre, sans Halted ; plus aucune commande n'est admise. Silence de 6 s après le 0x03 → écoute aussi.
//!
//! J17 (`docs/sks_native_plan.md` §J17, « prêt pour l'enrôlement ») : SEULE combinaison autorisée de l'identité et du
//! relais capteur — `allow_sks=9` + `allow_sbio_relay=1` + `allow_sbio_params=3` (+ `allow_sbio_bio=0`). `run_sbio`
//! ouvre 0x08, exécute la chaîne d'identité (`run_keystore` : getcap, set_env, create_keybag, copy_keybag,
//! make_system_keybag, EP 0x12) PUIS envoie le 0x73 et sert le relais d'init capteur (EP 0x08, liste blanche
//! `allow_sbio_params=3`) : identité d'abord, capteur ensuite, deux EP disjoints dans le même boot. Aucun `0x03`,
//! aucun doigt : on s'arrête au repos final de macOS. make_system peut déclencher un SAVE xART (persistance de
//! l'identité, classe `xart_gate`).
//!
//! J18 (`docs/sks_native_plan.md` §J18, « sonde d'enrôlement ») : J17 + `allow_sbio_bio=1`. Seule combinaison où
//! `allow_sbio_bio` est admis avec `allow_sks`. Après l'identité et l'init capteur, le relais émet le MÊME unique
//! `0x03` commandStartEnroll que J6a (charge fixe 68 o à zéro, hypothèse) puis écoute seule, avec un doigt posé lors de
//! l'écoute (session humaine). Le pilotage RÉEL de l'enrôlement (boucle 0x23/0x06/0x65/0x07/0x28/0x08 ×7, export 0x6c,
//! liaison keybag kc_wrap) reste INATTEIGNABLE : 0x06 (nonce par verrou) et 0x28 sont des charges INCONNUES que la
//! porte n'émet jamais (`bio.rs`, `docs/messages.md` §B/§C-bis). J18 est donc une OBSERVATION, pas un enrôlement.
//!
//! J19 (`docs/sks_native_plan.md` §J19, « déverrouillage natif du keybag », OFFLINE) : `allow_sks=10` (A1) et
//! `allow_sks=11` (A2). Les deux rejouent la chaîne d'identité COMPLÈTE de 9 (getcap, set_env, create_keybag,
//! copy_keybag, make_system_keybag), puis déverrouillent NOTRE keybag natif SANS FileVault : A1 émet un seul
//! `change_lock_state`(TAG 0x04, cible 0 = UNLOCK) = replay BYTE-EXACT de l'unlock macOS capturé (VU 001769) : corps
//! identique à make_system (handle_y u64 @0x58, neg_uid u32 @0x60 = handle keybag), cible 0 @0x64, blob = short name
//! @0x68, SANS credential ni secret posé ; A2 pose d'abord un secret S (`change_secret`, TAG 0x07, S = octets userland
//! bruts — 0x07 jamais capturé, layout INTERPRÉTÉ) PUIS émet le MÊME `change_lock_state` qu'A1 (le secret S ne vit que
//! dans le change_secret précédent). Le succès = NOTIFICATION `< TAG 0x00` (déverrouillage). PURE identité+keystore :
//! JAMAIS combiné au relais capteur ni à `allow_sbio_bio` (fail-closed au probe). `change_secret`/`change_lock_state`
//! peuvent déclencher un SAVE xART. Les grilles d'octets sont `source: kext` (sks_keybag_unlock.md §6/§7), 0x04 est VU
//! sur le fil (capture 001769), la sérialisation fil 0x07
//! est INTERPRÉTÉE (jamais capturée) ; rien n'est `vérifié`.
//!
//! J-match (`allow_sks=20`, `docs/TODO.md` P0 « unlock natif PUIS passe de match ») : rejoue EXACTEMENT la chaîne
//! keystore J19-A1 de 10 (identité + `change_lock_state` A1 UNLOCK, SANS change_secret, mêmes 6 enregistrements que
//! 10/17) sur EP 0x12, PUIS — comme J26 (17) — admet le relais capteur, mais SANS la sonde 0x03 (`allow_sbio_bio=0`).
//! Exige `allow_sbio_relay=1 allow_sbio_params=3 allow_sbio_bio=0 allow_catacomb=1 allow_sbio_match=1`. Après le 0x73,
//! le relais joue les deux passes macOS, puis les deux imports `0x6d` LoadCatacomb (allow_catacomb), puis la passe
//! `MATCH_SEQUENCE` (allow_sbio_match) — EXACTEMENT le run de match `allow_sks=0`, mais PRÉCÉDÉ du déverrouillage natif
//! du keybag, pour tester si lever le bit2 natif débloque le verdict `0x09` (aujourd'hui code SEP 1). Aucun 0x03, aucun
//! change_secret ; la chaîne EP 0x12 est octet-pour-octet celle de 10. `change_lock_state` peut déclencher un SAVE xART
//! (filet : `allow_xart_save_ack=0` → Halt sur tout SAVE ; J24/J25 ont montré que l'unlock A1 est SANS SAVE). Rien
//! n'est `vérifié` ; classe d'écriture jamais testée sur matériel (1er run = go Albert, doigt = Albert).
//!
//! J32 (`allow_sks=21`, `docs/hypotheses.md` « Revue sceptique — D2 bit2 vs liaison-gabarit », 2026-12-12) : la MÊME
//! combinaison que J-match (20) — relais capteur + catacombe + match, SANS 0x03 — et la MÊME chaîne EP 0x12 identité +
//! `change_lock_state` A1 UNLOCK (octet pour octet celle de 20/10), mais dans l'ORDRE INVERSÉ. Après le 0x73, le relais
//! joue les deux passes macOS PUIS importe les deux `0x6d` LoadCatacomb (T0 : lockState uid 501 révélé), PUIS SEULEMENT
//! la chaîne EP 0x12 est lancée (`run_keystore_deferred`, fil du probe, qui attend `cat_done >= CATACOMB_IMPORTS`) et
//! déverrouille notre keybag (T1), PUIS la passe `MATCH_SEQUENCE` (la porte de match attend `sks_cls == Done`). But :
//! comparer les notifs lockState uid 501 DÉJÀ journalisées à T0 puis T1, pour distinguer D2-bit2 de la liaison-gabarit
//! (mur « code 1 », `docs/match_code1.md`) au lieu d'inférer D2 du seul `0x09`. Ni le 0x73 ni l'import catacombe ne
//! dépendent de l'EP 0x12 (le run `allow_sks=0`, 8× sur matériel, les fait sans jamais toucher 0x12) ; macOS charge la
//! catacombe au boot avant le déverrouillage du keybag au login : AUCUNE contrainte VU n'impose l'EP 0x12 avant la
//! catacombe. INCONNU (jamais testé) : ouvrir skdl/sks/scrd et jouer l'identité APRÈS que le capteur est vivant. Même
//! filet que 20 (`save_ack=0` → Halt sur tout SAVE). Rien n'est `vérifié` ; classe d'écriture jamais testée sur matériel
//! (1er run = go Albert, doigt = Albert, power-cycle = Albert).
//!
//! allow_sks=25 (mk25, `pending/mk25_match_variants_go.sh`) : EXACTEMENT le niveau 24, plus les variantes du paramètre
//! `match_variant` (0 par défaut = comportement 24), activables une par une : bit0/1/2 = forme du 0x06 (`+0x04`
//! postpone = 1, uid 0xffffffff, matchFlags 0x01 — `docs/match_relay_spec.md` §8 ; la porte n'admet QUE la forme déclarée,
//! toujours token-less), bit3 = passe sans 0x28 (`docs/match_code1_diff.md` §3), bit4 = chaîne keybag de login rejouée
//! sur EP 0x12 après le 0x71 (0x03 0x0d 0x05 0x04 0x18, `sks_keybag::KBC_*`, arrêt à la 1re PARAM ≠ 0 puis passe de match
//! refusée ; jalon « LOCKSTATE T3 »). `allow_xart_save_ack=0` exigé au probe. Toute réponse EP 0x12 pouvant porter une clé
//! (0x32, load_keybag, fv_unwrap_vek, chaîne keybag) est CAVIARDÉE à la réception (`redact_b12`). Jamais joué sur matériel.
//!
//! `xart_save_policy` (mk26, `pending/mk26_save_deferred_match_go.sh`) : 0 (défaut) = comportement historique exact (SAVE
//! reçu + `allow_xart_save_ack=0` → `Halted`). 1 = SAVE « DIFFÉRÉ » : le SAVE n'est NI acquitté NI répondu (aucun mot
//! vers 0x13 pour lui), il n'est PAS mis en file pour `sepd` (donc jamais persisté : `sepd` ne le voit pas), B13 n'est pas
//! copié (seuls longueur + sha256/8 sont journalisés), il est compté ; le noyau reste `Running` et continue de servir
//! 0x08, 0x12 et les AUTRES requêtes 0x13 (FETCH, 0x07, 0x1d : lecture seule du store). Plafond
//! `xart_gate::MAX_DEFERRED_SAVES` (8) : le suivant → `Halted`. Admis seulement avec `allow_sks=25` (ou 27, J36) et
//! `allow_xart_save_ack=0` (refus au probe sinon). Ce que fait le SEP d'un SAVE jamais acquitté est INCONNU (jamais joué).
//! 2 (mk27, `pending/mk27_save_ack_match_go.sh`, `docs/xart_ack_match_plan.md`) = « acquitter, époque Linux » : SEULE valeur
//! qui admet `allow_sks=25` AVEC `allow_xart_save_ack=1` (refus au probe hors de cette combinaison). Les SAVE suivent le
//! chemin éprouvé J3..J8 (file du démon, `sepd` persiste dans SON store puis acquitte) ; chaque SAVE est journalisé à la
//! réception (« SAVE xART REÇU #n » : mot, TAG, TYPE, sélecteur, longueur, sha256/8 de B13) et à l'ACK (« SAVE acquitté
//! #n »), jamais son contenu. Dans ce mode seulement : le `0x09` attend `RELAY_VERDICT_TIMEOUT_MS` (60 s) par mot au lieu
//! de 6 s, et une réponse `0x09` déjà complète reste lisible par `sbiod` même si le noyau passe `Halted` juste après (mot
//! inattendu). Dans tous les modes, la réponse au `0x09` est résumée dans dmesg dès son dernier fragment (« VERDICT 0x09 » :
//! TAG, longueur, uid à +0x00 si 0xca2 o, reste = longueur + sha256/8). Époque macOS + ACK natif : JAMAIS joué.
//! Fenêtre d'ACK (policy 2) : un SAVE n'est remis au démon qu'APRÈS une notification lockState uid 501 de PARAM 0x02
//! (0x02xx, fin de la chaîne keybag) ; un SAVE plus tôt = époque périmée → `Halted` sans ACK (`xart_gate::save_window_ok`).
//! Ré-entrance : pendant qu'une commande du relais attend sa réponse (`relay_cmd` dort sur `cv`, verrou `core` relâché),
//! le work met en file les requêtes 0x13, `sepd` les lit (`read_iter`), persiste, et `submit_reply` envoie l'ACK
//! (`send_running` admet 0x13 dès `xart_open`, sans regarder l'état de sbio) : c'est le cas du SAVE USER-xART que le SEP
//! émet entre `> 0x09` et `< 0x09` (macOS L6 : +143 ms, verdict 75 ms après l'ACK).
//! `match_variant` bit5 (policy 2 seulement) : UN `0x70 SaveBioLockoutRecord` (requête vide, cadrage VU
//! `~/hv-capture-bit2/ool08/000640_08_A.bin`) admis après le « VERDICT 0x09 » ; réponse attendue `HRLB` 0x69 ou 0x7e o, 60 s par
//! mot ; `TAG 0xff` toléré (journalisé), silence → `Halted` ; rien de tout cela ne touche au verdict déjà journalisé.
//!
//! mk28 (`pending/mk28_multipass_go.sh`, `docs/multipass_plan.md`) : `match_passes=N` (défaut 1 = comportement mk27 exact,
//! plafond `sbio_gate::MATCH_PASSES_MAX` ; N > 1 seulement avec allow_sks=25 + xart_save_policy=2) admet jusqu'à N passes
//! de match dans la session. `match_variant` bit6 (policy 2) = fin de passe macOS après chaque verdict (`0x1f`, `0x22`,
//! [`0x0b`], `0x70`, et `0x21` seulement après une notification `< TAG 0x03` : le noyau l'attend `BGOPS_WAIT_MS`, sinon
//! EAGAIN sans rien envoyer) ; sans bit6 la fin de passe reste `0x0b 0x70`. Chaque passe repasse par la même porte
//! (`check_match_v`, 0x06 token-less exact). Le `0x23` d'une passe suivante est REFUSÉ sans rien envoyer et sans Halted
//! (EPERM, ligne « PASSE k/N REFUSÉE », refus définitif) si : N atteint, fin de passe incomplète, ou lockState uid 501
//! hors 0x02xx / avec un bit de verrouillage biométrique (0x0045 sous macOS). Budget de SAVE = `save_budget(N)`.
//! Une passe sans verdict ne peut pas être suivie d'une autre. Rien de ceci n'est `vérifié`.
//!
//! allow_sks=24 (bit2 puis match, `pending/mk24_bit2_match_go.sh`, `docs/hv_bit2_capture_analyse.md` §6.2) : la combinaison
//! de 21/22 (relais capteur + 2 imports `0x6d` + passe de match, SANS 0x03), mais la chaîne EP 0x12 DIFFÉRÉE est celle de
//! 23 (getcap, set_env, `unwrap_media_key` 0x32 avec u64 @0x58 = 1 imposé par `check_media_frame`). Jalons journalisés
//! « BIT2 T0/T1/T2 » (dernière notif lockState uid 501) : T0 après les imports, T1 après la chaîne EP 0x12, T2 après UN
//! `0x71` LoadBioLockoutRecord (blob `HRLB` 0x69 ou 0x7e o, une trame gt, `sbio_gate::check_biolockout`) admis entre la chaîne et
//! la 1re étape de match. `bit2_steps` (défaut 0) : bit0 = envoyer le 0x32, bit1 = admettre le 0x71 — pour départager
//! 0x32 vs 0x71 sans rebuild. La réponse du 0x32 (media-key EN CLAIR si PARAM 0) n'est JAMAIS journalisée ni remise à
//! l'espace utilisateur : seuls longueur, octets non nuls et sha256/8 (`sks_keybag::redact_reply`). Classe 0x71 jamais
//! émise en natif : 1er run = go Albert, doigt = Albert, power-cycle = Albert.
//!
//! allow_sks=27 (J36, `pending/j36_native_enroll_gate.sh`, `docs/native_enroll_gate_j36.md`) : 2e temps de J35, ordre
//! DIFFÉRÉ comme 23 (0x73 + 2 passes capteur, PUIS chaîne EP 0x12 de J35 terminée par UN verify_secret 0x8c à credential
//! de test, PUIS — seulement si PARAM 0 — UN 0x03 uid 1000 + même credential, `allow_sbio_bio=3`, écoute seule). Exige
//! `xart_save_policy=1` et `allow_xart_save_ack=0` : un SAVE n'est jamais acquitté ni persisté. Joué une fois (J36,
//! 2026-12-21 : verify_secret 0x8c PARAM −1, 0x03 non envoyé).
//!
//! allow_sks=28 (J37, `pending/j37_native_enroll_gate.sh`, `docs/native_enroll_gate_j37.md`) : même ordre différé que 27,
//! mais la chaîne EP 0x12 enchaîne : verify_secret 0x7c (J35, 7e transaction) → SI PARAM 0 : scrd INIT + ContextCreate
//! uid 1000 sous l'enveloppe macOS (TAG 1, VU trace ENR) → verify_secret 0x8c (8e transaction) dont le credential est le
//! handle 16 o rendu par ContextCreate (substitué par le noyau, jamais journalisé ni rendu à l'espace utilisateur) ou, si
//! ContextCreate échoue, le credential de test J36 → SI PARAM 0 : UN 0x03 uid 1000 avec le MÊME credential (substitué
//! de même). Mêmes exigences que 27 (`xart_save_policy=1`, `allow_xart_save_ack=0`). Joué une fois (J37, 2026-12-21 :
//! ContextCreate TAG 1 SUCCÈS, 0x8c avec le handle PARAM −1, 0x03 non envoyé).
//!
//! allow_sks=29 (J38, `pending/j38_native_enroll_gate.sh`, `docs/native_enroll_gate_j38.md`) : la chaîne de 28 (`j37_level`
//! couvre 28 et 29), plus, avec le handle du ContextCreate SEULEMENT, les deux échanges scrd que macOS joue autour du
//! 0x8c (trace ENR) : VerifyPolicy « TouchIdEnrollment » (cat 3, 51 o → 24 o) puis ExternalizeContext (cat 0x13,
//! 24 o → 0) AVANT le 0x8c, et la même paire APRÈS un 0x8c accepté ; le 0x03 exige en plus l'Externalize (2) à la forme
//! macOS. Formes `source: kext` (table `_cmdTable`, sérialiseur VerifyPolicy, handler Externalize, `handleExists`).
//! Mêmes exigences que 28. Joué une fois (J38, 2026-12-21 : 0x8c PARAM 0, VerifyPolicy satisfied 1, 0x03 code 1).
//!
//! allow_sks=30 (J39, `pending/j39_native_enroll_gate.sh`, `docs/native_enroll_gate_j39.md`) : EXACTEMENT 29 sur EP
//! 0x12/0x0a (`j38_level` couvre 29 et 30), plus, côté sbio, juste après la 2e passe et AVANT la chaîne EP 0x12 différée,
//! l'init catacombe que macOS joue à chaque boot sans fichier catacombe (trace ENR seq 369-380) : 0x6b GetCatacombState,
//! 0x2d NoCatacomb(0xffffffff), 0x6b ; puis le 0x03 (`sbio_gate::check_j39`). Mêmes exigences que 29. Joué une fois
//! (J39, 2026-12-21 : catacombe système 0x1 → 0x3, 0x8c PARAM 0, 0x03 SILENCE 6 s avec 1 SAVE master différé).
//!
//! allow_sks=31 (J40, `pending/j40_native_enroll_gate_ack.sh`, `docs/native_enroll_gate_j40.md`) : EXACTEMENT 30 (EP
//! 0x12/0x0a et sbio, `j38_level`/`j39_level` couvrent 30 et 31), mais les SAVE xART sont ACQUITTÉS : exige
//! `allow_xart_save_ack=1` + `xart_save_policy=2` (refus au probe sinon ; jamais policy 1). Fenêtre d'ACK propre à ce
//! niveau (`xart_gate::j40_save_admit`) : FERMÉE jusqu'au verdict « verify_secret 0x7c PARAM 0 sous déverrouillage » de
//! notre keybag (un SAVE avant = `Halted` sans ACK), puis OUVERTE jusqu'à la fin de la session, bornée à
//! `J40_MAX_SAVES` (8) SAVE remis au démon (le 9e = `Halted` sans ACK). La fenêtre lockState uid 501 de mk27-mk30
//! (`save_window_ok`) ne s'applique pas à 31. Le démon persiste AVANT l'ACK (store d'époque, journal intent/acked). Le
//! 0x03 n'est admis qu'une fois tous les SAVE remis acquittés (attente bornée `J40_ACK_SETTLE_MS`). Jamais joué.
//!
//! Une fois le premier mot envoyé au SEP, le module garde une référence sur lui-même (rmmod → EBUSY) et
//! un unbind fuit volontairement mailbox, shmem et mapping firmware (le SEP peut encore faire du DMA ;
//! seul un power-cycle le remet à zéro).
//!
//! Le cœur sans allocation de `sep-proto` (`word`, `discovery`) est inclus par `#[path]` à la racine du
//! crate, comme dans `sep_proto_selftest.rs`, pour que ses chemins `crate::...` se résolvent.

// --- cœur de sep-proto, sans allocation -------------------------------------------------------------------
#[path = "../sep-proto/src/common.rs"]
#[allow(dead_code, unreachable_pub)]
mod common;
// `crate::{Error, Result}` utilisés par les modules de sep-proto (et seulement par eux).
use common::{Error, Result};
// `crate::le_u32` utilisé par `gt` et `sbio_gate`.
use common::le_u32;

#[path = "../sep-proto/src/discovery.rs"]
#[allow(dead_code, unreachable_pub)]
mod discovery;
#[path = "../sep-proto/src/word.rs"]
#[allow(dead_code, unreachable_pub)]
mod word;
#[path = "../sep-proto/src/crc.rs"]
#[allow(dead_code, unreachable_pub)]
mod crc;
#[path = "../sep-proto/src/xart.rs"]
#[allow(dead_code, unreachable_pub)]
mod xart;
#[path = "../sep-proto/src/xart_gate.rs"]
#[allow(dead_code, unreachable_pub)]
mod xart_gate;
#[path = "../sep-proto/src/gt.rs"]
#[allow(dead_code, unreachable_pub)]
mod gt;
#[path = "../sep-proto/src/sbio_gate.rs"]
#[allow(dead_code, unreachable_pub)]
mod sbio_gate;
#[path = "../sep-proto/src/ks_gate.rs"]
#[allow(dead_code, unreachable_pub)]
mod ks_gate;
#[path = "../sep-proto/src/hash.rs"]
#[allow(dead_code, unreachable_pub)]
mod hash;
#[path = "../sep-proto/src/sks_ipc.rs"]
#[allow(dead_code, unreachable_pub)]
mod sks_ipc;
#[path = "../sep-proto/src/sks_setenv.rs"]
#[allow(dead_code, unreachable_pub)]
mod sks_setenv;
#[path = "../sep-proto/src/sks_keybag.rs"]
#[allow(dead_code, unreachable_pub)]
mod sks_keybag;
#[path = "../sep-proto/src/sks_nulldkey.rs"]
#[allow(dead_code, unreachable_pub)]
mod sks_nulldkey;
#[path = "../sep-proto/src/sks_refkey.rs"]
#[allow(dead_code, unreachable_pub)]
mod sks_refkey;
#[path = "../sep-proto/src/x2a_gate.rs"]
#[allow(dead_code, unreachable_pub)]
mod x2a_gate;
#[path = "../sep-proto/src/x2b_gate.rs"]
#[allow(dead_code, unreachable_pub)]
mod x2b_gate;
#[path = "../sep-proto/src/x2c_gate.rs"]
#[allow(dead_code, unreachable_pub)]
mod x2c_gate;
#[path = "../sep-proto/src/scrd.rs"]
#[allow(dead_code, unreachable_pub)]
mod scrd;

kernel::module_platform_driver! {
    type: drv::SepNative,
    name: "sep_native",
    authors: ["Albert Braimi"],
    description: "j314c SEP boot driver (fail-closed, every write gated by a module parameter)",
    license: "GPL",
    params: {
        allow_boot: u32 {
            default: 0,
            description: "1 = boot SEPOS (GET_STATUS/TZ0/IMG4/SET_SHMEM). 0 (default) = probe only, send nothing",
        },
        allow_xart: u32 {
            default: 0,
            description: "1 = open EP 0x13 (CNTL SECMODE + OOL A/B) and serve it through /dev/sep_native (needs allow_boot=1)",
        },
        allow_xart_save_ack: u32 {
            default: 0,
            description: "1 = allow the daemon to ACK xART SAVEs (advances the sealed counter). 0 = a SAVE halts the driver",
        },
        xart_save_policy: u32 {
            default: 0,
            description: "what to do with an xART SAVE when allow_xart_save_ack=0: 0 (default) = halt on the SAVE (historic behaviour, unchanged); 1 = DEFERRED: the SAVE is neither acknowledged nor answered (no word is ever sent to 0x13 for it), it is not handed to the daemon (never persisted; only its word, selector, declared length and the length + sha256/8 of buffer B are logged), the driver does NOT halt and keeps serving 0x08, 0x12 and the other 0x13 requests (FETCH = read-only); at most 8 deferred SAVEs, the 9th halts. 1 is admitted ONLY with allow_sks=25, 27 or 28 and allow_xart_save_ack=0 (refused at probe otherwise). 2 = ACKNOWLEDGE, Linux epoch (mk27): the only value that admits allow_sks=25 together with allow_xart_save_ack=1; each SAVE is handed to the daemon (persisted in its store, then acknowledged) and logged (word, TAG, selector, length, sha256/8, rank; never its content); the 0x09 of the match pass then waits 60 s per word. 2 is refused at probe without allow_sks=25 and allow_xart_save_ack=1. Advances the sealed counter. First run = go Albert. J36/J37: allow_sks=27 and 28 REQUIRE 1 (deferred) with allow_xart_save_ack=0.",
        },
        allow_sbio: u32 {
            default: 0,
            description: "1 = once xART is sealed and quiet, open EP 0x08 (sbio) and send ONE 0x73 hello (needs allow_xart=1)",
        },
        allow_sbio_relay: u32 {
            default: 0,
            description: "1 = after a live 0x73, /dev/sep_sbio relays 0x17,0x15,0x16,0x42,0x18,0x5f in that order, once each (needs allow_sbio=1)",
        },
        allow_sbio_params: u32 {
            default: 0,
            description: "relay after 0x5f (needs allow_sbio_relay=1): 0 (default) = nothing; 1 = 0x5d 0x5c 0x6a 0x31 0x32 0x01 0x1f 0x31 0x32; 2 = those, then 0x5b (captured calibration, AP->SEP in 4 fragments) and 0x63; 3 = those, then the 2nd macOS pass 0x19 0x17 0x15 0x16 0x42 0x18 0x5f 0x5d 0x5c 0x6a 0x6f 0x31 0x32 0x01 0x1f 0x63 0x63, each at its own place only",
        },
        sbio_open: u32 {
            default: 1,
            description: "sbio CNTL open: 1 (default) = early, right after the 0x1d 'sbio' announce is acked, as macOS; 0 = late, after 2 s of xART quiet",
        },
        allow_sks: u32 {
            default: 0,
            description: "37 (X2-C, section 14) = 34, but the only match passes are the two of x2c_gate and the kernel plays 24 fixed steps asked on /dev/sep_x2. NEVER PLAYED ON HARDWARE: 1st run = go Albert. J7a (needs allow_sbio=1, sbio_open=1, allow_sbio_relay=0): 0 (default) = nothing; 1 = after the early sbio open, CNTL-open skdl 0x17 (0x4000), sks 0x12 (0x8000) and scrd 0x0a (0x4000), each only once announced and acked, in that order, then listen passively 10 s, then the 0x73. NEVER any word to 0x17/0x12/0x0a (no skdl ping, no sks RPC); 2 (J9a) = as 1, then ONE sks get_capabilities (> 0x12 TAG 0x4d TYPE 0x01 DATA 0x00640000, 0x64-byte A12 written once by userspace to /dev/sep_sks, checked: constants, SHA-256/16 digest, cdhash form), listen 10 s, VERDICT, then the 0x73; 3 (J9b) = as 2, then once the getcap reply negotiated v2, ONE sks set_env (> 0x12 TAG 0x2a TYPE 0x02 DATA 0x04700000, 0x470-byte A12 written by userspace as a 2nd write, checked: header+blob constants, v2 digest, cdhash form), listen, VERDICT, then the 0x73; 4 (J9c) = as 3, then SKIPPING the two perform_operation, ONE sks null_d_key (> 0x12 TAG 0x0a TYPE 0x03 DATA 0x00600000, 0x60-byte A12 written by userspace as a 3rd write, checked: header constants, v2 digest, cdhash form; byte layout VU in the kernelcache: header+status(0)+u64(1), no blob), listen, VERDICT (RÉPONDU PARAM/état / ERREUR / SILENCE / NON ENVOYÉ), then the 0x73; 5 (J10, device-identity keybag) = as 3 (getcap+set_env), then SKIPPING perform_operation AND null_d_key, ONE sks create_keybag (> 0x12 TAG 0x01 TYPE 0x03 DATA 0x00780000, 0x78-byte A12, 4th write, REAL body VU trace 2026-12-06; checked: header constants, discriminant 1, word 0x60 = 0, word 0x64 = 0xffffffff (J15: these two were SWAPPED in J14 → -0xb), account blob 5..=8 bytes, empty blob2, v2 digest, cdhash form; the account short name and handle_y(u64 0x58) are FREE userland values, NOT checked), read back the SEP handle at OOL B +0x58, then ONE sks make_system_keybag (> 0x12 TAG 0x0d TYPE 0x04 DATA 0x006c0000, 0x6c-byte A12, 5th write; checked: header constants, state 0, blob length 0 (empty), v2 digest, cdhash form; handle_y/neg_uid FREE userland, loaded_handle plugged in by the kernel from the create_keybag reply then re-digested) [NOTE J14: the successful HV sequence inserts copy_keybag (TAG 0x02) between create and make_system; wiring it is pending], listen, VERDICTs (create_keybag handle/REFUS, make_system_keybag marqué system/REFUS), then the 0x73; 6 (J11 PIVOT, standalone make_system_keybag) = as 3 (getcap+set_env), then SKIPPING perform_operation, null_d_key AND create_keybag, ONE sks make_system_keybag STANDALONE (> 0x12 TAG 0x0d TYPE 0x03 DATA 0x006c0000, 0x6c-byte A12, 3rd transaction; same OOL body as allow_sks=5's make_system but loaded_handle (0x60) and handle_y (0x58) are USERLAND inputs — no create reply to plug in, UNKNOWN handle tested with 0 by default; checked: header constants, state 0, blob length 0 (empty), v2 digest, cdhash form; neg_uid/loaded_handle/handle_y FREE userland), listen, VERDICT (marqué system/REFUS/handle), then the 0x73; 7 (J12, load_keybag) = as 3 (getcap+set_env), then SKIPPING perform_operation, null_d_key AND create_keybag, ONE sks load_keybag (> 0x12 TAG 0x03 TYPE 0x03 DATA 0x00740000, 0x74-byte A12, 3rd transaction; checked: header constants, state 0, blob length 0x10 = uuid, v2 digest, cdhash form; handle_y (0x58) and uuid (0x64) FREE userland), read back the SEP handle at OOL B +0x58, then (only if load_keybag replied PARAM 0) ONE sks make_system_keybag CHAINED (> 0x12 TAG 0x0d TYPE 0x04 DATA 0x006c0000, 0x6c-byte A12; same gate as allow_sks=5, loaded_handle plugged in by the kernel from the load_keybag reply then re-digested), listen, VERDICTs (load_keybag handle/REFUS, make_system_keybag marqué system/REFUS), then the 0x73; 8 (J13 create_keybag SWEEP) = as 3 (getcap+set_env), then SKIPPING perform_operation, null_d_key AND load_keybag, a SWEEP of create_keybag: userspace writes create_keybag records ONE BY ONE (J15: account FIXED to 'albert', sweeping handle_y over {0, 1, -1}; 0x78-byte A12, same A12 content gate check_createkeybag as allow_sks=5), the kernel sends each with the INCREMENTING transaction counter as the mailbox TYPE (get_capabilities=1, set_env=2, swept creates=3,4,5,… modulo 256; the counter is NOT in the digested OOL body, no re-digest), reads the reply paired on that current counter, and on PARAM != 0 (e.g. -0xb) RE-ARMS for the NEXT record with the next counter (no SAVE; a failed create is benign, VU J9-J12), on PARAM == 0 STOPS the sweep (reads the handle at OOL B +0x58, never chains make_system, never creates more than ONE keybag); RUNNABLE with no secret userland value (the account short name is free, non-empty); allow_sks=6/7 need --uid (make_system neg_uid) resp. --uuid; 9 (J16, full device-identity chain) = as 5 (getcap+set_env then create_keybag with the J15 WINNING body: discriminant 1, 0x60=0, 0x64=0xffffffff, account 'albert', handle_y=1), but INSERTS copy_keybag (> 0x12 TAG 0x02 TYPE 0x04 DATA 0x00640000, 0x64-byte A12, VU trace 001763_12_A.bin: state 0, handle_y userland, loaded_handle = the CREATE handle plugged in by the kernel via finalize_copykeybag then re-digested) between create_keybag and make_system_keybag, and make_system then becomes the 5th transaction (> 0x12 TAG 0x0d TYPE 0x05 DATA 0x006c0000, same OOL body as allow_sks=5's but ring-word TYPE 0x05 — loaded_handle is STILL the create handle, not a copy handle, since copy's reply carries the serialized keybag, not a handle); 5 outcome records (getcap, set_env, create_keybag, copy_keybag, make_system_keybag); make_system may trigger SAVE xART (identity persistence, class handled by xart_gate); nothing else ever to 0x12/0x17/0x0a; 10 (J19-A1, native keybag UNLOCK) = exactly the full identity chain of 9 (getcap, set_env, create_keybag, copy_keybag, make_system_keybag), then — only if make_system was marqué system — ONE sks change_lock_state (> 0x12 TAG 0x04 TYPE 0x06 DATA 0x00740000, fixed 0x74-byte A12 written by userspace, 6th transaction, byte layout VU capture 001769; checked by check_change_lock_state: header constants, state 0 = unlock branch, TARGET 0 = UNLOCK, account blob length 5..=8, padding zero, v2 digest, cdhash form; handle_y (u64 @0x58, identity session) and neg_uid (u32 @0x60 = keybag handle) and the account short name are FREE userland; NO credential — A1 is a BYTE-EXACT replay of the captured macOS unlock), listen for the SEP→AP unlock NOTIFICATION < TAG 0x00 (success) or a paired 0x84 reply (PARAM != 0 = a secret is required → try A2), VERDICT (DÉVERROUILLÉ / secret requis / SILENCE / NON ENVOYÉ), then the 0x73; 11 (J19-A2) = as 10 but INSERTS ONE sks change_secret BEFORE the change_lock_state (> 0x12 TAG 0x07 TYPE 0x06 DATA len<<16, 6th transaction; checked by check_change_secret: header constants, discriminant 1, flag 0, 4 {len,data} blobs then generation_option 0, v2 digest, cdhash form; blob#1 old secret EMPTY, blob#2 = NEW secret S = FREE userland bytes transported RAW — the kext does not hash, blob#3/#4 EMPTY by default with role INCONNU, all FREE userland), making change_lock_state the 7th transaction (TYPE 0x07) with the SAME body as A1 (short name, NO credential — the posted secret S lives only in the preceding change_secret); 6 outcome records for 10, 7 for 11; J19 (10/11) is identity+keystore PURE and is NEVER admitted with allow_sbio_relay or allow_sbio_bio (fail-closed at probe); change_secret / change_lock_state may trigger SAVE xART; nothing else ever to 0x12/0x17/0x0a; 12 (J20-A, scrd ContextCreate probe) = EXACTLY the J19-A1 chain of 10 (getcap, set_env, create_keybag, copy_keybag, make_system_keybag, change_lock_state A1 unlock), then the scrd sequence on EP 0x0a (mailbox envelope VU acm_token.md §12, which refuted the earlier guess that got SILENCE): FIRST the mandatory scrd INIT (kernel writes the 8 VU bytes 44 52 43 53 0A 28 00 00 itself, word TAG 1, length 8 in bits 16-31, DATA 0 — fire-and-forget, no reply), THEN ONE ContextCreate (12 VU bytes 44 52 43 53 24 00 00 01 + session UID u32 LE, word TAG 3, length 12 in bits 16-31, DATA 0 — NO transaction counter; the OOL is the RAW SCRD frame, no IPC v2 header/digest. VU §13: CreateCredentialSet reads uid = *(u32 LE); the earlier 8-byte no-UID frame returned SEP error 94. The UID = the get_capabilities uid (our account, e.g. 1000) unless the scrd_acm_uid module param overrides it). The scrd send door admits EXACTLY those two armed words (init then create), once each, EP 0x0a hard-pinned, budget 2 max. It listens for the reply < EP 0x0a TAG 3 (echo, NOT |0x80) whose info field (DATA) is the SEP return code — info 0 = success (21 bytes in OOL B → 16-byte context handle at +0, status byte at +0x10), info != 0 = SEP error — VERDICT (scrd ContextCreate handle=… SUCCÈS / ERREUR SEP info=N / SILENCE / NON ENVOYÉ), then the 0x73; 7 outcome records for 12 (identity 5 + change_lock_state + scrd ContextCreate); J20-A (12) is identity+keystore+scrd PURE, NEVER admitted with allow_sbio_relay or allow_sbio_bio (fail-closed at probe), and EP 0x0a is the ONLY endpoint it writes to beyond 0x12 — the send door admits only those two armed scrd words and nothing else (every other level still sends nothing to 0x0a); 13 (J21 phase 1, native-enroll token probe) = the A2 chain of 11 (identity + change_secret(S) + change_lock_state unlock), then ONE sks verify_secret (> 0x12 TAG 0x21 TYPE 8 DATA 0x008c0000, fixed 0x8c-byte A12 written by userspace, 8th transaction; checked by check_verify_secret: header constants, op field 1, blob#1 secret len 6, blob#2 credential len 16, tail zeros, v2 digest, cdhash form; handle_y/neg_uid and the 6-byte secret S and the 16-byte credential = OUR token are FREE userland), VERDICT (verify_secret ACCEPTÉ PARAM 0 = token accepted WITHOUT ACM → the pose loop is worth building / REFUS PARAM != 0 = DO NOT read as the ACM §16 wall: first confirm change_secret succeeded (no -13) and the keybag class, cf. sks_keybag_unlock.md §9 — a -5 downstream of a failed change_secret means 'no secret posed', not an ACM-gated token / SILENCE / NON ENVOYÉ), then the 0x73; 8 outcome records for 13 (identity 5 + change_secret + change_lock_state + verify_secret); J21 phase 1 (13) is identity+keystore PURE (NO 0x03, NO poses, NO sbio enroll, NO finger — that is phase 2), NEVER admitted with allow_sbio_relay or allow_sbio_bio (fail-closed at probe); verify_secret/change_secret/change_lock_state may trigger SAVE xART; nothing else ever to 0x12/0x17/0x0a; 14 (J22, native-enroll raw-credential probe WITHOUT change_secret) = EXACTLY the J19-A1 chain of 10 (getcap, set_env, create_keybag, copy_keybag, make_system_keybag, change_lock_state A1 unlock — NO change_secret), then ONE sks verify_secret (> 0x12 TAG 0x21 TYPE 7 DATA 0x008c0000, fixed 0x8c-byte A12 written by userspace, 7th transaction — one less than level 13 because there is no change_secret; checked by check_verify_secret: header constants, op field 1, blob#1 secret len 6, blob#2 credential len 16, tail zeros, v2 digest, cdhash form; handle_y/neg_uid and the 6-byte secret and the 16-byte credential = OUR token are FREE userland), VERDICT (same as 13: ACCEPTÉ PARAM 0 = raw credential accepted WITHOUT ACM / REFUS PARAM != 0, NOT read as the ACM §16 wall / SILENCE / NON ENVOYÉ), then the 0x73; it is level 13 MINUS change_secret, isolating the single unknown (does the SEP accept our raw credential without ACM) without the change_secret −13 noise (an op macOS never plays); 7 outcome records for 14 (identity 5 + change_lock_state + verify_secret); J22 (14) is identity+keystore PURE (NO 0x03, NO poses, NO sbio enroll, NO finger), NEVER admitted with allow_sbio_relay or allow_sbio_bio (fail-closed at probe); verify_secret/change_lock_state may trigger SAVE xART; nothing else ever to 0x12/0x17/0x0a; 15 (J24, native kc_wrap keyclass-7 acceptance probe) = EXACTLY the J19-A1 chain of 10 (getcap, set_env, create_keybag, copy_keybag, make_system_keybag, change_lock_state A1 unlock — NO change_secret), then ONE sks kc_wrap (> 0x12 TAG 0x08 TYPE 7 DATA 0x00900000, fixed 0x90-byte A12 written by userspace, 7th transaction; checked by check_kc_wrap: header constants, state 0 @0x54, keyclass 7 @0x64, blob#1 len 0x20 @0x68, u32 tail 0 @0x8c, v2 digest, cdhash form (all VU §10.2/§10.9); handle_y/neg_uid and the 32-byte bio material @0x6c are FREE userland — the 32 bytes are a CONSTANT, NOT a real template, NO finger), VERDICT (kc_wrap ACCEPTÉ PARAM 0 = keyclass-7 wrap accepted on a passcode-less keybag → native keystore-direct path OPEN, §10 / REFUS PARAM != 0 = the SEP refuses keyclass-7 sealing without a passcode/ACM credential → ACM wall confirmed (attack verify_secret/PasscodeValidated, §10.7) / SILENCE / NON ENVOYÉ), then the 0x73; it models level 14 (J22) but swaps verify_secret for kc_wrap, isolating the ONE remaining unknown (sks_keybag_unlock.md §10.8): is a keyclass-7 kc_wrap accepted on OUR natively-unlocked keybag WITHOUT a passcode; 7 outcome records for 15 (identity 5 + change_lock_state + kc_wrap); J24 (15) is identity+keystore PURE (NO 0x03, NO poses, NO sbio enroll, NO finger), NEVER admitted with allow_sbio_relay or allow_sbio_bio (fail-closed at probe); kc_wrap/change_lock_state may trigger SAVE xART; nothing else ever to 0x12/0x17/0x0a. NOTE J24: the whole kc_wrap frame is now VU (§10.9, confirmed on binary+trace: DATA=0x00900000 on all 27 captured requests, state 0 @0x54, u32 tail 0 @0x8c closing the frame at 0x90); 16 (J25, native kc_wrap/kc_unwrap round-trip) = EXACTLY the level-15 chain (identity + change_lock_state A1 unlock + kc_wrap keyclass 7 of 32 constant bytes), then — only if kc_wrap replied PARAM 0 — the KERNEL chains ONE kc_unwrap (> 0x12 TAG 0x45 TYPE 8 DATA 0x00980000, fixed 0x98-byte A12 BUILT BY THE KERNEL, NOT written by userspace; checked by check_kc_unwrap: header constants, state 0 @0x54, keyclass 7 @0x64, blob#1 len 0x28=40 @0x68, u32 tail 0 @0x94, v2 digest, cdhash form — ALL VU trace 003710_12_A.bin; the 40-byte wrapped blob is the one kc_wrap returned (read directly from OOL B +0x5c, the AES-key-wrap output), the header fields/handle_y/neg_uid are reused from the validated kc_wrap request), then reads the 32-byte cleartext key the SEP returns (OOL B +0x5c, len @+0x58 = 0x20) and compares it BYTE-FOR-BYTE to the 32 bytes kc_wrap sealed, VERDICT (kc_unwrap ROUND-TRIP OK = PARAM 0 AND recovered key == our 32-byte input → the native keyclass-7 seal is READABLE back byte-exact, §10.2 / clé != entrée = PARAM 0 but recovered key differs / REFUS PARAM != 0 / SILENCE / NON ENVOYÉ if kc_wrap returned no blob), then the 0x73; 8 outcome records for 16 (identity 5 + change_lock_state + kc_wrap + kc_unwrap); J25 (16) is identity+keystore PURE (NO 0x03, NO poses, NO sbio enroll, NO finger), NEVER admitted with allow_sbio_relay or allow_sbio_bio (fail-closed at probe); kc_wrap/kc_unwrap/change_lock_state may trigger SAVE xART; nothing else ever to 0x12/0x17/0x0a. The ENTIRE kc_unwrap frame is VU on the wire (DATA=0x00980000 on all 20 captured kc_unwrap, state 0 @0x54, keyclass 7 @0x64, blob#1 len 0x28 @0x68, tail 0 @0x94); the round-trip itself (kc_wrap output feeding kc_unwrap input, key recovered == input) is proven byte-exact in the macOS capture (§10.2) and this probe reproduces it natively; 17 (J26, enroll-authorisation probe) = EXACTLY the level-10 J19-A1 keystore chain (identity + change_lock_state A1 unlock, NO change_secret) on EP 0x12 (6 outcome records like 10), and the ONLY identity level admitted WITH the sensor relay + bio (REQUIRES allow_sbio_relay=1, allow_sbio_params=3, allow_sbio_bio=2): after the 0x73 it brings the sensor up (like J17) and emits ONE FAITHFUL 0x03 commandStartEnroll (bio level 2, uid + a MARKED probe CredentialSet) to read whether the SEP enters enroll mode (ack 0xfc) or refuses (GT error 0xff + code at OOL +0x10) under the natively-unlocked keybag; NO change_secret, NO kc_wrap, NO scrd, NO finger; 18 (J27, native set-clear-passcode-on-fresh-keybag probe, sks_keybag_unlock.md §13.7) = as 3 (getcap+set_env), then the MINIMAL chain with NO copy_keybag, NO make_system_keybag, NO change_lock_state: ONE sks create_keybag (> 0x12 TAG 0x01 TYPE 0x03 DATA 0x00780000, type=0 @0x60, last=-1 @0x64, account blob, empty blob2 — the SAME body the identity chain uses) whose returned handle (OOL B +0x58) is read back, then ONE sks change_secret (> 0x12 TAG 0x07 TYPE 0x04 DATA len<<16 = 0x00800000 for a 6-byte new secret, 4th transaction; checked by check_change_secret; blob#1 old secret EMPTY, blob#2 = a 6-byte PROBE clear secret = FREE userland bytes transported RAW, blob#3/#4 EMPTY; the kernel plugs the CREATE handle into the handle field (0x58) via finalize_change_secret and re-digests — never invents it, §13.7 'SUR CE HANDLE'), reading its reply PARAM (0 = the SEP POSED our clear secret on a fresh type=0 keybag, 0xf3=-13 = refus de classe comme sur SYSTEM §9 — NOT a halt, the verdict is the point), then — ONLY if change_secret replied PARAM 0 — ONE sks verify_secret (> 0x12 TAG 0x21 TYPE 5 DATA 0x008c0000, 5th transaction; checked by check_verify_secret; blob#1 = the SAME 6-byte secret, blob#2 = a 16-byte PROBE credential = FREE userland; the kernel plugs the CREATE handle into handle_y (0x58) AND neg_uid (0x60) via finalize_verify_secret and re-digests), reading its reply PARAM (0 = the SEP RECONNAÎT the clear secret and records our credential → native clear-passcode path OPEN; 0xfb=-5 = refus); 5 outcome records (getcap, set_env, create_keybag, change_secret, verify_secret); J27 (18) is identity+keystore PURE (NO 0x03, NO sensor, NO 0x08, NO finger), NEVER admitted with allow_sbio_relay or allow_sbio_bio (fail-closed at probe); create_keybag/change_secret/verify_secret may trigger SAVE xART; nothing else ever to 0x12/0x17/0x0a. NOTE J27: change_secret 0x07 is NEVER captured on the wire → its layout (incl. which field is the keybag handle) is INTERPRÉTÉ (§7.2); the handle offset read back from create is DÉDUIT (§13.2 says +0x84, this driver reads +0x58 as the identity chain does); all to be settled on hardware, nothing vérifié; 20 (J-match, TODO.md P0 'unlock natif PUIS passe de match') = EXACTLY the level-10 J19-A1 keystore chain on EP 0x12 (identity + change_lock_state A1 unlock, NO change_secret, same 6 outcome records as 10/17), and — like 17 — admitted WITH the sensor relay, but WITHOUT the bio probe (REQUIRES allow_sbio_relay=1, allow_sbio_params=3, allow_sbio_bio=0, allow_catacomb=1, allow_sbio_match=1): after the 0x73 the relay runs the two macOS passes, then the two 0x6d LoadCatacomb imports (allow_catacomb), then the MATCH_SEQUENCE pass (allow_sbio_match) — EXACTLY the allow_sks=0 match run but preceded by the native keybag unlock, to test whether lifting the native bit2 unblocks the 0x09 match verdict (today SEP code 1). NO 0x03, NO change_secret, NO kc_wrap, NO scrd; the EP 0x12 chain is byte-for-byte level 10. change_lock_state may trigger SAVE xART (filet: save_ack=0 -> Halt on any SAVE; J24/J25 showed A1 unlock is SAVE-free). WRITE CLASS NEVER TESTED ON HARDWARE: 1st run = go Albert, finger = Albert, power-cycle = Albert; 21 (J32, docs/hypotheses.md sceptic review D2 bit2 vs template-binding) = the SAME combination as 20 (sensor relay + catacomb + match, NO 0x03), the SAME byte-for-byte EP 0x12 identity+unlock chain as 20/10, but in the REVERSE ORDER: after the 0x73 the relay runs the two macOS passes and the two 0x6d LoadCatacomb imports FIRST (revealing uid 501 bit2 = T0), THEN the deferred EP 0x12 identity+unlock chain runs (change_lock_state A1 UNLOCK = T1), THEN the MATCH_SEQUENCE pass. Unlike 20 the keystore is NOT run before the 0x73; run_keystore_deferred (probe thread) waits for cat_done >= CATACOMB_IMPORTS then runs it, and the match gate waits for sks_cls == Done. Lets the already-logged lockState uid du match notifications be compared at T0 vs T1 to distinguish D2-bit2 from template-binding for the match 'code 1' wall. Same requires as 20 (allow_sbio_relay=1 allow_sbio_params=3 allow_sbio_bio=0 allow_catacomb=1 allow_sbio_match=1). change_lock_state may trigger SAVE xART (filet: save_ack=0 -> Halt). The late CNTL open of skdl/sks/scrd and the identity chain running mid-relay are UNKNOWN (never tested in this order), not protocol-forbidden. WRITE CLASS NEVER TESTED ON HARDWARE: 1st run = go Albert, finger = Albert, power-cycle = Albert; 22 (J34, native keybag IMPORT then match) = EXACTLY the combination of 21 (sensor relay + catacomb + match, NO 0x03, EP 0x12 chain DEFERRED after the two 0x6d catacomb imports), but the deferred EP 0x12 chain is the J29 native IMPORT instead of the create/copy/make_system/change_lock_state identity chain: getcap, set_env, load_keybag (REPLAY of the real macOS 13.5 device keybag ~0x630 read from traces/ at runtime by sks_setenv --enroll-import, header rebuilt, handle plugged, body verbatim), then (ONLY if load_keybag replied PARAM 0) fv_unwrap_vek (REPLAY of the VEK/KEK escrow ~0x1ec, the op that lifts bit2 in the macOS login capture). After the 0x73 the relay runs the two macOS passes and the two 0x6d LoadCatacomb imports FIRST (T0: uid 501 bit2), THEN run_keystore_deferred runs the import chain (T1), THEN the MATCH_SEQUENCE pass; the match gate waits for sks_fv == Done (NOT sks_cls — no change_lock_state is ever emitted). Tests whether importing the REAL macOS keybag+escrow, served under a FRESH macOS xART epoch (allow_boot=1 allow_xart=1 allow_xart_save_ack=0), clears bit2 and unblocks the 0x09 match verdict (today code 1). Requires allow_sbio_relay=1 allow_sbio_params=3 allow_sbio_bio=0 allow_catacomb=1 allow_sbio_match=1 and the served epoch. load_keybag/fv_unwrap may trigger SAVE xART (filet: save_ack=0 -> Halt). WRITE CLASS NEVER TESTED ON HARDWARE: 1st run = go Albert, finger = Albert, power-cycle = Albert; 26 (J35, docs/native_keybag_passcode.md) = EXACTLY the J22 chain of 14 (getcap, set_env, create_keybag, copy_keybag, make_system_keybag, change_lock_state A1 unlock, NO change_secret, then ONE verify_secret as 7th transaction) with three differences: the create_keybag blob1, the change_lock_state blob and the verify_secret secret are PINNED by the kernel to the 6-byte TEST passcode J35PRB (never a real password; macOS sends the same 6 bytes in these three slots, trace 20261206-012002); the verify_secret is the form WITHOUT credential (> 0x12 TAG 0x21 TYPE 7 DATA 0x007c0000, 0x7c bytes, VU 000576/001179/001723; checked by check_verify_secret_nocred and check_j35_vs_against_cls: same neg_uid and handle_y as the accepted change_lock_state); every EP 0x12 keybag reply (create, copy, make_system, change_lock_state, verify_secret) is REDACTED in the records and in dmesg (declared length, bytes read, non-zero count, sha256/8; plus the u32 handle for create_keybag only). REQUIRES allow_xart_save_ack=0 and xart_save_policy=0 (any SAVE = halt, never acknowledged); relay/bio refused. PARAM 0 = the SEP recognises the passcode given at creation; -5 = same refusal as J21/J22. WRITE CLASS NEVER TESTED ON HARDWARE: 1st run = go Albert, power-cycle = Albert; 27 (J36, docs/native_enroll_gate_j36.md) = the second step of J35, DEFERRED order like 23: the 0x73 and the two macOS sensor passes FIRST, then the J35 EP 0x12 chain (identity + change_lock_state A1, test passcode J35PRB pinned in create_keybag and change_lock_state) closed by ONE verify_secret 0x8c (VU 003319: secret = the test passcode, 16-byte credential = the pinned J36 test credential J36-ENROLL-GATE!, neg_uid of uid 1000, same neg_uid and handle_y as the accepted unlock; check_j36_vs_against_cls), then ONLY if that verify_secret replied PARAM 0 and the unlock notification was seen, ONE 0x03 commandStartEnroll (allow_sbio_bio=3: uid 1000 + the SAME credential, check_enroll_indata) and listen only: ack 0xfc = enroll gate open, GT error 0xff + code = still closed. NO finger, NO pose, NO catacomb, NO match. EP 0x12 keybag replies REDACTED as in 26. REQUIRES allow_sbio_relay=1 allow_sbio_params=3 allow_sbio_bio=3 allow_catacomb=0 allow_sbio_match=0 allow_xart_save_ack=0 xart_save_policy=1 (every SAVE deferred: never acknowledged, never answered, never persisted, 9th SAVE halts). WRITE CLASS NEVER TESTED ON HARDWARE: 1st run = go Albert, power-cycle = Albert; 28 (J37, docs/native_enroll_gate_j37.md) = the SAME combination and requirements as 27 (sensor relay 2 passes, deferred EP 0x12 chain, allow_sbio_bio=3, xart_save_policy=1, allow_xart_save_ack=0), but the deferred chain is: identity + change_lock_state A1 (test passcode pinned) then verify_secret 0x7c (J35 form, 7th transaction); ONLY if it replied PARAM 0: a bounded wait (2.5 s, event-driven) for the deferred SAVE it triggers, then the scrd INIT (TAG 1, its echo REQUIRED) and ONE scrd ContextCreate uid 1000 under the macOS envelope (TAG 1, length 12, DATA 0: VU trace 20261206-012002, 46 x > TAG 1 len 0x0c -> < TAG 1 len 0x15), then verify_secret 0x8c (8th transaction) whose 16-byte credential is the context handle returned by ContextCreate (info 0, >= 21 bytes; substituted and re-digested by the kernel, NEVER logged nor returned to userland: redacted summaries only) or, if ContextCreate gave no handle, the J36 test credential; ONLY if that 0x8c replied PARAM 0 under the unlock notification: ONE 0x03 uid 1000 with the SAME credential (substituted by the kernel), listen only. 9 records (identity 5, change_lock_state, verify_secret 0x7c, scrd ContextCreate redacted, verify_secret 0x8c). WRITE CLASS NEVER TESTED ON HARDWARE (scrd under TAG 1, 0x8c with a SEP-minted handle): 1st run = go Albert, power-cycle = Albert; 29 (J38, docs/native_enroll_gate_j38.md) = 28 plus, with the ContextCreate handle only (no fallback: no handle -> nothing after the scrd), the two scrd exchanges macOS plays around the 0x8c, each TAG 1 with its echo required: VerifyPolicy (cat 3, 51 bytes: handle + TouchIdEnrollment + preflight 0 + maxUsage 0xffffffff + 0 parameter, reply 24 bytes) then ExternalizeContext (cat 0x13, 24 bytes: handle, reply 0) BEFORE the 0x8c, and the same pair AFTER an accepted 0x8c; the 0x03 needs the 0x8c PARAM 0 AND the 2nd ExternalizeContext info 0; any scrd silence or Externalize error stops the chain; VerifyPolicy info != 0 is logged and does not stop. 10 records (the 9 of 28 + a J38 summary). WRITE CLASS NEVER TESTED ON HARDWARE: 1st run = go Albert; 30 (J39, docs/native_enroll_gate_j39.md) = EXACTLY 29 on EP 0x12/0x0a (same chain, same 10 records), plus on the sensor side, right after the 2nd pass and BEFORE the deferred EP 0x12 chain, the catacomb init every macOS boot plays there when no catacomb file exists (VU trace 20261206-012002 seq 369-380): 0x6b GetCatacombState (empty), 0x2d NoCatacomb with exactly ff ff ff ff (system catacomb id), 0x6b again (sbio_gate::check_j39, fixed order, replies logged as {id, state} entries), then the 0x03 (bio level 3). NO 0x6d, no macOS catacomb read or written. Same requirements as 29 (allow_catacomb=0, allow_sbio_bio=3, xart_save_policy=1, allow_xart_save_ack=0). WRITE CLASS NEVER TESTED ON HARDWARE (0x2d): 1st run = go Albert; 31 (J40, docs/native_enroll_gate_j40.md) = EXACTLY 30, but the xART SAVEs are ACKNOWLEDGED: needs allow_xart_save_ack=1 and xart_save_policy=2 (refused otherwise). J40 ACK window: closed until the verify_secret 0x7c of our keybag returns PARAM 0 under unlock (a SAVE before = halt, no ack), then open for the rest of the session, at most 8 SAVEs handed to the daemon (the 9th = halt, no ack); the daemon persists BEFORE the ack (epoch store). The 0x03 is sent only once every handed SAVE is acknowledged (bounded wait 2.5 s). Advances the Linux epoch: 1st run = go Albert; 32 (J41, docs/native_enroll_j41.md) = EXACTLY 31 up to the reply to the 0x03 (SAVE budget 24), then, if it is the 0xfc ack, the J41 gate instead of listening: enrolment captures 0x23 0x06(enroll form) 0x65 0x07 0x28 [0x08] 0x22 until enrollment_info_t says complete for uid 1000 (24 captures max), then up to 3 token-less match passes of uid 1000 (lockState 0x02xx required) 0x23 0x06 0x65 0x07 [0x28 0x09 0x1f] 0x22, then one 0x0b. Never 0x27/0x6c/0x37/0x54/0x70/0x71/0x6d: nothing of the enrolment is exported or saved by the AP. FINGER = Albert; 1st run = go Albert; 33 (J42a, docs/native_enroll_j42.md) = EXACTLY 32 up to the 0x08 complete, then instead of the match passes the macOS finalisation of a first finger (sbio_gate::J42A_FINALIZE: 0x2b 0x39 0x22 0x54 0x6b 0x79 0x6c(uid) 0x37(uid) 0x33 0x36 0x6c(-1) 0x37(-1) 0x70, payloads pinned byte for byte), then one 0x0b; the copy_keybag reply blob is appended to the /dev/sep_sks record after the 10 records (only exception to the EP 0x12 redaction); the 0x6c exports and the 0x70 HRLB go to userland raw (sepd enroll writes them before the 0x37 that confirms them). SEALS OUR SYSTEM CATACOMB IN xART: 1st run = go Albert; 34 (J42b) = EXACTLY 25 (mk30 service shape, same requirements) on the native uid 1000: lockState, match gate and keybag chain on uid 1000, 2nd catacomb import of uid 1000, device_state_transition blob pinned to the test passcode J35PRB; 35 (X2-A) = 34 up to the end of the keybag chain, then the perform_operation 0x22 frames fixed by x2a_mode, written on /dev/sep_x2 (root); every match pass is refused; 36 (X2-B, section 12) = 34 up to the end of the keybag chain, then the 17 fixed steps of x2b_gate (sbio 0x33/0x36, perform_operation 0x22 with an open and a cbio key, scrd context credited by the login passcode, verify_secret 0x8c), one by one from /dev/sep_x2 (root); every match pass is refused. NEVER PLAYED ON HARDWARE: 1st run = go Albert",
        },
        x2a_mode: u32 {
            default: 0,
            description: "X2-A (allow_sks=35 only, docs/x2_refkey_protocol.md section 11): 1 = oc, oe, od with the open rule; 2 = od alone on the key blob and data pinned by x2a_rk_sha8 / x2a_enc_sha8. One try per frame, one phase per load. NEVER PLAYED ON HARDWARE: 1st run = go Albert",
        },
        x2d_mode: u32 {
            default: 0,
            description: "allow_sks=37 only, docs/x2_refkey_protocol.md section 16: 0 = X2-C, 24 steps; 1 = X2-D creer, 5 steps, no finger, the wrapped key and its data are handed to userspace; 2 = X2-D relire, after a reboot, 13 steps on the key written to /dev/sep_x2, FINGER. 1 and 2 NEVER PLAYED ON HARDWARE: 1st run = go Albert",
        },
        x2a_rk_sha8: u64 {
            default: 0,
            description: "X2-A, x2a_mode=2: first 8 bytes (big endian) of the sha256 of the only key blob admitted",
        },
        x2a_enc_sha8: u64 {
            default: 0,
            description: "X2-A, x2a_mode=2: first 8 bytes (big endian) of the sha256 of the only encrypted data admitted",
        },
        allow_sbio_bio: u32 {
            default: 0,
            description: "E-ENROLL-START (needs allow_sbio_params=3): 0 (default) = nothing; 1 = after the 2nd 0x63 of the 2nd pass, ONE 0x03 commandStartEnroll with a FIXED 68-byte all-zero enroll_indata_v2_t (content unknown: hypothesis), then listen only: every later sbio word is handed raw to /dev/sep_sbio, never answered, no other command ever (no 0x06/0x23/0x09/0x65, never EP 0x12); 2 (J26, needs allow_sks=17) = after the 2nd pass, ONE 0x03 with a FAITHFUL enroll_indata_v2_t (VU capture 003329_08_A.bin: usingAuthToken 0, uid free @+0x04, tokenLength 0x10, 16-byte CredentialSet @+0x10 = a MARKED PROBE value 'J26-PROBE-NOTACM', tail zero; gated by sbio_gate::check_enroll_probe), its reply decoded as ack 0xfc (SEP enters enroll under the native unlocked keybag) vs GT error 0xff + the u32 code at OOL +0x10 (authorisation gate), then listen only, NO finger, no other command ever; 3 (J36, needs allow_sks=27, 28, 29, 30, 31, 32 or 33 ; with 32 (J41) as with 31, then the enrolment gate ; with 31 (J40) as with 30, SAVEs acknowledged ; with 30 (J39) the 0x03 comes after 0x6b, 0x2d(-1), 0x6b) = after the 2nd pass, ONE 0x03 with uid 1000 and the pinned J36 test credential (J37: replaced by the kernel with the scrd handle the accepted 0x8c carried) (sbio_gate::check_enroll_indata), held in the kernel until the deferred verify_secret 0x8c carrying the same credential replied PARAM 0 (else nothing is sent), then listen only, NO finger",
        },
        allow_catacomb: u32 {
            default: 0,
            description: "J31 LoadCatacomb import (needs allow_sbio_params=3, allow_sbio_relay=1, allow_sbio_bio=0, allow_sks=0): 0 (default) = nothing; 1 = once the 2nd pass is finished (relay.next >= LIMIT_PASS2), admit up to two 0x6d LoadCatacomb commands written by userspace (AP->SEP, fragmented like 0x5b), in order (uid 0xffffffff then the user uid), each a structurally valid LTFC blob (magic/version 0x0a/uid/size checked by sbio_gate::check_catacomb; body NEVER interpreted), reply = the SEP's empty < fc TYPE 0x6d ack; NO other opcode is EVER admitted (the surrounding macOS boot queries 0x7c/0x6b/0x79/0x54/... are not emitted: their framing is not VU), never EP 0x12, no finger. WRITE CLASS NEVER TESTED ON HARDWARE: 1st run = go Albert, power-cycle = Albert",
        },
        allow_sbio_match: u32 {
            default: 0,
            description: "ÉTAPE 2 MATCH probe (needs allow_catacomb=1, allow_sbio_params=3, allow_sbio_relay=1, allow_sbio_bio=0, allow_sks=0): 0 (default) = nothing; 1 = once the TWO 0x6d catacomb imports are acked (relay.cat_done >= CATACOMB_IMPORTS), admit the ordered MATCH probe pass of sbio_gate::MATCH_SEQUENCE written by userspace: 0x23 (empty), 0x06 (0x97-byte TOKEN-LESS probe pinned by check_match_params_probe: matchFlags bit3 clear, ACM length +0x93 = 0, auth zone +0x4c..+0x96 all zero -> carries NO authorisation context), 0x65 (the LIVE sensor image, opaque, <= 0x7200, AP->SEP fragmented like 0x5b), 0x07 (empty -> 0xc0), 0x28 (empty -> short TAG 0xff taken raw, tolerated, never a Halt), 0x09 (empty -> 0xca2 match_info_t = THE VERDICT, read by sbiod via decode_match_info: uid or 0xffffffff), 0x0b (empty, closes the operation). ONE attempt (a refusal is itself the measurement). NO SAVE is expected (save_ack=0 -> Halt on any SAVE). NEVER EP 0x12, never a forged credential. WRITE CLASS NEVER TESTED ON HARDWARE: 1st run = go Albert, finger = Albert, power-cycle = Albert",
        },
        scrd_acm_uid: u32 {
            default: 0,
            description: "J20-A (allow_sks=12) scrd ContextCreate session UID put in the 12-byte frame (VU acm_token.md §13: CreateCredentialSet reads uid = *(u32 LE); the 8-byte no-UID frame returned SEP error 94). 0 (default) = reuse the uid of the get_capabilities request (our account, e.g. 1000); non-zero = override (e.g. 502 to try the captured-macOS session uid). Only consulted at allow_sks=12.",
        },
        bit2_steps: u32 {
            default: 0,
            description: "allow_sks=24 only (bit2 then match): bitmask of the two candidate bit2-lifting steps. bit0 = send ONE unwrap_media_key 0x32 on EP 0x12 after getcap/set_env (deferred chain, after the two 0x6d imports); bit1 = admit ONE 0x71 LoadBioLockoutRecord on EP 0x08 (HRLB blob, 0x69 or 0x7e bytes, single gt_packet) after that chain and before the MATCH_SEQUENCE pass. 0 (default) = neither (getcap/set_env only, no 0x71). Values above 3 refused at probe",
        },
        match_passes: u32 {
            default: 1,
            description: "mk28: number of match passes admitted in the session. 1 (default) = exactly the mk27 behaviour (one pass). 2..10000 (mk31; mk30: 2..20; mk28/mk29: 2..8) = only with allow_sks=25 and xart_save_policy=2: after the 0x09 verdict of a pass and its post-verdict words (match_variant bit6: 0x1f 0x22 [0x0b] 0x70 [0x21 after a TAG 0x03 notification]; else 0x0b 0x70), a new 0x23 opens the next pass through the same gate. A further pass is refused (nothing sent, no halt) once N is reached, if the post-verdict words are missing, or if the lockState of uid 501 left 0x02xx or shows biometric lockout bits. SAVE budget (mk31) = 8 + 4 per pass OPENED so far, no fixed cap (mk28-mk30: at most 48). mk30: after a 0x07 whose image is refused (+0x02 != 0 or +0x06/+0x07 != 01 01) the 0x28/0x09 are refused and ONE empty 0x22 is admitted (macOS retry), then the next 0x23 opens a new pass (counted, same cap and lockState checks)",
        },
        match_variant: u32 {
            default: 0,
            description: "allow_sks=25 only (mk25 match variants, one at a time; 0 = exactly the allow_sks=24 behaviour): bit0 = the 0x06 carries +0x04 postponeMatchProcessing = 1; bit1 = the 0x06 carries uid 0xffffffff at +0x67; bit2 = the 0x06 carries matchFlags 0x01 (ForUnlock; refused together with bit0); bit6 (xart_save_policy=2 only, mk28) = macOS post-verdict tail 0x1f 0x22 [0x0b] 0x70 [0x21]; bit3 = the match pass has NO 0x28; bit4 = after the 0x71 and before the match pass, replay the five-frame macOS login keybag chain on EP 0x12 (0x03 0x0d 0x05 0x04 0x18, bodies written by userspace, handle of the 0x03 reply plugged by the kernel, stop at the first PARAM != 0 and then refuse the match pass). The 0x06 gate admits ONLY the declared form, always token-less (0x97 bytes, no ACM bit, ACM length 0). Requires allow_xart_save_ack=0 unless xart_save_policy=2. bit5 (mk27, needs xart_save_policy=2) = ONE 0x70 SaveBioLockoutRecord (empty request) is admitted after the 0x09 reply has been summarised in the log; its failure never changes the verdict.",
        },
    },
}

mod drv {
    use crate::discovery::{self, EpInfo};
    use crate::gt::{self, CounterChecker, OOL_HDR};
    use crate::ks_gate::{self, OpenGate, KS_EPS, KS_SCRD, KS_SKDL, KS_SKS};
    use crate::sks_ipc::{self, GetcapGate};
    use crate::sks_setenv::{self, SetenvGate};
    use crate::sks_nulldkey::{self, NulldkeyGate};
    use crate::scrd::{self, ScrdCtxGate};
    use crate::sks_keybag::{
        self, CopyKeybagGate, CreatekeybagGate, CreatekeybagSweepGate, LoadkeybagGate, MskbAfterCopyGate, MskbGate,
        MskbStandaloneGate, VarWordGate,
    };
    use crate::sbio_gate::{self, EvtHdr, Step, EVT_HDR, EVT_MAX, KIND_BIO_REPLY, KIND_NOTIFY, KIND_REPLY, KIND_SPONT, MAX_REPLY};
    use crate::word::{Dir, Msg, Word};
    use crate::xart::{is_save, selector, EP_XART, OP_EP_ANNOUNCE, OP_FWBOOT, OP_SAVE_XART};
    use crate::xart_gate::{
        check_reply, declen, request_b_len, save_action, save_policy_ok, save_window_ok, sks25_save_ack_ok, AWrite, RecHdr, SaveAction,
        save_budget, save_budget_live, MAX_DEFERRED_SAVES, OOL_SIZE, REC_HDR, REC_MAX, SAVE_POLICY_ACK_LINUX,
        j40_save_admit, j40_save_params_ok, J40Save, J40_MAX_SAVES, J41_MAX_SAVES, SAVE_ACK_J40_LEVEL, SAVE_ACK_J41_LEVEL, SAVE_ACK_J42A_LEVEL, SAVE_ACK_J42B_LEVEL, SAVE_ACK_X2A_LEVEL, SAVE_ACK_X2B_LEVEL, SAVE_ACK_X2C_LEVEL,
    };
    use crate::sks_refkey::{REFKEY_REPLY_MAX, REFKEY_REQ_MAX};
    use crate::x2a_gate::{x2a_params_ok, X2aGate, X2aMode, X2aRec, X2aVerdict, X2A_HDR, X2A_PAYLOAD_MAX, X2A_REC_MAX};
    use crate::x2b_gate::{self, X2bAct, X2bGate, X2bRec, X2bVerdict, X2B_CMD_LEN, X2B_PLAN, X2B_REC_LEN, X2B_UID};
    use crate::x2c_gate::{self, X2cAct, X2cAsk, X2cGate, X2cMode, X2cRec, X2cSeen, X2cVerdict, X2C_CMD_LEN, X2C_REC_LEN, X2C_UID, X2D_LOAD_LEN};
    use kernel::time::{Instant, Monotonic};
    use kernel::{
        bindings, c_str, device, dma,
        fs::{File, Kiocb},
        iov::{IovIterDest, IovIterSource},
        miscdevice::{MiscDevice, MiscDeviceOptions, MiscDeviceRegistration},
        new_condvar, new_mutex, of, platform,
        prelude::*,
        soc::apple::mailbox::{MailCallback, Mailbox, Message},
        sync::{
            aref::ARef,
            atomic::{Acquire, Atomic, Full, Relaxed, Release},
            Arc, CondVar, CondVarTimeoutResult, Mutex, MutexGuard,
        },
        time::msecs_to_jiffies,
        types::ForeignOwnable,
        workqueue::{self, impl_has_work, new_work, Work, WorkItem},
    };

    // --- constantes du protocole ---------------------------------------------------------------------------
    // Source : m1n1 `proxyclient/m1n1/hw/sep.py` (public) ; tableau « Boot ROM » de `docs/messages.md`.
    const EP_BOOT: u8 = 0xFF;
    const EP_SHMEM: u8 = 0xFE;
    /// TAG des mots de boot : 0, comme m1n1 (`SEPMessage` sans TAG). macOS met 1 (C1 L5-L12) ; on suit m1n1.
    const BOOT_TAG: u8 = 0;
    const ROM_GET_STATUS: u8 = 0x02;
    const ROM_BOOT_TZ0: u8 = 0x05;
    const ROM_BOOT_IMG4: u8 = 0x06;
    /// TYPE de SET_SHMEM sur l'EP 0xFE : 0x18 comme m1n1 (macOS envoie 0x1c, design Q11 : on ne change rien).
    const ROM_SET_SHMEM: u8 = 0x18;
    const ROM_STATUS_OK: u8 = 0x66;
    const ROM_TZ0_DONE: u8 = 0x69;
    const ROM_UNK_DONE: u8 = 0xD2;
    const ROM_IMG4_DONE: u8 = 0x6A;
    /// DATA attendue de 0x66 avant TZ0 puis après 0xD2 : 1 puis 2. m1n1 ne la vérifie pas ; le kext l'exige
    /// (`kext_sepmanager.md` §2, `source: kext`) et C11 la montre sous macOS. Vérification stricte ici :
    /// toute autre valeur → Halted (fail-closed ; avant TZ0 rien d'autre n'a été envoyé que GET_STATUS).
    const STATUS_BEFORE_TZ0: u32 = 1;
    const STATUS_AFTER_TZ0: u32 = 2;
    const IOVA_SHIFT: u32 = 12;

    /// Délai maximal par réponse de la ROM. m1n1 attend sans limite ; 5 s = délai du harnais pour les acks
    /// CNTL (`pending/sep_native_persist.sh`). Valeur `hypothèse` (aucune mesure de latence de la ROM).
    const BOOT_REPLY_TIMEOUT_MS: u32 = 5000;
    /// Après 0x6A : délai MAXIMAL d'écoute de la découverte avant d'ouvrir 0x13. mk29 : on sort dès la fin de la
    /// découverte de boot (`xarm` annoncé + CNTL spontané TYPE 0x10, cf. `boot_discovery_done`) ; 3 s = l'ancienne
    /// pause fixe, gardée comme borne (sans l'événement, comportement mk28 inchangé).
    const DISCOVERY_SETTLE_MS: u32 = 3000;
    /// CNTL spontané (TAG 0) qui CLÔT la découverte de boot : dernier mot reçu avant l'ouverture de 0x13 dans les 83
    /// boots natifs journalisés (`logs/*/kernel.log`, 3 ordres d'annonce différents, 0x10 toujours en dernier).
    const CNTL_BOOT_END: u8 = 0x10;

    // Disposition de la shmem : m1n1 `SEPShMem` (même résultat octet pour octet que `sep.rs::build_shmem`,
    // au magic près). Table de 16 octets par entrée (nom, taille, offset), puis `llun`.
    const SHMEM_SIZE: usize = 0x30000;
    const SHMEM_ALIGN: usize = 0x4000;
    const SHMEM_PANIC_OFFSET: usize = 0x4000;
    const SHMEM_PANIC_SIZE: usize = 0x8000;
    /// Magic de l'entrée « tampon panique » de la shmem.
    ///
    /// **À CONFIRMER.** m1n1 `hw/sep.py` écrit `CINP` (commentaire « PNIC », c.-à-d. `CINP` lu à l'envers) ;
    /// `drivers/soc/apple/sep.rs:118` écrit `CNIP`. On suit m1n1 (séquence éprouvée sous m1n1 sur cette
    /// machine) ; on ne sait pas si SEPOS vérifie ce champ (`docs/driver_rust_design.md` §1.4-2).
    const SHMEM_MAGIC_PANIC: [u8; 4] = *b"CINP";
    const SHMEM_MAGIC_LPOL: [u8; 4] = *b"OPLA";
    const SHMEM_MAGIC_IBOT: [u8; 4] = *b"IPIS";
    const SHMEM_MAGIC_END: [u8; 4] = *b"llun";

    // Messages spontanés connus après le boot (toutes les captures : `docs/messages.md` « xART au boot »,
    // SEP-BOOT 2026-11-09, `kext_sepmanager.md` §3). On les journalise sans répondre.
    const CNTL_SPONTANEOUS: [u8; 3] = [0x0d, 0x29, 0x10];
    /// 1er message de `xarm` (C1 L30, 19/19) : TAG 0x02 TYPE 0x0e. Non servi si allow_xart=0.
    const XARM_FIRST_TAG: u8 = 0x02;
    const XARM_FIRST_TYPE: u8 = 0x0e;

    // CNTL EP 0x00 (`pending/sep_native_persist.sh` `cntl_send` / `pump_ep0`, éprouvé sous m1n1 ; design §3.3).
    const CNTL_ACK: u8 = 0x01;
    const CNTL_SET_A_IOVA: u8 = 0x02;
    const CNTL_SET_B_IOVA: u8 = 0x03;
    const CNTL_SET_A_SIZE: u8 = 0x04;
    const CNTL_SET_B_SIZE: u8 = 0x05;
    const CNTL_PING: u8 = 0x11;
    const CNTL_PONG: u8 = 0x12;
    const CNTL_SECMODE: u8 = 0x14;
    /// Délai par ack CNTL (5 s, comme le harnais).
    const CNTL_ACK_TIMEOUT_MS: u32 = 5000;
    /// EP sbio : rien ne lui est envoyé, sauf avec allow_sbio=1 l'ouverture CNTL (PARAM 0x08) et UN 0x73.
    const EP_SBIO: u8 = 0x08;
    /// EP auxquels ce pilote n'envoie jamais rien (défense en profondeur ; aucun chemin n'y mène). Avec allow_sks=1,
    /// seul le CNTL (EP 0x00) PARAM 0x17/0x12/0x0a est admis, et seulement les 4 mots d'ouverture (`ks_gate::OpenGate`).
    const EP_SKS: u8 = ks_gate::EP_SKS;
    const EP_SKDL: u8 = ks_gate::EP_SKDL;
    const EP_SCRD: u8 = ks_gate::EP_SCRD;

    // --- J7a (allow_sks=1), `docs/sks_native_plan.md` §4 -----------------------------------------------------
    /// Attente, pour chaque EP keystore, de son annonce 0xFD (+ tailles) et de l'ack de son annonce 0x1d. c12 : sks
    /// annoncé 0,36 s après skdl ; seal frais natif : après le dernier SAVE (~2 s). Au-delà : EP non ouvert, ni lui ni
    /// les suivants ; le 0x73 part quand même (pas de Halted).
    const KS_WAIT_MS: i64 = 30_000;
    /// Écoute passive après la dernière ouverture, avant le 0x73.
    const KS_LISTEN_MS: i64 = 10_000;
    /// J20-A : court délai après l'INIT scrd (fire-and-forget, aucune réponse attendue) avant d'émettre ContextCreate.
    const SCRD_INIT_SETTLE_MS: i64 = 500;
    /// J37 : attente bornée (sur événement) du SAVE que le verify_secret 0x7c déclenche (J35 : ~1,2 s après), avant le
    /// scrd ; rend l'état « SAVE différé en attente » identique d'un run à l'autre au moment du ContextCreate et du 0x8c.
    const J37_SAVE_SETTLE_MS: i64 = 2_500;
    /// J40 : attente bornée de l'ACK des SAVE remis au démon (persistance PUIS ACK ; mk28 : 3-6 ms par SAVE, + 1 fsync
    /// en store d'époque), avant le scrd puis avant le 0x03. Au-delà : chaîne arrêtée / 0x03 NON envoyé (pas de Halted).
    const J40_ACK_SETTLE_MS: i64 = 2_500;
    /// Dumps de B par EP keystore après un nouveau mot (en plus du dump de fin).
    const KS_DUMP_LIMIT: u32 = 4;
    /// Lignes de journal des mots keystore reçus (compte gardé au-delà).
    const KS_LOG_LIMIT: u32 = 128;
    // --- J9a (allow_sks=2), `docs/sks_native_plan.md` §6 -------------------------------------------------------
    /// Attente de la requête get_capabilities sur /dev/sep_sks une fois skdl/sks/scrd ouverts ; au-delà, rien n'est
    /// envoyé à 0x12 (« NON ENVOYÉ »), l'écoute passive et le 0x73 suivent comme allow_sks=1.
    const KS_REQ_WAIT_MS: i64 = 20_000;

    // --- sbio (allow_sbio=1), `docs/j3_sbio_open.md` (vérifié c9) et `pending/sep_native_sbio.sh` -----------
    /// Taille de A8 et de B8 (comme macOS et le harnais m1n1).
    const SBIO_OOL_SIZE: usize = 0x4000;
    /// gt_packet 0x73 capturé sous macOS (`traces/20261108-032454_c12-boot-ho/sep.log.ool/000300_08_A.bin`,
    /// copie octet pour octet, sha256 0982f722…92f3). Le noyau ne lit aucun fichier : embarqué à la compilation.
    const SBIO_HELLO: &[u8] = include_bytes!("sbio_hello_0x73.bin");
    const GT_TAG_CMD: u8 = 0xFC;
    const SBIO_OP_HELLO: u8 = 0x73;
    /// TAG d'une réponse sbio comptée comme signe de vie (en plus de TAG 0xfc TYPE 0x73).
    const SBIO_TAG_ALIVE: u8 = 0x04;
    // Contrôle à la compilation : gt_packet version 1 (+0x00), opcode 0x73 (+0x14), tient dans A8.
    const _: () = assert!(
        SBIO_HELLO.len() > 0x14 && SBIO_HELLO.len() <= SBIO_OOL_SIZE && SBIO_HELLO[0] == 1 && SBIO_HELLO[0x14] == SBIO_OP_HELLO
    );
    /// xART considéré calme : aucune requête 0x13 en attente et aucun mot 0x13 (reçu ou envoyé) depuis ce délai.
    const SBIO_QUIET_MS: i64 = 2000;
    /// mk29 : même calme, mais une fois `sks` (EP 0x12) annoncé AVEC ses tailles — dernière annonce de la rafale xART de
    /// boot (VU : après elle, au plus 2 FETCH, le dernier ≤ 0,39 s plus tard ; ~70 boots natifs, L6 : 88 ms). Sans
    /// cette annonce, SBIO_QUIET_MS (mk28) s'applique.
    const SBIO_QUIET_AFTER_SKS_MS: i64 = 1000;
    /// Délai maximal (depuis la fin de l'ouverture de 0x13) pour voir `sbio` annoncé puis le xART calme ; au-delà,
    /// rien n'est envoyé à 0x08 (pas de Halted : le service xART continue).
    const SBIO_WAIT_MAX_MS: i64 = 120_000;
    /// Écoute MAXIMALE de l'EP 0x08 après le 0x73. mk29 : on sort dès la réponse GT `< fc 0x73` (68/68 boots natifs :
    /// `< TAG 0x04` puis `< fc 0x73`, plus aucun mot 0x08 dans le reste des 6 s).
    const SBIO_LISTEN_MS: i64 = 6000;
    /// Pas d'attente des boucles sbio (réveils du work en plus).
    const SBIO_POLL_MS: u32 = 250;
    const SBIO_DUMP_LEN: usize = 0x80;
    const SBIO_DUMP_LIMIT: u32 = 4;
    const SBIO_LOG_LIMIT: u32 = 128;
    /// DATA des notifications lockState de l'uid 501 (compte enrôlé macOS) sur EP 0x08 (`< TAG 0x01 TYPE t DATA 0x1f5`).
    const LOCK_UID_501: u32 = 0x1f5;
    /// Bit « bio gate » de lockState (0x15/0x55 = 1, 0x11 = 0 ; `docs/hv_bit2_capture_analyse.md`).
    const LOCK_BIT2: u8 = 0x04;
    /// Bit du mot lockState 16 bits (`PARAM << 8 | TYPE`) posé sous macOS avant CHAQUE 0x09 (87/87,
    /// `docs/match_code1_diff.md` §2) : PARAM 0x02. Jamais vu en natif avant mk25 ; rôle exact = hypothèse.
    const LOCK_KEYBAG_OPEN: u16 = 0x0200;
    /// allow_sks=24 : attente passive MAXIMALE avant le jalon T0/T1/T2/T3 (macOS : notif +0.1..12 ms après le
    /// `> fc 0x71`, 24/24 ; marge large). mk29 : chaque jalon sort dès sa notification lockState (cf. `bit2_settle`).
    const BIT2_SETTLE_MS: i64 = 500;
    /// T0 : notifications lockState uid 501 attendues après les 2 imports 0x6d (VU 8/8 : 0x15 puis 0x55, avant l'ACK).
    const T0_LOCK_NOTES: u32 = 2;
    /// Annonce 0x1d de sbio sur 0x13 : DATA = 'sbi' (24 bits bas), PARAM = 'o' (c12 : `TYPE 0x1d PARAM 0x6f DATA
    /// 0x00736269`). Ouverture précoce (sbio_open=1) dès que son ack (TYPE 0x16) est envoyé, comme macOS (~35 ms).
    const SBIO_ANNOUNCE_DATA: u32 = 0x0073_6269;
    const SBIO_ANNOUNCE_PARAM: u8 = 0x6f;
    /// Relais (allow_sbio_relay=1) : délai maximal par réponse GT du SEP (6 s, l'écoute des scripts sbio3..11).
    const RELAY_REPLY_TIMEOUT_MS: u32 = 6000;
    /// Notifications sbio (TAG 0x01-0x04) gardées pour /dev/sep_sbio ; au-delà, perdues et comptées (pas de Halted).
    const NOTE_LEN: usize = 16;
    /// Écoute après le 0x03 (allow_sbio_bio=1) : mots sbio non-notification gardés pour /dev/sep_sbio (avec
    /// l'instantané de B8, au plus SBIO_OOL_SIZE octets chacun) ; au-delà, perdus et comptés (jamais de Halted).
    const SPONT_LEN: usize = 8;
    /// Lignes de journal noyau des mots spontanés (le démon reçoit tout, dans la limite de SPONT_LEN en attente).
    const SPONT_LOG_LIMIT: u32 = 64;
    /// Requêtes 0x13 en attente de réponse (snew-reel : 6 au plus en même temps).
    const PEND_LEN: usize = 16;

    const RING_LEN: usize = 64; // puissance de 2 (indices u32 qui bouclent)
    const ROM_QUEUE_LEN: usize = 4;
    const EPTABLE_LEN: usize = 32;
    const HALTED_LOG_LIMIT: u32 = 16;
    const IGNORED_LOG_LIMIT: u32 = 256;

    /// Un seul device lié à la fois (deux clients de `sep_mbox` s'écraseraient sans erreur, design §2).
    static BOUND: Atomic<u32> = Atomic::new(0);
    /// Passe à 1 juste avant le premier mot envoyé au SEP ; ne revient jamais à 0 (module non déchargeable).
    static TOUCHED: Atomic<u32> = Atomic::new(0);

    fn param_allow_boot() -> u32 {
        *crate::module_parameters::allow_boot.value_ref()
    }
    fn param_allow_xart() -> bool {
        *crate::module_parameters::allow_xart.value_ref() != 0
    }
    fn param_allow_save_ack() -> bool {
        *crate::module_parameters::allow_xart_save_ack.value_ref() != 0
    }
    /// 0 = un SAVE non acquittable → Halted ; 1 = SAVE différé (ni ACK ni Halted), cf. `xart_gate::save_action`.
    fn param_save_policy() -> u32 {
        *crate::module_parameters::xart_save_policy.value_ref()
    }
    /// xart_save_policy=2 (« acquitter, époque Linux », mk27) : SAVE acquittés à allow_sks=25, 0x09 patient.
    fn ack_epoch() -> bool {
        param_save_policy() == SAVE_POLICY_ACK_LINUX
    }
    /// Relais, xart_save_policy=2 seulement : délai maximal par mot attendu en réponse au 0x09 (macOS : 0,10 à 0,40 s
    /// sur 87 passes, un SAVE USER-xART acquitté entre la requête et le verdict).
    const RELAY_VERDICT_TIMEOUT_MS: u32 = 60_000;
    const SBIO_SILENCE_VERDICT: &str =
        "sbio : AUCUNE réponse au 0x09 en 60 s (xart_save_policy=2, SAVE acquittés) : le SEP ne rend pas de verdict";
    const SBIO_SILENCE_70: &str = "sbio : AUCUNE réponse au 0x70 d'après verdict en 60 s (le verdict 0x09 reste acquis)";
    /// Raison du Halted sur silence du relais sbio : dit si un SAVE xART différé était en attente (lecture du run mk26).
    const SBIO_SILENCE: &str = "sbio : pas de réponse GT en 6 s";
    const SBIO_SILENCE_SAVE_PENDING: &str =
        "sbio : pas de réponse GT en 6 s ALORS QU'UN SAVE xART DIFFÉRÉ est en attente (le SEP attend probablement son ACK)";
    fn param_allow_sbio() -> bool {
        *crate::module_parameters::allow_sbio.value_ref() != 0
    }
    fn param_allow_relay() -> bool {
        *crate::module_parameters::allow_sbio_relay.value_ref() != 0
    }
    /// Niveau du relais après le patch (`sbio_gate::limit`) : 0, 1, 2 ou 3 (autre valeur refusée au probe).
    fn param_sbio_params() -> u32 {
        *crate::module_parameters::allow_sbio_params.value_ref()
    }
    fn relay_limit() -> usize {
        sbio_gate::limit(param_sbio_params()).unwrap_or(sbio_gate::LIMIT_PATCH)
    }
    fn param_sbio_open() -> u32 {
        *crate::module_parameters::sbio_open.value_ref()
    }
    /// Niveau bio (E-ENROLL-START) : 0 ou 1 (autre valeur refusée au probe ; exige allow_sbio_params=3).
    fn param_sbio_bio() -> u32 {
        *crate::module_parameters::allow_sbio_bio.value_ref()
    }
    /// Niveau catacombe (import LoadCatacomb 0x6d, J31) : 0 ou 1 ; exige allow_sbio_params=3, allow_sbio_relay=1,
    /// allow_sbio_bio=0, allow_sks=0 (vérifié au probe).
    fn param_allow_catacomb() -> u32 {
        *crate::module_parameters::allow_catacomb.value_ref()
    }
    /// Étape 2 (MATCH probe 0x08) : 0 ou 1 ; exige allow_catacomb=1 (gate activée une fois les 2 imports acquittés).
    fn param_allow_sbio_match() -> u32 {
        *crate::module_parameters::allow_sbio_match.value_ref()
    }

    /// J7a : 0, 1 ou 2 (J9a) ; autre valeur refusée au probe ; ≥ 1 exige allow_sbio=1, sbio_open=1, allow_sbio_relay=0.
    fn param_allow_sks() -> u32 {
        *crate::module_parameters::allow_sks.value_ref()
    }

    /// allow_sks levels that run the FULL device-identity chain (create_keybag → copy_keybag → make_system_keybag,
    /// §J16): J16 (9), the J19 native-unlock variants (10 = A1 unlock-only, 11 = A2 change_secret + unlock) and the
    /// J20-A scrd probe (12 = the A1 chain then ONE scrd ContextCreate). All share the identity bring-up
    /// BYTE-FOR-BYTE; only what follows differs (nothing for 9; a change_lock_state for 10/12; a change_secret then a
    /// change_lock_state for 11; plus the scrd ContextCreate for 12).
    fn sks_full_identity() -> bool {
        matches!(param_allow_sks(), 9 | 10 | 11 | 12 | 13 | 14 | 15 | 16 | 17 | 20 | 21 | 26 | 27 | 28 | 29 | 30 | 31 | 32 | 33)
    }

    /// J32 (allow_sks=21, `docs/hypotheses.md` « Revue sceptique — D2 bit2 vs liaison-gabarit », 2026-12-12) : EXACTEMENT
    /// la même chaîne EP 0x12 que J-match (20) — identité J16 + `change_lock_state` A1 UNLOCK, SANS secret, mêmes 6
    /// enregistrements que 10/17/20 — ET la même passe de match token-less (import catacombe + `MATCH_SEQUENCE`), MAIS
    /// dans un ORDRE INVERSÉ : le relais capteur monte, joue les deux passes macOS, importe les DEUX `0x6d` LoadCatacomb
    /// (allow_catacomb) PUIS SEULEMENT la chaîne identité+unlock EP 0x12 est lancée, et enfin la passe de match.
    ///
    /// But (sceptique) : observer le signal INTERMÉDIAIRE déjà journalisé — la (les) notif(s) `< EP 0x08 TAG 0x01 ... DATA
    /// 0x000001f5` (lockState de l'uid 501) — à T0 (après l'import catacombe, bit2 révélé pour 501) PUIS à T1 (après la
    /// NOTIF `< EP 0x12 TAG 0x00` de notre déverrouillage natif), pour DISTINGUER D2-bit2 de la liaison-gabarit (le mur
    /// « code 1 » de `docs/match_code1.md`) au lieu d'inférer D2 depuis le seul code du `0x09`. Niveau 20 unlock PUIS
    /// catacombe → 501 n'est jamais révélé AVANT l'unlock, donc T0/T1 ne sont pas observables ; 21 les rend observables.
    ///
    /// La chaîne EP 0x12 est OCTET POUR OCTET celle de 20 (donc de 10) ; SEUL son MOMENT change. Ni le 0x73 ni l'import
    /// catacombe ne dépendent de la chaîne EP 0x12 : le run de match `allow_sks=0` (8 fois sur matériel) envoie le 0x73 et
    /// importe les 2 `0x6d` SANS JAMAIS toucher l'EP 0x12 (preuve qu'aucune contrainte VU n'impose l'EP 0x12 avant l'EP
    /// 0x08) ; et macOS charge la catacombe au boot AVANT le déverrouillage du keybag au login (`kext_sepmanager.md`
    /// §D2). L'ouverture TARDIVE de skdl/sks/scrd (CNTL) et le lancement de la chaîne identité APRÈS que le capteur est
    /// vivant et la catacombe importée restent INCONNUS (jamais testés dans cet ordre) — silence du protocole, pas preuve.
    /// Exige `allow_sbio_relay=1 allow_sbio_params=3 allow_sbio_bio=0 allow_catacomb=1 allow_sbio_match=1`, comme 20.
    /// `change_lock_state` peut déclencher un SAVE xART (filet : `allow_xart_save_ack=0` → Halt sur tout SAVE ; J24/J25 :
    /// A1 est SANS SAVE). Rien n'est `vérifié`. WRITE CLASS NEVER TESTED ON HARDWARE : 1st run = go Albert, finger =
    /// Albert, power-cycle = Albert.
    fn defer_keystore() -> bool {
        matches!(param_allow_sks(), 21 | 22 | 23 | 24 | 25 | 27 | 28 | 29 | 30 | 31 | 32 | 33 | 34 | 35 | 36 | 37)
    }

    /// J19/J20-A/J21/J22: levels that append a native keybag unlock (change_lock_state A1) after the identity chain
    /// (10 = A1, 11 = A2, 12 = A1 then scrd ContextCreate, 13 = A2 then verify_secret, 14 = A1 then verify_secret). For
    /// 10, 12 and 14 the unlock is the SAME A1 body (txn 6); 11 and 13 post a secret first (txn 6) so change_lock_state
    /// becomes txn 7.
    ///
    /// J26 (allow_sks=17) is also an unlock level: it runs the EXACT J19-A1 keystore chain (identity + change_lock_state
    /// A1 unlock, NO change_secret, SAME as level 10 on EP 0x12), and is the ONLY identity level admitted WITH the sensor
    /// relay + bio — after the 0x73 it brings the sensor up and emits ONE faithful 0x03 enroll probe (bio level 2). It is
    /// deliberately absent from `cs_level`, `enroll_level`, `kcwrap_level`, `roundtrip_level`, `scrd_context_level`.
    ///
    /// J-match (allow_sks=20, TODO.md P0 "unlock natif PUIS rejouer le 0x09") is ALSO exactly the level-10 J19-A1
    /// keystore chain (identity + change_lock_state A1 unlock, NO change_secret, SAME 6 records as 10/17 on EP 0x12). Like
    /// 17 it is admitted WITH the sensor relay, but WITHOUT the bio probe (allow_sbio_bio=0, NO 0x03): after the 0x73 the
    /// relay runs the two macOS passes, then (allow_catacomb=1) the two 0x6d LoadCatacomb imports, then (allow_sbio_match=1)
    /// the MATCH_SEQUENCE pass — EXACTLY the allow_sks=0 match run, but preceded by the native keybag unlock, to test
    /// whether lifting the native bit2 unblocks the 0x09 verdict (today SEP code 1). It is in `sks_full_identity` and
    /// `sks_unlock_level` ONLY (like 10/17), deliberately absent from `cs_level`/`enroll_level`/`kcwrap_level`/
    /// `roundtrip_level`/`scrd_context_level`/`setpass_level`/`import_level` — so the EP 0x12 chain is byte-for-byte 10.
    fn sks_unlock_level() -> bool {
        matches!(param_allow_sks(), 10 | 11 | 12 | 13 | 14 | 15 | 16 | 17 | 20 | 21 | 26 | 27 | 28 | 29 | 30 | 31 | 32 | 33)
    }

    /// Levels that post a secret with change_secret (txn 6) before change_lock_state (which then becomes txn 7): J19-A2
    /// (11) and J21 native enroll (13, which needs a secret bound to OUR keybag so verify_secret can present it). J22
    /// (14) is DELIBERATELY NOT here: it is level 13 MINUS change_secret, so change_lock_state stays on the A1 branch
    /// (txn 6, CLS_TXN_A1) and NO change_secret is ever emitted — isolating whether the SEP accepts our raw credential.
    fn cs_level() -> bool {
        matches!(param_allow_sks(), 11 | 13)
    }

    /// J27 (allow_sks=18): the MINIMAL native "set a clear passcode on a FRESH type=0 keybag" probe of
    /// `sks_keybag_unlock.md` §13.7 — create_keybag(type=0) → change_secret(OUR clear secret, on the create handle) →
    /// verify_secret(same secret + a 16-byte probe credential). NO copy_keybag, NO make_system_keybag, NO
    /// change_lock_state, NO sensor/0x08/0x03. It is DELIBERATELY absent from `sks_full_identity` (it never runs the
    /// copy/make_system chain) and from `sks_unlock_level`/`cs_level`/`enroll_level`/`kcwrap_level` (a dedicated
    /// orchestrator `sks_setpass_after_create` drives change_secret then verify_secret on the create handle).
    fn setpass_level() -> bool {
        param_allow_sks() == 18
    }

    /// J29 (allow_sks=19): the native IMPORT of the real macOS keybag/escrow (`sks_keybag_unlock.md` §15). After
    /// getcap+set_env it REPLAYS the captured body of `load_keybag` (0x03, ~0x678 o) then `fv_unwrap_vek` (0x41,
    /// ~0x1c0 o) — read from `traces/` by the tool at RUNTIME, header rebuilt, handle plugged — and reads each PARAM.
    /// NO create/copy/make_system/change_lock_state, NO sensor/0x08/0x03/finger. DELIBERATELY absent from
    /// `sks_full_identity`/`sks_unlock_level`/`cs_level`/`setpass_level`: its own orchestrator is `sks_import_run`.
    fn import_level() -> bool {
        matches!(param_allow_sks(), 19 | 22)
    }

    /// Transaction counter of the change_secret word, by level: J27 (18) uses `CS_TXN_J27` (4, the minimal chain);
    /// the A2 levels (11/13) use `CS_TXN` (6). MUST drive BOTH the emitted word AND the reply matcher.
    fn cs_txn() -> u8 {
        if setpass_level() { sks_keybag::CS_TXN_J27 } else { sks_keybag::CS_TXN }
    }

    /// J20-A (allow_sks=12): after the EXACT J19-A1 chain (identity + change_lock_state A1), send ONE scrd
    /// ContextCreate on EP 0x0a. The only level that ever emits a word to scrd.
    fn scrd_context_level() -> bool {
        matches!(param_allow_sks(), 12 | 28 | 29 | 30 | 31 | 32 | 33)
    }

    /// TAG du mot ContextCreate : 3 en J20-A (lecture §12.4), 1 en J37 (enveloppe macOS VUE, `scrd::TAG_CMD_MACOS`).
    fn scrd_ctx_tag() -> u8 {
        if scrd_macos() { scrd::TAG_CMD_MACOS } else { scrd::TAG_CMD }
    }

    /// J21 phase 1 (allow_sks=13): after identity + change_secret(S) + unlock, send ONE verify_secret(0x21) carrying OUR
    /// 16-byte token to test whether the SEP accepts it without an ACM credential-set (acm_token.md §18). No 0x03, no
    /// poses. J22 (14) is the SAME probe but WITHOUT change_secret (= level 13 minus change_secret): verify_secret then
    /// becomes the 7th transaction (`vs_txn`), isolating the single unknown (raw-credential acceptance) from the
    /// change_secret −13 noise that macOS never plays.
    fn enroll_level() -> bool {
        matches!(param_allow_sks(), 13 | 14 | 26 | 27 | 28 | 29 | 30 | 31 | 32 | 33)
    }

    /// J35 (allow_sks=26, `docs/native_keybag_passcode.md`) : EXACTEMENT la chaîne de J22 (14 : identité + change_lock_state
    /// A1, SANS change_secret, puis UN verify_secret en 7e transaction), avec trois différences seulement : (1) le blob1
    /// du create_keybag, le blob du change_lock_state et le secret du verify_secret sont ÉPINGLÉS au passcode de test
    /// `sks_keybag::J35_PROBE_PASS` (même valeur dans les trois, comme macOS dans la trace 20261206-012002) ; (2) le
    /// verify_secret est la forme SANS credential (0x7c, VU 001179 PARAM 0) au lieu du 0x8c à jeton ; (3) toutes les
    /// réponses EP 0x12 de la chaîne keybag sont CAVIARDÉES (longueur + sha256/8, handle pour create seulement) dans
    /// les enregistrements et le journal. Exige allow_xart_save_ack=0 (tout SAVE = Halt sans ACK). Dans `sks_full_identity`,
    /// `sks_unlock_level`, `enroll_level` (le chemin verify_secret de 14) et le match d'identité de `write_iter`.
    fn passcode_level() -> bool {
        param_allow_sks() == 26
    }

    /// J36 (allow_sks=27, `docs/native_enroll_gate_j36.md`) : le 2e temps de J35. Ordre DIFFÉRÉ (comme 23) : 0x73, les deux
    /// passes capteur macOS, PUIS la chaîne EP 0x12 de J35 (identité + change_lock_state A1, passcode de test épinglé dans
    /// create_keybag et change_lock_state) terminée par UN verify_secret 0x8c (VU 003319 : secret = passcode de test,
    /// credential 16 o = `sbio_gate::J36_ENROLL_CRED`, neg_uid de l'uid 1000), PUIS — seulement si ce verify_secret a rendu
    /// PARAM 0 — UN 0x03 commandStartEnroll (bio level 3 : uid 1000, MÊME credential) et écoute seule. Aucun doigt, aucune
    /// pose. Réponses EP 0x12 caviardées comme 26. xart_save_policy=1 obligatoire (SAVE différé, jamais d'ACK).
    fn j36_level() -> bool {
        param_allow_sks() == 27
    }

    /// J37 (allow_sks=28, `docs/native_enroll_gate_j37.md`) : l'ordre différé de 27, mais la chaîne EP 0x12 se termine par
    /// verify_secret 0x7c (7e) → scrd INIT + ContextCreate (TAG 1, VU trace ENR) → verify_secret 0x8c (8e, credential =
    /// handle scrd si ContextCreate a réussi, sinon credential de test J36), puis le 0x03 (même credential) si PARAM 0.
    fn j37_level() -> bool {
        matches!(param_allow_sks(), 28 | 29 | 30 | 31 | 32 | 33)
    }

    /// J38 (allow_sks=29, `docs/native_enroll_gate_j38.md`) : la chaîne J37 (qui couvre donc 28 ET 29, cf. `j37_level`)
    /// plus les deux échanges scrd que macOS joue autour du 0x8c — VerifyPolicy(« TouchIdEnrollment ») puis
    /// ExternalizeContext AVANT le 0x8c, et la même paire APRÈS (avant le 0x03). Sans handle de ContextCreate, rien après
    /// le scrd (pas de repli sur le credential de test).
    fn j38_level() -> bool {
        matches!(param_allow_sks(), 29 | 30 | 31 | 32 | 33)
    }

    /// J39 (allow_sks=30, `docs/native_enroll_gate_j39.md`) : EXACTEMENT la chaîne J38 (EP 0x12 + scrd, cf. `j38_level`
    /// qui couvre 29 et 30), précédée côté sbio, juste après la 2e passe capteur et AVANT la chaîne EP 0x12 différée, de
    /// l'initialisation catacombe que tout boot macOS joue à cet endroit quand aucun fichier catacombe n'existe (VU ENR
    /// 000369-000380) : `0x6b` GetCatacombState, `0x2d` NoCatacomb(0xffffffff), `0x6b`. Puis le 0x03 (bio level 3). Porte :
    /// `sbio_gate::check_j39`. Aucun 0x6d, aucune catacombe macOS lue ni écrite.
    fn j39_level() -> bool {
        matches!(param_allow_sks(), 30 | 31 | 32 | 33)
    }

    /// J40 (allow_sks=31, `docs/native_enroll_gate_j40.md`) : EXACTEMENT J39 (`j39_level` couvre 30 et 31), SAVE xART
    /// ACQUITTÉS dans le store d'époque de production (policy 2 + save_ack=1 imposés au probe), fenêtre d'ACK
    /// `xart_gate::j40_save_admit` ouverte au verify_secret 0x7c PARAM 0, budget `J40_MAX_SAVES`.
    fn j40_level() -> bool {
        matches!(param_allow_sks(), SAVE_ACK_J40_LEVEL | SAVE_ACK_J41_LEVEL | SAVE_ACK_J42A_LEVEL)
    }

    /// J41 (allow_sks=32, `docs/native_enroll_j41.md`) : EXACTEMENT J40 (`j40_level` couvre 31 et 32) jusqu'à la réponse au
    /// 0x03. Si elle est l'ACK 0xfc, au lieu de l'écoute seule, la porte `sbio_gate::J41Gate` s'ouvre : captures
    /// d'enrôlement (0x23 0x06[forme Enroll] 0x65 0x07 0x28 [0x08] 0x22) jusqu'à `enrollment_info_t` complet pour l'uid
    /// 1000, puis au plus 3 passes de match token-less de l'uid 1000 (lockState 0x02xx exigé), puis un 0x0b. Jamais de
    /// 0x27, 0x6c, 0x37, 0x54, 0x70, 0x71, 0x6d : rien de l'enrôlement n'est exporté ni sauvegardé côté AP.
    fn j41_level() -> bool {
        matches!(param_allow_sks(), SAVE_ACK_J41_LEVEL | SAVE_ACK_J42A_LEVEL)
    }

    /// J42a (allow_sks=33, `docs/native_enroll_j42.md`) : EXACTEMENT J41 (`j41_level` couvre 32 et 33) jusqu'au 0x08
    /// « complete » ; puis, au lieu des passes de match, la finalisation `sbio_gate::J42A_FINALIZE` (0x2b 0x39 0x22 0x54
    /// 0x6b 0x79 0x6c(uid) 0x37(uid) 0x33 0x36 0x6c(-1) 0x37(-1) 0x70) et le 0x0b ; la réponse de copy_keybag (blob
    /// keybag) est remise à /dev/sep_sks après les 10 enregistrements (seule exception au caviardage EP 0x12).
    fn j42a_level() -> bool {
        param_allow_sks() == SAVE_ACK_J42A_LEVEL
    }

    /// J42b (allow_sks=34, `docs/native_enroll_j42.md` §3) : EXACTEMENT le niveau 25 de mk30 (`mk25_level` couvre 25 et
    /// 34), mais pour l'uid natif 1000 : lockState / porte de match / chaîne keybag sur l'uid 1000, 2e import catacombe
    /// d'uid 1000, blob du device_state_transition = passcode natif (forme contrôlée, J44).
    /// X2-A (allow_sks=35), X2-B (36) et X2-C (37) : le même niveau jusqu'à la fin de la chaîne keybag (cf. `x2a_level`,
    /// `x2b_level`, `x2c_level`).
    fn j42b_level() -> bool {
        matches!(param_allow_sks(), SAVE_ACK_J42B_LEVEL | SAVE_ACK_X2A_LEVEL | SAVE_ACK_X2B_LEVEL | SAVE_ACK_X2C_LEVEL)
    }

    /// X2-A (allow_sks=35, `docs/x2_refkey_protocol.md` §11) : le niveau 34 jusqu'à la fin de la chaîne keybag, puis, au
    /// lieu des passes de match (toutes refusées), les trames 0x22 de `x2a_gate` écrites sur /dev/sep_x2. Avec
    /// les niveaux 36 (`x2b_level`) et 37 (`x2c_level`), les SEULS où une trame 0x22 peut partir.
    fn x2a_level() -> bool {
        param_allow_sks() == SAVE_ACK_X2A_LEVEL
    }
    fn x2a_pins() -> (u64, u64) {
        (*crate::module_parameters::x2a_rk_sha8.value_ref(), *crate::module_parameters::x2a_enc_sha8.value_ref())
    }
    fn param_x2a_mode() -> u32 {
        *crate::module_parameters::x2a_mode.value_ref()
    }

    /// Calme exigé sur 0x13 (aucun mot, aucun SAVE en attente) avant la 1re trame X2-A : les SAVE du login (3 vus dans les
    /// 310 ms qui suivent la chaîne) ne doivent pas être pris pour des SAVE de l'essai.
    const X2A_CALM_MS: i64 = 5_000;
    /// Borne de cette attente, et de celle de l'acquittement d'un SAVE arrivé pendant l'essai.
    const X2A_CALM_MAX_MS: i64 = 40_000;
    /// Guet d'un SAVE après chaque réponse.
    const X2A_SETTLE_MS: i64 = 2_500;
    /// Durée maximale de la phase : aucune trame ne part au-delà.
    const X2A_PHASE_MAX_MS: i64 = 60_000;

    /// État de l'essai X2-A, alloué au probe et seulement en allow_sks=35.
    struct X2a {
        gate: X2aGate,
        /// Une écriture est en cours (`core` est relâché pendant les attentes).
        busy: bool,
        /// Trame relue dans A12.
        req: [u8; REFKEY_REQ_MAX],
        /// Mot de réponse apparié et octets de B12, pris à la réception (B12 effacé aussitôt).
        reply: Option<u64>,
        snap: [u8; REFKEY_REPLY_MAX],
        /// Résultat pas encore lu, et ses octets (blob ou chiffré) ; rendus une seule fois, puis effacés.
        rec: Option<X2aRec>,
        out: [u8; X2A_PAYLOAD_MAX],
        /// `save_seen` à l'ouverture de la phase.
        save0: u32,
        t0: Instant<Monotonic>,
    }

    impl X2a {
        fn new() -> Self {
            X2a {
                gate: X2aGate::new(),
                busy: false,
                req: [0; REFKEY_REQ_MAX],
                reply: None,
                snap: [0; REFKEY_REPLY_MAX],
                rec: None,
                out: [0; X2A_PAYLOAD_MAX],
                save0: 0,
                t0: Instant::now(),
            }
        }
        /// Ferme la phase et efface tout ce qui vient des trames. Une trame sans réponse reste suivie par `gate`.
        fn close(&mut self) {
            self.gate.close();
            self.rec = None;
            wipe(&mut self.req);
            wipe(&mut self.snap);
            wipe(&mut self.out);
        }
    }

    /// X2-B (allow_sks=36, `docs/x2_refkey_protocol.md` §12) : le niveau 34 jusqu'à la fin de la chaîne keybag, puis, au
    /// lieu des passes de match (toutes refusées), les 17 pas de `x2b_gate::X2B_PLAN`, demandés un par un sur /dev/sep_x2.
    /// Le pilote bâtit lui-même chaque trame ; l'espace utilisateur ne donne que le numéro du pas. Jamais joué sur matériel.
    fn x2b_level() -> bool {
        param_allow_sks() == SAVE_ACK_X2B_LEVEL
    }

    /// Enveloppe scrd de macOS (TAG 1, écho de l'INIT attendu, réponses caviardées) : chaîne J37 et X2-B.
    fn scrd_macos() -> bool {
        j37_level() || x2b_level()
    }
    /// Opérations VerifyPolicy / ExternalizeContext après le ContextCreate : chaîne J38 et X2-B.
    fn scrd_ops() -> bool {
        j38_level() || x2b_level()
    }

    /// CLOCK_MONOTONIC en µs : l'horloge des trames de `sks_setenv`.
    fn x2b_now_us() -> u64 {
        // SAFETY: aucune précondition.
        (unsafe { bindings::ktime_get() } as u64) / 1000
    }

    /// Durée maximale de la phase X2-B : 17 pas de 2,5 s de guet, plus les réponses. Aucun mot ne part au-delà.
    const X2B_PHASE_MAX_MS: i64 = 180_000;

    /// État de l'essai X2-B, alloué au probe et seulement en allow_sks=36.
    struct X2b {
        gate: X2bGate,
        busy: bool,
        /// Trame relue dans A12.
        req: [u8; REFKEY_REQ_MAX],
        /// Mot de réponse apparié et octets de B12, pris à la réception (B12 effacé aussitôt).
        reply: Option<u64>,
        snap: [u8; REFKEY_REPLY_MAX],
        rec: Option<X2bRec>,
        /// `save_seen` à l'ouverture de la phase.
        save0: u32,
        t0: Instant<Monotonic>,
    }

    impl X2b {
        /// Jamais inliné : l'objet passe par la pile avant d'aller dans son `KBox`.
        #[inline(never)]
        fn alloc() -> Result<KBox<Self>> {
            Ok(KBox::new(
                X2b { gate: X2bGate::new(), busy: false, req: [0; REFKEY_REQ_MAX], reply: None, snap: [0; REFKEY_REPLY_MAX], rec: None, save0: 0, t0: Instant::now() },
                GFP_KERNEL,
            )?)
        }
        /// Ferme la phase et efface clés, règle, contexte, passcode et trames. Un résultat non lu reste lisible.
        fn close(&mut self) {
            self.gate.close();
            self.gate.wipe_with(wipe);
            wipe(&mut self.req);
            wipe(&mut self.snap);
        }
    }

    /// X2-C (allow_sks=37, `docs/x2_refkey_protocol.md` §14) : le niveau 34, mais les seules passes de match possibles sont les
    /// deux de `x2c_gate::X2C_PLAN`, chacune dans la fenêtre ouverte par son pas sur /dev/sep_x2. Le pilote bâtit les trames 0x22
    /// et scrd et pose lui-même le handle du contexte dans le 0x06. Jamais joué sur matériel.
    fn x2c_level() -> bool {
        param_allow_sks() == SAVE_ACK_X2C_LEVEL
    }
    /// X2-C, ou X2-D `creer` / `relire`. None = valeur refusée au probe.
    fn x2c_mode() -> Option<X2cMode> {
        X2cMode::from_param(*crate::module_parameters::x2d_mode.value_ref())
    }
    /// Durée maximale de la phase X2-C : 22 pas courts et deux passes au doigt. Aucun pas ne commence au-delà.
    const X2C_PHASE_MAX_MS: i64 = 900_000;
    /// Durée maximale d'une fenêtre de passe : aucun 0x23 ne part au-delà (au plus 4 images, 60 s d'attente chacune).
    const X2C_WINDOW_MAX_MS: i64 = 300_000;

    /// État de l'essai X2-C, alloué au probe et seulement en allow_sks=37.
    struct X2c {
        gate: X2cGate,
        busy: bool,
        /// Trame relue dans A12, commande relue dans A0a ou paquet relu dans A8.
        req: [u8; REFKEY_REQ_MAX],
        /// Mot de réponse apparié et octets de B12 ou B0a, pris à la réception (tampon effacé aussitôt).
        reply: Option<u64>,
        snap: [u8; REFKEY_REPLY_MAX],
        rec: Option<X2cRec>,
        /// `save_seen` à l'ouverture de la phase, puis à la fin de chaque passe.
        save0: u32,
        t0: Instant<Monotonic>,
        /// Ouverture de la dernière fenêtre, et de celle de la passe 2 : le crédit du doigt ne peut pas être plus vieux.
        t_window: Instant<Monotonic>,
        t_credit: Option<Instant<Monotonic>>,
    }

    impl X2c {
        /// Jamais inliné : l'objet passe par la pile avant d'aller dans son `KBox`.
        #[inline(never)]
        fn alloc() -> Result<KBox<Self>> {
            let t = Instant::now();
            Ok(KBox::new(
                X2c {
                    gate: X2cGate::with_mode(x2c_mode().ok_or(EINVAL)?), busy: false, req: [0; REFKEY_REQ_MAX], reply: None, snap: [0; REFKEY_REPLY_MAX], rec: None, save0: 0,
                    t0: t, t_window: t, t_credit: None,
                },
                GFP_KERNEL,
            )?)
        }
        /// Ferme la phase et efface clés, règle, contextes et trames. Un résultat non lu reste lisible.
        fn close(&mut self) {
            self.gate.close();
            self.gate.wipe_with(wipe);
            wipe(&mut self.req);
            wipe(&mut self.snap);
        }
        fn expired(&self) -> bool {
            self.t_credit.is_some_and(|t| t.elapsed().as_millis() >= x2c_gate::X2C_CREDIT_MAX_MS)
        }
    }

    /// Effacement que le compilateur ne peut pas supprimer.
    fn wipe(b: &mut [u8]) {
        for x in b {
            // SAFETY: `x` est une référence exclusive et valide.
            unsafe { core::ptr::write_volatile(x, 0) };
        }
    }

    /// Uid du match, du lockState suivi et de la chaîne keybag : 1000 en J42b, 501 (macOS) sinon.
    fn match_uid() -> u32 {
        if j42b_level() { sbio_gate::J36_ENROLL_UID } else { LOCK_UID_501 }
    }

    /// Budget de SAVE remis au démon dans la fenêtre J40 : 8 (31) ou 24 (32).
    fn j40_budget() -> u32 {
        if j41_level() { J41_MAX_SAVES } else { J40_MAX_SAVES }
    }

    /// Commandes sbio jouées après la 2e passe et AVANT la chaîne EP 0x12 différée (0 hors J39).
    fn j39_pre() -> usize {
        if j39_level() { sbio_gate::J39_PRE_STEPS } else { 0 }
    }

    /// J36 (27) et J37 (28) : relais capteur 2 passes, chaîne EP 0x12 différée, puis UN 0x03 (bio level 3).
    fn enroll_gate_level() -> bool {
        j36_level() || j37_level()
    }

    /// J35 (26) à J42a (33) : la chaîne keybag porte un passcode contrôlé par le noyau (`expected_pass`) et les réponses
    /// EP 0x12 sont caviardées. La forme 0x7c (sans credential) : 26, et le 1er temps de 28.
    fn pinned_pass_level() -> bool {
        matches!(param_allow_sks(), 26 | 27 | 28 | 29 | 30 | 31 | 32 | 33)
    }

    /// Passcode que change_lock_state et les verify_secret doivent porter. 26 à 32 : le passcode de test J35PRB. 33 (J44) :
    /// celui du create_keybag de cette session (accepté une seule fois par chargement du module). None = requête
    /// create_keybag absente ou effacée : tout est refusé.
    fn expected_pass(core: &Core) -> Option<[u8; sks_keybag::NATIVE_PASSCODE_LEN]> {
        if j42a_level() {
            sks_keybag::createkeybag_native_pass(&core.sks_ckb_req).ok()
        } else {
            Some(sks_keybag::J35_PROBE_PASS)
        }
    }

    /// Passcode (blob1) d'une requête create_keybag : J35PRB de 26 à 32 ; en 33 (J44) la forme seule, il devient la
    /// référence de la session. Hors de ces niveaux : rien à contrôler.
    fn ckb_pass_ok(req: &[u8], account: &[u8]) -> bool {
        if j42a_level() {
            sks_keybag::createkeybag_native_pass(req).is_ok()
        } else {
            !pinned_pass_level() || account == sks_keybag::J35_PROBE_PASS
        }
    }

    /// verify_secret SANS credential (0x7c) à émettre maintenant : J35 (26), ou le 1er verify_secret de J37.
    fn vs_nocred(core: &Core) -> bool {
        passcode_level() || (j37_level() && core.j37_stage == 0)
    }

    /// J24 (allow_sks=15): after the EXACT J19-A1 chain (identity + change_lock_state A1 unlock, NO change_secret), send
    /// ONE kc_wrap(0x08) sealing 32 constant bytes of bio material in keyclass 7 on OUR native keybag. Tests whether the
    /// SEP accepts a keyclass-7 wrap on a keybag unlocked WITHOUT a passcode (PARAM 0 = native keystore path open) or
    /// refuses it (PARAM != 0 = ACM wall). Models level 14 (J22) but swaps verify_secret for kc_wrap. No finger, no 0x03.
    /// J25 (16) ALSO emits the kc_wrap (then chains a kc_unwrap), so both 15 and 16 go through the kc_wrap path.
    fn kcwrap_level() -> bool {
        matches!(param_allow_sks(), 15 | 16)
    }

    /// J25 (allow_sks=16, native kc_wrap/kc_unwrap round-trip): EXACTLY the level-15 chain (identity + change_lock_state
    /// A1 unlock + kc_wrap keyclass 7 of 32 constant bytes), then the KERNEL chains the 40-byte wrapped blob kc_wrap
    /// returned into ONE kc_unwrap(0x45) (built by the kernel, NOT userspace) and compares the 32-byte cleartext key the
    /// SEP returns to the 32 bytes we wrapped. ROUND-TRIP OK iff kc_wrap PARAM 0 AND kc_unwrap PARAM 0 AND the recovered
    /// key equals our 32-byte input. No finger, no 0x03.
    fn roundtrip_level() -> bool {
        param_allow_sks() == 16
    }

    /// Transaction counter of the verify_secret word, by level: 8 when a change_secret precedes it (A2 chain, level 13,
    /// `cs_level`), 7 when it does NOT (J22, level 14). MUST be used for BOTH the emitted word AND the reply matcher so
    /// the paired reply is recognised. The verify_secret OOL body is identical in both cases (counter not digested).
    fn vs_txn(core: &Core) -> u8 {
        if j37_level() {
            if core.j37_stage == 0 { sks_keybag::VS_TXN_J37_FIRST } else { sks_keybag::VS_TXN_J37_SECOND }
        } else if setpass_level() {
            sks_keybag::VS_TXN_J27
        } else if cs_level() {
            sks_keybag::VS_TXN
        } else {
            sks_keybag::VS_TXN_NO_CS
        }
    }

    /// J20-A : override of the scrd ContextCreate session UID (VU §13). 0 = reuse the get_capabilities uid.
    fn param_scrd_acm_uid() -> u32 {
        *crate::module_parameters::scrd_acm_uid.value_ref()
    }

    /// allow_sks=23 (sonde media-key) et 24 (bit2 puis match) : la chaîne EP 0x12 différée est getcap/set_env/0x32.
    fn mediakey_level() -> bool {
        matches!(param_allow_sks(), 23 | 24 | 25 | 34 | 35 | 36 | 37)
    }

    /// allow_sks=24 (`pending/mk24_bit2_match_go.sh`, `docs/hv_bit2_capture_analyse.md` §6.2) : relais capteur 2 passes +
    /// 2 imports 0x6d (T0), PUIS la chaîne différée getcap/set_env/[0x32] (T1), PUIS [0x71 LoadBioLockoutRecord] (T2),
    /// PUIS la passe MATCH_SEQUENCE. Les deux étapes candidates (0x32, 0x71) sont désactivables par `bit2_steps`.
    fn bit2_match_level() -> bool {
        matches!(param_allow_sks(), 24 | 25 | 34 | 35 | 36 | 37)
    }

    /// allow_sks=25 (`pending/mk25_match_variants_go.sh`) : EXACTEMENT le niveau 24, plus les variantes déclarées par
    /// `match_variant` (toutes à zéro par défaut = comportement 24). Sources : `docs/match_relay_spec.md` §8 (forme du
    /// 0x06), `docs/match_code1_diff.md` §2/§3 (0x28 hors passe, chaîne keybag de login). Rien n'est `vérifié`.
    fn mk25_level() -> bool {
        matches!(param_allow_sks(), 25 | 34 | 35 | 36 | 37)
    }
    fn param_match_variant() -> u32 {
        *crate::module_parameters::match_variant.value_ref()
    }
    /// Variante de passe déclarée (0x06 + 0x28). Hors niveau 25, ou bits invalides (refusés au probe) : variante mk24.
    fn match_variant() -> sbio_gate::MatchVariant {
        if mk25_level() {
            sbio_gate::MatchVariant::from_bits(param_match_variant()).unwrap_or_default()
        } else {
            sbio_gate::MatchVariant::default()
        }
    }
    /// mk28 : nombre de passes de match admises dans la session (1 = mk27 exact).
    fn param_match_passes() -> u32 {
        *crate::module_parameters::match_passes.value_ref()
    }
    /// mk28 : la fin de passe et la passe suivante sont gérées par `sbio_gate::check_pass_tail` / `check_next_pass`.
    /// Faux avec match_passes=1 sans bit6 : le chemin mk27 (0x0b par la porte de match, UN 0x70) reste inchangé.
    fn multi_pass() -> bool {
        mk25_level() && ack_epoch() && (param_match_passes() > 1 || match_variant().tail_macos)
    }
    /// mk28 : attente maximale de la notification `< TAG 0x03` avant de renoncer au `0x21` (macOS : +50 à 670 ms après
    /// le verdict, `docs/multipass_plan.md` §1).
    const BGOPS_WAIT_MS: i64 = 2000;
    /// allow_sks=25, `match_variant` bit4 : chaîne keybag de login (EP 0x12) entre le 0x71 et la passe de match.
    fn kbchain_enabled() -> bool {
        mk25_level() && param_match_variant() & sbio_gate::MV_KEYBAG_CHAIN != 0
    }

    /// `bit2_steps` (allow_sks=24) : bit0 = 0x32 unwrap_media_key, bit1 = 0x71 LoadBioLockoutRecord. 0 = aucune.
    fn param_bit2_steps() -> u32 {
        *crate::module_parameters::bit2_steps.value_ref()
    }
    const BIT2_STEP_MEDIAKEY: u32 = 1;
    const BIT2_STEP_BIOLOCKOUT: u32 = 2;
    /// allow_sks=24 : le 0x32 n'est envoyé que si bit0 ; allow_sks=23 l'envoie toujours (comportement inchangé).
    fn mediakey_step_enabled() -> bool {
        !bit2_match_level() || param_bit2_steps() & BIT2_STEP_MEDIAKEY != 0
    }
    /// allow_sks=24 : le 0x71 n'est admis que si bit1. Aucun autre niveau ne l'admet jamais.
    fn biolockout_step_enabled() -> bool {
        bit2_match_level() && param_bit2_steps() & BIT2_STEP_BIOLOCKOUT != 0
    }

    /// Raison lisible d'une erreur de `sep-proto`.
    fn why(e: &crate::Error) -> &'static str {
        match e {
            crate::Error::Unexpected(s) => s,
            crate::Error::OutOfRange(s, _) => s,
            crate::Error::Short => "enregistrement trop court",
            crate::Error::BadMagic => "magic",
        }
    }

    // --- anneau RX ------------------------------------------------------------------------------------------
    /// Anneau à un producteur et un consommateur, sans verrou ni allocation.
    ///
    /// Le design (§3.1) prévoit un `SpinLock<[Message; N]>`. Mais le callback mailbox tourne en IRQ dure et
    /// cet arbre n'a pas de spinlock Rust qui coupe les IRQ (`SpinLock` = `spin_lock` simple) : un work qui
    /// tiendrait le verrou quand l'IRQ arrive sur le même CPU bloquerait le CPU. D'où cet anneau atomique :
    /// - producteur unique : `recv_message`, appelé sous `mbox->rx_lock` (`mailbox.c` `apple_mbox_recv_irq`,
    ///   `apple_mbox_poll`), donc jamais deux fois en même temps ;
    /// - consommateur unique : le work `SepData`, un seul `work_struct` (non réentrant dans la workqueue).
    struct Ring {
        head: Atomic<u32>,
        tail: Atomic<u32>,
        overflow: Atomic<u32>,
        slots: [Atomic<u64>; RING_LEN],
    }

    impl Ring {
        const fn new() -> Self {
            Ring {
                head: Atomic::new(0),
                tail: Atomic::new(0),
                overflow: Atomic::new(0),
                slots: [const { Atomic::new(0) }; RING_LEN],
            }
        }

        /// Producteur (IRQ). Renvoie false si l'anneau est plein (le mot est perdu → Halted au drain).
        fn push(&self, w: u64) -> bool {
            let h = self.head.load(Relaxed);
            let t = self.tail.load(Acquire);
            if h.wrapping_sub(t) as usize >= RING_LEN {
                self.overflow.store(1, Release);
                return false;
            }
            self.slots[h as usize % RING_LEN].store(w, Relaxed);
            self.head.store(h.wrapping_add(1), Release);
            true
        }

        /// Consommateur (work).
        fn pop(&self) -> Option<u64> {
            let t = self.tail.load(Relaxed);
            let h = self.head.load(Acquire);
            if t == h {
                return None;
            }
            let w = self.slots[t as usize % RING_LEN].load(Relaxed);
            self.tail.store(t.wrapping_add(1), Release);
            Some(w)
        }
    }

    // --- état -----------------------------------------------------------------------------------------------
    #[derive(Clone, Copy, PartialEq, Eq, Debug)]
    enum State {
        /// Probe fait, rien envoyé.
        Idle,
        /// Séquence de boot en cours : seuls des mots EP 0xFF sont admis.
        Booting,
        /// 0x6A reçu : écoute seule (découverte + spontanés connus).
        Running,
        /// Définitif jusqu'au power-cycle : plus aucun envoi.
        Halted,
    }

    /// Avancement de sbio (allow_sbio=1). Seul `Opening` admet les CNTL PARAM 0x08, seul `Open` admet le 0x73,
    /// seul `Relay` admet les commandes du relais (une transaction à la fois, `sbio_gate::RELAY_SEQUENCE`).
    #[derive(Clone, Copy, PartialEq, Eq, Debug)]
    enum SbioPhase {
        Off,
        Opening,
        Open,
        /// 0x73 envoyé (une seule fois) ; sans allow_sbio_relay, plus rien n'est admis vers 0x08.
        HelloSent,
        /// allow_sbio_relay=1 et sbio VIVANT : /dev/sep_sbio sert le relais.
        Relay,
    }

    /// J9a (allow_sks=2) : avancement du get_capabilities. Seul `WaitReq` accepte l'écriture de /dev/sep_sks, seul
    /// `ReqReady` (fil du probe) arme la porte `GetcapGate` pour UN mot ; `Done` = résultat lisible sur /dev/sep_sks.
    #[derive(Clone, Copy, PartialEq, Eq, Debug)]
    enum GcPhase {
        Off,
        WaitReq,
        ReqReady,
        Sent,
        Done,
    }

    /// J9b (allow_sks=3) : avancement du set_env, lancé seulement après que le get_capabilities a répondu et négocié la
    /// v2. Mêmes états que `GcPhase` : seul `WaitReq` accepte la 2e écriture de /dev/sep_sks, seul `ReqReady` arme la
    /// porte `SetenvGate` pour UN mot ; `Done` = résultat lisible.
    #[derive(Clone, Copy, PartialEq, Eq, Debug)]
    enum SePhase {
        Off,
        WaitReq,
        ReqReady,
        Sent,
        Done,
    }

    /// J9c (allow_sks=4) : avancement du null_d_key, lancé seulement après que le set_env a été ACCEPTÉ (état 0) ; on
    /// SAUTE les deux perform_operation. Mêmes états : seul `WaitReq` accepte la 3e écriture de /dev/sep_sks, seul
    /// `ReqReady` arme la porte `NulldkeyGate` pour UN mot ; `Done` = résultat lisible.
    #[derive(Clone, Copy, PartialEq, Eq, Debug)]
    enum NdkPhase {
        Off,
        WaitReq,
        ReqReady,
        Sent,
        Done,
    }

    /// J10 (allow_sks=5) : avancement du `create_keybag` (TAG fil 0x01, TYPE 0x03), lancé après que le set_env a été ACCEPTÉ ; on SAUTE
    /// perform_operation ET null_d_key. Mêmes états : seul `WaitReq` accepte la 4e écriture de /dev/sep_sks, seul
    /// `ReqReady` arme la porte `CreatekeybagGate` pour UN mot ; `Done` = résultat lisible. Le handle rendu par la réponse
    /// (OOL B +0x58) est mémorisé pour `make_system_keybag`.
    ///
    /// J13 (allow_sks=8) : le BALAYAGE de `create_keybag` réutilise cette même machine à états, en boucle. À chaque
    /// échec (réponse PARAM ≠ 0) le fil du probe RÉ-ARME (`WaitReq`) pour l'enregistrement suivant ; au 1er succès
    /// (PARAM 0) il s'ARRÊTE (`Done`, `ckb_sweep_done`), sans enchaîner `make_system_keybag`. Le verrou de sûreté est le
    /// STOP-au-1er-succès : jamais plus d'UN keybag créé. `ckb_sweep_fresh` = un résultat d'itération est prêt à lire.
    #[derive(Clone, Copy, PartialEq, Eq, Debug)]
    enum CkbPhase {
        Off,
        WaitReq,
        ReqReady,
        Sent,
        Done,
    }

    /// J12 (allow_sks=7) : avancement du `load_keybag` (TAG fil 0x03, TYPE 0x03), lancé après que le set_env a été
    /// ACCEPTÉ ; on SAUTE perform_operation, null_d_key ET create_keybag. Mêmes états : seul `WaitReq` accepte l'écriture
    /// de /dev/sep_sks, seul `ReqReady` arme la porte `LoadkeybagGate` pour UN mot ; `Done` = résultat lisible. Le handle
    /// rendu par la réponse (OOL B +0x58, DÉDUIT) est mémorisé pour `make_system_keybag`.
    #[derive(Clone, Copy, PartialEq, Eq, Debug)]
    enum LkbPhase {
        Off,
        WaitReq,
        ReqReady,
        Sent,
        Done,
    }

    /// J10 (allow_sks=5) : avancement du `make_system_keybag` (TAG 0x0d), lancé seulement si `create_keybag` a RÉPONDU
    /// (PARAM 0) et rendu un handle. Le noyau place ce handle (OOL 0x60) et recalcule le condensé avant l'envoi. Mêmes
    /// états : seul `WaitReq` accepte la 5e écriture de /dev/sep_sks, seul `ReqReady` arme la porte `MskbGate`.
    #[derive(Clone, Copy, PartialEq, Eq, Debug)]
    enum MskbPhase {
        Off,
        WaitReq,
        ReqReady,
        Sent,
        Done,
    }

    /// J16 (allow_sks=9) : avancement du `copy_keybag` (TAG fil 0x02, TYPE 0x04), inséré entre `create_keybag` et
    /// `make_system_keybag` (séquence HV VU 2026-12-06). Mêmes états que les autres voies : seul `WaitReq` accepte
    /// l'écriture de /dev/sep_sks, seul `ReqReady` arme la porte `CopyKeybagGate` pour UN mot ; `Done` = résultat
    /// lisible. Le handle inséré (OOL 0x60) est celui que `create_keybag` a rendu (comme make_system) ; `copy_keybag`
    /// ne rend PAS de handle (sa réponse porte le keybag sérialisé), donc make_system réutilise le handle de create.
    #[derive(Clone, Copy, PartialEq, Eq, Debug)]
    enum CopyPhase {
        Off,
        WaitReq,
        ReqReady,
        Sent,
        Done,
    }

    /// J19-A2 (allow_sks=11) : avancement du `change_secret` (TAG fil 0x07, TYPE 0x06), posé APRÈS la chaîne d'identité
    /// complète (make_system marqué system) et AVANT le `change_lock_state`. Mêmes états : seul `WaitReq` accepte
    /// l'écriture de /dev/sep_sks, seul `ReqReady` arme la porte `sks_cs_gate` (VarWordGate) pour UN mot ; `Done` =
    /// résultat lisible. Le corps (longueur variable : S = nos octets) est validé par `check_change_secret`.
    #[derive(Clone, Copy, PartialEq, Eq, Debug)]
    enum CsPhase {
        Off,
        WaitReq,
        ReqReady,
        Sent,
        Done,
    }

    /// J21 phase 1 (allow_sks=13) : avancement du `verify_secret` (TAG fil 0x21, TYPE 8), posé APRÈS l'unlock. Teste si
    /// le SEP accepte NOTRE jeton 16 o (credential) sans bénédiction ACM (acm_token.md §18). Mêmes états que change_secret ;
    /// corps fixe 0x8c validé par `check_verify_secret`. PAS de 0x03, PAS de poses dans cette phase.
    #[derive(Clone, Copy, PartialEq, Eq, Debug)]
    enum VsPhase {
        Off,
        WaitReq,
        ReqReady,
        Sent,
        Done,
    }

    /// J24 (allow_sks=15) : avancement du `kc_wrap` (TAG fil 0x08, TYPE 7), posé APRÈS l'unlock A1 (SANS change_secret).
    /// Teste si le SEP accepte de sceller 32 o en keyclass 7 sur NOTRE keybag déverrouillé sans passcode (§10). Mêmes
    /// états que verify_secret ; corps fixe 0x90 validé par `check_kc_wrap`. PAS de 0x03, PAS de poses, PAS de doigt.
    #[derive(Clone, Copy, PartialEq, Eq, Debug)]
    enum KcwPhase {
        Off,
        WaitReq,
        ReqReady,
        Sent,
        Done,
    }

    /// J25 (allow_sks=16) : avancement du `kc_unwrap` (TAG fil 0x45, TYPE 8), CHAÎNÉ par le noyau après un kc_wrap
    /// accepté (PARAM 0). Pas d'écriture userland : le noyau construit la trame à partir des champs de la requête
    /// kc_wrap validée + du blob 40 o rendu par kc_wrap. `ReqReady` = trame bâtie et porte armée ; `Sent` = mot émis ;
    /// `Done` = verdict posé (round-trip OK / clé ≠ entrée / REFUS / SILENCE / NON ENVOYÉ).
    #[derive(Clone, Copy, PartialEq, Eq, Debug)]
    enum KcuPhase {
        Off,
        ReqReady,
        Sent,
        Done,
    }

    /// J29 (allow_sks=19) : avancement du `load_keybag` d'IMPORT (TAG fil 0x03, TYPE 3), REJEU du corps capturé 0x678.
    /// Mêmes états que change_secret ; corps variable validé par `check_import_frame` (en-tête reconstruit par l'outil,
    /// escrow verbatim). PAS de poses, PAS de capteur. `Done` = verdict posé (CHARGÉ handle / REFUS / SILENCE / NON ENVOYÉ).
    #[derive(Clone, Copy, PartialEq, Eq, Debug)]
    enum ImpLkbPhase {
        Off,
        WaitReq,
        ReqReady,
        Sent,
        Done,
    }

    /// J29 (allow_sks=19) : avancement de `fv_unwrap_vek` (TAG fil 0x41, TYPE 4), REJEU du corps capturé ~0x1c0. Émis
    /// APRÈS load_keybag (seulement s'il a rendu PARAM 0). Le noyau branche le handle que load_keybag a rendu
    /// (`finalize_fv_unwrap`) puis recalcule le condensé. `Done` = verdict (DÉSENVELOPPÉ / REFUS / SILENCE / NON ENVOYÉ).
    #[derive(Clone, Copy, PartialEq, Eq, Debug)]
    enum FvPhase {
        Off,
        WaitReq,
        ReqReady,
        Sent,
        Done,
    }

    /// allow_sks=23 (sonde bit2 media-key, docs/bit2_native_probe_design.md) : avancement d'`unwrap_media_key` (TAG fil
    /// 0x32, TYPE 3), REJEU d'un corps reconstruit offline (gabarit l4 `000431` + media-key enveloppée 40 o disque).
    /// Mêmes états que `FvPhase` ; corps FIXE 0x94 validé par `check_media_frame`. PAS de handle à brancher (aucun
    /// load_keybag préalable), PAS de 2e op. `Done` = verdict (DÉSENVELOPPÉ / REFUS / SILENCE / NON ENVOYÉ).
    #[derive(Clone, Copy, PartialEq, Eq, Debug)]
    enum MediaPhase {
        Off,
        WaitReq,
        ReqReady,
        Sent,
        Done,
    }

    /// allow_sks=25 (`match_variant` bit4) : avancement de la trame COURANTE de la chaîne keybag de login rejouée
    /// (`sks_keybag::KBC_*` : 0x03 0x0d 0x05 0x04 0x18). Une trame à la fois : `WaitReq` (écriture de /dev/sep_sks
    /// attendue) → `ReqReady` (validée) → `Sent` → `Done` (verdict), puis la suivante seulement si PARAM 0.
    #[derive(Clone, Copy, PartialEq, Eq, Debug)]
    enum KbcPhase {
        Off,
        WaitReq,
        ReqReady,
        Sent,
        Done,
    }

    /// J19 (allow_sks=10/11) : avancement du `change_lock_state` (TAG fil 0x04, cible 0 = UNLOCK). Dernière transaction
    /// de la voie (TYPE 0x06 en A1, 0x07 en A2). Mêmes états ; le succès est signalé par la NOTIFICATION `< TAG 0x00`
    /// (déverrouillage), pas forcément par une réponse appariée 0x84. Le corps (credential = vide en A1, = S en A2) est
    /// validé par `check_change_lock_state`.
    #[derive(Clone, Copy, PartialEq, Eq, Debug)]
    enum ClsPhase {
        Off,
        WaitReq,
        ReqReady,
        Sent,
        Done,
    }

    /// J20-A (allow_sks=12) : avancement de la SÉQUENCE scrd sur EP 0x0a (VU `acm_token.md` §12) : d'abord l'INIT
    /// obligatoire (TAG 1, fire-and-forget, 8 o `44 52 43 53 0A 28 00 00`), PUIS la commande ContextCreate (TAG 3,
    /// réponse attendue, 12 o `44 52 43 53 24 00 00 01` + UID u32 LE, VU §13). Pas d'écriture userland : le noyau
    /// fournit lui-même les octets VU. `InitReqReady`/`CtxReqReady` = octets posés dans A0a + porte armée pour CE mot ;
    /// `InitSent`/`CtxSent` = mot émis ; `Done` = verdict posé. La longueur OOL va dans les bits 16-31 du mot, DATA = 0
    /// (PAS de compteur) ; la réponse est un mot EP 0x0a, TAG 3 (écho) dont `info` (DATA) = code retour (0 = succès →
    /// handle 16 o en OOL ; ≠ 0 = erreur SEP). Lancé après la chaîne J19-A1 complète.
    #[derive(Clone, Copy, PartialEq, Eq, Debug)]
    enum ScrdPhase {
        Off,
        InitReqReady,
        InitSent,
        CtxReqReady,
        CtxSent,
        Done,
    }

    /// J38 (allow_sks=29) : une opération scrd après le ContextCreate (VerifyPolicy ou ExternalizeContext). `ReqReady` =
    /// cadre posé et relu dans A0a, porte armée pour CE mot ; `Sent` = mot émis, réponse (écho TAG 1) attendue.
    #[derive(Clone, Copy, PartialEq, Eq, Debug)]
    enum J38Phase {
        Off,
        ReqReady,
        Sent,
    }

    /// Commande du relais en vol (une seule à la fois).
    struct Txn {
        step: &'static Step,
        /// `> fc` envoyé.
        sent: bool,
        /// Fragments AP→SEP de la commande (1 sauf 0x5b) et nombre déjà envoyés (`> fc` puis `> fd`).
        frags_in: usize,
        sent_in: usize,
        /// `< fe` reçu pendant l'envoi fragmenté : le fil d'écriture doit mettre le fragment suivant dans A8 et
        /// envoyer `> fd DATA sent_in << 16`.
        want_next: bool,
        /// Fragment reçu, réponse incomplète : le fil d'écriture doit envoyer `> fe`.
        want_more: bool,
        done: bool,
        total: Option<usize>,
        got: usize,
        nfrag: usize,
        /// Nombre de `< fd` reçus dans ce transfert (compteur du prochain `> fe`).
        nfd: u16,
        last: Word,
        /// Le 0x03 d'E-ENROLL-START : sa réponse est prise brute (1er mot non-notification, instantané de B8), jamais
        /// contrôlée ni complétée (pas de `> fe`), puis écoute.
        bio: bool,
    }

    /// État du relais sbio (allow_sbio_relay=1).
    struct Relay {
        /// Indice de la prochaine étape admise dans `RELAY_SEQUENCE`.
        next: usize,
        /// J31 (allow_catacomb=1) : imports LoadCatacomb 0x6d déjà acquittés (0, 1 ou 2). Gouverne `check_catacomb`
        /// une fois la 2e passe finie (`next >= LIMIT_PASS2`) ; reste 0 sans allow_catacomb.
        cat_done: usize,
        /// Étape-2 (allow_sbio_match=1) : indice de la prochaine étape admise dans `sbio_gate::MATCH_SEQUENCE`, une
        /// fois l'import catacombe fini (`cat_done >= CATACOMB_IMPORTS`). Reste 0 sans allow_sbio_match.
        match_next: usize,
        /// allow_sks=24 : le 0x71 LoadBioLockoutRecord (au plus UN, entre la chaîne EP 0x12 différée et la passe de
        /// match, si `bit2_steps` bit1) a été acquitté.
        bl_done: bool,
        /// mk27 : le SEP a annoncé lockState uid 501 avec PARAM 0x02 (0x02xx) au moins une fois (fenêtre d'ACK des SAVE).
        unlocked501: bool,
        /// mk27 : le 0x70 SaveBioLockoutRecord d'après verdict a été envoyé (un seul).
        sb_done: bool,
        /// mk28 : passes de match commencées (un `0x23` admis par la porte de match).
        pass_no: u32,
        /// mk28 : la passe courante a rendu sa réponse au `0x09` (« VERDICT 0x09 » journalisé) → fin de passe ouverte.
        pass_verdict: bool,
        /// mk28 : mots de fin de passe déjà envoyés pour la passe courante (`sbio_gate::TAIL_*`).
        tail: u8,
        /// mk28 : une notification `< TAG 0x03` est arrivée depuis le `0x23` de la passe courante (autorise UN `0x21`).
        tag03: bool,
        /// mk28 : plus aucune passe ne sera admise (raison déjà journalisée).
        passes_closed: bool,
        /// mk30 : classement de la réponse au `0x07` de la passe courante (`sbio_gate::classify_img_result`) ; None
        /// avant le `0x07`. Gouverne le `0x28`/`0x09` (image exploitable seulement) et le `0x22` de reprise.
        img: Option<sbio_gate::ImgResult>,
        /// mk30 : un `0x22` de reprise vient d'être acquitté ; le prochain `0x23` ouvre une passe sous `check_retry_pass`.
        retried: bool,
        /// mk28 : compteurs de SAVE (reçus, acquittés) au début de la passe courante, pour le bilan par passe.
        pass_save0: (u32, u32),
        /// allow_sks=24/25 (et journal T0/T1/T2/T3) : mot lockState 16 bits COMPLET (`PARAM << 8 | TYPE`) de la dernière
        /// notification `< EP 0x08 TAG 0x01` dont DATA = uid 501 (0x1f5) ; None tant qu'aucune n'est arrivée.
        /// bit2 = TYPE & 0x04 ; bit « keybag ouvert » attendu sous macOS avant tout 0x09 = 0x0200 (PARAM 0x02).
        lock501: Option<u16>,
        /// J41 : lockState (`PARAM << 8 | TYPE`) de la dernière notification `< TAG 0x01` dont DATA = uid 1000.
        lock1000: Option<u16>,
        /// J41 : porte d'enrôlement, ouverte par l'ACK 0xfc du 0x03 (None sinon).
        j41: Option<sbio_gate::J41Gate>,
        /// Nombre de notifications lockState uid 501 reçues (pour dater T0/T1/T2 dans le journal).
        lock501_n: u32,
        /// mk29 : `lock501_n` au moment où le 0x71 est admis (T2 = la 1re notification lockState qui le suit).
        bl_lock_n: u32,
        txn: Option<Txn>,
        counter: CounterChecker,
        /// Réponse réassemblée (préallouée à MAX_REPLY au probe) ; `reply` = mot final, en attente de lecture.
        buf: KVec<u8>,
        reply: Option<Word>,
        notes: [Word; NOTE_LEN],
        n_notes: usize,
        notes_dropped: u32,
        /// KIND de l'événement `reply` (KIND_REPLY, ou KIND_BIO_REPLY pour le 0x03 : `buf` = instantané brut de B8).
        reply_kind: u8,
        /// Écoute après le 0x03 (allow_sbio_bio=1) : plus aucune commande, chaque mot sbio → `spont` (ou `notes`).
        listen: bool,
        /// File circulaire des mots spontanés : emplacement `i` = `spont_buf[i * SBIO_OOL_SIZE ..][.. len]`
        /// (préalloué au probe seulement si allow_sbio_bio=1, sinon vide).
        spont: [(Word, usize); SPONT_LEN],
        spont_head: usize,
        n_spont: usize,
        spont_dropped: u32,
        spont_seen: u32,
        spont_buf: KVec<u8>,
    }

    /// Requête 0x13 reçue, pas encore acquittée.
    #[derive(Clone, Copy)]
    struct Pending {
        seq: u32,
        w: Word,
        /// Déjà lue par le démon (remise à false à chaque ouverture de /dev/sep_native).
        delivered: bool,
    }

    struct Core {
        state: State,
        halt_reason: &'static str,
        /// Réponses de la ROM (EP 0xFF) pas encore lues par le fil de boot, dans l'ordre d'arrivée.
        rom: [u64; ROM_QUEUE_LEN],
        rom_len: usize,
        /// BOOT_IMG4 et SET_SHMEM envoyés : le 0x6A qui suit fait passer en Running dès sa réception (dans le work), pour
        /// que les annonces 0xFD qui le suivent ne tombent pas dans l'état Booting.
        shmem_sent: bool,
        eps: [Option<EpInfo>; EPTABLE_LEN],
        n_eps: usize,
        ignored_after_halt: u32,
        /// Messages bénins ignorés après l'ouverture de 0x13 (autres EP annoncés, 0xFD).
        ignored: u32,
        // --- xART (allow_xart=1) ---
        /// EP de `xarm` une fois l'ouverture commencée (toujours 0x13).
        xarm: Option<u8>,
        /// Tampons A/B annoncés au SEP et acquittés.
        xart_open: bool,
        /// TAG du message CNTL dont on attend l'ack.
        cntl_wait: Option<u8>,
        cntl_tag: u8,
        pend: [Option<Pending>; PEND_LEN],
        n_pend: usize,
        next_seq: u32,
        /// Copie du tampon B prise à l'arrivée de la requête `b_owner` (une seule à la fois).
        bsnap: KVec<u8>,
        b_owner: Option<u32>,
        nsave: u32,
        /// xart_save_policy=1 : SAVE reçus et DIFFÉRÉS (jamais acquittés, jamais remis au démon). Plafond
        /// `MAX_DEFERRED_SAVES` ; le suivant → Halted.
        save_deferred: u32,
        /// SAVE reçus et remis au démon (rang du journal « SAVE xART REÇU #n »).
        save_seen: u32,
        /// J40 (allow_sks=31) : fenêtre d'ACK ouverte (verify_secret 0x7c PARAM 0 sous déverrouillage vu dans la session).
        j40_window: bool,
        /// (seq, longueur, sha256/8 de B13) du dernier SAVE remis au démon, repris dans la ligne de son ACK.
        save_sum: Option<(u32, usize, [u8; 8])>,
        /// Mots GT de la réponse au 0x09 déjà résumés dans dmesg (« VERDICT 0x09 »).
        verdict_logged: u32,
        /// Dernier mot 0x13 reçu ou envoyé (fenêtre de calme avant sbio).
        xart_last: Option<Instant<Monotonic>>,
        // --- sbio (allow_sbio=1) ---
        sbio: SbioPhase,
        /// Mots EP 0x08 reçus (tout état), et reçus après le 0x73.
        sbio_rx: u32,
        sbio_rx_after: u32,
        /// Reçu après le 0x73 : TAG 0xfc TYPE 0x73, ou TAG 0x04.
        sbio_alive_msg: bool,
        /// L'ack (TYPE 0x16) de l'annonce 0x1d 'sbio' a été envoyé au SEP (déclencheur de l'ouverture précoce).
        sbio_ack_sent: bool,
        /// mk29 : réponse GT `< fc 0x73` reçue après la poignée (fin de l'écoute sbio).
        sbio_hello_reply: bool,
        /// mk29 : CNTL spontané TYPE 0x10 reçu (fin de la découverte de boot).
        boot_end: bool,
        relay: Relay,
        // --- J7a (allow_sks=1), indices de `KS_EPS` (skdl, sks, scrd) ---
        /// L'ack (TYPE 0x16) de l'annonce 0x1d de cet EP a été envoyé.
        ks_acked: [bool; 3],
        /// Ouverture en cours (EP) et porte de ses 4 mots CNTL ; `None` / fermée hors ouverture.
        ks_opening: Option<u8>,
        ks_gate: OpenGate,
        /// 4 acks CNTL reçus.
        ks_open: [bool; 3],
        /// Mots reçus sur l'EP (tout état).
        ks_rx: [u32; 3],
        ks_logged: u32,
        // --- J9a (allow_sks=2) ---
        sks_gc: GcPhase,
        /// Requête validée (`sks_ipc::check_getcap`), copiée dans A12 au moment de l'envoi.
        sks_req: [u8; sks_ipc::GETCAP_LEN],
        sks_gate: GetcapGate,
        /// Mot de réponse apparié (EP 0x12, TAG bit 7, TYPE 0x01) et instantané de B12 pris à sa réception.
        sks_reply: Option<u64>,
        sks_snap: [u8; sks_ipc::OUT_SNAP],
        /// Mots EP 0x12 reçus après l'envoi (réponse comprise).
        sks_rx_after: u32,
        /// Enregistrement get_capabilities rendu par `read` de /dev/sep_sks (valide en `GcPhase::Done`).
        sks_out: [u8; sks_ipc::OUT_SIZE],
        // --- J9b (allow_sks=3), set_env ---
        /// Version d'en-tête négociée par le get_capabilities (theirs.min(2)) et si la réponse était RÉPONDU état 0 :
        /// le set_env n'est tenté que si les deux sont bons (négociée = 2).
        gc_negotiated: u64,
        gc_replied_ok: bool,
        sks_se: SePhase,
        /// Requête set_env validée (`sks_setenv::check_setenv`), copiée dans A12 au moment de l'envoi.
        sks_se_req: [u8; sks_setenv::SETENV_LEN],
        sks_se_gate: SetenvGate,
        /// Mot de réponse apparié (EP 0x12, TAG bit 7, TYPE 0x02) et instantané de B12 pris à sa réception.
        sks_se_reply: Option<u64>,
        sks_se_snap: [u8; sks_ipc::OUT_SNAP],
        /// Mots EP 0x12 reçus après l'envoi du set_env.
        sks_se_rx_after: u32,
        /// Enregistrement set_env rendu par `read` de /dev/sep_sks (valide en `SePhase::Done`).
        se_out: [u8; sks_ipc::OUT_SIZE],
        // --- J9c (allow_sks=4), null_d_key ---
        /// Le set_env a été ACCEPTÉ (état 0) : le null_d_key n'est tenté que dans ce cas.
        se_accepted_ok: bool,
        sks_ndk: NdkPhase,
        /// Requête null_d_key validée (`sks_nulldkey::check_nulldkey`), copiée dans A12 au moment de l'envoi.
        sks_ndk_req: [u8; sks_nulldkey::NULLDKEY_LEN],
        sks_ndk_gate: NulldkeyGate,
        /// Mot de réponse apparié (EP 0x12, TAG bit 7, TYPE 0x03) et instantané de B12 pris à sa réception.
        sks_ndk_reply: Option<u64>,
        sks_ndk_snap: [u8; sks_ipc::OUT_SNAP],
        /// Mots EP 0x12 reçus après l'envoi du null_d_key.
        sks_ndk_rx_after: u32,
        /// Enregistrement null_d_key rendu par `read` de /dev/sep_sks (valide en `NdkPhase::Done`).
        ndk_out: [u8; sks_ipc::OUT_SIZE],
        // --- J10 (allow_sks=5), create_keybag (0x03) puis make_system_keybag (0x0d) ---
        sks_ckb: CkbPhase,
        /// Requête create_keybag validée (`sks_keybag::check_createkeybag`), copiée dans A12 au moment de l'envoi.
        sks_ckb_req: [u8; sks_keybag::CKB_LEN],
        sks_ckb_gate: CreatekeybagGate,
        /// Mot de réponse apparié (EP 0x12, TAG bit 7, TYPE 0x03) et instantané de B12 pris à sa réception.
        sks_ckb_reply: Option<u64>,
        sks_ckb_snap: [u8; sks_ipc::OUT_SNAP],
        sks_ckb_rx_after: u32,
        /// Enregistrement create_keybag rendu par `read` (valide en `CkbPhase::Done`).
        ckb_out: [u8; sks_ipc::OUT_SIZE],
        /// `create_keybag` a RÉPONDU PARAM 0 et rendu un handle (OOL B +0x58), prérequis du make_system_keybag.
        ckb_replied_ok: bool,
        ckb_handle: u32,
        // --- J13 (allow_sks=8), BALAYAGE de create_keybag ---
        /// Un résultat d'itération du balayage (`ckb_out`) est prêt et pas encore lu par l'espace utilisateur. La porte
        /// d'écriture refuse (EAGAIN) tant qu'il est vrai : lockstep strict write→send→reply→read→ré-arm.
        ckb_sweep_fresh: bool,
        /// Balayage terminé (1er succès PARAM 0, ou liste épuisée/calme) : `WaitReq` n'accepte plus d'enregistrement.
        ckb_sweep_done: bool,
        /// Nombre d'enregistrements create_keybag envoyés pendant le balayage (journal).
        ckb_sweep_n: u32,
        /// Compteur de transaction (TYPE) du create en cours/suivant du balayage : le compteur global du SEP incrémente
        /// à chaque appel (get_capabilities = 1, set_env = 2, puis chaque create balayé = 3, 4, 5, … modulo 256). Init
        /// `CKB_TXN` (3). Sert à construire le mot ET à apparier sa réponse ; absent du corps OOL (pas de re-digest).
        ckb_sweep_txn: u8,
        /// Porte d'envoi du create balayé (admet exactement `createkeybag_word_txn(ckb_sweep_txn)`), ré-armée par essai.
        sks_ckb_sweep_gate: CreatekeybagSweepGate,
        // --- J12 (allow_sks=7), load_keybag (0x03) puis make_system_keybag chaîné (0x0d) ---
        sks_lkb: LkbPhase,
        /// Requête load_keybag validée (`sks_keybag::check_loadkeybag`), copiée dans A12 au moment de l'envoi.
        sks_lkb_req: [u8; sks_keybag::LKB_LEN],
        sks_lkb_gate: LoadkeybagGate,
        /// Mot de réponse apparié (EP 0x12, TAG bit 7, TYPE 0x03) et instantané de B12 pris à sa réception.
        sks_lkb_reply: Option<u64>,
        sks_lkb_snap: [u8; sks_ipc::OUT_SNAP],
        sks_lkb_rx_after: u32,
        /// Enregistrement load_keybag rendu par `read` (valide en `LkbPhase::Done`).
        lkb_out: [u8; sks_ipc::OUT_SIZE],
        /// `load_keybag` a RÉPONDU PARAM 0 et rendu un handle (OOL B +0x58), prérequis du make_system_keybag chaîné.
        lkb_replied_ok: bool,
        lkb_handle: u32,
        sks_mskb: MskbPhase,
        /// Requête make_system_keybag validée (`sks_keybag::check_mskb`), copiée dans A12 ; le noyau y place le handle.
        sks_mskb_req: [u8; sks_keybag::MSKB_LEN],
        sks_mskb_gate: MskbGate,
        /// J11 (allow_sks=6) : porte du make_system_keybag STANDALONE (mot TYPE 0x03). Distincte de `sks_mskb_gate`
        /// (TYPE 0x04, chaîné) ; une seule des deux est armée selon allow_sks. Partage l'état `sks_mskb`.
        sks_mskb_std_gate: MskbStandaloneGate,
        /// Mot de réponse apparié (EP 0x12, TAG bit 7, TYPE 0x04) et instantané de B12 pris à sa réception.
        sks_mskb_reply: Option<u64>,
        sks_mskb_snap: [u8; sks_ipc::OUT_SNAP],
        sks_mskb_rx_after: u32,
        /// Enregistrement make_system_keybag rendu par `read` (valide en `MskbPhase::Done`).
        mskb_out: [u8; sks_ipc::OUT_SIZE],
        /// J16 (allow_sks=9) : porte du make_system_keybag APRÈS copy_keybag (mot TYPE 0x05). Distincte de
        /// `sks_mskb_gate` (TYPE 0x04) et `sks_mskb_std_gate` (TYPE 0x03) ; une seule est armée selon allow_sks.
        sks_mskb_copy_gate: MskbAfterCopyGate,
        // --- J16 (allow_sks=9), copy_keybag (TAG fil 0x02, TYPE 0x04) ---
        sks_copy: CopyPhase,
        /// Requête copy_keybag validée (`sks_keybag::check_copykeybag`), copiée dans A12 ; le noyau y place le handle.
        sks_copy_req: [u8; sks_keybag::COPY_LEN],
        sks_copy_gate: CopyKeybagGate,
        /// Mot de réponse apparié (EP 0x12, TAG bit 7, TYPE 0x04) et instantané de B12 pris à sa réception.
        sks_copy_reply: Option<u64>,
        sks_copy_snap: [u8; sks_ipc::OUT_SNAP],
        sks_copy_rx_after: u32,
        /// Enregistrement copy_keybag rendu par `read` (valide en `CopyPhase::Done`).
        copy_out: [u8; sks_ipc::OUT_SIZE],
        /// J42a : blob keybag de la réponse copy_keybag (`sks_keybag::copy_keybag_blob`), préalloué au probe ; vide si
        /// absent ou refusé. Remis à /dev/sep_sks après les 10 enregistrements ; jamais journalisé.
        kb_blob: KVec<u8>,
        // --- J19-A2 (allow_sks=11), change_secret (TAG fil 0x07, TYPE 0x06) ---
        sks_cs: CsPhase,
        /// Requête change_secret validée (`sks_keybag::check_change_secret`), longueur variable, copiée dans A12.
        sks_cs_req: [u8; sks_keybag::CS_BUF_LEN],
        sks_cs_len: usize,
        /// Porte d'envoi (le mot exact, DATA = longueur du corps << 16, armé au moment de l'envoi).
        sks_cs_gate: VarWordGate,
        sks_cs_reply: Option<u64>,
        sks_cs_snap: [u8; sks_ipc::OUT_SNAP],
        sks_cs_rx_after: u32,
        cs_out: [u8; sks_ipc::OUT_SIZE],
        // --- J29 (allow_sks=19), import natif : load_keybag REPLAY (TAG fil 0x03, TYPE 3) puis fv_unwrap_vek (TAG 0x41, TYPE 4) ---
        sks_imp_lkb: ImpLkbPhase,
        /// Requête load_keybag d'import validée (`sks_keybag::check_import_frame`), longueur variable (~0x678), copiée dans A12.
        sks_imp_lkb_req: [u8; sks_keybag::IMPORT_FRAME_MAX],
        sks_imp_lkb_len: usize,
        sks_imp_lkb_gate: VarWordGate,
        sks_imp_lkb_reply: Option<u64>,
        sks_imp_lkb_snap: [u8; sks_ipc::OUT_SNAP],
        sks_imp_lkb_rx_after: u32,
        imp_lkb_out: [u8; sks_ipc::OUT_SIZE],
        /// Handle rendu par load_keybag d'import (OOL B +0x58, PARAM 0) ; branché par le noyau dans fv_unwrap.
        imp_handle: u32,
        imp_lkb_replied_ok: bool,
        sks_fv: FvPhase,
        /// Requête fv_unwrap_vek validée, longueur variable (~0x1c0), copiée dans A12 ; le noyau y branche imp_handle.
        sks_fv_req: [u8; sks_keybag::IMPORT_FRAME_MAX],
        sks_fv_len: usize,
        sks_fv_gate: VarWordGate,
        sks_fv_reply: Option<u64>,
        sks_fv_snap: [u8; sks_ipc::OUT_SNAP],
        sks_fv_rx_after: u32,
        fv_out: [u8; sks_ipc::OUT_SIZE],
        // --- allow_sks=23, unwrap_media_key REPLAY (TAG fil 0x32, TYPE 3) — trame FIXE 0x94, corps reconstruit offline ---
        sks_media: MediaPhase,
        /// Requête unwrap_media_key validée (`sks_keybag::check_media_frame`), longueur FIXE 0x94, copiée dans A12.
        sks_media_req: [u8; sks_keybag::MK_LEN],
        sks_media_gate: VarWordGate,
        sks_media_reply: Option<u64>,
        sks_media_snap: [u8; sks_ipc::OUT_SNAP],
        sks_media_rx_after: u32,
        media_out: [u8; sks_ipc::OUT_SIZE],
        /// Le 0x32 a réellement été émis (il consomme alors le compteur de transaction 3 ; la chaîne keybag suit).
        media_sent: bool,
        /// allow_sks=24/25 : le jalon « BIT2 T1 » a été échantillonné et journalisé. Le 0x71 n'est admis qu'APRÈS
        /// (correctif 2026-12-20 : au run 00:03 le 0x71 était parti avant la lecture de T1).
        bit2_t1_done: bool,
        // --- allow_sks=25, match_variant bit4 : chaîne keybag de login REJOUÉE (0x03 0x0d 0x05 0x04 0x18) ---
        /// Phase de la trame COURANTE (`kbc_idx`) ; une seule machine pour les 5 trames, strictement en séquence.
        kbc: KbcPhase,
        /// Rang de la trame courante (0..KBC_STEPS).
        kbc_idx: usize,
        /// Trame courante validée (`sks_keybag::check_kbc_frame`), longueur variable, copiée dans A12.
        kbc_req: [u8; sks_keybag::KBC_FRAME_MAX],
        kbc_len: usize,
        /// Une porte à usage unique par trame (un mot armé chacune, anti-rejeu).
        kbc_gate: [VarWordGate; sks_keybag::KBC_STEPS],
        /// Compteur de transaction (TYPE) de la trame courante.
        kbc_txn: u8,
        kbc_reply: Option<u64>,
        kbc_rx_after: u32,
        /// Résumé CAVIARDÉ de la réponse de la trame courante (jamais les octets de B12).
        kbc_snap: [u8; sks_ipc::OUT_SNAP],
        /// u64 @0x58 de la 1re trame : les suivantes doivent porter le même.
        kbc_y: Option<u64>,
        /// Handle rendu par le 0x03 (OOL B +0x58, PARAM 0), branché par le noyau dans les 0x0d / 0x05.
        kbc_handle: Option<u32>,
        /// Notification de déverrouillage `< EP 0x12 TAG 0x00` vue pendant la chaîne (DATA = handle keybag).
        kbc_unlock: Option<u32>,
        kbc_out: [[u8; sks_ipc::OUT_SIZE]; sks_keybag::KBC_STEPS],
        /// Trames ACCEPTÉES (PARAM 0) ; la chaîne a réussi ssi == KBC_STEPS.
        kbc_ok: usize,
        /// La chaîne est terminée (réussie, arrêtée, ou jamais lancée) : /dev/sep_sks lisible, porte de match décidée.
        kbc_done: bool,
        /// Essai X2-A (Some seulement en allow_sks=35).
        x2a: Option<KBox<X2a>>,
        /// Essai X2-B (Some seulement en allow_sks=36).
        x2b: Option<KBox<X2b>>,
        x2c: Option<KBox<X2c>>,
        // --- J21 phase 1 (allow_sks=13), verify_secret (TAG fil 0x21, TYPE 8) — fixe 0x8c ---
        sks_vs: VsPhase,
        /// Requête verify_secret validée (`sks_keybag::check_verify_secret`), longueur fixe 0x8c, copiée dans A12.
        sks_vs_req: [u8; sks_keybag::VS_LEN],
        /// J35 (allow_sks=26) : longueur de la requête validée (0x7c sans credential) ; 0x8c partout ailleurs.
        sks_vs_len: usize,
        /// Porte d'envoi (le mot exact `verify_secret_word(vs_txn())` : TYPE 8 en niveau 13, 7 en niveau 14 ; armé au moment de l'envoi).
        sks_vs_gate: VarWordGate,
        sks_vs_reply: Option<u64>,
        sks_vs_snap: [u8; sks_ipc::OUT_SNAP],
        sks_vs_rx_after: u32,
        vs_out: [u8; sks_ipc::OUT_SIZE],
        // --- J24 (allow_sks=15), kc_wrap (TAG fil 0x08, TYPE 7) — fixe 0x90 ---
        sks_kcw: KcwPhase,
        /// Requête kc_wrap validée (`sks_keybag::check_kc_wrap`), longueur fixe 0x90, copiée dans A12.
        sks_kcw_req: [u8; sks_keybag::KCW_LEN],
        /// Porte d'envoi (le mot exact `kc_wrap_word(KCW_TXN)` : TYPE 7 ; armé au moment de l'envoi).
        sks_kcw_gate: VarWordGate,
        sks_kcw_reply: Option<u64>,
        sks_kcw_snap: [u8; sks_ipc::OUT_SNAP],
        sks_kcw_rx_after: u32,
        kcw_out: [u8; sks_ipc::OUT_SIZE],
        /// J25 (allow_sks=16) : le blob enveloppé 40 o rendu par kc_wrap (PARAM 0), lu DIRECTEMENT dans le tampon B
        /// (0x84 o requis, au-delà de `OUT_SNAP`) au moment de la réponse kc_wrap, pour le chaîner en entrée de kc_unwrap.
        sks_kcw_wrapped: Option<[u8; sks_keybag::KCW_WRAPPED_LEN]>,
        // --- J25 (allow_sks=16), kc_unwrap (TAG fil 0x45, TYPE 8) — fixe 0x98, CHAÎNÉ par le noyau ---
        sks_kcu: KcuPhase,
        /// Requête kc_unwrap bâtie par le noyau (`sks_keybag::encode_kc_unwrap`), longueur fixe 0x98, copiée dans A12.
        sks_kcu_req: [u8; sks_keybag::KCU_LEN],
        /// Porte d'envoi (le mot exact `kc_unwrap_word(KCU_TXN)` : TYPE 8 ; armé au moment de l'envoi).
        sks_kcu_gate: VarWordGate,
        sks_kcu_reply: Option<u64>,
        sks_kcu_snap: [u8; sks_ipc::OUT_SNAP],
        sks_kcu_rx_after: u32,
        /// Verdict du round-trip : `Some(true)` = clé claire rendue == les 32 o d'entrée du kc_wrap ; `Some(false)` =
        /// différente ; `None` = pas de clé lisible (REFUS/SILENCE).
        sks_kcu_key_match: Option<bool>,
        kcu_out: [u8; sks_ipc::OUT_SIZE],
        // --- J19 (allow_sks=10/11), change_lock_state (TAG fil 0x04, cible 0 = UNLOCK) ---
        sks_cls: ClsPhase,
        /// Requête change_lock_state validée (`sks_keybag::check_change_lock_state`), longueur variable.
        sks_cls_req: [u8; sks_keybag::CLS_LEN],
        sks_cls_len: usize,
        /// Compteur de transaction du change_lock_state (6 en A1, 7 en A2), fixé à l'armement.
        sks_cls_txn: u8,
        sks_cls_gate: VarWordGate,
        /// Mot de réponse appariée (0x84), s'il y en a une.
        sks_cls_reply: Option<u64>,
        /// Mot de la NOTIFICATION de déverrouillage (`< TAG 0x00`), le vrai signal de succès.
        sks_cls_unlock: Option<u64>,
        sks_cls_snap: [u8; sks_ipc::OUT_SNAP],
        sks_cls_rx_after: u32,
        cls_out: [u8; sks_ipc::OUT_SIZE],
        // --- J20-A (allow_sks=12), scrd INIT + ContextCreate (EP 0x0a, VU acm_token.md §12/§13) ---
        /// UID de session posé dans le cadre ContextCreate (VU §13 : `CreateCredentialSet` lit `uid = *(u32 LE)`).
        /// Capturé depuis la requête get_capabilities (notre compte, p.ex. 1000) ; un param module non nul l'écrase.
        acm_uid: u32,
        scrd_ctx: ScrdPhase,
        /// Porte d'envoi EP 0x0a : n'admet QUE les 2 mots scrd armés (init puis ContextCreate), un à la fois, une fois
        /// chacun, EP 0x0a hard-pinné (défense en profondeur).
        scrd_gate: ScrdCtxGate,
        /// Mot de réponse appariée à ContextCreate (EP 0x0a, TAG 3 écho ; info=DATA, 0=succès/≠0=erreur §13), s'il y en a une.
        scrd_ctx_reply: Option<u64>,
        /// Instantané de B0a (scrd) pris à la réception de la réponse (handle 16 o VU au début, OOL brut sans en-tête IPC).
        scrd_ctx_snap: [u8; sks_ipc::OUT_SNAP],
        scrd_rx_after: u32,
        /// Enregistrement scrd ContextCreate rendu par `read` (valide en `ScrdPhase::Done`).
        scrd_out: [u8; sks_ipc::OUT_SIZE],
        // --- J37 (allow_sks=28) : 0x7c → scrd ContextCreate (TAG 1) → 0x8c → 0x03 ---
        /// 0 = le verify_secret en cours est le 0x7c (7e transaction) ; 1 = le 0x8c (8e).
        j37_stage: u8,
        /// Enregistrement du 1er verify_secret (0x7c) ; `vs_out` porte ensuite celui du 0x8c.
        vs1_out: [u8; sks_ipc::OUT_SIZE],
        /// Écho de l'INIT scrd (EP 0x0a, TAG 1) : exigé AVANT le ContextCreate (même TAG, VU trace).
        scrd_init_ack: Option<u64>,
        /// Handle 16 o d'un ContextCreate RÉUSSI (info 0, longueur ≥ 0x15). Gardé dans le noyau seulement : jamais
        /// journalisé, jamais copié dans un enregistrement (résumé caviardé uniquement).
        j37_handle: Option<[u8; sks_keybag::VS_CRED_LEN]>,
        /// Chaîne J37 terminée (quelle qu'en soit l'issue) : la porte du 0x03 et la fin de la chaîne différée l'attendent.
        j37_done: bool,
        /// Le 0x8c a rendu PARAM 0 (TAG 0xa1) : SEULE condition (avec l'unlock) qui admet le 0x03.
        j37_vs2_ok: bool,
        // --- J38 (allow_sks=29) : VerifyPolicy + ExternalizeContext avant et après le 0x8c ---
        j38_phase: J38Phase,
        /// Indice de l'opération en vol (`scrd::J38_VP1` .. `scrd::J38_EXT2`).
        j38_cur: usize,
        /// Mot réponse de l'opération en vol (écho TAG 1).
        j38_reply: Option<u64>,
        /// Issues des 4 opérations (aucun octet secret : mot + champs non secrets de VerifyPolicy).
        j38_ops: [scrd::J38Op; scrd::J38_OPS],
        /// 10e enregistrement rendu par `read` (résumé J38).
        j38_out: [u8; sks_ipc::OUT_SIZE],
        /// J39 : état de la catacombe système (0xffffffff) lu par le 1er 0x6b (avant le 0x2d).
        j39_sys_before: Option<u32>,
    }

    impl Core {
        fn new(bsnap: KVec<u8>, relay_buf: KVec<u8>, spont_buf: KVec<u8>, kb_blob: KVec<u8>, x2a: Option<KBox<X2a>>, x2b: Option<KBox<X2b>>, x2c: Option<KBox<X2c>>) -> Self {
            Core {
                state: State::Idle,
                halt_reason: "",
                rom: [0; ROM_QUEUE_LEN],
                rom_len: 0,
                shmem_sent: false,
                eps: [const { None }; EPTABLE_LEN],
                n_eps: 0,
                ignored_after_halt: 0,
                ignored: 0,
                xarm: None,
                xart_open: false,
                cntl_wait: None,
                cntl_tag: 0,
                pend: [None; PEND_LEN],
                n_pend: 0,
                next_seq: 1,
                bsnap,
                b_owner: None,
                nsave: 0,
                save_deferred: 0,
                save_seen: 0,
                j40_window: false,
                save_sum: None,
                verdict_logged: 0,
                xart_last: None,
                sbio: SbioPhase::Off,
                sbio_rx: 0,
                sbio_rx_after: 0,
                sbio_alive_msg: false,
                sbio_ack_sent: false,
                sbio_hello_reply: false,
                boot_end: false,
                ks_acked: [false; 3],
                ks_opening: None,
                ks_gate: OpenGate::closed(),
                ks_open: [false; 3],
                ks_rx: [0; 3],
                ks_logged: 0,
                sks_gc: GcPhase::Off,
                sks_req: [0; sks_ipc::GETCAP_LEN],
                sks_gate: GetcapGate::closed(),
                sks_reply: None,
                sks_snap: [0; sks_ipc::OUT_SNAP],
                sks_rx_after: 0,
                sks_out: [0; sks_ipc::OUT_SIZE],
                gc_negotiated: 0,
                gc_replied_ok: false,
                sks_se: SePhase::Off,
                sks_se_req: [0; sks_setenv::SETENV_LEN],
                sks_se_gate: SetenvGate::closed(),
                sks_se_reply: None,
                sks_se_snap: [0; sks_ipc::OUT_SNAP],
                sks_se_rx_after: 0,
                se_out: [0; sks_ipc::OUT_SIZE],
                se_accepted_ok: false,
                sks_ndk: NdkPhase::Off,
                sks_ndk_req: [0; sks_nulldkey::NULLDKEY_LEN],
                sks_ndk_gate: NulldkeyGate::closed(),
                sks_ndk_reply: None,
                sks_ndk_snap: [0; sks_ipc::OUT_SNAP],
                sks_ndk_rx_after: 0,
                ndk_out: [0; sks_ipc::OUT_SIZE],
                sks_ckb: CkbPhase::Off,
                sks_ckb_req: [0; sks_keybag::CKB_LEN],
                sks_ckb_gate: CreatekeybagGate::closed(),
                sks_ckb_reply: None,
                sks_ckb_snap: [0; sks_ipc::OUT_SNAP],
                sks_ckb_rx_after: 0,
                ckb_out: [0; sks_ipc::OUT_SIZE],
                ckb_replied_ok: false,
                ckb_handle: 0,
                ckb_sweep_fresh: false,
                ckb_sweep_done: false,
                ckb_sweep_n: 0,
                ckb_sweep_txn: sks_keybag::CKB_TXN,
                sks_ckb_sweep_gate: CreatekeybagSweepGate::closed(),
                sks_lkb: LkbPhase::Off,
                sks_lkb_req: [0; sks_keybag::LKB_LEN],
                sks_lkb_gate: LoadkeybagGate::closed(),
                sks_lkb_reply: None,
                sks_lkb_snap: [0; sks_ipc::OUT_SNAP],
                sks_lkb_rx_after: 0,
                lkb_out: [0; sks_ipc::OUT_SIZE],
                lkb_replied_ok: false,
                lkb_handle: 0,
                sks_mskb: MskbPhase::Off,
                sks_mskb_req: [0; sks_keybag::MSKB_LEN],
                sks_mskb_gate: MskbGate::closed(),
                sks_mskb_std_gate: MskbStandaloneGate::closed(),
                sks_mskb_reply: None,
                sks_mskb_snap: [0; sks_ipc::OUT_SNAP],
                sks_mskb_rx_after: 0,
                mskb_out: [0; sks_ipc::OUT_SIZE],
                sks_mskb_copy_gate: MskbAfterCopyGate::closed(),
                sks_copy: CopyPhase::Off,
                sks_copy_req: [0; sks_keybag::COPY_LEN],
                sks_copy_gate: CopyKeybagGate::closed(),
                sks_copy_reply: None,
                sks_copy_snap: [0; sks_ipc::OUT_SNAP],
                sks_copy_rx_after: 0,
                copy_out: [0; sks_ipc::OUT_SIZE],
                kb_blob,
                sks_cs: CsPhase::Off,
                sks_cs_req: [0; sks_keybag::CS_BUF_LEN],
                sks_cs_len: 0,
                sks_cs_gate: VarWordGate::closed(),
                sks_cs_reply: None,
                sks_cs_snap: [0; sks_ipc::OUT_SNAP],
                sks_cs_rx_after: 0,
                cs_out: [0; sks_ipc::OUT_SIZE],
                sks_imp_lkb: ImpLkbPhase::Off,
                sks_imp_lkb_req: [0; sks_keybag::IMPORT_FRAME_MAX],
                sks_imp_lkb_len: 0,
                sks_imp_lkb_gate: VarWordGate::closed(),
                sks_imp_lkb_reply: None,
                sks_imp_lkb_snap: [0; sks_ipc::OUT_SNAP],
                sks_imp_lkb_rx_after: 0,
                imp_lkb_out: [0; sks_ipc::OUT_SIZE],
                imp_handle: 0,
                imp_lkb_replied_ok: false,
                sks_fv: FvPhase::Off,
                sks_fv_req: [0; sks_keybag::IMPORT_FRAME_MAX],
                sks_fv_len: 0,
                sks_fv_gate: VarWordGate::closed(),
                sks_fv_reply: None,
                sks_fv_snap: [0; sks_ipc::OUT_SNAP],
                sks_fv_rx_after: 0,
                fv_out: [0; sks_ipc::OUT_SIZE],
                sks_media: MediaPhase::Off,
                sks_media_req: [0; sks_keybag::MK_LEN],
                sks_media_gate: VarWordGate::closed(),
                sks_media_reply: None,
                sks_media_snap: [0; sks_ipc::OUT_SNAP],
                sks_media_rx_after: 0,
                media_out: [0; sks_ipc::OUT_SIZE],
                media_sent: false,
                bit2_t1_done: false,
                kbc: KbcPhase::Off,
                kbc_idx: 0,
                kbc_req: [0; sks_keybag::KBC_FRAME_MAX],
                kbc_len: 0,
                kbc_gate: [VarWordGate::closed(); sks_keybag::KBC_STEPS],
                kbc_txn: 0,
                kbc_reply: None,
                kbc_rx_after: 0,
                kbc_snap: [0; sks_ipc::OUT_SNAP],
                kbc_y: None,
                kbc_handle: None,
                kbc_unlock: None,
                kbc_out: [[0; sks_ipc::OUT_SIZE]; sks_keybag::KBC_STEPS],
                kbc_ok: 0,
                kbc_done: false,
                x2a,
                x2b,
                x2c,
                sks_vs: VsPhase::Off,
                sks_vs_req: [0; sks_keybag::VS_LEN],
                sks_vs_len: sks_keybag::VS_LEN,
                sks_vs_gate: VarWordGate::closed(),
                sks_vs_reply: None,
                sks_vs_snap: [0; sks_ipc::OUT_SNAP],
                sks_vs_rx_after: 0,
                vs_out: [0; sks_ipc::OUT_SIZE],
                sks_kcw: KcwPhase::Off,
                sks_kcw_req: [0; sks_keybag::KCW_LEN],
                sks_kcw_gate: VarWordGate::closed(),
                sks_kcw_reply: None,
                sks_kcw_snap: [0; sks_ipc::OUT_SNAP],
                sks_kcw_rx_after: 0,
                kcw_out: [0; sks_ipc::OUT_SIZE],
                sks_kcw_wrapped: None,
                sks_kcu: KcuPhase::Off,
                sks_kcu_req: [0; sks_keybag::KCU_LEN],
                sks_kcu_gate: VarWordGate::closed(),
                sks_kcu_reply: None,
                sks_kcu_snap: [0; sks_ipc::OUT_SNAP],
                sks_kcu_rx_after: 0,
                sks_kcu_key_match: None,
                kcu_out: [0; sks_ipc::OUT_SIZE],
                sks_cls: ClsPhase::Off,
                sks_cls_req: [0; sks_keybag::CLS_LEN],
                sks_cls_len: 0,
                sks_cls_txn: sks_keybag::CLS_TXN_A1,
                sks_cls_gate: VarWordGate::closed(),
                sks_cls_reply: None,
                sks_cls_unlock: None,
                sks_cls_snap: [0; sks_ipc::OUT_SNAP],
                sks_cls_rx_after: 0,
                cls_out: [0; sks_ipc::OUT_SIZE],
                acm_uid: 0,
                scrd_ctx: ScrdPhase::Off,
                scrd_gate: if scrd_ops() { ScrdCtxGate::closed_with_budget(scrd::SCRD_MAX_WORDS_J38) } else { ScrdCtxGate::closed() },
                scrd_ctx_reply: None,
                scrd_ctx_snap: [0; sks_ipc::OUT_SNAP],
                scrd_rx_after: 0,
                scrd_out: [0; sks_ipc::OUT_SIZE],
                j37_stage: 0,
                vs1_out: [0; sks_ipc::OUT_SIZE],
                scrd_init_ack: None,
                j37_handle: None,
                j37_done: false,
                j37_vs2_ok: false,
                j38_phase: J38Phase::Off,
                j38_cur: 0,
                j38_reply: None,
                j38_ops: [scrd::J38Op { sent: false, replied: false, info: 0, len: 0, vp: scrd::VpReply { satisfied: 0, req_type: 0, req_state: 0, req_data_len: 0 } }; scrd::J38_OPS],
                j38_out: sks_ipc::encode_outcome(sks_ipc::OUT_NOT_SENT, 0, &[0; sks_ipc::OUT_SNAP]),
                j39_sys_before: None,
                relay: Relay {
                    next: 0,
                    cat_done: 0,
                    match_next: 0,
                    bl_done: false,
                    unlocked501: false,
                    sb_done: false,
                    pass_no: 0,
                    pass_verdict: false,
                    tail: 0,
                    tag03: false,
                    passes_closed: false,
                    img: None,
                    retried: false,
                    pass_save0: (0, 0),
                    lock501: None,
                    lock1000: None,
                    j41: None,
                    lock501_n: 0,
                    bl_lock_n: 0,
                    txn: None,
                    counter: CounterChecker::new(),
                    buf: relay_buf,
                    reply: None,
                    notes: [Word::new(0, 0, 0, 0, 0); NOTE_LEN],
                    n_notes: 0,
                    notes_dropped: 0,
                    reply_kind: KIND_REPLY,
                    listen: false,
                    spont: [(Word::new(0, 0, 0, 0, 0), 0); SPONT_LEN],
                    spont_head: 0,
                    n_spont: 0,
                    spont_dropped: 0,
                    spont_seen: 0,
                    spont_buf,
                },
            }
        }

        /// xART calme : aucune requête 0x13 en attente, aucun ack CNTL attendu, aucun mot 0x13 depuis 2 s — ou depuis
        /// 1 s une fois `sks` annoncé avec ses tailles (fin de la rafale de boot, mk29).
        fn xart_quiet(&self) -> bool {
            let ms = if self.sks_announced() { SBIO_QUIET_AFTER_SKS_MS } else { SBIO_QUIET_MS };
            self.n_pend == 0 && self.cntl_wait.is_none() && self.xart_last.is_none_or(|t| t.elapsed().as_millis() >= ms)
        }

        /// `sks` annoncé en 0xFD au numéro attendu (0x12), tailles comprises.
        fn sks_announced(&self) -> bool {
            self.ep_by_name(&KS_EPS[KS_SKS].name) == Some(EP_SKS)
                && self.ep_index(EP_SKS).and_then(|k| self.eps[k].as_ref()).is_some_and(|x| x.sizes_raw.is_some())
        }

        /// Fin de la découverte de boot : `xarm` annoncé en 0x13 avec ses tailles ET CNTL spontané TYPE 0x10 reçu.
        fn boot_discovery_done(&self) -> bool {
            self.boot_end
                && self.ep_by_name(b"xarm") == Some(EP_XART)
                && self.ep_index(EP_XART).and_then(|k| self.eps[k].as_ref()).is_some_and(|x| x.sizes_raw.is_some())
        }

        fn pend_index(&self, seq: u32) -> Option<usize> {
            self.pend[..self.n_pend].iter().position(|p| p.is_some_and(|p| p.seq == seq))
        }

        fn pend_remove(&mut self, i: usize) {
            self.pend.copy_within(i + 1..self.n_pend, i);
            self.n_pend -= 1;
            self.pend[self.n_pend] = None;
        }

        fn rom_pop(&mut self) -> Option<Word> {
            if self.rom_len == 0 {
                return None;
            }
            let w = self.rom[0];
            self.rom.copy_within(1.., 0);
            self.rom_len -= 1;
            Some(Word::decode(w))
        }

        fn ep_index(&self, ep: u8) -> Option<usize> {
            self.eps[..self.n_eps].iter().position(|e| e.as_ref().is_some_and(|i| i.ep == ep))
        }

        /// EP annoncé sous ce nom (4 octets, espaces finaux compris), par la table de découverte.
        fn ep_by_name(&self, name: &[u8; 4]) -> Option<u8> {
            self.eps[..self.n_eps].iter().flatten().find(|i| &i.name == name).map(|i| i.ep)
        }
    }

    /// Région `sepfw` (firmware préchargé par iBoot, réservée par m1n1).
    #[derive(Clone, Copy)]
    struct FwRegion {
        phys: u64,
        size: usize,
    }

    /// Un tampon OOL (DMA cohérent sur le DART du SEP).
    type Ool = dma::Coherent<[u8]>;

    #[pin_data]
    pub(crate) struct SepData {
        dev: ARef<device::Device>,
        shmem: dma::Coherent<[u8]>,
        /// Tampons OOL de l'EP 0x13 (A = AP→SEP, B = SEP→AP), alloués seulement si allow_xart=1.
        ool: Option<(Ool, Ool)>,
        /// Tampons A8/B8 de l'EP 0x08 (0x4000 chacun, distincts de ceux de 0x13), alloués seulement si allow_sbio=1.
        sbio_ool: Option<(Ool, Ool)>,
        /// Tampons A/B de skdl, sks, scrd (indices de `KS_EPS`, tailles `KsEp::size`), alloués seulement si
        /// allow_sks=1. A n'est jamais écrit (rien n'est envoyé à ces EP) ; B est seulement lu (dumps).
        ks_ool: Option<[(Ool, Ool); 3]>,
        fw: FwRegion,
        ring: Ring,
        /// Un seul ouvreur de /dev/sep_native.
        opened: Atomic<u32>,
        /// Un seul ouvreur de /dev/sep_sbio.
        sbio_opened: Atomic<u32>,
        /// Un seul ouvreur de /dev/sep_sks (allow_sks=2).
        sks_opened: Atomic<u32>,
        /// Un seul ouvreur de /dev/sep_x2 (allow_sks=35 ou 36).
        x2_opened: Atomic<u32>,
        #[pin]
        core: Mutex<Core>,
        /// Seule mailbox d'envoi. Verrou pris APRÈS `core` (jamais l'inverse). La mailbox tient une référence sur
        /// ce `SepData` (cookie) : le cycle est cassé au unbind si rien n'a été envoyé, gardé exprès sinon.
        #[pin]
        tx: Mutex<Option<Mailbox<SepData>>>,
        #[pin]
        cv: CondVar,
        #[pin]
        work: Work<SepData>,
    }

    impl_has_work! {
        impl HasWork<Self, 0> for SepData { self.work }
    }

    impl WorkItem for SepData {
        type Pointer = Arc<SepData>;

        fn run(this: Arc<SepData>) {
            this.drain();
        }
    }

    impl MailCallback for SepData {
        type Data = Arc<SepData>;

        /// Contexte d'IRQ dure : copie du mot dans l'anneau, mise en file du work unique. Ni log, ni
        /// allocation, ni verrou.
        fn recv_message(data: <Self::Data as ForeignOwnable>::Borrowed<'_>, msg: Message) {
            // msg1 n'est pas utilisé par le SEP (m1n1 le lit et le jette, sep.rs l'ignore).
            let _ = data.ring.push(msg.msg0);
            let this: Arc<SepData> = data.into();
            // Déjà en file → Err(this) rendu et relâché ; le work en cours videra aussi ce mot.
            let _ = workqueue::system_percpu().enqueue(this);
        }
    }

    impl SepData {
        fn halt(&self, core: &mut Core, why: &'static str, raw: Option<u64>) {
            if core.state == State::Halted {
                return;
            }
            core.state = State::Halted;
            core.halt_reason = why;
            // Réveille un éventuel `read` bloqué (il renvoie alors EIO).
            self.cv.notify_all();
            match raw {
                Some(w) => dev_err!(self.dev, "HALTED : {} (mot {:#018x}) ; plus aucun envoi jusqu'au power-cycle\n", why, w),
                None => dev_err!(self.dev, "HALTED : {} ; plus aucun envoi jusqu'au power-cycle\n", why),
            }
            if core.save_deferred != 0 {
                dev_warn!(self.dev, "au Halted : {} SAVE xART différé(s) en attente, {} acquitté(s) (aucun mot émis vers 0x13 pour eux)\n", core.save_deferred, core.nsave);
            }
        }

        /// Work : vide l'anneau dans l'ordre d'arrivée.
        fn drain(&self) {
            loop {
                if self.ring.overflow.load(Acquire) != 0 {
                    let mut core = self.core.lock();
                    self.halt(&mut core, "anneau RX plein, message perdu", None);
                }
                let Some(raw) = self.ring.pop() else { break };
                let mut core = self.core.lock();
                self.handle(&mut core, raw);
            }
            self.cv.notify_all();
        }

        fn handle(&self, core: &mut Core, raw: u64) {
            let w = Word::decode(raw);
            match core.state {
                State::Halted => {
                    core.ignored_after_halt = core.ignored_after_halt.saturating_add(1);
                    if core.ignored_after_halt <= HALTED_LOG_LIMIT {
                        dev_info!(self.dev, "Halted : mot reçu et ignoré {:#018x}\n", raw);
                    }
                }
                State::Idle => self.halt(core, "message reçu alors que rien n'a été envoyé", Some(raw)),
                State::Booting => {
                    if w.ep != EP_BOOT {
                        self.halt(core, "message hors EP 0xFF pendant le boot", Some(raw));
                    } else if core.rom_len >= ROM_QUEUE_LEN {
                        self.halt(core, "trop de réponses ROM non lues", Some(raw));
                    } else {
                        let n = core.rom_len;
                        core.rom[n] = raw;
                        core.rom_len += 1;
                        if core.shmem_sent && w.ty == ROM_IMG4_DONE {
                            core.state = State::Running;
                        }
                    }
                }
                State::Running => self.handle_running(core, w, raw),
            }
        }

        fn handle_running(&self, core: &mut Core, w: Word, raw: u64) {
            match (w.ep, w.ty) {
                (discovery::EP_DISCOVERY, 0x00) => {
                    if core.ep_index(w.param).is_some() {
                        if core.xart_open {
                            self.ignore(core, "0xFD : EP déjà annoncé", raw);
                        } else {
                            self.halt(core, "EP annoncé deux fois", Some(raw));
                        }
                    } else if core.n_eps >= EPTABLE_LEN {
                        if core.xart_open {
                            self.ignore(core, "0xFD : table de découverte pleine, annonce non retenue", raw);
                        } else {
                            self.halt(core, "table de découverte pleine", Some(raw));
                        }
                    } else {
                        let info = EpInfo { ep: w.param, name: discovery::decode_name(w.data), sizes_raw: None };
                        dev_info!(self.dev, "découverte : EP {:#04x} = '{}'\n", info.ep, info.name_str());
                        if &info.name == b"sbio" {
                            if param_allow_sbio() {
                                dev_info!(self.dev, "sbio annoncé (EP {:#04x}) ; ouverture quand le xART sera calme\n", info.ep);
                            } else {
                                dev_info!(self.dev, "sbio annoncé (EP {:#04x}) ; rien ne lui sera envoyé\n", info.ep);
                            }
                        }
                        let n = core.n_eps;
                        core.eps[n] = Some(info);
                        core.n_eps += 1;
                    }
                }
                (discovery::EP_DISCOVERY, 0x01) => match core.ep_index(w.param) {
                    Some(i) => {
                        if let Some(e) = core.eps[i].as_mut() {
                            e.sizes_raw = Some(w.data);
                        }
                        dev_info!(self.dev, "découverte : EP {:#04x} tailles {:#010x}\n", w.param, w.data);
                        // J31 fix sbio 7.3.7 : 0xFD+tailles déclenche la dispo, ACK 0x1d optionnel (docs/sbio_7_3_7_diag.md)
                        // Réveille ks_wait/sbio_wait dès l'arrivée des tailles (sans attendre un poll de 250 ms).
                        self.cv.notify_all();
                    }
                    None if core.xart_open => self.ignore(core, "0xFD TYPE 1 avant TYPE 0", raw),
                    None => self.halt(core, "FD TYPE 1 avant TYPE 0", Some(raw)),
                },
                (discovery::EP_DISCOVERY, _) if core.xart_open => self.ignore(core, "0xFD TYPE inconnu", raw),
                (discovery::EP_CNTL, ty) if w.tag == 0 && CNTL_SPONTANEOUS.contains(&ty) => {
                    dev_info!(self.dev, "CNTL spontané connu TYPE {:#04x} (rien envoyé)\n", ty);
                    if ty == CNTL_BOOT_END {
                        core.boot_end = true;
                    }
                }
                (discovery::EP_CNTL, CNTL_ACK) if core.cntl_wait == Some(w.tag) => {
                    core.cntl_wait = None;
                    dev_info!(self.dev, "CNTL ack TAG {:#04x} DATA {:#x}\n", w.tag, w.data);
                }
                (discovery::EP_CNTL, CNTL_PING) if param_allow_xart() => {
                    // `< 0x11 → > 0x12`, même TAG (pump_ep0 du harnais).
                    dev_info!(self.dev, "CNTL 0x11 TAG {:#04x} → 0x12\n", w.tag);
                    let _ = self.send_running(core, Word::new(discovery::EP_CNTL, w.tag, CNTL_PONG, 0, 0), "CNTL 0x12");
                }
                (ep, _) if core.ep_by_name(b"xarm") == Some(ep) => {
                    core.xart_last = Some(Instant::now());
                    self.on_xarm(core, w, raw)
                }
                // allow_sbio=1 : tout mot de sbio (annoncé en 0x08) est journalisé à part, sans réponse ni Halted
                // (notifications spontanées TAG 0x01 lockState, 0x02-0x04, et réponse éventuelle au 0x73).
                (EP_SBIO, _) if param_allow_sbio() && core.xart_open && core.ep_by_name(b"sbio") == Some(EP_SBIO) => {
                    self.on_sbio(core, w, raw)
                }
                // allow_sks=1 : mot de skdl/sks/scrd (annoncé au numéro attendu) → journal + compte, jamais de réponse
                // ni de Halted (J7a = écoute passive).
                (ep, _) if param_allow_sks() != 0
                    && core.xart_open
                    && ks_gate::ks_index(ep).is_some_and(|i| core.ep_by_name(&KS_EPS[i].name) == Some(ep)) =>
                {
                    self.on_keystore(core, w, raw)
                }
                // Une fois 0x13 ouvert : message sur un AUTRE EP annoncé (sbio, sks, xars, pnon, hibe, stac, hdcp…)
                // → journalisé et ignoré, sans réponse ni Halted, comme le harnais m1n1 (un Halted au milieu des
                // SAVE laisserait le xART à moitié scellé). Restent Halted : EP 0x00 inconnu, EP jamais annoncé.
                (ep, _) if core.xart_open && ep != discovery::EP_CNTL && core.ep_index(ep).is_some() => {
                    self.ignore(core, "message sur un autre EP annoncé, sans réponse", raw)
                }
                _ => self.halt(core, "message inconnu après le boot", Some(raw)),
            }
        }

        /// Journalise un message bénin ignoré (sans réponse). Journal limité à `IGNORED_LOG_LIMIT` lignes ; le
        /// total figure dans la table finale.
        fn ignore(&self, core: &mut Core, what: &'static str, raw: u64) {
            core.ignored = core.ignored.saturating_add(1);
            if core.ignored <= IGNORED_LOG_LIMIT {
                dev_info!(self.dev, "ignoré ({}) : {:#018x}\n", what, raw);
            } else if core.ignored == IGNORED_LOG_LIMIT + 1 {
                dev_info!(self.dev, "ignorés : journal coupé au-delà de {} messages (compte gardé)\n", IGNORED_LOG_LIMIT);
            }
        }

        /// Mot reçu sur skdl/sks/scrd (allow_sks=1) : journalisé (étiquette `ks_gate::classify`), compté. Jamais de
        /// réponse, jamais de Halted ; le fil du probe dumpe B après un nouveau mot (borné).
        fn on_keystore(&self, core: &mut Core, w: Word, raw: u64) {
            let Some(i) = ks_gate::ks_index(w.ep) else { return };
            core.ks_rx[i] = core.ks_rx[i].saturating_add(1);
            core.ks_logged = core.ks_logged.saturating_add(1);
            if core.ks_logged <= KS_LOG_LIMIT {
                let (op, txn, len, flag) = ks_gate::sks_fields(&w);
                dev_info!(
                    self.dev,
                    "keystore < EP {:#04x} '{}' TAG {:#04x} TYPE {:#04x} PARAM {:#04x} DATA {:#010x} ({} ; {} ; champs sks op {:#04x} txn {:#04x} len {:#x} flag {:#x}) : {:#018x}\n",
                    w.ep, KS_EPS[i].name_str(), w.tag, w.ty, w.param, w.data,
                    ks_gate::kind_label(ks_gate::classify(&w)),
                    if core.ks_open[i] { "EP ouvert" } else { "EP PAS ENCORE ouvert" },
                    op, txn, len, flag, raw
                );
            } else if core.ks_logged == KS_LOG_LIMIT + 1 {
                dev_info!(self.dev, "keystore : journal coupé au-delà de {} mots (compte gardé)\n", KS_LOG_LIMIT);
            }
            // J9a : 1re réponse appariée comme le kext (bit 7 du TAG, TYPE = notre transaction) → instantané de B12.
            // Jamais de réponse du pilote, jamais de Halted.
            if w.ep == EP_SKS && core.sks_gc == GcPhase::Sent {
                core.sks_rx_after = core.sks_rx_after.saturating_add(1);
                if core.sks_reply.is_none() && sks_ipc::is_getcap_reply(&w) {
                    if let Some(bufs) = self.ks_ool.as_ref() {
                        let mut snap = [0u8; sks_ipc::OUT_SNAP];
                        self.read_b8(&bufs[KS_SKS].1, &mut snap);
                        core.sks_snap = snap;
                    }
                    core.sks_reply = Some(raw);
                    let rw = sks_ipc::reply_word(&w);
                    dev_info!(
                        self.dev,
                        "sks getcap < réponse appariée : TAG {:#04x} ({}) TYPE {:#04x} PARAM {} DATA {:#010x} (longueur {:#x}, drapeaux d'appel {:#06x}) : {:#018x}\n",
                        w.tag, if rw.tag_is_cd { "= 0xcd" } else { "≠ 0xcd, bit 7 seul" }, w.ty, rw.status, w.data, rw.len, rw.call_flags, raw
                    );
                }
            }
            // J9b : réponse au set_env (TAG bit 7, TYPE = notre 2e transaction) → instantané de B12. Idem : jamais de
            // réponse du pilote, jamais de Halted.
            if w.ep == EP_SKS && core.sks_se == SePhase::Sent {
                core.sks_se_rx_after = core.sks_se_rx_after.saturating_add(1);
                if core.sks_se_reply.is_none() && sks_setenv::is_setenv_reply(&w) {
                    if let Some(bufs) = self.ks_ool.as_ref() {
                        let mut snap = [0u8; sks_ipc::OUT_SNAP];
                        self.read_b8(&bufs[KS_SKS].1, &mut snap);
                        core.sks_se_snap = snap;
                    }
                    core.sks_se_reply = Some(raw);
                    let rw = sks_setenv::reply_word(&w);
                    dev_info!(
                        self.dev,
                        "sks setenv < réponse appariée : TAG {:#04x} TYPE {:#04x} PARAM {} DATA {:#010x} (longueur {:#x}, drapeaux d'appel {:#06x}) : {:#018x}\n",
                        w.tag, w.ty, rw.status, w.data, rw.len, rw.call_flags, raw
                    );
                }
            }
            // J9c : réponse au null_d_key (TAG bit 7, TYPE = notre 3e transaction) → instantané de B12. Idem : jamais de
            // réponse du pilote, jamais de Halted. macOS répond PARAM 0xff (DATA 0, pas de corps) : on le journalise tel
            // quel, sans exiger PARAM 0.
            if w.ep == EP_SKS && core.sks_ndk == NdkPhase::Sent {
                core.sks_ndk_rx_after = core.sks_ndk_rx_after.saturating_add(1);
                if core.sks_ndk_reply.is_none() && sks_nulldkey::is_nulldkey_reply(&w) {
                    if let Some(bufs) = self.ks_ool.as_ref() {
                        let mut snap = [0u8; sks_ipc::OUT_SNAP];
                        self.read_b8(&bufs[KS_SKS].1, &mut snap);
                        core.sks_ndk_snap = snap;
                    }
                    core.sks_ndk_reply = Some(raw);
                    let rw = sks_nulldkey::reply_word(&w);
                    dev_info!(
                        self.dev,
                        "sks null_d_key < réponse appariée : TAG {:#04x} TYPE {:#04x} PARAM {} DATA {:#010x} (longueur {:#x}, drapeaux d'appel {:#06x}) : {:#018x}\n",
                        w.tag, w.ty, rw.status, w.data, rw.len, rw.call_flags, raw
                    );
                }
            }
            // J10 : réponse au create_keybag (TAG bit 7, TYPE 0x03) → instantané de B12. Jamais de réponse, jamais de Halted.
            if w.ep == EP_SKS && core.sks_ckb == CkbPhase::Sent {
                core.sks_ckb_rx_after = core.sks_ckb_rx_after.saturating_add(1);
                // J10 (allow_sks=5) : appariement par TYPE fixe CKB_TXN. J13 (allow_sks=8) : appariement par le compteur
                // de transaction COURANT du balayage (3, 4, 5, …), car le TYPE incrémente à chaque create.
                let matched = if param_allow_sks() == 8 {
                    sks_keybag::is_createkeybag_reply_txn(&w, core.ckb_sweep_txn)
                } else {
                    sks_keybag::is_createkeybag_reply(&w)
                };
                if core.sks_ckb_reply.is_none() && matched {
                    if let Some(bufs) = self.ks_ool.as_ref() {
                        let mut snap = [0u8; sks_ipc::OUT_SNAP];
                        self.read_b8(&bufs[KS_SKS].1, &mut snap);
                        core.sks_ckb_snap = self.ep12_snap(&mut snap, &w, true);
                    }
                    core.sks_ckb_reply = Some(raw);
                    let rw = sks_keybag::reply_word(&w);
                    dev_info!(
                        self.dev,
                        "sks create_keybag < réponse appariée : TAG {:#04x} TYPE {:#04x} PARAM {} DATA {:#010x} (longueur {:#x}, drapeaux d'appel {:#06x}) : {:#018x}\n",
                        w.tag, w.ty, rw.status, w.data, rw.len, rw.call_flags, raw
                    );
                }
            }
            // J12 : réponse au load_keybag (TAG bit 7, TYPE 0x03) → instantané de B12. Jamais de réponse, jamais de Halted.
            if w.ep == EP_SKS && core.sks_lkb == LkbPhase::Sent {
                core.sks_lkb_rx_after = core.sks_lkb_rx_after.saturating_add(1);
                if core.sks_lkb_reply.is_none() && sks_keybag::is_loadkeybag_reply(&w) {
                    if let Some(bufs) = self.ks_ool.as_ref() {
                        let mut snap = [0u8; sks_ipc::OUT_SNAP];
                        self.read_b8(&bufs[KS_SKS].1, &mut snap);
                        core.sks_lkb_snap = snap;
                    }
                    core.sks_lkb_reply = Some(raw);
                    let rw = sks_keybag::reply_word(&w);
                    dev_info!(
                        self.dev,
                        "sks load_keybag < réponse appariée : TAG {:#04x} TYPE {:#04x} PARAM {} DATA {:#010x} (longueur {:#x}, drapeaux d'appel {:#06x}) : {:#018x}\n",
                        w.tag, w.ty, rw.status, w.data, rw.len, rw.call_flags, raw
                    );
                }
            }
            // J10 (allow_sks=5) : réponse au make_system_keybag chaîné (TYPE 0x04) ; J11 (allow_sks=6) : réponse au
            // make_system_keybag STANDALONE (TYPE 0x03). Même état `sks_mskb` ; l'appariement dépend du mode.
            // J16 (allow_sks=9) : réponse au copy_keybag (TAG bit 7, TYPE 0x04) → instantané de B12. Jamais de réponse.
            if w.ep == EP_SKS && core.sks_copy == CopyPhase::Sent {
                core.sks_copy_rx_after = core.sks_copy_rx_after.saturating_add(1);
                if core.sks_copy_reply.is_none() && sks_keybag::is_copykeybag_reply(&w, sks_keybag::COPY_TXN) {
                    if let Some(bufs) = self.ks_ool.as_ref() {
                        let mut snap = [0u8; sks_ipc::OUT_SNAP];
                        self.read_b8(&bufs[KS_SKS].1, &mut snap);
                        core.sks_copy_snap = self.ep12_snap(&mut snap, &w, false);
                    }
                    core.sks_copy_reply = Some(raw);
                    if j42a_level() {
                        self.j42a_keep_keybag(core, usize::from(sks_keybag::reply_word(&w).len));
                    }
                    let rw = sks_keybag::reply_word(&w);
                    dev_info!(
                        self.dev,
                        "sks copy_keybag < réponse appariée : TAG {:#04x} TYPE {:#04x} PARAM {} DATA {:#010x} (longueur {:#x}, drapeaux d'appel {:#06x}) : {:#018x}\n",
                        w.tag, w.ty, rw.status, w.data, rw.len, rw.call_flags, raw
                    );
                }
            }
            if w.ep == EP_SKS && core.sks_mskb == MskbPhase::Sent {
                core.sks_mskb_rx_after = core.sks_mskb_rx_after.saturating_add(1);
                let matched = if param_allow_sks() == 6 {
                    sks_keybag::is_mskb_reply_standalone(&w)
                } else if sks_full_identity() {
                    sks_keybag::is_mskb_reply_after_copy(&w)
                } else {
                    sks_keybag::is_mskb_reply(&w)
                };
                if core.sks_mskb_reply.is_none() && matched {
                    if let Some(bufs) = self.ks_ool.as_ref() {
                        let mut snap = [0u8; sks_ipc::OUT_SNAP];
                        self.read_b8(&bufs[KS_SKS].1, &mut snap);
                        core.sks_mskb_snap = self.ep12_snap(&mut snap, &w, false);
                    }
                    core.sks_mskb_reply = Some(raw);
                    let rw = sks_keybag::reply_word(&w);
                    dev_info!(
                        self.dev,
                        "sks make_system_keybag < réponse appariée : TAG {:#04x} TYPE {:#04x} PARAM {} DATA {:#010x} (longueur {:#x}, drapeaux d'appel {:#06x}) : {:#018x}\n",
                        w.tag, w.ty, rw.status, w.data, rw.len, rw.call_flags, raw
                    );
                }
            }
            // J19-A2 (allow_sks=11) : réponse au change_secret (TAG bit 7, TYPE 0x06) → instantané de B12. Jamais de réponse.
            if w.ep == EP_SKS && core.sks_cs == CsPhase::Sent {
                core.sks_cs_rx_after = core.sks_cs_rx_after.saturating_add(1);
                if core.sks_cs_reply.is_none() && sks_keybag::is_change_secret_reply_txn(&w, cs_txn()) {
                    if let Some(bufs) = self.ks_ool.as_ref() {
                        let mut snap = [0u8; sks_ipc::OUT_SNAP];
                        self.read_b8(&bufs[KS_SKS].1, &mut snap);
                        core.sks_cs_snap = snap;
                    }
                    core.sks_cs_reply = Some(raw);
                    let rw = sks_keybag::reply_word(&w);
                    dev_info!(
                        self.dev,
                        "sks change_secret < réponse appariée : TAG {:#04x} TYPE {:#04x} PARAM {} DATA {:#010x} (longueur {:#x}, drapeaux d'appel {:#06x}) : {:#018x}\n",
                        w.tag, w.ty, rw.status, w.data, rw.len, rw.call_flags, raw
                    );
                }
            }
            // J21 phase 1 (allow_sks=13) / J22 (allow_sks=14) : réponse au verify_secret (TAG bit 7, TYPE = vs_txn() : 8 avec change_secret, 7 sans) → instantané de B12. Jamais de réponse.
            if w.ep == EP_SKS && core.sks_vs == VsPhase::Sent {
                core.sks_vs_rx_after = core.sks_vs_rx_after.saturating_add(1);
                if core.sks_vs_reply.is_none() && sks_keybag::is_verify_secret_reply(&w, vs_txn(core)) {
                    if let Some(bufs) = self.ks_ool.as_ref() {
                        let mut snap = [0u8; sks_ipc::OUT_SNAP];
                        self.read_b8(&bufs[KS_SKS].1, &mut snap);
                        core.sks_vs_snap = self.ep12_snap(&mut snap, &w, false);
                    }
                    core.sks_vs_reply = Some(raw);
                    let rw = sks_keybag::reply_word(&w);
                    dev_info!(
                        self.dev,
                        "sks verify_secret < réponse appariée : TAG {:#04x} TYPE {:#04x} PARAM {} DATA {:#010x} (longueur {:#x}, drapeaux d'appel {:#06x}) : {:#018x}\n",
                        w.tag, w.ty, rw.status, w.data, rw.len, rw.call_flags, raw
                    );
                }
            }
            // J24 (allow_sks=15) : réponse au kc_wrap (TAG bit 7, TYPE = KCW_TXN = 7) → instantané de B12. Jamais de réponse.
            if w.ep == EP_SKS && core.sks_kcw == KcwPhase::Sent {
                core.sks_kcw_rx_after = core.sks_kcw_rx_after.saturating_add(1);
                if core.sks_kcw_reply.is_none() && sks_keybag::is_kc_wrap_reply(&w, sks_keybag::KCW_TXN) {
                    let rw = sks_keybag::reply_word(&w);
                    if let Some(bufs) = self.ks_ool.as_ref() {
                        let mut snap = [0u8; sks_ipc::OUT_SNAP];
                        self.read_b8(&bufs[KS_SKS].1, &mut snap);
                        core.sks_kcw_snap = snap;
                        // J25 (allow_sks=16) : si kc_wrap a réussi (PARAM 0), capter le blob enveloppé 40 o pour le
                        // chaîner en entrée de kc_unwrap. Il se termine à B+0x84, AU-DELÀ de OUT_SNAP (0x80) : on lit le
                        // tampon B directement sur 0x90 octets (jamais interprété autrement que recopié dans A12 ensuite).
                        if roundtrip_level() && rw.status == 0 {
                            let mut big = [0u8; sks_keybag::OFF_KCW_RESP_BLOB + sks_keybag::KCW_WRAPPED_LEN];
                            self.read_b8(&bufs[KS_SKS].1, &mut big);
                            match sks_keybag::kc_wrap_reply_blob(&big) {
                                Ok(blob) => core.sks_kcw_wrapped = Some(blob),
                                Err(_) => dev_warn!(self.dev, "sks kc_wrap < PARAM 0 mais blob enveloppé 40 o illisible @B+0x5c : pas de round-trip\n"),
                            }
                        }
                    }
                    core.sks_kcw_reply = Some(raw);
                    dev_info!(
                        self.dev,
                        "sks kc_wrap < réponse appariée : TAG {:#04x} TYPE {:#04x} PARAM {} DATA {:#010x} (longueur {:#x}, drapeaux d'appel {:#06x}) : {:#018x}\n",
                        w.tag, w.ty, rw.status, w.data, rw.len, rw.call_flags, raw
                    );
                }
            }
            // J25 (allow_sks=16) : réponse au kc_unwrap (TAG bit 7, TYPE = KCU_TXN = 8) → instantané de B12. Jamais de réponse.
            if w.ep == EP_SKS && core.sks_kcu == KcuPhase::Sent {
                core.sks_kcu_rx_after = core.sks_kcu_rx_after.saturating_add(1);
                if core.sks_kcu_reply.is_none() && sks_keybag::is_kc_unwrap_reply(&w, sks_keybag::KCU_TXN) {
                    if let Some(bufs) = self.ks_ool.as_ref() {
                        let mut snap = [0u8; sks_ipc::OUT_SNAP];
                        self.read_b8(&bufs[KS_SKS].1, &mut snap);
                        core.sks_kcu_snap = snap;
                    }
                    core.sks_kcu_reply = Some(raw);
                    let rw = sks_keybag::reply_word(&w);
                    dev_info!(
                        self.dev,
                        "sks kc_unwrap < réponse appariée : TAG {:#04x} TYPE {:#04x} PARAM {} DATA {:#010x} (longueur {:#x}, drapeaux d'appel {:#06x}) : {:#018x}\n",
                        w.tag, w.ty, rw.status, w.data, rw.len, rw.call_flags, raw
                    );
                }
            }
            // J29 (allow_sks=19) : réponse au load_keybag d'import (TAG bit 7, TYPE 3) → instantané de B12. Jamais de réponse.
            if w.ep == EP_SKS && core.sks_imp_lkb == ImpLkbPhase::Sent {
                core.sks_imp_lkb_rx_after = core.sks_imp_lkb_rx_after.saturating_add(1);
                if core.sks_imp_lkb_reply.is_none() && sks_keybag::is_loadkeybag_import_reply(&w) {
                    let rw = sks_keybag::reply_word(&w);
                    // LIGNE ROUGE SECRET : réponse EP 0x12 jamais copiée ni journalisée ; résumé + handle de chaînage.
                    let sum = self.redact_b12(usize::from(rw.len), true);
                    core.sks_imp_lkb_snap = sum.encode();
                    core.sks_imp_lkb_reply = Some(raw);
                    dev_info!(
                        self.dev,
                        "sks load_keybag (import) < réponse appariée : TAG {:#04x} TYPE {:#04x} PARAM {} DATA {:#010x} (longueur {:#x}, drapeaux d'appel {:#06x}) : {:#018x} ; B12 CAVIARDÉ : {} o lus, {} non nuls, sha256[0..8] {:02x?}\n",
                        w.tag, w.ty, rw.status, w.data, rw.len, rw.call_flags, raw, sum.len, sum.nonzero, sum.sha8
                    );
                }
            }
            // J29 (allow_sks=19) : réponse à fv_unwrap_vek (TAG bit 7, TYPE 4) OU notif unlock < TAG 0x00 (§15.8) → instantané de B12.
            if w.ep == EP_SKS && core.sks_fv == FvPhase::Sent {
                core.sks_fv_rx_after = core.sks_fv_rx_after.saturating_add(1);
                if core.sks_fv_reply.is_none() && sks_keybag::is_fv_unwrap_reply(&w) {
                    let rw = sks_keybag::reply_word(&w);
                    // LIGNE ROUGE SECRET : avec PARAM 0, B12 porte le VEK. Jamais copié ni journalisé : résumé seulement.
                    let sum = self.redact_b12(usize::from(rw.len), false);
                    core.sks_fv_snap = sum.encode();
                    core.sks_fv_reply = Some(raw);
                    dev_info!(
                        self.dev,
                        "sks fv_unwrap_vek < réponse appariée : TAG {:#04x} TYPE {:#04x} PARAM {} DATA {:#010x} (longueur {:#x}, drapeaux d'appel {:#06x}) : {:#018x} ; B12 CAVIARDÉ : {} o lus, {} non nuls, sha256[0..8] {:02x?}\n",
                        w.tag, w.ty, rw.status, w.data, rw.len, rw.call_flags, raw, sum.len, sum.nonzero, sum.sha8
                    );
                } else if sks_keybag::is_unlock_notif(&w) {
                    dev_info!(self.dev, "sks fv_unwrap_vek < NOTIF déverrouillage TAG 0x00 TYPE {:#04x} DATA {:#010x} (le SEP a désenveloppé/déverrouillé le volume) : {:#018x}\n", w.ty, w.data, raw);
                }
            }
            // allow_sks=23 : réponse à unwrap_media_key (TAG bit 7, TYPE 3) → instantané de B12. Jamais de réponse, jamais de Halted.
            if w.ep == EP_SKS && core.sks_media == MediaPhase::Sent {
                core.sks_media_rx_after = core.sks_media_rx_after.saturating_add(1);
                if core.sks_media_reply.is_none() && sks_keybag::is_media_unwrap_reply(&w) {
                    let rw = sks_keybag::reply_word(&w);
                    // LIGNE ROUGE SECRET : la réponse (PARAM 0) contient la media-key EN CLAIR. Jamais copiée vers
                    // l'espace utilisateur ni journalisée : seuls longueur, octets non nuls et sha256 tronqué (8 o)
                    // sortent (`sks_keybag::redact_reply`), dans l'enregistrement /dev/sep_sks ET dans le journal.
                    let mut sum = sks_keybag::RedactedReply::default();
                    if let Some(bufs) = self.ks_ool.as_ref() {
                        let mut tmp = [0u8; sks_keybag::MK_REPLY_MAX];
                        let n = usize::from(rw.len).min(tmp.len());
                        self.read_b8(&bufs[KS_SKS].1, &mut tmp[..n]);
                        sum = sks_keybag::redact_reply(&tmp[..n], usize::from(rw.len));
                        tmp.fill(0);
                    }
                    core.sks_media_snap = sum.encode();
                    core.sks_media_reply = Some(raw);
                    dev_info!(
                        self.dev,
                        "sks unwrap_media_key < réponse appariée : TAG {:#04x} TYPE {:#04x} PARAM {} DATA {:#010x} (longueur {:#x}, drapeaux d'appel {:#06x}) : {:#018x} ; B12 CAVIARDÉ : {} o lus, {} non nuls, sha256[0..8] {:02x?}\n",
                        w.tag, w.ty, rw.status, w.data, rw.len, rw.call_flags, raw, sum.len, sum.nonzero, sum.sha8
                    );
                }
            }
            // allow_sks=25 (match_variant bit4) : réponse à la trame courante de la chaîne keybag (TAG = op | 0x80 EXACT,
            // TYPE = notre transaction). LIGNE ROUGE SECRET : jamais d'octet de B12 hors du noyau — résumé caviardé ; pour
            // le seul 0x03, le handle de chaînage (+0x58) est lu ici. La notif de déverrouillage `< TAG 0x00` (VU macOS
            // entre le 0x18 et sa réponse, DATA = handle keybag) est journalisée (mot seul). Jamais de réponse, jamais de Halted.
            if w.ep == EP_SKS && core.kbc == KbcPhase::Sent {
                core.kbc_rx_after = core.kbc_rx_after.saturating_add(1);
                let idx = core.kbc_idx;
                if core.kbc_reply.is_none() && sks_keybag::is_kbc_reply(&w, idx, core.kbc_txn) {
                    let rw = sks_keybag::reply_word(&w);
                    let sum = self.redact_b12(usize::from(rw.len), idx == 0 && rw.status == 0);
                    core.kbc_snap = sum.encode();
                    core.kbc_reply = Some(raw);
                    dev_info!(
                        self.dev,
                        "sks chaîne keybag #{} {} < réponse appariée : TAG {:#04x} TYPE {:#04x} PARAM {} DATA {:#010x} (longueur {:#x}) : {:#018x} ; B12 CAVIARDÉ : {} o lus, {} non nuls, sha256[0..8] {:02x?}\n",
                        idx, sks_keybag::KBC_NAMES[idx], w.tag, w.ty, rw.status, w.data, rw.len, raw, sum.len, sum.nonzero, sum.sha8
                    );
                } else if sks_keybag::is_unlock_notif(&w) {
                    core.kbc_unlock = Some(w.data);
                    dev_info!(self.dev, "sks chaîne keybag #{} {} < NOTIF déverrouillage TAG 0x00 TYPE {:#04x} PARAM {:#04x} DATA {:#010x} (handle keybag) : {:#018x}\n", idx, sks_keybag::KBC_NAMES[idx], w.ty, w.param, w.data, raw);
                }
            }
            if w.ep == EP_SKS && x2a_level() {
                self.x2a_on_word(core, &w, raw);
            }
            if w.ep == EP_SKS && x2b_level() {
                self.x2b_on_word(core, &w, raw);
            }
            if x2c_level() && (w.ep == EP_SKS || w.ep == EP_SCRD) {
                self.x2c_on_word(core, &w, raw);
            }
            // J19 (allow_sks=10/11) : change_lock_state. Le succès est la NOTIFICATION `< TAG 0x00` (déverrouillage) ; on
            // capte aussi une éventuelle réponse appariée (0x84) et la notif d'écho 0x04. Jamais de réponse, jamais de Halted.
            if w.ep == EP_SKS && core.sks_cls == ClsPhase::Sent {
                core.sks_cls_rx_after = core.sks_cls_rx_after.saturating_add(1);
                if core.sks_cls_unlock.is_none() && sks_keybag::is_unlock_notif(&w) {
                    if let Some(bufs) = self.ks_ool.as_ref() {
                        let mut snap = [0u8; sks_ipc::OUT_SNAP];
                        self.read_b8(&bufs[KS_SKS].1, &mut snap);
                        core.sks_cls_snap = self.ep12_snap(&mut snap, &w, false);
                    }
                    core.sks_cls_unlock = Some(raw);
                    dev_info!(self.dev, "sks change_lock_state < NOTIF déverrouillage TAG 0x00 TYPE {:#04x} DATA {:#010x} (handle) : {:#018x}\n", w.ty, w.data, raw);
                } else if core.sks_cls_reply.is_none() && sks_keybag::is_change_lock_state_reply(&w, core.sks_cls_txn) {
                    if core.sks_cls_unlock.is_none() {
                        if let Some(bufs) = self.ks_ool.as_ref() {
                            let mut snap = [0u8; sks_ipc::OUT_SNAP];
                            self.read_b8(&bufs[KS_SKS].1, &mut snap);
                            core.sks_cls_snap = self.ep12_snap(&mut snap, &w, false);
                        }
                    }
                    core.sks_cls_reply = Some(raw);
                    let rw = sks_keybag::reply_word(&w);
                    dev_info!(
                        self.dev,
                        "sks change_lock_state < réponse appariée : TAG {:#04x} TYPE {:#04x} PARAM {} DATA {:#010x} (longueur {:#x}) : {:#018x}\n",
                        w.tag, w.ty, rw.status, w.data, rw.len, raw
                    );
                } else if sks_keybag::is_lockstate_notif(&w) {
                    dev_info!(self.dev, "sks change_lock_state < NOTIF écho TAG 0x04 TYPE {:#04x} DATA {:#010x} : {:#018x}\n", w.ty, w.data, raw);
                }
            }
            // J20-A (allow_sks=12) : ContextCreate. On capte la réponse appariée sur EP 0x0a — mot TAG 3 (écho, PAS
            // |0x80) — seulement APRÈS l'envoi de la commande (`CtxSent`, donc pas l'INIT), et on prend un instantané de
            // B0a. VU §13 : le champ `info` du mot (DATA) = code retour SEP — info 0 → succès (handle 16 o dans l'OOL
            // B0a), info ≠ 0 → erreur (B0a vide, ex. J20-A info=94 faute d'UID). On prend l'instantané pour lire le
            // handle du cas succès. L'INIT (TAG 1) n'attend aucune réponse. Jamais de réponse du pilote, jamais de Halted.
            // J37 (allow_sks=28) : l'écho de l'INIT (TAG 1, même TAG que le ContextCreate macOS) est capté en `InitSent`.
            if w.ep == EP_SCRD && scrd_macos() && core.scrd_ctx == ScrdPhase::InitSent && core.scrd_init_ack.is_none() && scrd::is_scrd_reply_tag(&w, scrd::TAG_INIT) {
                core.scrd_init_ack = Some(raw);
            }
            // J38 (allow_sks=29) : réponse (écho TAG 1) de l'opération VerifyPolicy/ExternalizeContext en vol. Instantané de
            // B0a lu SEULEMENT pour VerifyPolicy (24 o : satisfied + en-tête d'exigence, aucun secret), puis effacé.
            if w.ep == EP_SCRD && scrd_ops() && core.j38_phase == J38Phase::Sent && core.j38_reply.is_none() && scrd::is_scrd_reply_tag(&w, scrd::TAG_CMD_MACOS) {
                let i = core.j38_cur.min(scrd::J38_OPS - 1);
                let info = scrd::scrd_reply_info(&w);
                let len = scrd::scrd_len(&w);
                let mut op = core.j38_ops[i];
                op.replied = true;
                op.info = info;
                op.len = len;
                if matches!(i, scrd::J38_VP1 | scrd::J38_VP2) && info == 0 && usize::from(len) == scrd::VP_REPLY_LEN {
                    if let Some(bufs) = self.ks_ool.as_ref() {
                        let mut snap = [0u8; sks_ipc::OUT_SNAP];
                        self.read_b8(&bufs[KS_SCRD].1, &mut snap);
                        if let Some(v) = scrd::parse_vp_reply(&snap[..scrd::VP_REPLY_LEN]) {
                            op.vp = v;
                        }
                        snap.fill(0);
                    }
                }
                core.j38_ops[i] = op;
                core.j38_reply = Some(raw);
                dev_info!(self.dev, "scrd J38 op {} < réponse appariée (écho) : TAG {:#04x} info {:#010x} length16 {:#x} : {:#018x}\n", i, w.tag, info, len, raw);
            }
            if w.ep == EP_SCRD && core.scrd_ctx == ScrdPhase::CtxSent {
                core.scrd_rx_after = core.scrd_rx_after.saturating_add(1);
                if core.scrd_ctx_reply.is_none() && scrd::is_scrd_reply_tag(&w, scrd_ctx_tag()) {
                    if let Some(bufs) = self.ks_ool.as_ref() {
                        let mut snap = [0u8; sks_ipc::OUT_SNAP];
                        self.read_b8(&bufs[KS_SCRD].1, &mut snap);
                        if scrd_macos() {
                            // J37 : handle gardé dans le noyau SEULEMENT si info 0 et réponse ≥ 21 o (VU §13.3) ; l'instantané
                            // remis à l'espace utilisateur est un résumé caviardé (longueur déclarée, non nuls, sha256/8).
                            let len = usize::from(scrd::scrd_len(&w));
                            if scrd::scrd_reply_info(&w) == 0 && len >= scrd::CTX_CREATE_REPLY_LEN {
                                core.j37_handle = scrd::parse_context_create_reply(&snap);
                                dev_info!(self.dev, "scrd ContextCreate (J37) : statut OOL +0x10 = {:#04x}\n", snap[scrd::CTX_CREATE_HANDLE_LEN]);
                            }
                            let red = sks_keybag::redact_reply(&snap[..len.min(snap.len())], len);
                            snap.fill(0);
                            core.scrd_ctx_snap = red.encode();
                        } else {
                            core.scrd_ctx_snap = snap;
                        }
                    }
                    core.scrd_ctx_reply = Some(raw);
                    dev_info!(
                        self.dev,
                        "scrd ContextCreate < réponse appariée (écho) : TAG {:#04x} info {:#010x} ({}) length16 {:#x} : {:#018x}\n",
                        w.tag, scrd::scrd_reply_info(&w), scrd::scrd_reply_info(&w), scrd::scrd_len(&w), raw
                    );
                }
            }
            self.cv.notify_all();
        }

        /// Mot reçu sur sbio (allow_sbio=1) : journalisé, compté. Avant le relais : jamais de réponse, jamais de
        /// Halted. En phase `Relay` : remis à `on_relay` (notification → événement ; réponse GT → transaction).
        fn on_sbio(&self, core: &mut Core, w: Word, raw: u64) {
            core.sbio_rx = core.sbio_rx.saturating_add(1);
            let after = matches!(core.sbio, SbioPhase::HelloSent | SbioPhase::Relay);
            if after {
                core.sbio_rx_after = core.sbio_rx_after.saturating_add(1);
                if (w.tag == GT_TAG_CMD && w.ty == SBIO_OP_HELLO) || w.tag == SBIO_TAG_ALIVE {
                    core.sbio_alive_msg = true;
                }
                if core.sbio == SbioPhase::HelloSent && w.tag == GT_TAG_CMD && w.ty == SBIO_OP_HELLO {
                    core.sbio_hello_reply = true;
                }
            }
            // Les notifications lockState (TAG 0x01) sont TOUJOURS journalisées (même au-delà de la limite) : ce sont
            // les lectures T0/T1/T2 de bit2 (allow_sks=21..24).
            if core.sbio_rx <= SBIO_LOG_LIMIT || w.tag == 0x01 {
                let what = match w.tag {
                    0x01 => "notification lockState",
                    0x02..=0x04 => "notification TAG 0x02-0x04",
                    0xFC..=0xFE => "GT",
                    _ => "autre",
                };
                dev_info!(
                    self.dev,
                    "sbio < TAG {:#04x} TYPE {:#04x} PARAM {:#04x} DATA {:#010x} ({}, {} le 0x73) : {:#018x}\n",
                    w.tag, w.ty, w.param, w.data, what, if after { "après" } else { "avant" }, raw
                );
            } else if core.sbio_rx == SBIO_LOG_LIMIT + 1 {
                dev_info!(self.dev, "sbio : journal coupé au-delà de {} mots (compte gardé)\n", SBIO_LOG_LIMIT);
            }
            if core.sbio == SbioPhase::Relay {
                self.on_relay(core, w, raw);
            }
        }

        /// Relais (work, `core` verrouillé). Notification TAG 0x01-0x04 → file d'événements (pleine : perdue et
        /// comptée, pas de Halted). Réponse GT de la commande en vol → contrôle (compteur GT, en-tête de B8 par
        /// `sbio_gate::check_fragment`), copie du fragment, puis `done` ou `want_more`. Tout autre mot → Halted.
        fn on_relay(&self, core: &mut Core, w: Word, raw: u64) {
            if sbio_gate::is_notification(w.tag) {
                let r = &mut core.relay;
                if w.tag == 0x01 && w.data == match_uid() {
                    r.lock501 = Some(u16::from(w.param) << 8 | u16::from(w.ty));
                    r.lock501_n = r.lock501_n.saturating_add(1);
                    if w.param & 0x02 != 0 && !r.unlocked501 {
                        r.unlocked501 = true;
                        if ack_epoch() && !j40_level() {
                            dev_warn!(self.dev, "FENÊTRE D'ACK OUVERTE : lockState uid du match = {:#06x} (PARAM 0x02 vu) ; les SAVE xART seront désormais remis au démon et acquittés (xart_save_policy=2)\n", u16::from(w.param) << 8 | u16::from(w.ty));
                        }
                    }
                    // mk28 : une fois la 1re passe commencée, un lockState qui quitte 0x02xx ou porte un bit de
                    // verrouillage biométrique ferme définitivement les passes suivantes (rien n'est envoyé pour cela).
                    if multi_pass() && r.pass_no >= 1 && !r.passes_closed {
                        if let Err(why) = sbio_gate::pass_lock_ok(r.lock501) {
                            r.passes_closed = true;
                            dev_warn!(self.dev, "PASSES FERMÉES : notification lockState uid du match = {:#06x} après {} passe(s) : {} ; plus aucune passe de match ne sera admise dans cette session\n", u16::from(w.param) << 8 | u16::from(w.ty), r.pass_no, why);
                        }
                    }
                }
                if w.tag == 0x01 && w.data == sbio_gate::J36_ENROLL_UID {
                    r.lock1000 = Some(u16::from(w.param) << 8 | u16::from(w.ty));
                    dev_warn!(self.dev, "J41 : lockState uid 1000 = {:#06x}\n", u16::from(w.param) << 8 | u16::from(w.ty));
                }
                if w.tag == 0x03 {
                    r.tag03 = true;
                }
                if r.n_notes < NOTE_LEN {
                    r.notes[r.n_notes] = w;
                    r.n_notes += 1;
                } else {
                    r.notes_dropped = r.notes_dropped.saturating_add(1);
                    dev_warn!(self.dev, "sbio : notification perdue (file pleine, {} perdue(s)) : {:#018x}\n", r.notes_dropped, raw);
                }
                return;
            }
            if core.relay.listen {
                return self.on_listen(core, w, raw);
            }
            if core.relay.txn.as_ref().is_some_and(|t| t.bio && t.sent && !t.done) {
                return self.on_bio_answer(core, w, raw);
            }
            // Étape 2, passe de match : le SEP peut répondre un `TAG=0xff` sur une étape de match (VU : 0x28 bénin,
            // docs/match_pass_wire.md §1 ; observé aussi sur 0x07 au run du 2026-12-11). On le prend en TERMINATEUR
            // BRUT de l'étape (pas de réassemblage), on CAPTURE le code d'erreur GT (OOL +0x10), on le journalise, et on
            // POURSUIT la passe jusqu'au verdict 0x09 — au lieu de Halter, ce qui masquerait le verdict. Compteur GT
            // journalisé, pas de Halted (comme le 0x03). Toute autre réponse (ni 0xff ni le GT attendu) retombe dans la
            // porte normale ci-dessous (Halt si inattendue).
            if core.relay.txn.as_ref().is_some_and(|t| {
                t.sent && !t.done && !t.want_more && !t.want_next && w.tag == gt::TAG_FF && w.ty == t.step.op
                    && (sbio_gate::is_match_step(t.step) || core::ptr::eq(t.step, &sbio_gate::SAVE_BIOLOCKOUT) || sbio_gate::is_tail_step(t.step) || sbio_gate::is_j41_step(t.step) || sbio_gate::is_j42a_step(t.step) || sbio_gate::is_x2b_query(t.step))
            }) {
                if let Err(f) = core.relay.counter.check(&Msg::new(0, Dir::ToAp, w)) {
                    dev_warn!(self.dev, "sbio match : réponse 0xff viole le compteur GT ({:?}) : journalisé, pas de Halted\n", f);
                }
                // Code d'erreur GT à OOL B +0x10 (convention biometrickit_protocol §c), pour le diagnostic.
                let mut code = 0u32;
                if let Some((_, b8)) = self.sbio_ool.as_ref() {
                    let mut buf = [0u8; 4];
                    self.read_b8_at(b8, gt::GT_ERR_CODE_OFF, &mut buf);
                    code = u32::from_le_bytes(buf);
                    if !x2b_level() && !x2c_level() {
                        self.dump_b8(b8, "B8 à la réponse 0xff d'une étape de match");
                    }
                }
                let Some(t) = core.relay.txn.as_mut() else { return };
                let name = t.step.name;
                t.done = true;
                t.got = 0;
                t.last = w;
                dev_warn!(self.dev, "sbio relais < {} ({:#04x}) TAG 0xff : erreur GT code {:#010x} (OOL +0x10) — capturé, poursuite de la passe\n", name, w.ty, code);
                if let Some(x) = core.x2c.as_mut().filter(|_| w.ty == sbio_gate::OP_IMG_PARAMS) {
                    x.gate.pass_refused(code);
                    dev_err!(self.dev, "X2-C : le SEP REFUSE le 0x06 qui porte le handle de C1 (code {:#010x}) : NON CONCLUANT, seul le 0x0b de clôture reste admis\n", code);
                }
                if w.ty == sbio_gate::OP_HANDLE_MATCH {
                    self.log_match_verdict(core, w, 0, Some(code));
                }
                if w.ty == sbio_gate::OP_SAVE_BIOLOCKOUT {
                    dev_warn!(self.dev, "0x70 SaveBioLockoutRecord REFUSÉ par le SEP (TAG 0xff, code {:#010x}) : aucun enregistrement HRLB rendu ; le verdict 0x09 déjà journalisé reste valable\n", code);
                }
                return;
            }
            // Envoi fragmenté en cours (0x5b) : seul `< fe` est admis tant que tous les fragments ne sont pas partis
            // (un `< fc` précoce = refus du SEP → Halted) ; ensuite la réponse normale (`< fc`).
            let sending = core.relay.txn.as_ref().is_some_and(|t| t.sent_in < t.frags_in);
            let expected = core.relay.txn.as_ref().is_some_and(|t| {
                t.sent && !t.want_more && !t.want_next && !t.done && w.ty == t.step.op
                    && if sending {
                        w.tag == gt::TAG_FE
                    } else {
                        (t.nfrag == 0 && w.tag == GT_TAG_CMD) || (t.nfrag > 0 && w.tag == gt::TAG_FD)
                    }
            });
            if !expected {
                return self.halt(core, "sbio : mot inattendu pendant le relais (hors transaction, TAG/TYPE)", Some(raw));
            }
            if let Err(f) = core.relay.counter.check(&Msg::new(0, Dir::ToAp, w)) {
                dev_err!(self.dev, "sbio : compteur GT faux : {:?}\n", f);
                return self.halt(core, "sbio : règle du compteur GT violée", Some(raw));
            }
            if sending {
                // `< fe DATA (sent_in - 1) << 16` (compteur contrôlé ci-dessus) : B8 n'est pas lu (c12 : tout à zéro ;
                // qui l'efface n'est pas établi), seulement journalisé.
                if let Some((_, b8)) = self.sbio_ool.as_ref().filter(|_| !x2c_level()) {
                    self.dump_b8(b8, "B8 au < fe (envoi fragmenté)");
                }
                let Some(t) = core.relay.txn.as_mut() else { return };
                t.want_next = true;
                t.last = w;
                dev_info!(self.dev, "sbio relais < {} TAG 0xfe DATA {:#010x} : fragment {}/{} reçu, suivant demandé\n",
                          t.step.name, w.data, t.sent_in, t.frags_in);
                return;
            }
            let Some((_, b8)) = self.sbio_ool.as_ref() else {
                return self.halt(core, "sbio : B8 absent", Some(raw));
            };
            let mut hdr = [0u8; OOL_HDR];
            dma_rmb();
            // SAFETY: `b8` est une allocation cohérente de SBIO_OOL_SIZE >= OOL_HDR octets, vivante (tenue par `self`).
            // Le SEP a écrit B8 avant d'envoyer ce mot et ne le réécrit qu'après notre `> fe` (protocole GT).
            unsafe {
                let src = b8.as_ptr().cast::<u8>();
                for (i, x) in hdr.iter_mut().enumerate() {
                    *x = core::ptr::read_volatile(src.add(i));
                }
            }
            let Some(t) = core.relay.txn.as_ref() else { return };
            let f = match sbio_gate::check_fragment(t.step, &hdr, t.got, t.total, t.nfrag) {
                Ok(f) => f,
                Err(e) => {
                    dev_err!(self.dev, "sbio : en-tête B8 refusé : {:02x?}\n", hdr);
                    return self.halt(core, why(&e), Some(raw));
                }
            };
            let end = f.offset + f.len;
            if OOL_HDR + f.len > b8.len() {
                return self.halt(core, "sbio : fragment au-delà de B8", Some(raw));
            }
            // `end <= total <= MAX_REPLY = capacité préallouée` : pas d'allocation ici.
            let grown = end <= core.relay.buf.capacity() && core.relay.buf.resize(end, 0, GFP_KERNEL).is_ok();
            if !grown {
                return self.halt(core, "sbio : tampon de réponse trop petit", Some(raw));
            }
            let buf = &mut core.relay.buf;
            // SAFETY: `b8` vivant, `OOL_HDR + f.len <= b8.len()` (contrôlé ci-dessus) ; `buf` a `end` octets et
            // `offset + len == end`. Lecture octet par octet en volatile (mémoire DMA).
            unsafe {
                let src = b8.as_ptr().cast::<u8>().add(OOL_HDR);
                for i in 0..f.len {
                    buf[f.offset + i] = core::ptr::read_volatile(src.add(i));
                }
            }
            let Some(t) = core.relay.txn.as_mut() else { return };
            t.total = Some(f.total);
            t.got = end;
            t.nfrag += 1;
            t.last = w;
            if w.tag == gt::TAG_FD {
                t.nfd = t.nfd.wrapping_add(1);
            }
            if end == f.total {
                t.done = true;
            } else {
                t.want_more = true;
            }
            dev_info!(
                self.dev,
                "sbio relais < {} TAG {:#04x} fragment {} : total {:#x} offset {:#x} long {:#x} ({})\n",
                t.step.name, w.tag, t.nfrag, f.total, f.offset, f.len, if t.done { "complet" } else { "suite demandée" }
            );
            if t.done && t.step.op == sbio_gate::OP_HANDLE_MATCH && sbio_gate::is_match_step(t.step) {
                self.log_match_verdict(core, w, end, None);
            }
        }

        /// Copie volatile des `dst.len()` premiers octets de B8 (`dst.len() <= B8`, contrôlé par l'appelant).
        /// LIGNE ROUGE SECRET : résumé non secret (`sks_keybag::redact_reply` : longueur, octets non nuls, sha256/8) de
        /// la réponse EP 0x12 présente dans B12, dont `declared` octets sont annoncés par le mot. Les octets lus ne
        /// quittent pas cette fonction (tampon de pile effacé). `with_handle` : relève aussi le u32 de chaînage à +0x58
        /// (réponse de `load_keybag` seulement) — une valeur de handle, pas un secret.
        fn redact_b12(&self, declared: usize, with_handle: bool) -> sks_keybag::RedactedReply {
            let mut sum = sks_keybag::RedactedReply::default();
            if let Some(bufs) = self.ks_ool.as_ref() {
                let mut tmp = [0u8; sks_keybag::MK_REPLY_MAX];
                let n = declared.min(tmp.len());
                self.read_b8(&bufs[KS_SKS].1, &mut tmp[..n]);
                sum = if with_handle { sks_keybag::redact_reply_with_handle(&tmp[..n], declared) } else { sks_keybag::redact_reply(&tmp[..n], declared) };
                tmp.fill(0);
            }
            sum
        }

        /// J35 (allow_sks=26) : instantané d'une réponse EP 0x12 pour l'enregistrement /dev/sep_sks. Hors niveau 26 :
        /// l'instantané brut, inchangé. Niveau 26 : l'instantané brut est EFFACÉ et remplacé par le résumé caviardé
        /// (longueur déclarée, octets lus, non nuls, sha256/8 ; + handle u32 @+0x58 si `with_handle`, create_keybag seul).
        /// J42a : relit la réponse complète de copy_keybag (`declared` octets de B12) et n'en garde que le blob keybag
        /// (`sks_keybag::copy_keybag_blob` : longueur @0x58 cohérente, magic, taille rechargeable). Jamais journalisé
        /// (longueur seulement). Refus = blob vide (sepd enroll refuse alors de poursuivre la persistance).
        fn j42a_keep_keybag(&self, core: &mut Core, declared: usize) {
            core.kb_blob.clear();
            let Some(bufs) = self.ks_ool.as_ref() else { return };
            if declared > core.kb_blob.capacity() || core.kb_blob.resize(declared, 0, GFP_KERNEL).is_err() {
                dev_err!(self.dev, "J42a : réponse copy_keybag de {:#x} o > capacité {:#x} : blob NON gardé\n", declared, core.kb_blob.capacity());
                core.kb_blob.clear();
                return;
            }
            self.read_b8(&bufs[KS_SKS].1, &mut core.kb_blob[..declared]);
            match sks_keybag::copy_keybag_blob(&core.kb_blob[..declared], declared).map(|b| b.len()) {
                Ok(n) => {
                    let off = sks_keybag::OFF_COPY_REPLY_BLOB;
                    core.kb_blob.copy_within(off..off + n, 0);
                    core.kb_blob.truncate(n);
                    dev_warn!(self.dev, "J42a : blob keybag de copy_keybag gardé : {:#x} o (réponse {:#x} o) ; remis à /dev/sep_sks, contenu NON journalisé\n", n, declared);
                }
                Err(e) => {
                    dev_err!(self.dev, "J42a : réponse copy_keybag ({:#x} o) refusée ({}) : blob NON gardé\n", declared, why(&e));
                    core.kb_blob.clear();
                }
            }
        }

        fn ep12_snap(&self, snap: &mut [u8; sks_ipc::OUT_SNAP], w: &Word, with_handle: bool) -> [u8; sks_ipc::OUT_SNAP] {
            if !pinned_pass_level() {
                return *snap;
            }
            snap.fill(0);
            self.redact_b12(usize::from(sks_keybag::reply_word(w).len), with_handle).encode()
        }

        /// Journal de B12 (EP 0x12). Hors niveau 26 : `dump_ool` inchangé. Niveau 26 : JAMAIS d'octets, seulement le
        /// résumé caviardé des `MK_REPLY_MAX` premiers octets (non nuls + sha256/8).
        fn dump_b12(&self, b12: &Ool, label: &str, prefix: &str) {
            if !pinned_pass_level() {
                self.dump_ool(b12, label, prefix);
                return;
            }
            let _ = b12;
            let sum = self.redact_b12(sks_keybag::MK_REPLY_MAX, false);
            dev_info!(self.dev, "{}{} : B12 CAVIARDÉ : {} o lus, {} non nuls, sha256[0..8] {:02x?}\n", prefix, label, sum.len, sum.nonzero, sum.sha8);
        }

        fn read_b8(&self, b8: &Ool, dst: &mut [u8]) {
            dma_rmb();
            let n = dst.len().min(b8.len());
            // SAFETY: `b8` est une allocation cohérente de SBIO_OOL_SIZE octets, vivante (tenue par `self`) ; on lit
            // `n <= b8.len()` octets. Le SEP peut la réécrire : instantané octet par octet en volatile, jamais
            // interprété par le noyau (remis tel quel au démon).
            unsafe {
                let src = b8.as_ptr().cast::<u8>();
                for (i, x) in dst[..n].iter_mut().enumerate() {
                    *x = core::ptr::read_volatile(src.add(i));
                }
            }
        }

        /// Lit `dst.len()` octets de B8 à partir de l'offset `off` (diagnostic : code d'erreur GT à +0x10). Ne lit rien
        /// si `off + dst.len()` dépasse B8.
        fn read_b8_at(&self, b8: &Ool, off: usize, dst: &mut [u8]) {
            dma_rmb();
            if off.checked_add(dst.len()).is_none_or(|e| e > b8.len()) {
                return;
            }
            // SAFETY: `off + dst.len() <= b8.len()` (contrôlé) ; `b8` vivant. Lecture volatile, jamais interprétée.
            unsafe {
                let src = b8.as_ptr().cast::<u8>();
                for (i, x) in dst.iter_mut().enumerate() {
                    *x = core::ptr::read_volatile(src.add(off + i));
                }
            }
        }

        /// Longueur de l'instantané de B8 (en-tête gt lu d'abord, `sbio_gate::snapshot_len`).
        fn b8_snap_len(&self, b8: &Ool) -> usize {
            let mut hdr = [0u8; OOL_HDR];
            self.read_b8(b8, &mut hdr);
            sbio_gate::snapshot_len(&hdr).min(b8.len())
        }

        /// Réponse au 0x03 (E-ENROLL-START) : le 1er mot sbio non-notification après `> fc 0x03`, quel qu'il soit
        /// (TAG/TYPE/DATA), est LA réponse. Instantané brut de B8 dans `relay.buf`, compteur GT contrôlé pour le journal
        /// seulement, puis passage en écoute. Jamais de `> fe`, jamais de Halted ici.
        fn on_bio_answer(&self, core: &mut Core, w: Word, raw: u64) {
            if let Err(f) = core.relay.counter.check(&Msg::new(0, Dir::ToAp, w)) {
                dev_warn!(self.dev, "sbio 0x03 : la réponse viole la règle du compteur GT ({:?}) : journalisé, pas de Halted\n", f);
            }
            let Some((_, b8)) = self.sbio_ool.as_ref() else {
                return self.halt(core, "sbio : B8 absent", Some(raw));
            };
            let n = self.b8_snap_len(b8);
            core.relay.buf.clear();
            if n > core.relay.buf.capacity() || core.relay.buf.resize(n, 0, GFP_KERNEL).is_err() {
                return self.halt(core, "sbio : tampon de réponse trop petit (0x03)", Some(raw));
            }
            self.read_b8(b8, &mut core.relay.buf);
            let ack = sbio_gate::is_plain_ack(w.tag, w.ty, w.param, w.data, &core.relay.buf);
            // Dedicated verdict of the 0x03: the GT type byte (w.tag) says 0xfc (ack = the SEP enters enroll mode) vs
            // 0xff (GT error = refusal, the u32 code at OOL +0x10, `docs/biometrickit_protocol.md` §c). This is the
            // authoritative read of the J26 probe; the demon only relays. Nothing else is ever sent (no finger).
            let reply = sbio_gate::decode_enroll_reply(w.tag, &core.relay.buf);
            self.dump_b8(b8, "B8 à la réponse au 0x03");
            dev_warn!(
                self.dev,
                "sbio E-ENROLL-START < TAG {:#04x} TYPE {:#04x} PARAM {:#04x} DATA {:#010x} : {} (B8 : {} o remis au démon)\n",
                w.tag, w.ty, w.param, w.data, if ack { "ACK vide (forme attendue)" } else { "réponse NON conforme à un ack vide" }, n
            );
            match reply {
                sbio_gate::EnrollReply::Ack => dev_warn!(
                    self.dev,
                    "VERDICT sbio 0x03 (bio level {}) : ACCEPTÉ (ack 0xfc) — le SEP entre en mode enrôlement sous notre keybag natif ; ÉCOUTE seule désormais, AUCUN doigt attendu\n",
                    param_sbio_bio()
                ),
                sbio_gate::EnrollReply::Error(code) => dev_warn!(
                    self.dev,
                    "VERDICT sbio 0x03 (bio level {}) : REFUSÉ (erreur GT 0xff) code={:#010x} — gate d'autorisation côté capteur (CredentialSet/ACM) ; ÉCOUTE seule, AUCUN doigt attendu\n",
                    param_sbio_bio(), code
                ),
                sbio_gate::EnrollReply::NonConforming(t) => dev_warn!(
                    self.dev,
                    "VERDICT sbio 0x03 (bio level {}) : réponse NON conforme (TAG {:#04x}, ni ack 0xfc ni erreur 0xff) ; ÉCOUTE seule, AUCUN doigt attendu\n",
                    param_sbio_bio(), t
                ),
            }
            if j41_level() && reply == sbio_gate::EnrollReply::Ack {
                // J41 : au lieu de l'écoute seule, la porte d'enrôlement s'ouvre (captures, puis passes de match uid 1000).
                core.relay.j41 = Some(if j42a_level() { sbio_gate::J41Gate::new_j42a(sbio_gate::J36_ENROLL_UID) } else { sbio_gate::J41Gate::new(sbio_gate::J36_ENROLL_UID) });
                dev_warn!(self.dev, "J41 : PORTE D'ENRÔLEMENT OUVERTE (uid {}) : captures 0x23 0x06 0x65 0x07 0x28 [0x08] 0x22 jusqu'à « complete » (au plus {}), puis au plus {} passes de match, puis 0x0b ; jamais 0x27/0x6c/0x37/0x54/0x70\n",
                          sbio_gate::J36_ENROLL_UID, sbio_gate::J41_MAX_ATTEMPTS, sbio_gate::J41_MAX_PASSES);
            } else {
                core.relay.listen = true;
            }
            if let Some(t) = core.relay.txn.as_mut() {
                t.done = true;
                t.got = n;
                t.last = w;
            }
        }

        /// Écoute (après le 0x03) : tout mot sbio non-notification est mis en file avec l'instantané de B8, jamais
        /// répondu, jamais de Halted (file pleine : perdu et compté).
        fn on_listen(&self, core: &mut Core, w: Word, raw: u64) {
            let r = &mut core.relay;
            r.spont_seen = r.spont_seen.saturating_add(1);
            let k = r.spont_seen;
            let Some((_, b8)) = self.sbio_ool.as_ref() else {
                dev_warn!(self.dev, "sbio écoute : B8 absent, mot {:#018x} non copié\n", raw);
                return;
            };
            if r.n_spont >= SPONT_LEN || r.spont_buf.len() < SPONT_LEN * SBIO_OOL_SIZE {
                r.spont_dropped = r.spont_dropped.saturating_add(1);
                dev_warn!(self.dev, "sbio écoute : mot spontané n°{} perdu (file pleine, {} perdu(s)) : {:#018x}\n", k, r.spont_dropped, raw);
                return;
            }
            let slot = (r.spont_head + r.n_spont) % SPONT_LEN;
            let n = self.b8_snap_len(b8);
            let base = slot * SBIO_OOL_SIZE;
            self.read_b8(b8, &mut core.relay.spont_buf[base..base + n]);
            let r = &mut core.relay;
            r.spont[slot] = (w, n);
            r.n_spont += 1;
            if k <= SPONT_LOG_LIMIT {
                dev_warn!(
                    self.dev,
                    "sbio écoute : mot spontané n°{} < TAG {:#04x} TYPE {:#04x} PARAM {:#04x} DATA {:#010x} ({:#018x}) : NON répondu ; B8 {} o remis au démon\n",
                    k, w.tag, w.ty, w.param, w.data, raw, n
                );
                self.dump_b8(b8, "B8 au mot spontané");
            }
        }

        /// Requête du SEP sur `xarm`. Sans allow_xart : seule la 1re (0x0e) est admise, journalisée sans réponse.
        /// Avec : contrôle du TYPE, copie de B si la requête en porte, mise en file pour le démon.
        fn on_xarm(&self, core: &mut Core, w: Word, raw: u64) {
            if !param_allow_xart() {
                if w.tag == XARM_FIRST_TAG && w.ty == XARM_FIRST_TYPE {
                    dev_info!(self.dev, "xarm (EP {:#04x}) : 1re requête TYPE 0x0e reçue, NON servie (allow_xart=0)\n", w.ep);
                } else {
                    self.halt(core, "requête xarm alors que allow_xart=0", Some(raw));
                }
                return;
            }
            if w.ep != EP_XART {
                return self.halt(core, "xarm annoncé ailleurs qu'en 0x13", Some(raw));
            }
            if is_save(w.ty) && j40_level() {
                // J40 : fenêtre propre (verify_secret 0x7c PARAM 0 de notre keybag) et budget ; la fenêtre uid 501 de
                // mk27-mk30 ne s'applique pas. Hors fenêtre ou au-delà du budget : Halted SANS ACK (rien remis au démon).
                match j40_save_admit(core.j40_window, core.save_seen, j40_budget()) {
                    J40Save::Queue => {}
                    J40Save::HaltEarly => {
                        return self.halt(core, "J40 : SAVE xART reçu AVANT le verify_secret 0x7c PARAM 0 de notre keybag (fenêtre d'ACK fermée) : pas d'ACK, arrêt (fail-closed)", Some(raw));
                    }
                    J40Save::HaltBudget => {
                        return self.halt(core, if j41_level() { "J40 : budget de SAVE atteint (J41_MAX_SAVES = 24 remis au démon) : pas d'ACK pour celui-ci, arrêt (fail-closed)" } else { "J40 : budget de SAVE atteint (J40_MAX_SAVES = 8 remis au démon) : pas d'ACK pour celui-ci, arrêt (fail-closed)" }, Some(raw));
                    }
                }
            }
            if is_save(w.ty) {
                match save_action(param_allow_save_ack(), param_save_policy(), core.save_deferred) {
                    // xart_save_policy=2 : aucun ACK avant que le SEP ait annoncé lockState uid 501 = 0x02xx. Un SAVE plus
                    // tôt (dès fetch_master, avant la catacombe ou la chaîne keybag) = époque périmée : l'acquitter
                    // brûlerait l'époque macOS pour rien → Halted SANS ACK, comme en save_ack=0.
                    SaveAction::Queue if !j40_level() && !save_window_ok(param_save_policy(), core.relay.unlocked501) => {
                        return self.halt(core, "SAVE xART reçu AVANT lockState uid du match = 0x02xx (xart_save_policy=2) : époque périmée ou chaîne incomplète, pas d'ACK, arrêt (fail-closed)", Some(raw));
                    }
                    SaveAction::Queue => {}
                    SaveAction::Halt => {
                        return self.halt(core, "SAVE xART reçu et allow_xart_save_ack=0 : pas d'ACK, arrêt (fail-closed)", Some(raw));
                    }
                    SaveAction::HaltCap => {
                        return self.halt(core, "SAVE xART reçu, plafond de SAVE différés atteint (xart_save_policy=1) : pas d'ACK, arrêt (fail-closed)", Some(raw));
                    }
                    SaveAction::Defer => return self.defer_save(core, w, raw),
                }
            }
            let blen = match request_b_len(&w) {
                Ok(n) => n,
                Err(e) => return self.halt(core, why(&e), Some(raw)),
            };
            if !core.xart_open && w.ty != OP_FWBOOT {
                return self.halt(core, "requête xarm autre que 0x0e avant l'ouverture des tampons", Some(raw));
            }
            if core.n_pend >= PEND_LEN {
                return self.halt(core, "trop de requêtes xarm en attente", Some(raw));
            }
            let seq = core.next_seq;
            if blen > 0 {
                if core.b_owner.is_some() {
                    return self.halt(core, "deux requêtes à tampon B en attente (B écrasé)", Some(raw));
                }
                let Some((_, b)) = self.ool.as_ref() else {
                    return self.halt(core, "tampon B absent", Some(raw));
                };
                core.bsnap.clear();
                if blen > b.len() || core.bsnap.resize(blen, 0, GFP_KERNEL).is_err() {
                    return self.halt(core, "copie de B impossible", Some(raw));
                }
                dma_rmb();
                // SAFETY: `b` est une allocation cohérente de `b.len()` octets, vivante (tenue par `self`) ;
                // `bsnap` a `blen <= b.len()` octets. Le SEP a écrit B avant d'envoyer la requête et ne le
                // réécrit qu'après notre réponse (protocole, une seule requête à B en attente, contrôlé ci-dessus).
                unsafe { core::ptr::copy_nonoverlapping(b.as_ptr().cast::<u8>(), core.bsnap.as_mut_ptr(), blen) };
                core.b_owner = Some(seq);
            }
            core.next_seq = seq.wrapping_add(1);
            let n = core.n_pend;
            core.pend[n] = Some(Pending { seq, w, delivered: false });
            core.n_pend += 1;
            dev_info!(
                self.dev,
                "xarm < seq {} TAG {:#04x} TYPE {:#04x} PARAM {:#04x} DATA {:#010x} (B {} o)\n",
                seq, w.tag, w.ty, w.param, w.data, blen
            );
            if is_save(w.ty) {
                self.log_save_received(core, seq, w, raw, blen);
            }
            if core.save_deferred != 0 {
                dev_info!(self.dev, "xarm : requête seq {} reçue APRÈS {} SAVE différé(s) non acquitté(s) ; servie normalement par le démon (lecture seule)\n", seq, core.save_deferred);
            }
        }

        /// SAVE admis (allow_xart_save_ack=1) et mis en file pour le démon : journal du mot, du sélecteur, de la longueur
        /// et du sha256/8 de la copie de B13 (`bsnap`, celle que le démon persistera), jamais des octets. Rang gardé pour
        /// la ligne de l'ACK.
        #[inline(never)]
        fn log_save_received(&self, core: &mut Core, seq: u32, w: Word, raw: u64, blen: usize) {
            let mut h = crate::hash::Sha256::new();
            h.update(&core.bsnap[..blen.min(core.bsnap.len())]);
            let d = h.finalize();
            let mut s8 = [0u8; 8];
            s8.copy_from_slice(&d[..8]);
            core.save_seen = core.save_seen.saturating_add(1);
            core.save_sum = Some((seq, blen, s8));
            let sel = selector(w.data);
            let kind = if !matches!(w.ty, OP_SAVE_XART) {
                "SAVE locker"
            } else if sel & 1 != 0 {
                "SAVE master SEP-xART"
            } else {
                "SAVE master USER-xART"
            };
            dev_warn!(
                self.dev,
                "SAVE xART REÇU #{} : seq {} mot {:#018x} = TAG {:#04x} TYPE {:#04x} ({}) PARAM {:#04x} DATA {:#010x} ; sélecteur {:#04x} (DATA & 0xffff = {:#06x}) ; longueur déclarée {} o ; B13 {} o, sha256[0..8] {:02x?} ; remis au démon (persistance PUIS ACK ; xart_save_policy={})\n",
                core.save_seen, seq, raw, w.tag, w.ty, kind, w.param, w.data, sel, w.data & 0xffff, declen(&w), blen, &s8, param_save_policy()
            );
        }

        /// Résumé non secret de la réponse au 0x09, écrit dans dmesg par le work dès qu'elle est complète (donc AVANT
        /// tout mot suivant du SEP, y compris un mot inattendu qui ferait Halted) : TAG, longueur, uid à +0x00 seulement
        /// si la réponse a la taille de match_info_t, le reste en longueur + sha256/8. `code` = code d'erreur GT (OOL
        /// +0x10) pour un TAG 0xff.
        #[inline(never)]
        fn log_match_verdict(&self, core: &mut Core, w: Word, n: usize, code: Option<u32>) {
            core.verdict_logged = core.verdict_logged.saturating_add(1);
            if multi_pass() {
                self.pass_after_verdict(core);
            }
            if core.x2c.is_some() {
                // Seul l'uid sort de la réponse ; l'identité du gabarit n'est que comparée à zéro.
                let seen = match sbio_gate::decode_match_info(&core.relay.buf[..n.min(core.relay.buf.len())]) {
                    sbio_gate::MatchVerdict::Match { uid } if code.is_none() => X2cSeen::Match(uid),
                    sbio_gate::MatchVerdict::NoMatch if code.is_none() => X2cSeen::NoMatch,
                    _ => X2cSeen::Other,
                };
                if let Some(x) = core.x2c.as_mut() {
                    x.gate.pass_seen(seen);
                }
            }
            let lock = core.relay.lock501;
            if let Some(c) = code {
                dev_warn!(
                    self.dev,
                    "VERDICT 0x09 : TAG {:#04x} (erreur GT) longueur 0 o ; code {:#010x} à OOL +0x10 ; lockState uid du match {:04x?} ; {} SAVE reçu(s), {} acquitté(s)\n",
                    w.tag, c, lock, core.save_seen, core.nsave
                );
                return;
            }
            let sm = sbio_gate::summarize_match_reply(&core.relay.buf[..n.min(core.relay.buf.len())]);
            let uid_txt = match sm.uid {
                Some(LOCK_UID_501) => "MATCH uid 501",
                Some(sbio_gate::J36_ENROLL_UID) => "MATCH uid 1000 (natif)",
                Some(sbio_gate::MATCH_NO_MATCH_UID) => "doigt NON reconnu",
                _ => "uid inattendu",
            };
            match sm.uid {
                Some(uid) => dev_warn!(
                    self.dev,
                    "VERDICT 0x09 : TAG {:#04x} longueur {} o (match_info_t {:#x}) ; uid +0x00 = {:#010x} ({}) ; reste {} o sha256[0..8] {:02x?} ; lockState uid du match {:04x?} ; {} SAVE reçu(s), {} acquitté(s)\n",
                    w.tag, sm.len, sm.len, uid, uid_txt, sm.rest_len, &sm.rest_sha8, lock, core.save_seen, core.nsave
                ),
                None => dev_warn!(
                    self.dev,
                    "VERDICT 0x09 : TAG {:#04x} longueur {} o (PAS un match_info_t 0xca2) ; contenu {} o sha256[0..8] {:02x?} ; lockState uid du match {:04x?} ; {} SAVE reçu(s), {} acquitté(s)\n",
                    w.tag, sm.len, sm.rest_len, &sm.rest_sha8, lock, core.save_seen, core.nsave
                ),
            }
        }

        /// mk28 : la passe courante a rendu sa réponse au `0x09` → la fin de passe s'ouvre. Journalise le rang de la passe
        /// et les SAVE reçus / acquittés depuis son `0x23` ; ferme les passes suivantes si le lockState ne les permet plus.
        #[inline(never)]
        fn pass_after_verdict(&self, core: &mut Core) {
            let (rx0, ack0) = core.relay.pass_save0;
            core.relay.pass_verdict = true;
            core.relay.tail = 0;
            dev_warn!(
                self.dev,
                "PASSE {}/{} : réponse au 0x09 reçue (ligne VERDICT 0x09 suivante) ; depuis le 0x23 de cette passe : {} SAVE reçu(s), {} acquitté(s) ; lockState uid du match {:04x?}\n",
                core.relay.pass_no, param_match_passes(), core.save_seen.saturating_sub(rx0), core.nsave.saturating_sub(ack0), core.relay.lock501
            );
            if !core.relay.passes_closed {
                if let Err(why) = sbio_gate::pass_lock_ok(core.relay.lock501) {
                    core.relay.passes_closed = true;
                    dev_warn!(self.dev, "PASSES FERMÉES au verdict de la passe {} : {} ; plus aucune passe de match ne sera admise dans cette session\n", core.relay.pass_no, why);
                }
            }
        }

        /// xart_save_policy=1 : SAVE reçu, NI acquitté NI répondu. Rien n'est envoyé au SEP, la requête n'entre pas dans
        /// la file du démon (`sepd` ne la voit pas : rien n'est persisté), B13 n'est pas copié (`bsnap`/`b_owner` intacts,
        /// donc les FETCH suivants restent servis). Journal : mot, sélecteur, longueur déclarée, longueur + sha256/8 de
        /// B13 (jamais les octets), compteur. Longueur hors B ou tampons non ouverts → Halted comme pour toute requête.
        #[inline(never)]
        fn defer_save(&self, core: &mut Core, w: Word, raw: u64) {
            let blen = match request_b_len(&w) {
                Ok(n) => n,
                Err(e) => return self.halt(core, why(&e), Some(raw)),
            };
            if !core.xart_open {
                return self.halt(core, "requête xarm autre que 0x0e avant l'ouverture des tampons", Some(raw));
            }
            let Some((_, b)) = self.ool.as_ref() else {
                return self.halt(core, "tampon B absent", Some(raw));
            };
            if blen > b.len() {
                return self.halt(core, "SAVE différé : longueur déclarée hors de B", Some(raw));
            }
            // Condensé de B13 par blocs de 64 o lus en volatile ; le bloc de pile est effacé, rien n'est gardé.
            let mut h = crate::hash::Sha256::new();
            let mut blk = [0u8; 64];
            let mut nz = 0usize;
            dma_rmb();
            let mut off = 0;
            while off < blen {
                let n = (blen - off).min(blk.len());
                // SAFETY: `b` est une allocation cohérente de `b.len()` octets, vivante (tenue par `self`) ;
                // `off + n <= blen <= b.len()` (contrôlé ci-dessus). Le SEP peut réécrire B : lecture volatile octet par
                // octet (instantané sans garantie de cohérence, condensé de diagnostic seulement).
                unsafe {
                    let src = b.as_ptr().cast::<u8>();
                    for (i, x) in blk[..n].iter_mut().enumerate() {
                        *x = core::ptr::read_volatile(src.add(off + i));
                    }
                }
                nz += blk[..n].iter().filter(|&&x| x != 0).count();
                h.update(&blk[..n]);
                off += n;
            }
            blk.fill(0);
            let d = h.finalize();
            core.save_deferred += 1;
            let sel = selector(w.data);
            let kind = if matches!(w.ty, OP_SAVE_XART) { "SAVE master" } else { "SAVE locker" };
            dev_warn!(
                self.dev,
                "SAVE xART DIFFÉRÉ #{}/{} : mot {:#018x} = TAG {:#04x} TYPE {:#04x} ({}) PARAM {:#04x} DATA {:#010x} ; sélecteur {:#04x} (DATA & 0xffff = {:#06x}) ; longueur déclarée {} o ; B13 NON copié, NON remis au démon : {} o lus, {} non nuls, sha256[0..8] {:02x?} ; NI ACK NI réponse, pas de Halted (xart_save_policy=1) ; {} requête(s) 0x13 en file\n",
                core.save_deferred, MAX_DEFERRED_SAVES, raw, w.tag, w.ty,
                kind,
                w.param, w.data, sel, w.data & 0xffff, declen(&w), blen, nz, &d[..8], core.n_pend
            );
        }

        /// Envoi après le boot : CNTL (TYPE de la liste fermée) ou xarm une fois ouvert ; rien d'autre.
        /// Appelé avec `core` verrouillé (ordre des verrous : core puis tx). Refus ou erreur → Halted.
        fn send_running(&self, core: &mut Core, w: Word, what: &'static str) -> Result {
            // skdl (0x17) stays FORBIDDEN on every level (no ping is ever sent). scrd (0x0a) is forbidden too EXCEPT
            // the single armed J20-A ContextCreate word (handled by the `EP_SCRD` arm below, gated to allow_sks=12
            // only); on every other level the `EP_SCRD` arm is false → halt, so the "jamais rien vers scrd" invariant
            // holds everywhere else (fail-closed, defence in depth).
            let allowed = core.state == State::Running
                && param_allow_xart()
                && w.ep != EP_SKDL
                && match w.ep {
                    // CNTL PARAM 0x08 (tampons de sbio) : seulement pendant l'ouverture de sbio, TYPE 0x02-0x05.
                    discovery::EP_CNTL if w.param == EP_SBIO => {
                        param_allow_sbio()
                            && core.sbio == SbioPhase::Opening
                            && matches!(w.ty, CNTL_SET_A_IOVA | CNTL_SET_B_IOVA | CNTL_SET_A_SIZE | CNTL_SET_B_SIZE)
                    }
                    // CNTL PARAM 0x17/0x12/0x0a (J7a) : seulement l'EP en cours d'ouverture, et exactement le mot suivant
                    // des 4 de `ks_gate::open_steps` (TYPE, PARAM, DATA = taille ou IOVA de NOS tampons), une fois chacun.
                    discovery::EP_CNTL if ks_gate::ks_index(w.param).is_some() => {
                        param_allow_sks() != 0
                            && core.ks_opening == Some(w.param)
                            && core.ks_gate.admit(w.ty, w.param, w.data)
                    }
                    // Autres CNTL : SECMODE (PARAM 0, DATA 0) et tampons PARAM 0x13 seulement avant la fin de
                    // l'ouverture de 0x13 ; 0x12 (pong) PARAM 0 DATA 0.
                    discovery::EP_CNTL => match w.ty {
                        CNTL_SECMODE => w.param == 0 && w.data == 0 && !core.xart_open,
                        CNTL_SET_A_IOVA | CNTL_SET_B_IOVA | CNTL_SET_A_SIZE | CNTL_SET_B_SIZE => {
                            w.param == EP_XART && !core.xart_open
                        }
                        CNTL_PONG => w.param == 0 && w.data == 0,
                        _ => false,
                    },
                    // sbio : phase Open → exactement `TAG 0xfc TYPE 0x73 PARAM 0 DATA 0`, une seule fois (→ HelloSent) ;
                    // phase Relay → `> fc` de la commande en vol (DATA 0, une fois), `> fe` demandé (DATA nfd << 16), ou
                    // pour la seule étape `frag_in` (0x5b) `> fd` du fragment suivant après un `< fe` (DATA k << 16).
                    EP_SBIO if param_allow_sbio() => match core.sbio {
                        SbioPhase::Open => {
                            let ok = (w.tag, w.ty, w.param, w.data) == (GT_TAG_CMD, SBIO_OP_HELLO, 0, 0);
                            if ok {
                                core.sbio = SbioPhase::HelloSent;
                            }
                            ok
                        }
                        SbioPhase::Relay => {
                            param_allow_relay()
                                && core.relay.txn.as_ref().is_some_and(|t| {
                                    w.ty == t.step.op
                                        && w.param == 0
                                        && ((w.tag == GT_TAG_CMD && w.data == 0 && !t.sent)
                                            || (w.tag == gt::TAG_FE && t.want_more && w.data == u32::from(t.nfd) << 16)
                                            || (w.tag == gt::TAG_FD
                                                && t.step.frag_in
                                                && t.want_next
                                                && t.sent_in < t.frags_in
                                                && w.data == (t.sent_in as u32) << 16))
                                })
                        }
                        _ => false,
                    },
                    EP_SBIO => false,
                    // sks (J9a/J9b) : exactement le get_capabilities (`TAG 0x4d TYPE 0x01 DATA 0x00640000`) quand sa porte
                    // est armée (allow_sks >= 2), OU le set_env (`TAG 0x2a TYPE 0x02 DATA 0x04700000`) quand la sienne est
                    // armée (allow_sks = 3) ; chacun une fois par boot, seulement quand le fil du probe a armé la porte
                    // (requête validée et copiée dans A12). Rien d'autre vers 0x12.
                    EP_SKS => {
                        (param_allow_sks() >= 2 && core.sks_gc == GcPhase::ReqReady && core.ks_open[KS_SKS] && core.sks_gate.admit(&w))
                            || (param_allow_sks() >= 3 && core.sks_se == SePhase::ReqReady && core.ks_open[KS_SKS] && core.sks_se_gate.admit(&w))
                            || (param_allow_sks() == 4 && core.sks_ndk == NdkPhase::ReqReady && core.ks_open[KS_SKS] && core.sks_ndk_gate.admit(&w))
                            || ((param_allow_sks() == 5 || sks_full_identity() || setpass_level()) && core.sks_ckb == CkbPhase::ReqReady && core.ks_open[KS_SKS] && core.sks_ckb_gate.admit(&w))
                            || (param_allow_sks() == 8 && core.sks_ckb == CkbPhase::ReqReady && core.ks_open[KS_SKS] && core.sks_ckb_sweep_gate.admit(&w))
                            || ((param_allow_sks() == 5 || param_allow_sks() == 7) && core.sks_mskb == MskbPhase::ReqReady && core.ks_open[KS_SKS] && core.sks_mskb_gate.admit(&w))
                            || (param_allow_sks() == 6 && core.sks_mskb == MskbPhase::ReqReady && core.ks_open[KS_SKS] && core.sks_mskb_std_gate.admit(&w))
                            || (sks_full_identity() && core.sks_copy == CopyPhase::ReqReady && core.ks_open[KS_SKS] && core.sks_copy_gate.admit(&w))
                            || (sks_full_identity() && core.sks_mskb == MskbPhase::ReqReady && core.ks_open[KS_SKS] && core.sks_mskb_copy_gate.admit(&w))
                            || (param_allow_sks() == 7 && core.sks_lkb == LkbPhase::ReqReady && core.ks_open[KS_SKS] && core.sks_lkb_gate.admit(&w))
                            // J19-A2 / J21 : change_secret (TYPE 0x06). J19 A1/A2/J21 : change_lock_state (TYPE 6 ou 7).
                            || ((cs_level() || setpass_level()) && core.sks_cs == CsPhase::ReqReady && core.ks_open[KS_SKS] && core.sks_cs_gate.admit(&w))
                            || (sks_unlock_level() && core.sks_cls == ClsPhase::ReqReady && core.ks_open[KS_SKS] && core.sks_cls_gate.admit(&w))
                            // J21 phase 1 / J27 : verify_secret (TYPE 8 en J21, 5 en J27), après change_secret/unlock. EP 0x12 épinglé, UN mot armé.
                            || ((enroll_level() || setpass_level()) && core.sks_vs == VsPhase::ReqReady && core.ks_open[KS_SKS] && core.sks_vs_gate.admit(&w))
                            // J24 : kc_wrap (TYPE 7), après l'unlock A1. EP 0x12 épinglé, UN mot armé.
                            || (kcwrap_level() && core.sks_kcw == KcwPhase::ReqReady && core.ks_open[KS_SKS] && core.sks_kcw_gate.admit(&w))
                            // J25 : kc_unwrap (TYPE 8), CHAÎNÉ après un kc_wrap accepté. EP 0x12 épinglé, UN mot armé.
                            || (roundtrip_level() && core.sks_kcu == KcuPhase::ReqReady && core.ks_open[KS_SKS] && core.sks_kcu_gate.admit(&w))
                            // J29 : load_keybag d'import (TYPE 3) puis fv_unwrap_vek (TYPE 4). EP 0x12 épinglé, UN mot armé chacun.
                            || (import_level() && core.sks_imp_lkb == ImpLkbPhase::ReqReady && core.ks_open[KS_SKS] && core.sks_imp_lkb_gate.admit(&w))
                            || (import_level() && core.sks_fv == FvPhase::ReqReady && core.ks_open[KS_SKS] && core.sks_fv_gate.admit(&w))
                            || (mediakey_level() && core.sks_media == MediaPhase::ReqReady && core.ks_open[KS_SKS] && core.sks_media_gate.admit(&w))
                            // allow_sks=25 : la trame courante de la chaîne keybag. EP 0x12 épinglé, UN mot armé par trame.
                            || (kbchain_enabled() && core.kbc == KbcPhase::ReqReady && core.ks_open[KS_SKS] && {
                                let i = core.kbc_idx.min(sks_keybag::KBC_STEPS - 1);
                                core.kbc_gate[i].admit(&w)
                            })
                            // X2-A (allow_sks=35 seul) : une trame 0x22, chaîne keybag COMPLÈTE, UN mot armé par trame.
                            || (x2a_level() && core.kbc_done && core.kbc_ok == sks_keybag::KBC_STEPS && core.ks_open[KS_SKS]
                                && core.x2a.as_mut().is_some_and(|x| x.gate.admit(&w)))
                            // X2-B (allow_sks=36 seul) : la trame 0x22 ou le 0x8c du pas en cours, UN mot armé par trame.
                            || (x2b_level() && core.kbc_done && core.kbc_ok == sks_keybag::KBC_STEPS && core.ks_open[KS_SKS]
                                && core.x2b.as_mut().is_some_and(|x| x.gate.admit(&w)))
                            // X2-C (allow_sks=37 seul) : la trame 0x22 du pas en cours, UN mot armé par trame.
                            || (x2c_level() && core.kbc_done && core.kbc_ok == sks_keybag::KBC_STEPS && core.ks_open[KS_SKS]
                                && core.x2c.as_mut().is_some_and(|x| x.gate.admit(&w)))
                    }
                    // J20-A (allow_sks=12) : scrd INIT puis ContextCreate. La SEULE porte qui admet un mot vers EP 0x0a.
                    // Elle n'accepte QUE le mot exact armé (`scrd_gate.admit`, EP 0x0a hard-pinné + budget 2 max : init
                    // puis create), une fois chacun, sous allow_sks=12, et seulement si scrd est ouvert et la phase
                    // courante arme un mot (`InitReqReady` ou `CtxReqReady`). En dehors de ce chemin (tout autre niveau,
                    // tout autre mot), cette branche est fausse → halt (fail-closed).
                    // J38 (allow_sks=29) : en plus, les 4 opérations VerifyPolicy/ExternalizeContext, une à la fois, chacune
                    // armée dans la MÊME porte (budget 6 en tout à ce niveau, 2 ailleurs).
                    EP_SCRD => {
                        ((scrd_context_level() || x2b_level())
                            && matches!(core.scrd_ctx, ScrdPhase::InitReqReady | ScrdPhase::CtxReqReady)
                            && core.ks_open[KS_SCRD]
                            && core.scrd_gate.admit(&w))
                            || (scrd_ops()
                                && core.scrd_ctx == ScrdPhase::Done
                                && core.j38_phase == J38Phase::ReqReady
                                && core.ks_open[KS_SCRD]
                                && core.scrd_gate.admit(&w))
                            // X2-C (allow_sks=37 seul) : la commande du pas en cours, budget de 9 mots dans `x2c_gate`.
                            || (x2c_level() && core.kbc_done && core.kbc_ok == sks_keybag::KBC_STEPS && core.ks_open[KS_SCRD]
                                && core.x2c.as_mut().is_some_and(|x| x.gate.admit(&w)))
                    }
                    ep => core.xarm == Some(ep) && core.xart_open,
                };
            if !allowed {
                self.halt(core, "envoi refusé par la porte (bug)", Some(w.encode()));
                return Err(EIO);
            }
            let raw = w.encode();
            let r = match self.tx.lock().as_ref() {
                Some(m) => m.send(Message { msg0: raw, msg1: 0 }, false),
                None => Err(EIO),
            };
            match r {
                Ok(()) => {
                    dev_info!(self.dev, "> {} : {:#018x}\n", what, raw);
                    Ok(())
                }
                Err(e) => {
                    self.halt(core, "erreur d'envoi mailbox", Some(raw));
                    Err(e)
                }
            }
        }

        /// Ouverture de l'EP 0x13 : SECMODE puis A taille/adresse, B taille/adresse (PARAM = EP), chacun attendant
        /// son ack CNTL (même TAG). Séquence de `pending/sep_native_persist.sh`.
        fn open_xart(&self) -> Result {
            let Some((a, b)) = self.ool.as_ref() else { return Err(EINVAL) };
            let (Some(ia), Some(ib)) = (iova_page(a.dma_address()), iova_page(b.dma_address())) else {
                dev_err!(self.dev, "IOVA A/B inutilisables : 0x13 non ouvert (rien envoyé)\n");
                return Err(EINVAL);
            };
            let size = OOL_SIZE as u32;
            let mut core = self.core.lock();
            if core.state != State::Running {
                return Err(EIO);
            }
            if core.ep_by_name(b"xarm") != Some(EP_XART) {
                dev_err!(self.dev, "xarm non annoncé en 0x13 : 0x13 non ouvert (rien envoyé)\n");
                return Err(ENODEV);
            }
            core.xarm = Some(EP_XART);
            dev_info!(self.dev, "ouverture 0x13 : A IOVA {:#x}, B IOVA {:#x}, {:#x} o chacun\n", a.dma_address(), b.dma_address(), size);
            dma_wmb();
            let steps: [(u8, u8, u32, &'static str); 5] = [
                (CNTL_SECMODE, 0, 0, "CNTL SECMODE"),
                (CNTL_SET_A_SIZE, EP_XART, size, "CNTL A taille"),
                (CNTL_SET_A_IOVA, EP_XART, ia, "CNTL A adresse"),
                (CNTL_SET_B_SIZE, EP_XART, size, "CNTL B taille"),
                (CNTL_SET_B_IOVA, EP_XART, ib, "CNTL B adresse"),
            ];
            self.cntl_steps(&mut core, &steps, "pas d'ack CNTL à l'ouverture de 0x13", "signal reçu pendant l'ouverture de 0x13")?;
            core.xart_open = true;
            core.xart_last = Some(Instant::now());
            dev_info!(self.dev, "0x13 ouvert ; requêtes en attente : {}\n", core.n_pend);
            Ok(())
        }

        /// Envoie des CNTL `(TYPE, PARAM, DATA, libellé)` un par un, TAG 1..8 en boucle, chacun attendant son ack
        /// `< TYPE 0x01` de même TAG (5 s). Timeout ou signal → Halted.
        fn cntl_steps(
            &self,
            core: &mut MutexGuard<'_, Core>,
            steps: &[(u8, u8, u32, &'static str)],
            on_timeout: &'static str,
            on_signal: &'static str,
        ) -> Result {
            for &(ty, param, d, what) in steps {
                core.cntl_tag = core.cntl_tag % 8 + 1;
                let tag = core.cntl_tag;
                core.cntl_wait = Some(tag);
                self.send_running(core, Word::new(discovery::EP_CNTL, tag, ty, param, d), what)?;
                let mut left = msecs_to_jiffies(CNTL_ACK_TIMEOUT_MS);
                while core.cntl_wait.is_some() {
                    if core.state == State::Halted {
                        return Err(EIO);
                    }
                    match self.cv.wait_interruptible_timeout(core, left) {
                        CondVarTimeoutResult::Woken { jiffies } => left = jiffies,
                        CondVarTimeoutResult::Timeout => {
                            self.halt(core, on_timeout, None);
                            return Err(ETIMEDOUT);
                        }
                        CondVarTimeoutResult::Signal { .. } => {
                            self.halt(core, on_signal, None);
                            return Err(EINTR);
                        }
                    }
                }
            }
            Ok(())
        }

        /// Attend `sbio` annoncé en 0x08 et, selon `quiet`, le xART calme (true) ou l'ack de l'annonce 0x1d 'sbio'
        /// (false, ouverture précoce). Délai compté depuis `start` (SBIO_WAIT_MAX_MS). Échec : rien n'est envoyé à
        /// 0x08 par cette attente, pas de Halted (le service xART continue). Le verrou est rendu pendant l'attente
        /// (condvar) : le work et sepd continuent de servir 0x13.
        fn sbio_wait(&self, core: &mut MutexGuard<'_, Core>, start: Instant<Monotonic>, quiet: bool) -> Result {
            loop {
                if core.state != State::Running {
                    return Err(EIO);
                }
                match core.ep_by_name(b"sbio") {
                    // J31 fix sbio 7.3.7 : 0xFD+tailles déclenche la dispo, ACK 0x1d optionnel (docs/sbio_7_3_7_diag.md)
                    // Ouverture précoce (!quiet) : réveil sur l'ack 0x1d (7.2.x) OU, à défaut (7.3.7), dès que sbio est
                    // découvert en 0xFD à l'EP 0x08 avec ses tailles présentes. Le nom@EP (Some(EP_SBIO)) reste exigé.
                    Some(EP_SBIO)
                        if (quiet && core.xart_quiet())
                            || (!quiet
                                && (core.sbio_ack_sent
                                    || core
                                        .ep_index(EP_SBIO)
                                        .and_then(|k| core.eps[k].as_ref())
                                        .and_then(|x| x.sizes_raw)
                                        .is_some())) =>
                    {
                        return Ok(())
                    }
                    Some(EP_SBIO) | None => {}
                    Some(ep) => {
                        dev_err!(self.dev, "sbio annoncé en {:#04x} et non en 0x08 : rien envoyé à sbio\n", ep);
                        return Err(ENODEV);
                    }
                }
                if start.elapsed().as_millis() >= SBIO_WAIT_MAX_MS {
                    dev_err!(
                        self.dev,
                        "sbio : {} pas vu après {} ms : rien de plus envoyé à sbio\n",
                        if quiet { "xART calme" } else { "ack de l'annonce 0x1d 'sbio'" }, SBIO_WAIT_MAX_MS
                    );
                    return Err(ETIMEDOUT);
                }
                if let CondVarTimeoutResult::Signal { .. } = self.cv.wait_interruptible_timeout(core, msecs_to_jiffies(SBIO_POLL_MS)) {
                    dev_err!(self.dev, "signal pendant l'attente de sbio : rien de plus envoyé à sbio\n");
                    return Err(EINTR);
                }
            }
        }

        /// J3 (`docs/j3_sbio_open.md`) : ouvre 0x08 (A8/B8 par le CNTL, sans 2e SECMODE), puis envoie UNE poignée
        /// 0x73, écoute 6 s, dumpe B8, donne le verdict VIVANT/MUET (renvoyé : true = VIVANT).
        /// Ouverture : `sbio_open=1` (précoce, défaut) dès l'ack de l'annonce 0x1d 'sbio', comme macOS, pendant que le
        /// xART continue (les requêtes 0x13 sont toujours mises en file pour sepd pendant l'attente des acks CNTL,
        /// appariés par TAG) ; `sbio_open=0` (tardive) quand le xART est calme. Le 0x73 part dans les deux cas une
        /// fois le xART calme. Avant le 1er CNTL de sbio, un échec n'envoie rien et ne met pas en Halted. Un ack CNTL
        /// absent → Halted (cntl_steps). Après l'ouverture, un échec d'attente du calme n'envoie pas le 0x73.
        fn run_sbio(&self) -> Result<bool> {
            let Some((a8, b8)) = self.sbio_ool.as_ref() else { return Err(EINVAL) };
            let (Some(ia), Some(ib)) = (iova_page(a8.dma_address()), iova_page(b8.dma_address())) else {
                dev_err!(self.dev, "IOVA A8/B8 inutilisables : sbio non ouvert (rien envoyé)\n");
                return Err(EINVAL);
            };
            let early = param_sbio_open() == 1;
            let start = Instant::<Monotonic>::now();
            let mut core = self.core.lock();
            // 1. Déclencheur de l'ouverture.
            self.sbio_wait(&mut core, start, !early)?;
            dev_info!(
                self.dev,
                "sbio : ouverture {} ({} requête(s) 0x13 en attente) ; 0x08 : A8 IOVA {:#x}, B8 IOVA {:#x}, {:#x} o chacun\n",
                if early { "PRÉCOCE (ack 0x1d 'sbio' envoyé)" } else { "TARDIVE (xART calme depuis 2 s)" },
                core.n_pend, a8.dma_address(), b8.dma_address(), SBIO_OOL_SIZE
            );
            // 2. Ouverture : 4 CNTL PARAM 0x08, pas de SECMODE (global, déjà envoyé pour 0x13).
            let size = SBIO_OOL_SIZE as u32;
            let steps: [(u8, u8, u32, &'static str); 4] = [
                (CNTL_SET_A_SIZE, EP_SBIO, size, "CNTL A8 taille"),
                (CNTL_SET_A_IOVA, EP_SBIO, ia, "CNTL A8 adresse"),
                (CNTL_SET_B_SIZE, EP_SBIO, size, "CNTL B8 taille"),
                (CNTL_SET_B_IOVA, EP_SBIO, ib, "CNTL B8 adresse"),
            ];
            core.sbio = SbioPhase::Opening;
            dma_wmb();
            let r = self.cntl_steps(&mut core, &steps, "pas d'ack CNTL à l'ouverture de 0x08", "signal reçu pendant l'ouverture de 0x08");
            if r.is_err() {
                core.sbio = SbioPhase::Off;
                return r.map(|()| false);
            }
            core.sbio = SbioPhase::Open;
            dev_info!(self.dev, "0x08 ouvert ; mots sbio reçus jusqu'ici : {}\n", core.sbio_rx);
            // J7a : skdl, sks, scrd ouverts (CNTL seul) puis écoute passive, AVANT le 0x73. Erreur → pas de 0x73.
            // J32 (allow_sks=21) EXCEPTION : la chaîne EP 0x12 n'est PAS lancée ici — elle est DIFFÉRÉE (comme le run de
            // match allow_sks=0, qui n'ouvre jamais skdl/sks/scrd avant le 0x73). `run_keystore_deferred` (fil du probe)
            // la lancera APRÈS que le relais a importé les deux catacombes. On tombe donc dans la branche `else`.
            let quiet_start = if param_allow_sks() != 0 && !defer_keystore() {
                let r = self.run_keystore(&mut core);
                // J9a/J9b/J9c : verdicts (et résultat de /dev/sep_sks) aussi sur les chemins d'erreur ; sans effet s'ils
                // sont déjà donnés.
                self.sks_getcap_finish(&mut core);
                self.sks_setenv_finish(&mut core);
                self.sks_nulldkey_finish(&mut core);
                self.sks_createkeybag_finish(&mut core);
                self.sks_copykeybag_finish(&mut core);
                self.sks_loadkeybag_finish(&mut core);
                self.sks_mskb_finish(&mut core);
                self.sks_mskb_std_finish(&mut core);
                self.sks_sweep_finish(&mut core);
                // J21/J27 : clore aussi change_secret et verify_secret sur les chemins d'erreur, sinon un lecteur de
                // /dev/sep_sks resterait bloqué en attente de VsPhase::Done (idempotent, gardé par le niveau).
                self.sks_change_secret_finish(&mut core);
                self.sks_verify_secret_finish(&mut core);
                // J29 : idem pour load_keybag (import) et fv_unwrap_vek (idempotent, gardé par import_level).
                self.sks_imp_lkb_finish(&mut core);
                self.sks_fv_finish(&mut core);
                // allow_sks=23 : idem pour unwrap_media_key (idempotent, gardé par mediakey_level).
                self.sks_media_finish(&mut core);
                r?;
                Instant::<Monotonic>::now()
            } else {
                start
            };
            if early {
                self.sbio_wait(&mut core, quiet_start, true)?;
                dev_info!(
                    self.dev,
                    "sbio : xART calme ({} ms sans trafic 0x13{}, aucune requête en attente) ; envoi du 0x73\n",
                    if core.sks_announced() { SBIO_QUIET_AFTER_SKS_MS } else { SBIO_QUIET_MS },
                    if core.sks_announced() { " après l'annonce de sks" } else { "" }
                );
            }
            // 3. Poignée 0x73 : A8 = gt_packet capturé, relu avant l'envoi.
            // SAFETY: `a8` est une allocation cohérente de `a8.len()` (= SBIO_OOL_SIZE) octets, vivante (tenue par
            // `self`) ; `SBIO_HELLO.len() <= SBIO_OOL_SIZE` (assertion de compilation). Le SEP ne lit A8 qu'après
            // le mot 0x73 envoyé ci-dessous ; seul ce fil écrit A8, sous `core`.
            let (v0, op) = unsafe {
                let dst = a8.as_mut_ptr().cast::<u8>();
                core::ptr::write_bytes(dst, 0, a8.len());
                core::ptr::copy_nonoverlapping(SBIO_HELLO.as_ptr(), dst, SBIO_HELLO.len());
                (core::ptr::read_volatile(dst), core::ptr::read_volatile(dst.add(0x14)))
            };
            if v0 != 1 || op != SBIO_OP_HELLO {
                self.halt(&mut core, "A8 relu : pas un gt_packet 0x73 (+0x00 != 1 ou +0x14 != 0x73)", None);
                return Err(EIO);
            }
            self.dump_b8(b8, "B8 avant le 0x73");
            dma_wmb();
            self.send_running(&mut core, Word::new(EP_SBIO, GT_TAG_CMD, SBIO_OP_HELLO, 0, 0), "sbio 0x73 (poignée)")?;
            // 4. Écoute 6 s ; dump de B8 après chaque nouveau mot sbio (borné), puis à la fin.
            let t0 = Instant::<Monotonic>::now();
            let mut seen = core.sbio_rx_after;
            let mut dumps = 0;
            while t0.elapsed().as_millis() < SBIO_LISTEN_MS && core.state != State::Halted && !core.sbio_hello_reply {
                if let CondVarTimeoutResult::Signal { .. } = self.cv.wait_interruptible_timeout(&mut core, msecs_to_jiffies(SBIO_POLL_MS)) {
                    dev_warn!(self.dev, "signal pendant l'écoute de sbio : écoute écourtée\n");
                    break;
                }
                if core.sbio_rx_after != seen && dumps < SBIO_DUMP_LIMIT {
                    seen = core.sbio_rx_after;
                    dumps += 1;
                    self.dump_b8(b8, "B8 après un mot sbio");
                }
            }
            dev_info!(
                self.dev,
                "sbio : écoute close après {} ms ({})\n",
                t0.elapsed().as_millis(),
                if core.sbio_hello_reply { "< fc 0x73 reçu" } else { "borne atteinte, pas de < fc 0x73" }
            );
            let (b0, b14) = self.dump_b8(b8, "B8 en fin d'écoute");
            let alive = (b0 == 1 && b14 == SBIO_OP_HELLO) || core.sbio_alive_msg;
            dev_info!(
                self.dev,
                "VERDICT sbio : {} (B8 +0x00={:#04x} +0x14={:#04x} ; {} mot(s) 0x08 après le 0x73 ; TAG 0xfc TYPE 0x73 ou TAG 0x04 : {})\n",
                if alive { "VIVANT" } else { "MUET" },
                b0, b14, core.sbio_rx_after, if core.sbio_alive_msg { "oui" } else { "non" }
            );
            if param_allow_sks() != 0 {
                dev_info!(
                    self.dev,
                    "keystore (bilan) : ouverts skdl {} sks {} scrd {} ; mots reçus skdl {} sks {} scrd {}\n",
                    core.ks_open[KS_SKDL], core.ks_open[KS_SKS], core.ks_open[KS_SCRD],
                    core.ks_rx[KS_SKDL], core.ks_rx[KS_SKS], core.ks_rx[KS_SCRD]
                );
            }
            if alive && param_allow_relay() && core.state == State::Running {
                let bio_tail = if param_sbio_bio() != 0 { ", puis UN 0x03 (E-ENROLL-START) et écoute seule" } else { "" };
                core.sbio = SbioPhase::Relay;
                core.relay.counter = CounterChecker::new();
                dev_info!(
                    self.dev,
                    "sbio : relais ouvert (allow_sbio_relay=1, allow_sbio_params={}, allow_sbio_bio={}) : {} étape(s) dans l'ordre, de 0x17 à {:#04x}{}\n",
                    param_sbio_params(), param_sbio_bio(), relay_limit(), sbio_gate::RELAY_SEQUENCE[relay_limit() - 1].op,
                    bio_tail
                );
            }
            Ok(alive && core.sbio == SbioPhase::Relay)
        }

        /// J7a : attend que l'EP `i` de `KS_EPS` soit annoncé en 0xFD AU NUMÉRO attendu, avec ses tailles (TYPE 1), et que
        /// son annonce 0x1d soit acquittée. `Ok(true)` = prêt ; `Ok(false)` = pas vu en KS_WAIT_MS (rien envoyé, pas de
        /// Halted). Annoncé ailleurs ou tailles inattendues → `Err` (fail-closed : plus rien de keystore, pas de 0x73).
        fn ks_wait(&self, core: &mut MutexGuard<'_, Core>, i: usize) -> Result<bool> {
            let e = &KS_EPS[i];
            let t0 = Instant::<Monotonic>::now();
            loop {
                if core.state != State::Running {
                    return Err(EIO);
                }
                match core.ep_by_name(&e.name) {
                    Some(ep) if ep != e.ep => {
                        dev_err!(self.dev, "keystore : '{}' annoncé en {:#04x} et non en {:#04x} : arrêt (rien envoyé)\n", e.name_str(), ep, e.ep);
                        return Err(ENODEV);
                    }
                    Some(_) => {
                        let sizes = core.ep_index(e.ep).and_then(|k| core.eps[k].as_ref()).and_then(|x| x.sizes_raw);
                        if let Some(raw) = sizes {
                            if ks_gate::check_pages(e, raw).is_err() {
                                dev_err!(self.dev, "keystore : '{}' tailles 0xFD {:#010x} ≠ attendues {:?} : arrêt (rien envoyé)\n", e.name_str(), raw, e.pages);
                                return Err(EINVAL);
                            }
                            // J31 fix sbio 7.3.7 : 0xFD+tailles déclenche la dispo, ACK 0x1d optionnel (docs/sbio_7_3_7_diag.md)
                            // Le nom@EP (ci-dessus) et check_pages restent la garde fail-closed ; ks_acked[i]
                            // n'est plus qu'un accélérateur de réveil (7.2.x), plus une condition obligatoire.
                            return Ok(true);
                        }
                    }
                    None => {}
                }
                if t0.elapsed().as_millis() >= KS_WAIT_MS {
                    let fd = core.ep_by_name(&e.name).is_some();
                    dev_info!(
                        self.dev,
                        "VERDICT {} : NON PRÊT en {} ms (annonce 0xFD : {} ; ack 0x1d : {}) ; {} non ouvert(s), rien envoyé\n",
                        e.name_str(), KS_WAIT_MS, if fd { "oui" } else { "NON" }, if core.ks_acked[i] { "oui" } else { "non" },
                        if i + 1 < KS_EPS.len() { "lui et les suivants" } else { "lui" }
                    );
                    return Ok(false);
                }
                if let CondVarTimeoutResult::Signal { .. } = self.cv.wait_interruptible_timeout(core, msecs_to_jiffies(SBIO_POLL_MS)) {
                    dev_err!(self.dev, "signal pendant l'attente de '{}' : arrêt (rien envoyé)\n", e.name_str());
                    return Err(EINTR);
                }
            }
        }

        /// J7a (`docs/sks_native_plan.md` §4, expérience 1) : ouvre skdl, puis sks, puis scrd (ordre de c12) par le
        /// CNTL SEULEMENT (4 mots chacun, porte `OpenGate`), chacun une fois prêt (`ks_wait`) ; le premier EP pas prêt
        /// arrête les ouvertures (les suivants ne sont pas ouverts). Puis écoute passive KS_LISTEN_MS (dumps de B après
        /// un nouveau mot, bornés, puis en fin). Aucun mot n'est envoyé AUX EP keystore. Ack CNTL absent → Halted.
        fn run_keystore(&self, core: &mut MutexGuard<'_, Core>) -> Result {
            let Some(bufs) = self.ks_ool.as_ref() else { return Err(EINVAL) };
            for i in [KS_SKDL, KS_SKS, KS_SCRD] {
                let e = &KS_EPS[i];
                if !self.ks_wait(core, i)? {
                    break;
                }
                let (a, b) = &bufs[i];
                let (Some(ia), Some(ib)) = (iova_page(a.dma_address()), iova_page(b.dma_address())) else {
                    dev_err!(self.dev, "keystore : IOVA de '{}' inutilisables : arrêt (rien envoyé)\n", e.name_str());
                    return Err(EINVAL);
                };
                if a.len() != e.size as usize || b.len() != e.size as usize {
                    return Err(EINVAL);
                }
                dev_info!(
                    self.dev,
                    "keystore : ouverture de '{}' (EP {:#04x}) : A IOVA {:#x}, B IOVA {:#x}, {:#x} o chacun ; {} requête(s) 0x13 en attente\n",
                    e.name_str(), e.ep, a.dma_address(), b.dma_address(), e.size, core.n_pend
                );
                let w = ks_gate::open_steps(e, ia, ib);
                let label: [&'static str; 4] = match i {
                    KS_SKDL => ["CNTL A17 taille", "CNTL A17 adresse", "CNTL B17 taille", "CNTL B17 adresse"],
                    KS_SKS => ["CNTL A12 taille", "CNTL A12 adresse", "CNTL B12 taille", "CNTL B12 adresse"],
                    _ => ["CNTL A0a taille", "CNTL A0a adresse", "CNTL B0a taille", "CNTL B0a adresse"],
                };
                let steps: [(u8, u8, u32, &'static str); 4] = [
                    (w[0].0, w[0].1, w[0].2, label[0]),
                    (w[1].0, w[1].1, w[1].2, label[1]),
                    (w[2].0, w[2].1, w[2].2, label[2]),
                    (w[3].0, w[3].1, w[3].2, label[3]),
                ];
                core.ks_gate = OpenGate::new(e, ia, ib);
                core.ks_opening = Some(e.ep);
                dma_wmb();
                let r = self.cntl_steps(core, &steps, "pas d'ack CNTL à l'ouverture d'un EP keystore", "signal reçu pendant l'ouverture d'un EP keystore");
                core.ks_opening = None;
                let done = core.ks_gate.done();
                core.ks_gate = OpenGate::closed();
                r?;
                if !done {
                    self.halt(core, "ouverture keystore incomplète (bug)", None);
                    return Err(EIO);
                }
                core.ks_open[i] = true;
                dev_info!(self.dev, "keystore : '{}' ouvert (4 acks) ; mots reçus sur cet EP jusqu'ici : {}\n", e.name_str(), core.ks_rx[i]);
            }
            // J9a/J9b : UN get_capabilities (si les 3 EP sont ouverts et que l'espace utilisateur fournit la requête à
            // temps) ; l'écoute de 10 s ci-dessous est alors celle de sa réponse.
            if param_allow_sks() >= 2 {
                self.sks_getcap_send(core, &bufs[KS_SKS].0)?;
            }
            let gc_sent = core.sks_gc == GcPhase::Sent;
            dev_info!(
                self.dev,
                "keystore : écoute {} ms ({}) ; ouverts skdl {} sks {} scrd {}\n",
                KS_LISTEN_MS,
                if gc_sent { "après UN get_capabilities vers 0x12 ; rien d'autre envoyé à 0x17/0x12/0x0a" } else { "passive, rien envoyé à 0x17/0x12/0x0a" },
                core.ks_open[KS_SKDL], core.ks_open[KS_SKS], core.ks_open[KS_SCRD]
            );
            let t0 = Instant::<Monotonic>::now();
            let mut seen = core.ks_rx;
            let mut dumps = [0u32; 3];
            // J9b : on écourte l'écoute dès que la réponse du get_capabilities est là, pour enchaîner le set_env (le
            // kext macOS l'envoie 0,8 ms après, c12 L179-180). J9a garde l'écoute complète de 10 s.
            while t0.elapsed().as_millis() < KS_LISTEN_MS
                && core.state == State::Running
                && !(param_allow_sks() >= 3 && core.sks_reply.is_some())
            {
                if let CondVarTimeoutResult::Signal { .. } = self.cv.wait_interruptible_timeout(core, msecs_to_jiffies(SBIO_POLL_MS)) {
                    dev_warn!(self.dev, "signal pendant l'écoute keystore : écoute écourtée, pas de 0x73\n");
                    return Err(EINTR);
                }
                for i in 0..KS_EPS.len() {
                    if core.ks_rx[i] != seen[i] && dumps[i] < KS_DUMP_LIMIT {
                        seen[i] = core.ks_rx[i];
                        dumps[i] += 1;
                        self.dump_ool(&bufs[i].1, "B keystore après un mot", KS_EPS[i].name_str());
                    }
                }
            }
            if core.state != State::Running {
                return Err(EIO);
            }
            for (i, e) in KS_EPS.iter().enumerate() {
                if core.ks_open[i] {
                    self.dump_ool(&bufs[i].1, "B keystore en fin d'écoute", e.name_str());
                }
            }
            self.sks_getcap_finish(core);
            // J9b/J9c : la 2e transaction, set_env, une fois le get_capabilities RÉPONDU et la v2 négociée.
            if param_allow_sks() >= 3 {
                self.sks_setenv_run(core, &bufs[KS_SKS].0, &bufs[KS_SKS].1)?;
            }
            // J9c : la 3e transaction, null_d_key, une fois le set_env ACCEPTÉ ; on SAUTE les deux perform_operation.
            if param_allow_sks() == 4 {
                self.sks_nulldkey_run(core, &bufs[KS_SKS].0, &bufs[KS_SKS].1)?;
            }
            // J10 : la voie identité (create_keybag puis make_system_keybag), une fois le set_env ACCEPTÉ ; on SAUTE
            // perform_operation ET null_d_key. J16 (allow_sks=9) : MÊME fil, mais `copy_keybag` est inséré entre les deux.
            // J27 (allow_sks=18) : MÊME fil, mais `sks_keybag_run` s'arrête APRÈS create_keybag (ni copy, ni make_system) ;
            // la suite (change_secret puis verify_secret SUR LE HANDLE DE CREATE) est pilotée par `sks_setpass_after_create`.
            if param_allow_sks() == 5 || sks_full_identity() || setpass_level() {
                self.sks_keybag_run(core, &bufs[KS_SKS].0, &bufs[KS_SKS].1)?;
            }
            // J27 (allow_sks=18) : la chaîne MINIMALE de §13.7 — create_keybag(type=0) rendu, puis change_secret(secret
            // clair choisi) PUIS (seulement si change_secret PARAM 0) verify_secret(même secret + credential 16 o), tous
            // deux SUR LE HANDLE que create_keybag a rendu. Aucune copy/make_system/change_lock_state, aucun 0x08/0x03.
            if setpass_level() {
                self.sks_setpass_after_create(core, &bufs[KS_SKS].0, &bufs[KS_SKS].1)?;
            }
            // J29 (allow_sks=19) : après get_capabilities + set_env, l'IMPORT NATIF — load_keybag (REPLAY du keybag disque
            // macOS 0x678) puis (seulement si PARAM 0) fv_unwrap_vek (REPLAY de l'escrow VEK/KEK). Aucun create/copy/
            // make_system/change_lock_state, aucun 0x08/0x03/doigt. Chaîne pilotée par `sks_import_run`.
            if import_level() {
                self.sks_import_run(core, &bufs[KS_SKS].0, &bufs[KS_SKS].1)?;
            }
            // allow_sks=23 (sonde bit2 media-key, docs/bit2_native_probe_design.md) : après get_capabilities + set_env,
            // fv_get_size (0x44) ×2 PUIS unwrap_media_key (0x32) — REPLAY (corps reconstruit offline : gabarit l4 +
            // blob media-key 40 o lu EN CLAIR sur disque substitué @0x64 ; en-tête IPC reconstruit par le noyau, handle
            // @0x38 branché comme fv_unwrap_vek 0x41). Aucun create/copy/make_system/change_lock_state, aucun 0x08/0x03/
            // doigt, aucune catacombe, aucun match. Chaîne pilotée par `sks_mediakey_run` (calquée sur `sks_import_run`).
            if mediakey_level() {
                self.sks_mediakey_run(core, &bufs[KS_SKS].0, &bufs[KS_SKS].1)?;
            }
            // J19 (allow_sks=10/11) : après la chaîne d'identité COMPLÈTE (identique à 9), le déverrouillage NATIF de
            // NOTRE keybag. A2 (11) pose d'abord un secret S (change_secret), puis A1/A2 émettent le change_lock_state
            // (cible 0). Lancé seulement si make_system a été marqué system (sinon le keybag n'existe pas).
            if sks_unlock_level() {
                self.sks_unlock_run(core, &bufs[KS_SKS].0, &bufs[KS_SKS].1)?;
            }
            // J20-A (allow_sks=12) : après la chaîne J19-A1 COMPLÈTE (identité + change_lock_state A1), UN mot scrd
            // ContextCreate sur EP 0x0a. Le noyau fournit les 8 octets VU lui-même (pas d'écriture userland).
            // J37 (28) : le scrd est joué PLUS TARD, entre les deux verify_secret (`j37_chain`), pas ici.
            if scrd_context_level() && !j37_level() {
                self.scrd_context_run(core, &bufs[KS_SCRD].0, &bufs[KS_SCRD].1)?;
            }
            // J21 phase 1 (allow_sks=13) : après la chaîne A2 (identité + change_secret + change_lock_state unlock), UN
            // verify_secret(0x21) portant NOTRE jeton 16 o → teste l'acceptation du jeton sans ACM (acm_token.md §18).
            if enroll_level() {
                if j37_level() {
                    // J37 (allow_sks=28) : 0x7c → scrd INIT + ContextCreate (TAG 1) → 0x8c ; chaîne pilotée par `j37_chain`.
                    // Le passcode est effacé quelle que soit l'issue de la chaîne (J44).
                    let r = self.j37_chain(core, &bufs[KS_SKS].0, &bufs[KS_SKS].1, &bufs[KS_SCRD].0, &bufs[KS_SCRD].1);
                    self.wipe_pass(core);
                    r?;
                } else {
                    self.sks_verify_secret_run(core, &bufs[KS_SKS].0, &bufs[KS_SKS].1)?;
                }
            }
            // J24 (allow_sks=15) : après la chaîne A1 (identité + change_lock_state unlock, SANS change_secret), UN
            // kc_wrap(0x08) qui scelle 32 o constants en keyclass 7 sur NOTRE keybag → teste l'acceptation sans ACM (§10).
            if kcwrap_level() {
                self.sks_kc_wrap_run(core, &bufs[KS_SKS].0, &bufs[KS_SKS].1)?;
            }
            // J25 (allow_sks=16) : si kc_wrap a réussi, le noyau CHAÎNE un kc_unwrap du blob 40 o rendu (aucune écriture
            // userland) et compare la clé claire récupérée aux 32 o d'entrée → prouve l'aller-retour natif octet-près.
            if roundtrip_level() {
                self.sks_kc_unwrap_run(core, &bufs[KS_SKS].0, &bufs[KS_SKS].1)?;
            }
            // J11 PIVOT : make_system_keybag STANDALONE, une fois le set_env ACCEPTÉ ; on SAUTE perform_operation,
            // null_d_key ET create_keybag (pas de handle préalable : loaded_handle/handle_y sont userland, défaut 0).
            if param_allow_sks() == 6 {
                self.sks_mskb_std_run(core, &bufs[KS_SKS].0, &bufs[KS_SKS].1)?;
            }
            // J12 : la voie identité par load_keybag (uuid → handle) puis make_system_keybag chaîné, une fois le set_env
            // ACCEPTÉ ; on SAUTE perform_operation, null_d_key ET create_keybag.
            if param_allow_sks() == 7 {
                self.sks_loadkeybag_run(core, &bufs[KS_SKS].0, &bufs[KS_SKS].1)?;
            }
            // J13 : le BALAYAGE de create_keybag (class/field2 variés, un par un), une fois le set_env ACCEPTÉ ; on SAUTE
            // perform_operation, null_d_key ET load_keybag. STOP au 1er succès (jamais plus d'UN keybag).
            if param_allow_sks() == 8 {
                self.sks_keybag_sweep_run(core, &bufs[KS_SKS].0, &bufs[KS_SKS].1)?;
            }
            dev_info!(
                self.dev,
                "VERDICT keystore : skdl {} sks {} scrd {} ; mots reçus pendant/avant l'écoute : skdl {} sks {} scrd {} ; puis 0x73\n",
                if core.ks_open[KS_SKDL] { "OUVERT" } else { "non ouvert" },
                if core.ks_open[KS_SKS] { "OUVERT" } else { "non ouvert" },
                if core.ks_open[KS_SCRD] { "OUVERT" } else { "non ouvert" },
                core.ks_rx[KS_SKDL], core.ks_rx[KS_SKS], core.ks_rx[KS_SCRD]
            );
            Ok(())
        }

        /// J32 (allow_sks=21) : la chaîne EP 0x12 identité+unlock, DIFFÉRÉE jusqu'à ce que le relais ait importé les DEUX
        /// catacombes (`cat_done >= CATACOMB_IMPORTS`). Appelée par le fil du probe APRÈS que /dev/sep_sbio est créé (donc
        /// pendant que sbiod pilote les deux passes macOS puis les deux `0x6d`). C'est le SEUL endroit où 21 lance l'EP
        /// 0x12 — pour 21, `run_sbio` NE l'a PAS lancée avant le 0x73 (contrairement à 10/17/20). La chaîne elle-même
        /// (`run_keystore` : ouverture skdl/sks/scrd, getcap..make_system, `change_lock_state` A1 UNLOCK) est OCTET POUR
        /// OCTET celle de 20/10 ; seul son MOMENT change. Attente bornée (`SBIO_WAIT_MAX_MS`) ; au-delà, ou sur erreur de
        /// la chaîne, Halt (fail-closed), de sorte que la porte de match (qui attend `sks_cls == Done`) ne reste JAMAIS
        /// bloquée indéfiniment (état Halted → EIO côté relais).
        fn run_keystore_deferred(&self) {
            let mut core = self.core.lock();
            // 1. Attendre le signal qui précède la chaîne EP 0x12 DIFFÉRÉE (T0 : lockState uid 501 révélé dans le journal) :
            //    - 21/22 (catacombe + match) : les DEUX imports catacombe (`cat_done >= CATACOMB_IMPORTS`) ;
            //    - 23 (sonde media-key, allow_catacomb=0 allow_sbio_match=0) : la FIN des 2 passes capteur init
            //      (`relay.next >= LIMIT_PASS2`), juste assez pour que les notifs lockState uid 501 arrivent sur EP 0x08.
            //      PAS de catacombe, PAS de match, PAS de doigt — la sonde ne fait qu'OBSERVER bit2 à T0 puis T1.
            //    Poll : `cat_done`/`next` sont avancés par le fil sbiod (relay_cmd), pas forcément avec un réveil ciblé.
            //    - 24 (bit2 puis match) : comme 21/22, les DEUX imports catacombe (T0 = notif lockState uid 501 attendue).
            //    - 27 (J36) : comme 23, la FIN des 2 passes capteur (aucune catacombe) ; le 0x03 attend ensuite la chaîne.
            let media = param_allow_sks() == 23 || enroll_gate_level();
            let t0 = Instant::<Monotonic>::now();
            loop {
                let ready = if media {
                    // J39 (30) : la chaîne attend en plus l'init catacombe 0x6b/0x2d/0x6b (ordre macOS ENR).
                    core.relay.next >= sbio_gate::LIMIT_PASS2 + j39_pre()
                } else {
                    core.relay.cat_done >= sbio_gate::CATACOMB_IMPORTS
                };
                if ready {
                    break;
                }
                if core.state != State::Running {
                    dev_err!(self.dev, "chaîne EP 0x12 différée : état {:?} avant le signal attendu ({}) : non lancée\n", core.state, if media { "2 passes capteur" } else { "imports catacombe" });
                    return;
                }
                if t0.elapsed().as_millis() >= SBIO_WAIT_MAX_MS {
                    self.halt(&mut core, "chaîne EP 0x12 différée : signal attendu (catacombe ou 2 passes capteur) non arrivé à temps (chaîne jamais lancée)", None);
                    return;
                }
                if let CondVarTimeoutResult::Signal { .. } = self.cv.wait_interruptible_timeout(&mut core, msecs_to_jiffies(SBIO_POLL_MS)) {
                    dev_err!(self.dev, "chaîne EP 0x12 différée : signal pendant l'attente : non lancée\n");
                    return;
                }
            }
            if bit2_match_level() {
                // Laisser arriver les notifs lockState émises pendant/juste après le 2e 0x6d (macOS : avant son ACK).
                // mk29 : sortie dès la 2e notification uid 501 (VU 8/8 : déjà là à l'ACK du 2e 0x6d).
                self.bit2_settle(&mut core, BIT2_SETTLE_MS, "T0", |c| c.relay.lock501_n >= T0_LOCK_NOTES);
                self.log_bit2(&core, "T0", "après les 2 imports catacombe 0x6d, AVANT toute op EP 0x12");
                dev_info!(self.dev, "bit2 (allow_sks=24/25, bit2_steps={:#x}) : lancement DIFFÉRÉ de la chaîne EP 0x12 (getcap/set_env{})\n",
                          param_bit2_steps(), if mediakey_step_enabled() { "/unwrap_media_key 0x32" } else { ", 0x32 SAUTÉ" });
            } else if j39_level() {
                dev_info!(self.dev, "J39 : 2 passes capteur + init catacombe (0x6b, 0x2d(-1), 0x6b) terminées (next={}) ; lancement DIFFÉRÉ de la chaîne EP 0x12 de J38 ; le 0x03 de sbiod attend dans le noyau\n", core.relay.next);
            } else if j37_level() {
                dev_info!(self.dev, "J37 : 2 passes capteur init terminées (next={}) ; lancement DIFFÉRÉ de la chaîne EP 0x12 (identité + change_lock_state + verify_secret 0x7c + scrd ContextCreate + verify_secret 0x8c) ; le 0x03 de sbiod attend dans le noyau\n", core.relay.next);
            } else if j36_level() {
                dev_info!(self.dev, "J36 : 2 passes capteur init terminées (next={}) ; lancement DIFFÉRÉ de la chaîne EP 0x12 (identité + change_lock_state + verify_secret 0x8c) ; le 0x03 de sbiod attend dans le noyau\n", core.relay.next);
            } else if media {
                dev_info!(self.dev, "media-key : 2 passes capteur init terminées (next={}, T0 : lockState uid du match attendu dans le journal) ; lancement DIFFÉRÉ de la chaîne EP 0x12 (getcap/set_env/unwrap_media_key)\n", core.relay.next);
            } else {
                dev_info!(self.dev, "J32 : {} imports catacombe acquittés (T0 : lockState uid du match attendu dans le journal) ; lancement DIFFÉRÉ de la chaîne identité+unlock EP 0x12\n", core.relay.cat_done);
            }
            // 2. La chaîne EP 0x12 identité+unlock, IDENTIQUE à 20/10. Erreur → Halt (la porte de match le verra via l'état).
            let r = self.run_keystore(&mut core);
            // Clôtures idempotentes, comme `run_sbio` : verdicts et /dev/sep_sks lisibles même sur erreur.
            self.sks_getcap_finish(&mut core);
            self.sks_setenv_finish(&mut core);
            self.sks_nulldkey_finish(&mut core);
            self.sks_createkeybag_finish(&mut core);
            self.sks_copykeybag_finish(&mut core);
            self.sks_loadkeybag_finish(&mut core);
            self.sks_mskb_finish(&mut core);
            self.sks_mskb_std_finish(&mut core);
            self.sks_sweep_finish(&mut core);
            self.sks_change_secret_finish(&mut core);
            self.sks_change_lock_state_finish(&mut core);
            self.sks_verify_secret_finish(&mut core);
            // J34 (allow_sks=22) : la chaîne différée est l'IMPORT (load_keybag+fv_unwrap), pas l'identité ; ses verdicts
            // se clôturent ici (idempotent, no-op hors import_level — même discipline que les clôtures identité ci-dessus).
            self.sks_imp_lkb_finish(&mut core);
            self.sks_fv_finish(&mut core);
            // allow_sks=23 : clôture d'unwrap_media_key (idempotent, gardé par mediakey_level).
            self.sks_media_finish(&mut core);
            if let Err(e) = r {
                dev_err!(self.dev, "chaîne EP 0x12 différée a échoué : {:?}\n", e);
                self.halt(&mut core, "chaîne EP 0x12 différée échouée (passe de match jamais autorisée)", None);
                return;
            }
            // 21 = unlock natif terminé = `sks_cls == Done` ; 22 = import natif terminé = `sks_fv == Done` (verdict lu
            // même si load_keybag a REFUSÉ — le refus est l'information, la passe de match suivra et donnera code 1).
            let chain_done = if mediakey_level() { core.sks_media == MediaPhase::Done } else if import_level() { core.sks_fv == FvPhase::Done } else if j37_level() { core.j37_done } else if j36_level() { core.sks_vs == VsPhase::Done } else { core.sks_cls == ClsPhase::Done };
            if !chain_done {
                self.halt(&mut core, "chaîne EP 0x12 différée non terminée : passe de match jamais autorisée", None);
                return;
            }
            if bit2_match_level() {
                // Correctif 2026-12-20 : T1 est échantillonné ICI, AVANT que le 0x71 puisse partir — `relay_cmd` retient
                // toute commande du relais tant que `bit2_t1_done` est faux (au run 00:03 le 0x71 était parti dès la
                // réponse du 0x32, et T1 avait été lu après lui).
                // mk29 : la pause ne servait qu'à voir l'effet du 0x32 sur bit2 (aucune notification attendue de
                // getcap/set_env : T1 = T0 sur les 6 runs). Sans 0x32 : T1 lu tout de suite ; avec : 500 ms comme avant.
                if mediakey_step_enabled() {
                    self.bit2_settle(&mut core, BIT2_SETTLE_MS, "T1", |_| false);
                }
                self.log_bit2(&core, "T1", if mediakey_step_enabled() { "après getcap/set_env/unwrap_media_key 0x32, AVANT d'admettre le 0x71" } else { "après getcap/set_env (0x32 SAUTÉ, bit2_steps bit0=0), AVANT d'admettre le 0x71" });
                dev_info!(self.dev, "bit2 : 0x71 LoadBioLockoutRecord {} ; puis passe de match\n", if biolockout_step_enabled() { "ADMIS (une fois, bit2_steps bit1=1)" } else { "NON admis (bit2_steps bit1=0)" });
                core.bit2_t1_done = true;
                self.cv.notify_all();
            }
            if kbchain_enabled() {
                dev_info!(self.dev, "chaîne EP 0x12 différée terminée (getcap/set_env/[0x32]) ; mk25 : la passe de match attend encore la chaîne keybag (après le 0x71)\n");
                self.run_keybag_chain(&mut core);
            } else {
                dev_info!(self.dev, "chaîne EP 0x12 différée terminée (21 : unlock / 22 : import / 23-25 : media-key) ; la porte de match est maintenant ouverte\n");
            }
        }

        /// allow_sks=25, `match_variant` bit4 (`docs/match_code1_diff.md` §2/§7, hypothèse A) : la chaîne keybag de LOGIN
        /// de macOS, rejouée sur EP 0x12 APRÈS le 0x71 (T2) et AVANT la passe de match : `load_keybag` 0x03 →
        /// `make_system_keybag` 0x0d → `unload_keybag` 0x05 → `change_lock_state` 0x04 → `device_state_transition` 0x18
        /// (`sks_keybag::KBC_*`, VU `~/hv-capture-bit2` L679-L703). Une trame à la fois, écrite par l'espace utilisateur
        /// (corps capturé, en-tête reconstruit), recontrôlée ici ; le handle rendu par le 0x03 est branché dans les
        /// 0x0d / 0x05. FAIL-CLOSED : la 1re trame sans réponse PARAM 0 arrête la chaîne, et la passe de match est alors
        /// REFUSÉE (`kbc_ok < KBC_STEPS`). Fin : jalon « LOCKSTATE T3 » (dernière notif lockState uid 501, TYPE et PARAM ;
        /// attendu PARAM 0x02). Un SAVE xART pendant la chaîne → Halt (allow_xart_save_ack=0 exigé au probe).
        #[inline(never)]
        fn run_keybag_chain(&self, core: &mut MutexGuard<'_, Core>) {
            // 1. Attendre le 0x71 (si bit2_steps bit1) : la chaîne vient APRÈS lui, comme sous macOS.
            if biolockout_step_enabled() {
                let t0 = Instant::<Monotonic>::now();
                while !core.relay.bl_done {
                    if core.state != State::Running {
                        return;
                    }
                    if t0.elapsed().as_millis() >= SBIO_WAIT_MAX_MS {
                        dev_err!(self.dev, "chaîne keybag : 0x71 jamais acquitté en {} ms : chaîne NON lancée, passe de match refusée\n", SBIO_WAIT_MAX_MS);
                        self.kbc_close(core, "0x71 jamais acquitté");
                        return;
                    }
                    if let CondVarTimeoutResult::Signal { .. } = self.cv.wait_interruptible_timeout(core, msecs_to_jiffies(SBIO_POLL_MS)) {
                        self.kbc_close(core, "signal pendant l'attente du 0x71");
                        return;
                    }
                }
            }
            let Some(bufs) = self.ks_ool.as_ref() else {
                self.kbc_close(core, "tampons OOL keystore absents");
                return;
            };
            if !core.se_accepted_ok || !core.ks_open[KS_SKS] {
                self.kbc_close(core, "set_env non ACCEPTÉ ou EP 0x12 non ouvert");
                return;
            }
            // 2. Les 5 trames. Compteur de transaction : getcap 1, set_env 2, [0x32 = 3 s'il a été émis], puis la chaîne.
            let base: u8 = if core.media_sent { 4 } else { 3 };
            dev_info!(self.dev, "chaîne keybag (mk25) : lancement APRÈS le 0x71 ; 5 trames 0x03 0x0d 0x05 0x04 0x18, TYPE {}..{}, arrêt à la 1re PARAM ≠ 0\n", base, base + sks_keybag::KBC_STEPS as u8 - 1);
            for idx in 0..sks_keybag::KBC_STEPS {
                match self.kbc_step(core, idx, base + idx as u8, &bufs[KS_SKS].0) {
                    Ok(true) => core.kbc_ok = idx + 1,
                    Ok(false) => break,
                    Err(_) => {
                        // Halted (A12 relu ≠ requête, état ≠ Running…) : rien de plus n'est envoyé.
                        break;
                    }
                }
            }
            // 3. Jalon T3, puis décision de la porte de match.
            // mk29 : sortie dès la notification lockState uid 501 PARAM 0x02 (VU 6/6 : juste après la réponse du 0x18).
            if core.state == State::Running {
                self.bit2_settle(core, BIT2_SETTLE_MS, "T3", |c| c.relay.unlocked501);
            }
            match core.relay.lock501 {
                Some(ls) => dev_info!(
                    self.dev,
                    "LOCKSTATE T3 (après la chaîne keybag, {}/{} trames ACCEPTÉES{}) : dernière notif EP 0x08 TAG 0x01 uid du match = TYPE {:#04x} PARAM {:#04x} (mot {:#06x}) → bit 0x0200 = {} (attendu PARAM 0x02), bit2 = {} ; {} notif(s) de cet uid depuis le début\n",
                    core.kbc_ok, sks_keybag::KBC_STEPS,
                    if core.kbc_unlock.is_some() { ", notif déverrouillage EP 0x12 VUE" } else { ", AUCUNE notif déverrouillage EP 0x12" },
                    ls & 0xff, ls >> 8, ls, u8::from(ls & LOCK_KEYBAG_OPEN != 0), u8::from(ls as u8 & LOCK_BIT2 != 0), core.relay.lock501_n
                ),
                None => dev_info!(self.dev, "LOCKSTATE T3 (après la chaîne keybag, {}/{} trames ACCEPTÉES) : AUCUNE notif lockState uid du match reçue\n", core.kbc_ok, sks_keybag::KBC_STEPS),
            }
            let why = if core.kbc_ok == sks_keybag::KBC_STEPS { "5 trames ACCEPTÉES" } else { "chaîne arrêtée (fail-closed)" };
            self.kbc_close(core, why);
        }

        /// J44 : efface de la mémoire du noyau les requêtes qui portent le passcode (create_keybag, change_lock_state,
        /// verify_secret, chaîne de login). À appeler quand la chaîne EP 0x12 est finie : plus rien n'y est relu, et
        /// `expected_pass` refuse alors tout en 33. Niveaux 33 et 34 seulement ; les copies de pile ne sont pas couvertes.
        fn wipe_pass(&self, core: &mut Core) {
            if !j42a_level() && !j42b_level() {
                return;
            }
            core.sks_ckb_req.fill(0);
            core.sks_cls_req.fill(0);
            core.sks_vs_req.fill(0);
            core.kbc_req.fill(0);
            dev_info!(self.dev, "J44 : requêtes portant le passcode effacées de la mémoire du pilote\n");
        }

        /// J44 : efface le début de A12 (la dernière trame y porte le passcode). Seulement APRÈS la réponse appariée du
        /// SEP à cette trame : sinon il pourrait encore la lire.
        fn wipe_a12(&self, a12: &Ool, n: usize) {
            let n = n.min(a12.len());
            // SAFETY: `a12` est une allocation cohérente vivante d'au moins `n` octets ; seul ce fil l'écrit, sous `core` ;
            // le SEP a répondu à la dernière trame (condition d'appel).
            unsafe {
                let dst = a12.as_mut_ptr().cast::<u8>();
                for i in 0..n {
                    core::ptr::write_volatile(dst.add(i), 0);
                }
            }
            dma_wmb();
        }

        /// Clôt la chaîne keybag : les trames non jouées reçoivent le verdict NON ENVOYÉ, /dev/sep_sks devient lisible,
        /// et la porte de match est décidée (`kbc_ok == KBC_STEPS` → ouverte ; sinon REFUSÉE). Idempotent.
        fn kbc_close(&self, core: &mut Core, why: &str) {
            if core.kbc_done {
                return;
            }
            for i in core.kbc_ok..sks_keybag::KBC_STEPS {
                if core.kbc_out[i][..4] != sks_ipc::OUT_MAGIC {
                    core.kbc_out[i] = sks_ipc::encode_outcome(sks_ipc::OUT_NOT_SENT, 0, &[0; sks_ipc::OUT_SNAP]);
                }
            }
            core.kbc = KbcPhase::Done;
            core.kbc_done = true;
            // X2-B : le passcode que le SEP vient d'accepter, gardé pour le seul 0x8c (jamais un essai faux).
            if core.kbc_ok == sks_keybag::KBC_STEPS {
                let c: &mut Core = core;
                let n = c.kbc_len.min(c.kbc_req.len());
                if let (Some(x), Some(mut p)) = (c.x2b.as_mut(), x2b_gate::login_passcode(&c.kbc_req[..n])) {
                    x.gate.keep_passcode(&p);
                    wipe(&mut p);
                }
            }
            self.wipe_pass(core);
            if core.kbc_ok == sks_keybag::KBC_STEPS {
                dev_info!(self.dev, "CHAÎNE KEYBAG : TERMINÉE ({}) ; la porte de match est maintenant ouverte\n", why);
            } else {
                dev_warn!(self.dev, "CHAÎNE KEYBAG : ARRÊT ({} ; {}/{} trames ACCEPTÉES) ; passe de match REFUSÉE (fail-closed)\n", why, core.kbc_ok, sks_keybag::KBC_STEPS);
            }
            self.cv.notify_all();
        }

        /// Une trame de la chaîne keybag : attend l'écriture de /dev/sep_sks, recontrôle (`check_kbc_frame`), branche le
        /// handle du 0x03 (0x0d / 0x05), copie dans A12 et relit, envoie LE mot, écoute la réponse appariée. `Ok(true)`
        /// = PARAM 0 ; `Ok(false)` = pas de requête, silence ou PARAM ≠ 0 (verdict journalisé, chaîne à arrêter) ;
        /// `Err` = Halted. B12 n'est JAMAIS journalisé (résumé caviardé à la réception).
        #[inline(never)]
        fn kbc_step(&self, core: &mut MutexGuard<'_, Core>, idx: usize, txn: u8, a12: &Ool) -> Result<bool> {
            let name = sks_keybag::KBC_NAMES[idx];
            let op = sks_keybag::KBC_OPS[idx];
            core.kbc_idx = idx;
            core.kbc_txn = txn;
            core.kbc_reply = None;
            core.kbc_rx_after = 0;
            core.kbc_snap = [0; sks_ipc::OUT_SNAP];
            core.kbc = KbcPhase::WaitReq;
            self.cv.notify_all();
            dev_info!(self.dev, "sks chaîne keybag #{} {} ({:#04x}) : /dev/sep_sks attend la requête ({} ms max)\n", idx, name, op, KS_REQ_WAIT_MS);
            let t0 = Instant::<Monotonic>::now();
            while core.kbc == KbcPhase::WaitReq {
                if core.state != State::Running {
                    return Err(EIO);
                }
                if t0.elapsed().as_millis() >= KS_REQ_WAIT_MS {
                    dev_info!(self.dev, "VERDICT sks chaîne keybag #{} {} ({:#04x}) : NON ENVOYÉ (aucune requête valide en {} ms)\n", idx, name, op, KS_REQ_WAIT_MS);
                    core.kbc_out[idx] = sks_ipc::encode_outcome(sks_ipc::OUT_NOT_SENT, 0, &[0; sks_ipc::OUT_SNAP]);
                    core.kbc = KbcPhase::Done;
                    return Ok(false);
                }
                if let CondVarTimeoutResult::Signal { .. } = self.cv.wait_interruptible_timeout(core, msecs_to_jiffies(SBIO_POLL_MS)) {
                    dev_warn!(self.dev, "signal pendant l'attente de la chaîne keybag #{} : rien envoyé à 0x12\n", idx);
                    core.kbc_out[idx] = sks_ipc::encode_outcome(sks_ipc::OUT_NOT_SENT, 0, &[0; sks_ipc::OUT_SNAP]);
                    core.kbc = KbcPhase::Done;
                    return Ok(false);
                }
            }
            if core.kbc != KbcPhase::ReqReady {
                return Err(EIO);
            }
            let n = core.kbc_len;
            // La trame reste dans `core.kbc_req` (pas de copie sur la pile noyau : 0x800 o). Handle du 0x03 branché par
            // le noyau dans @0x60 des 0x0d / 0x05 (jamais inventé), condensé recalculé.
            let loaded = if idx == 1 || idx == 2 {
                let Some(h) = core.kbc_handle else {
                    self.halt(core, "chaîne keybag : handle de load_keybag absent au moment de le brancher (bug)", None);
                    return Err(EIO);
                };
                sks_keybag::finalize_kbc_frame(idx, &mut core.kbc_req[..n], h);
                Some(h)
            } else {
                None
            };
            let session = if idx == 0 { None } else { core.kbc_y };
            let f = match sks_keybag::check_kbc_frame(idx, &core.kbc_req[..n], match_uid(), session, loaded) {
                Ok(f) => f,
                Err(_) => {
                    self.halt(core, "chaîne keybag : trame invalide au moment de l'envoi (bug)", None);
                    return Err(EIO);
                }
            };
            if a12.len() < n {
                return Err(EINVAL);
            }
            // SAFETY: cf. `sks_imp_lkb_run` ; on écrit puis relit `n <= a12.len()` octets (contrôlé ci-dessus) ; les
            // transactions précédentes ont répondu ; seul ce fil écrit A12, sous `core`. La relecture est comparée
            // octet par octet à la trame validée (égalité ⇒ la trame dans A12 passe la même porte).
            let same = unsafe {
                let dst = a12.as_mut_ptr().cast::<u8>();
                core::ptr::copy_nonoverlapping(core.kbc_req.as_ptr(), dst, n);
                let mut same = true;
                for (i, x) in core.kbc_req[..n].iter().enumerate() {
                    same &= core::ptr::read_volatile(dst.add(i)) == *x;
                }
                same
            };
            if !same {
                self.halt(core, "A12 relu ≠ trame de la chaîne keybag validée", None);
                return Err(EIO);
            }
            let word = sks_keybag::kbc_word(idx, txn, n);
            dma_wmb();
            core.kbc_gate[idx].arm(word);
            self.send_running(core, word, "sks chaîne keybag")?;
            core.kbc = KbcPhase::Sent;
            dev_info!(
                self.dev,
                "sks chaîne keybag #{} {} > EP 0x12 TAG {:#04x} TYPE {:#04x} PARAM 0x00 DATA {:#010x} ; A12 = {:#x} o (u64 @0x58 {:#018x}{}, en-tête reconstruit + condensé v2, corps rejoué NON journalisé) ; aucun autre mot vers 0x12\n",
                idx, name, op, txn, (n as u32) << 16, n, f.session_y,
                if loaded.is_some() { ", handle du 0x03 branché @0x60" } else { "" }
            );
            let t0 = Instant::<Monotonic>::now();
            while t0.elapsed().as_millis() < KS_LISTEN_MS && core.state == State::Running && core.kbc_reply.is_none() {
                if let CondVarTimeoutResult::Signal { .. } = self.cv.wait_interruptible_timeout(core, msecs_to_jiffies(SBIO_POLL_MS)) {
                    dev_warn!(self.dev, "signal pendant l'écoute de la chaîne keybag #{} : écoute écourtée\n", idx);
                    break;
                }
            }
            if core.state != State::Running {
                // Halted pendant l'écoute (ex. SAVE xART avec save_ack=0) : verdict SILENCE, plus rien n'est envoyé.
                core.kbc_out[idx] = sks_ipc::encode_outcome(sks_ipc::OUT_SILENCE, 0, &[0; sks_ipc::OUT_SNAP]);
                dev_warn!(self.dev, "VERDICT sks chaîne keybag #{} {} ({:#04x}) : INTERROMPU (état {:?} pendant l'écoute ; SAVE xART ?)\n", idx, name, op, core.state);
                return Err(EIO);
            }
            core.kbc = KbcPhase::Done;
            let Some(raw) = core.kbc_reply else {
                core.kbc_out[idx] = sks_ipc::encode_outcome(sks_ipc::OUT_SILENCE, 0, &[0; sks_ipc::OUT_SNAP]);
                dev_info!(self.dev, "VERDICT sks chaîne keybag #{} {} ({:#04x}) : SILENCE (aucune réponse appariée TAG {:#04x} / TYPE {:#04x} en {} ms ; {} mot(s) 0x12 après)\n", idx, name, op, op | 0x80, txn, KS_LISTEN_MS, core.kbc_rx_after);
                return Ok(false);
            };
            core.kbc_out[idx] = sks_ipc::encode_outcome(sks_ipc::OUT_REPLIED, raw, &core.kbc_snap);
            if j42b_level() && idx == sks_keybag::KBC_STEPS - 1 {
                self.wipe_a12(a12, n);
            }
            let w = Word::decode(raw);
            let rw = sks_keybag::reply_word(&w);
            if rw.status != 0 {
                dev_info!(self.dev, "VERDICT sks chaîne keybag #{} {} ({:#04x}) : REFUS (PARAM {} ≠ 0 ; TAG {:#04x}) : {:#018x}\n", idx, name, op, rw.status, w.tag, raw);
                return Ok(false);
            }
            if idx == 0 {
                // Seule lecture de la réponse par le noyau : le handle de chaînage (+0x58), déjà relevé à la réception.
                let Some(h) = sks_keybag::RedactedReply::decode(&core.kbc_snap).and_then(|r| r.handle) else {
                    dev_info!(self.dev, "VERDICT sks chaîne keybag #0 load_keybag (0x03) : PARAM 0 mais réponse trop courte pour porter un handle (+0x58) : chaîne arrêtée : {:#018x}\n", raw);
                    return Ok(false);
                };
                core.kbc_handle = Some(h);
                core.kbc_y = Some(f.session_y);
                dev_info!(self.dev, "VERDICT sks chaîne keybag #0 load_keybag (0x03) : ACCEPTÉ (PARAM 0), handle chargé = {:#010x} (macOS : 1) : {:#018x}\n", h, raw);
            } else {
                dev_info!(self.dev, "VERDICT sks chaîne keybag #{} {} ({:#04x}) : ACCEPTÉ (PARAM 0 ; TAG {:#04x}) : {:#018x}\n", idx, name, op, w.tag, raw);
            }
            Ok(true)
        }

        /// X2-A : mot reçu sur 0x12. Réponse à la trame en cours : octets de B12 pris dans le tampon séparé, B12 effacé, mot
        /// SEUL journalisé. Réponse tardive à une trame abandonnée : A12 et B12 effacés, rien d'autre.
        fn x2a_on_word(&self, core: &mut Core, w: &Word, raw: u64) {
            let (Some(x), Some(bufs)) = (core.x2a.as_mut(), self.ks_ool.as_ref()) else { return };
            let (a12, b12) = &bufs[KS_SKS];
            let declared = (w.data >> 16) as usize;
            if x.reply.is_none() && x.gate.is_reply(w) {
                self.read_b8(b12, &mut x.snap);
                self.wipe_a12(b12, declared.max(REFKEY_REPLY_MAX));
                x.reply = Some(raw);
                dev_info!(self.dev, "X2-A < réponse appariée : TAG {:#04x} TYPE {:#04x} PARAM {:#04x} DATA {:#010x} : {:#018x} ; octets NON journalisés, B12 effacé\n", w.tag, w.ty, w.param, w.data, raw);
                self.cv.notify_all();
            } else if x.gate.late_reply(w) {
                self.wipe_a12(a12, REFKEY_REQ_MAX);
                self.wipe_a12(b12, declared.max(REFKEY_REPLY_MAX));
                dev_warn!(self.dev, "X2-A < réponse TARDIVE à une trame abandonnée, NON lue : {:#018x} ; A12 et B12 effacés\n", raw);
            }
        }

        /// X2-A : attend, au plus X2A_CALM_MAX_MS, que tout SAVE reçu soit acquitté par le démon et que 0x13 soit muet
        /// depuis `ms`. false = borne atteinte, signal ou état ≠ Running.
        fn x2a_calm(&self, core: &mut MutexGuard<'_, Core>, ms: i64) -> bool {
            let t0 = Instant::<Monotonic>::now();
            loop {
                if core.state != State::Running {
                    return false;
                }
                if core.n_pend == 0 && core.nsave == core.save_seen && core.xart_last.is_none_or(|t| t.elapsed().as_millis() >= ms) {
                    return true;
                }
                if t0.elapsed().as_millis() >= X2A_CALM_MAX_MS {
                    return false;
                }
                if let CondVarTimeoutResult::Signal { .. } = self.cv.wait_interruptible_timeout(core, msecs_to_jiffies(SBIO_POLL_MS)) {
                    return false;
                }
            }
        }

        /// X2-A : `write` de /dev/sep_x2, une trame 0x22. Ok = la trame est PARTIE et son résultat attend `read`, quel qu'il
        /// soit. Err = rien n'est parti (ou driver Halted) et la phase est fermée, sauf EBUSY. Un échec ne met JAMAIS le
        /// driver en Halted : le service des SAVE xART doit continuer jusqu'au bout de la session.
        fn x2a_write(&self, req: &[u8]) -> Result {
            let mut core = self.core.lock();
            let x = core.x2a.as_mut().ok_or(EPERM)?;
            if x.busy || x.rec.is_some() {
                return Err(EBUSY);
            }
            x.busy = true;
            let r = self.x2a_step(&mut core, req);
            if let Some(x) = core.x2a.as_mut() {
                x.busy = false;
                x.reply = None;
                wipe(&mut x.req);
                wipe(&mut x.snap);
                if r.is_err() {
                    x.close();
                }
            }
            r
        }

        /// Première trame : la chaîne keybag est complète, le démon xART est là, 0x13 est calme. Ouvre alors la phase.
        fn x2a_open(&self, core: &mut MutexGuard<'_, Core>) -> Result {
            let (Some(mode), Some(session)) = (X2aMode::from_param(param_x2a_mode()), core.kbc_y) else { return Err(EPERM) };
            if !core.kbc_done || core.kbc_ok != sks_keybag::KBC_STEPS || !core.relay.unlocked501 || !core.ks_open[KS_SKS] {
                dev_err!(self.dev, "X2-A : chaîne keybag incomplète ({}/{} trames, lockState ouvert {}) : rien envoyé\n", core.kbc_ok, sks_keybag::KBC_STEPS, core.relay.unlocked501);
                return Err(EPERM);
            }
            if self.opened.load(Acquire) != 1 {
                dev_err!(self.dev, "X2-A : personne sur /dev/sep_native, un SAVE resterait sans réponse : rien envoyé\n");
                return Err(EPERM);
            }
            if !self.x2a_calm(core, X2A_CALM_MS) {
                dev_err!(self.dev, "X2-A : 0x13 pas calme ({} SAVE reçu(s), {} acquitté(s)) : rien envoyé\n", core.save_seen, core.nsave);
                return Err(ETIMEDOUT);
            }
            let (saves, last) = (core.save_seen, core.kbc_txn);
            let (rk, enc) = x2a_pins();
            let x = core.x2a.as_mut().ok_or(EPERM)?;
            if let Err(e) = x.gate.open(mode, session, last, rk, enc) {
                dev_err!(self.dev, "X2-A : ouverture refusée ({}) : rien envoyé\n", why(&e));
                return Err(EPERM);
            }
            x.save0 = saves;
            x.t0 = Instant::now();
            dev_warn!(self.dev, "X2-A : phase ouverte, mode {:?}, 1re trame TYPE {:#04x}, {} SAVE déjà acquitté(s)\n", mode, last + 1, saves);
            Ok(())
        }

        #[inline(never)]
        fn x2a_step(&self, core: &mut MutexGuard<'_, Core>, req: &[u8]) -> Result {
            let Some(bufs) = self.ks_ool.as_ref() else { return Err(EIO) };
            let (a12, n) = (&bufs[KS_SKS].0, req.len());
            if core.state != State::Running {
                return Err(EIO);
            }
            if core.x2a.as_ref().is_some_and(|x| x.gate.is_new()) {
                self.x2a_open(core)?;
            }
            let (saves, opened) = (core.save_seen, self.opened.load(Acquire) == 1);
            let x = core.x2a.as_mut().ok_or(EPERM)?;
            let save0 = x.save0;
            if saves != save0 {
                dev_err!(self.dev, "X2-A : SAVE xART arrivé entre deux trames : NON CONCLUANT, plus aucune trame 0x22\n");
                return Err(ECANCELED);
            }
            if !opened || x.t0.elapsed().as_millis() >= X2A_PHASE_MAX_MS {
                dev_err!(self.dev, "X2-A : démon xART parti ou durée de la phase dépassée : rien envoyé, phase fermée\n");
                return Err(ETIMEDOUT);
            }
            if let Err(e) = x.gate.check(req) {
                dev_err!(self.dev, "X2-A : trame refusée par la porte ({}) : rien envoyé, phase fermée\n", why(&e));
                return Err(EINVAL);
            }
            // `check` a borné `n` à REFKEY_REQ_MAX ; recontrôlé ici parce que la copie ci-dessous en dépend.
            if n > REFKEY_REQ_MAX || a12.len() < n {
                return Err(EINVAL);
            }
            // SAFETY: `a12` est une allocation cohérente vivante d'au moins `n` octets (contrôlé) ; `x.req` en a
            // REFKEY_REQ_MAX >= n. Toutes les trames 0x12 précédentes ont leur réponse (chaîne complète, porte `Idle`),
            // seul ce fil écrit A12, sous `core`.
            unsafe {
                let dst = a12.as_mut_ptr().cast::<u8>();
                core::ptr::copy_nonoverlapping(req.as_ptr(), dst, n);
                for (i, b) in x.req[..n].iter_mut().enumerate() {
                    *b = core::ptr::read_volatile(dst.add(i));
                }
            }
            // Second contrôle, complet, sur ce que contient A12.
            if x.req[..n] != *req || x.gate.check(&x.req[..n]).is_err() {
                self.wipe_a12(a12, n);
                dev_err!(self.dev, "X2-A : A12 relu différent de la trame contrôlée : rien envoyé, phase fermée\n");
                return Err(EIO);
            }
            let Ok(word) = x.gate.arm(n) else { return Err(EIO) };
            x.reply = None;
            let (step, txn) = (x.gate.step(), x.gate.txn());
            dma_wmb();
            self.send_running(core, word, "sks X2-A 0x22")?;
            dev_info!(self.dev, "X2-A #{} > EP 0x12 TAG {:#04x} TYPE {:#04x} DATA {:#010x} ; corps NON journalisé\n", step, word.tag, txn, word.data);

            // Un SAVE peut arriver avant la réponse : le démon le persiste puis l'acquitte pendant cette attente.
            let t0 = Instant::<Monotonic>::now();
            let mut signal = false;
            while core.state == State::Running && core.x2a.as_ref().is_some_and(|x| x.reply.is_none()) && t0.elapsed().as_millis() < KS_LISTEN_MS {
                if let CondVarTimeoutResult::Signal { .. } = self.cv.wait_interruptible_timeout(core, msecs_to_jiffies(SBIO_POLL_MS)) {
                    signal = true;
                    break;
                }
            }
            let halted = core.state != State::Running;
            // Référence simple : `gate`, `snap` et `out` sont empruntés séparément.
            let x: &mut X2a = core.x2a.as_mut().ok_or(EIO)?;
            let (mut rec, err) = match x.reply {
                Some(raw) => {
                    let w = Word::decode(raw);
                    // Le codec exige exactement les octets annoncés par le mot.
                    let len = ((w.data >> 16) as usize).min(REFKEY_REPLY_MAX);
                    let r = x.gate.conclude(&w, &x.snap[..len], &mut x.out);
                    self.wipe_a12(a12, n);
                    r
                }
                // Le SEP peut encore lire A12 : effacé seulement à sa réponse tardive (`x2a_on_word`).
                None => (x.gate.give_up(if signal || halted { X2aVerdict::Interrupted } else { X2aVerdict::Silence }, 0), None),
            };
            wipe(&mut x.snap);
            if let Some(e) = err {
                dev_err!(self.dev, "X2-A #{} : réponse inconnue du codec ({})\n", step, why(&e));
            }
            self.bit2_settle(core, X2A_SETTLE_MS, "SAVE X2-A", |c| c.save_seen != save0);
            if core.save_seen != save0 {
                // Politique du niveau 34 : persisté PUIS acquitté par le démon. Ici on attend seulement que ce soit fini.
                let done = self.x2a_calm(core, X2A_SETTLE_MS);
                let saves = core.save_seen - save0;
                let x = core.x2a.as_mut().ok_or(EIO)?;
                rec = x.gate.spoiled_by_save(rec, saves);
                wipe(&mut x.out);
                dev_err!(self.dev, "X2-A #{} : {} SAVE xART pendant la phase ({}) : NON CONCLUANT, plus aucune trame 0x22\n", step, saves, if done { "tous acquittés" } else { "acquittement NON confirmé" });
            }
            dev_warn!(self.dev, "VERDICT X2-A #{} TYPE {:#04x} : {:?} (détail {:#010x}, {} o à lire)\n", rec.step, rec.txn, rec.verdict, rec.detail, rec.len);
            core.x2a.as_mut().ok_or(EIO)?.rec = Some(rec);
            Ok(())
        }

        // --- X2-B (allow_sks=36) ------------------------------------------------------------------------------

        /// X2-B : un SAVE xART est arrivé depuis l'ouverture de la phase (toujours faux aux autres niveaux).
        fn x2b_spoiled(&self, core: &Core) -> bool {
            core.x2b.as_ref().is_some_and(|x| !x.gate.is_new() && core.save_seen != x.save0)
        }

        /// X2-B : ferme la phase et efface tout ce qu'elle garde, contexte ACM compris.
        fn x2b_close(&self, core: &mut Core) {
            if let Some(x) = core.x2b.as_mut() {
                x.close();
            }
            if x2b_level() {
                if let Some(h) = core.j37_handle.as_mut() {
                    wipe(h);
                }
                core.j37_handle = None;
            }
        }

        /// X2-B : mot reçu sur 0x12. Comme `x2a_on_word` : octets pris dans le tampon séparé, B12 effacé, mot SEUL journalisé.
        fn x2b_on_word(&self, core: &mut Core, w: &Word, raw: u64) {
            let (Some(x), Some(bufs)) = (core.x2b.as_mut(), self.ks_ool.as_ref()) else { return };
            let (a12, b12) = &bufs[KS_SKS];
            let used = ((w.data >> 16) as usize).max(REFKEY_REPLY_MAX);
            if x.reply.is_none() && x.gate.is_reply(w) {
                self.read_b8(b12, &mut x.snap);
                self.wipe_a12(b12, used);
                x.reply = Some(raw);
                dev_info!(self.dev, "X2-B < réponse appariée : TAG {:#04x} TYPE {:#04x} PARAM {:#04x} DATA {:#010x} : {:#018x} ; octets NON journalisés, B12 effacé\n", w.tag, w.ty, w.param, w.data, raw);
                self.cv.notify_all();
            } else if x.gate.late_reply(w) {
                self.wipe_a12(a12, REFKEY_REQ_MAX);
                self.wipe_a12(b12, used);
                dev_warn!(self.dev, "X2-B < réponse TARDIVE à une trame abandonnée, NON lue : {:#018x} ; A12 et B12 effacés\n", raw);
            }
        }

        /// X2-B : `write` de /dev/sep_x2, un pas. Ok = au moins un mot est PARTI et le résultat attend `read`. Err = rien de
        /// ce pas n'est parti (ou driver Halted) et la phase est fermée, sauf EBUSY. Un échec ne met jamais le driver en
        /// Halted : le service des SAVE xART continue.
        fn x2b_write(&self, cmd: &[u8]) -> Result {
            let mut core = self.core.lock();
            let x = core.x2b.as_mut().ok_or(EPERM)?;
            if x.busy || x.rec.is_some() {
                return Err(EBUSY);
            }
            x.busy = true;
            let r = match x2b_gate::decode_cmd(cmd) {
                Ok(step) => self.x2b_step(&mut core, step),
                Err(_) => Err(EINVAL),
            };
            let mut over = r.is_err();
            if let Some(x) = core.x2b.as_mut() {
                x.busy = false;
                x.reply = None;
                wipe(&mut x.req);
                wipe(&mut x.snap);
                over |= !x.gate.is_idle();
            }
            if over {
                self.x2b_close(&mut core);
            }
            r
        }

        /// Premier pas : mêmes conditions que `x2a_open`, plus scrd ouvert, le relais sbio libre et le passcode du login gardé.
        fn x2b_open(&self, core: &mut MutexGuard<'_, Core>) -> Result {
            let Some(session) = core.kbc_y else { return Err(EPERM) };
            if !core.kbc_done || core.kbc_ok != sks_keybag::KBC_STEPS || !core.relay.unlocked501 || !core.ks_open[KS_SKS] || !core.ks_open[KS_SCRD] {
                dev_err!(self.dev, "X2-B : chaîne keybag incomplète ({}/{} trames, lockState ouvert {}) ou scrd fermé : rien envoyé\n", core.kbc_ok, sks_keybag::KBC_STEPS, core.relay.unlocked501);
                return Err(EPERM);
            }
            if self.opened.load(Acquire) != 1 {
                dev_err!(self.dev, "X2-B : personne sur /dev/sep_native, un SAVE resterait sans réponse : rien envoyé\n");
                return Err(EPERM);
            }
            if !self.x2a_calm(core, X2A_CALM_MS) {
                dev_err!(self.dev, "X2-B : 0x13 pas calme ({} SAVE reçu(s), {} acquitté(s)) : rien envoyé\n", core.save_seen, core.nsave);
                return Err(ETIMEDOUT);
            }
            let (saves, last) = (core.save_seen, core.kbc_txn);
            core.acm_uid = X2B_UID;
            let x = core.x2b.as_mut().ok_or(EPERM)?;
            if let Err(e) = x.gate.open(session, last) {
                dev_err!(self.dev, "X2-B : ouverture refusée ({}) : rien envoyé\n", why(&e));
                return Err(EPERM);
            }
            x.save0 = saves;
            x.t0 = Instant::now();
            dev_warn!(self.dev, "X2-B : phase ouverte, 1re trame TYPE {:#04x}, {} SAVE déjà acquitté(s)\n", last + 1, saves);
            Ok(())
        }

        #[inline(never)]
        fn x2b_step(&self, core: &mut MutexGuard<'_, Core>, step: usize) -> Result {
            let Some(bufs) = self.ks_ool.as_ref() else { return Err(EIO) };
            if core.state != State::Running {
                return Err(EIO);
            }
            if core.x2b.as_ref().is_some_and(|x| x.gate.is_new()) {
                self.x2b_open(core)?;
            }
            if self.x2b_spoiled(core) {
                dev_err!(self.dev, "X2-B : SAVE xART arrivé entre deux pas : NON CONCLUANT, plus aucun mot\n");
                return Err(ECANCELED);
            }
            let opened = self.opened.load(Acquire) == 1;
            let x = core.x2b.as_mut().ok_or(EPERM)?;
            if !opened || x.t0.elapsed().as_millis() >= X2B_PHASE_MAX_MS {
                dev_err!(self.dev, "X2-B : démon xART parti ou durée de la phase dépassée : rien envoyé, phase fermée\n");
                return Err(ETIMEDOUT);
            }
            let act = match x.gate.begin(step) {
                Ok(a) => a,
                Err(e) => {
                    dev_err!(self.dev, "X2-B : pas {} refusé ({}) : rien envoyé, phase fermée\n", step, why(&e));
                    return Err(EINVAL);
                }
            };
            let name = X2B_PLAN[step].name;
            dev_info!(self.dev, "X2-B #{} : {}\n", step, name);
            let mut rec = match act {
                X2bAct::Query(k) => self.x2b_query(core, k)?,
                X2bAct::Create(_) | X2bAct::Encrypt(_) | X2bAct::Decrypt(..) => self.x2b_frame(core, &bufs[KS_SKS].0)?,
                X2bAct::Credit => self.x2b_credit(core, &bufs[KS_SKS].0, &bufs[KS_SCRD])?,
                X2bAct::Policy => match self.x2b_policy(core, &bufs[KS_SCRD], scrd::J38_VP2, 0)? {
                    Some(r) => r,
                    None => self.x2b_satisfied(core)?,
                },
            };
            self.bit2_settle(core, X2A_SETTLE_MS, "SAVE X2-B", |c| self.x2b_spoiled(c));
            if self.x2b_spoiled(core) {
                // Persisté PUIS acquitté par le démon (politique du niveau 34) ; ici on attend seulement que ce soit fini.
                let done = self.x2a_calm(core, X2A_SETTLE_MS);
                let seen = core.save_seen;
                let x = core.x2b.as_mut().ok_or(EIO)?;
                let saves = seen - x.save0;
                rec = x.gate.spoiled_by_save(rec, saves);
                dev_err!(self.dev, "X2-B #{} : {} SAVE xART pendant la phase ({}) : NON CONCLUANT, plus aucun mot\n", step, saves, if done { "tous acquittés" } else { "acquittement NON confirmé" });
            }
            dev_warn!(self.dev, "VERDICT X2-B #{} {} : {:?}, TYPE {:#04x}, sous-pas {}, PARAM {}, état {:#x}\n", rec.step, name, rec.verdict, rec.txn, rec.sub, rec.param, rec.state);
            let x = core.x2b.as_mut().ok_or(EIO)?;
            if let X2bAct::Create(k) = act {
                if let Some(sha) = x.gate.key_sha8(k) {
                    dev_info!(self.dev, "X2-B : clé {:?}, sha256[0..8] {:02x?}\n", k, sha);
                }
            }
            x.rec = Some(rec);
            Ok(())
        }

        /// Copie `b` dans A12 et la relit dans `x.req`. false = la copie relue diffère (A12 effacé).
        fn x2b_put(&self, core: &mut Core, a12: &Ool, b: &[u8]) -> bool {
            let Some(x) = core.x2b.as_mut() else { return false };
            let n = b.len();
            if n > REFKEY_REQ_MAX || a12.len() < n {
                return false;
            }
            // SAFETY: `a12` est une allocation cohérente vivante d'au moins `n` octets (contrôlé), `x.req` aussi. Toutes les
            // trames 0x12 précédentes ont leur réponse (porte `Begun`), seul ce fil écrit A12, sous `core`.
            unsafe {
                let dst = a12.as_mut_ptr().cast::<u8>();
                core::ptr::copy_nonoverlapping(b.as_ptr(), dst, n);
                for (i, r) in x.req[..n].iter_mut().enumerate() {
                    *r = core::ptr::read_volatile(dst.add(i));
                }
            }
            let same = x.req[..n] == *b;
            if !same {
                self.wipe_a12(a12, n);
            }
            same
        }

        /// Attend la réponse à la trame 0x12 en vol. Err(verdict) = silence, signal ou driver Halted.
        fn x2b_wait(&self, core: &mut MutexGuard<'_, Core>) -> core::result::Result<u64, X2bVerdict> {
            let t0 = Instant::<Monotonic>::now();
            loop {
                if let Some(raw) = core.x2b.as_ref().and_then(|x| x.reply) {
                    return Ok(raw);
                }
                if core.state != State::Running {
                    return Err(X2bVerdict::Interrupted);
                }
                if t0.elapsed().as_millis() >= KS_LISTEN_MS {
                    return Err(X2bVerdict::Silence);
                }
                if let CondVarTimeoutResult::Signal { .. } = self.cv.wait_interruptible_timeout(core, msecs_to_jiffies(SBIO_POLL_MS)) {
                    return Err(X2bVerdict::Interrupted);
                }
            }
        }

        /// X2-B : la trame 0x22 du pas en cours, bâtie ici, contrôlée sur la copie relue de A12, envoyée une fois.
        #[inline(never)]
        fn x2b_frame(&self, core: &mut MutexGuard<'_, Core>, a12: &Ool) -> Result<X2bRec> {
            let n = self.x2b_load(core, a12)?;
            let x = core.x2b.as_mut().ok_or(EPERM)?;
            let word = x.gate.arm(n).map_err(|_| EIO)?;
            x.reply = None;
            dma_wmb();
            self.send_running(core, word, "sks X2-B 0x22")?;
            dev_info!(self.dev, "X2-B > EP 0x12 TAG {:#04x} TYPE {:#04x} DATA {:#010x} ; corps NON journalisé\n", word.tag, word.ty, word.data);
            let got = self.x2b_wait(core);
            let x: &mut X2b = core.x2b.as_mut().ok_or(EIO)?;
            match got {
                Ok(raw) => {
                    let w = Word::decode(raw);
                    let len = ((w.data >> 16) as usize).min(REFKEY_REPLY_MAX);
                    let (rec, err) = x.gate.conclude(&w, &x.snap[..len]);
                    self.wipe_a12(a12, n);
                    if let Some(e) = err {
                        dev_err!(self.dev, "X2-B #{} : réponse inconnue du codec ({})\n", rec.step, why(&e));
                    }
                    Ok(rec)
                }
                // Le SEP peut encore lire A12 : effacé seulement à sa réponse tardive (`x2b_on_word`).
                Err(v) => Ok(x.gate.give_up(v, 0, 0)),
            }
        }

        /// Bâtit la trame du pas, la pose dans A12 et contrôle la copie relue. Fonction à part : ses 3 ko de pile sont rendus
        /// avant l'attente de la réponse et le décodage.
        #[inline(never)]
        fn x2b_load(&self, core: &mut Core, a12: &Ool) -> Result<usize> {
            let x = core.x2b.as_mut().ok_or(EPERM)?;
            let fr = x.gate.frame(x2b_now_us()).map_err(|e| {
                dev_err!(self.dev, "X2-B : trame non construite ({}) : rien envoyé, phase fermée\n", why(&e));
                EINVAL
            })?;
            let n = fr.as_bytes().len();
            if !self.x2b_put(core, a12, fr.as_bytes()) {
                dev_err!(self.dev, "X2-B : A12 relu différent de la trame : rien envoyé, phase fermée\n");
                return Err(EIO);
            }
            let x = core.x2b.as_mut().ok_or(EPERM)?;
            if let Err(e) = x.gate.check(&x.req[..n]) {
                self.wipe_a12(a12, n);
                dev_err!(self.dev, "X2-B : trame refusée par la porte ({}) : rien envoyé, phase fermée\n", why(&e));
                return Err(EINVAL);
            }
            Ok(n)
        }

        /// X2-B : UNE lecture sbio (0x33 puis 0x36, uid 1000). La valeur va dans la porte et nulle part ailleurs. Silence ou
        /// signal : pas de Halted, plus aucune commande sbio (`listen`), une réponse tardive n'est pas lue.
        #[inline(never)]
        fn x2b_query(&self, core: &mut MutexGuard<'_, Core>, rank: usize) -> Result<X2bRec> {
            let payload = X2B_UID.to_le_bytes();
            let op = sbio_gate::X2B_QUERIES.get(rank).ok_or(EINVAL)?.op;
            let step = sbio_gate::check_x2b_query(rank, op, &payload).map_err(|_| EINVAL)?;
            if core.sbio != SbioPhase::Relay || core.relay.listen || core.relay.txn.is_some() || core.relay.reply.is_some() || core.relay.match_next != 0 {
                dev_err!(self.dev, "X2-B : relais sbio occupé ou fermé : rien envoyé, phase fermée\n");
                return Err(EPERM);
            }
            self.write_a8(core, step, &payload, 0)?;
            let w = Word::new(EP_SBIO, GT_TAG_CMD, op, 0, 0);
            if core.relay.counter.check(&Msg::new(0, Dir::ToSep, w)).is_err() {
                self.halt(core, "sbio : compteur GT faux à l'envoi", None);
                return Err(EIO);
            }
            core.relay.buf.clear();
            core.relay.txn = Some(Txn {
                step, sent: false, frags_in: 1, sent_in: 0, want_next: false, want_more: false, done: false, total: None,
                got: 0, nfrag: 0, nfd: 0, last: w, bio: false,
            });
            dma_wmb();
            self.send_running(core, w, "sbio X2-B (fc)")?;
            if let Some(t) = core.relay.txn.as_mut() {
                t.sent = true;
                t.sent_in = 1;
            }
            let mut left = msecs_to_jiffies(RELAY_REPLY_TIMEOUT_MS);
            let failed = loop {
                let Some(t) = core.relay.txn.as_ref() else { break Some(X2bVerdict::Interrupted) };
                if t.done {
                    break None;
                }
                if core.state != State::Running {
                    break Some(X2bVerdict::Interrupted);
                }
                if t.want_more {
                    let more = Word::new(EP_SBIO, gt::TAG_FE, op, 0, u32::from(t.nfd) << 16);
                    if core.relay.counter.check(&Msg::new(0, Dir::ToSep, more)).is_err() {
                        self.halt(core, "sbio : compteur GT faux au > fe", None);
                        break Some(X2bVerdict::Interrupted);
                    }
                    if self.send_running(core, more, "sbio X2-B (fe)").is_err() {
                        break Some(X2bVerdict::Interrupted);
                    }
                    if let Some(t) = core.relay.txn.as_mut() {
                        t.want_more = false;
                    }
                    left = msecs_to_jiffies(RELAY_REPLY_TIMEOUT_MS);
                    continue;
                }
                match self.cv.wait_interruptible_timeout(core, left) {
                    CondVarTimeoutResult::Woken { jiffies } => left = jiffies,
                    CondVarTimeoutResult::Timeout => break Some(X2bVerdict::Silence),
                    CondVarTimeoutResult::Signal { .. } => break Some(X2bVerdict::Interrupted),
                }
            };
            let c: &mut Core = core;
            let t = c.relay.txn.take();
            let x = c.x2b.as_mut().ok_or(EIO)?;
            let mut rec = match (failed, t) {
                (None, Some(t)) if t.last.tag == gt::TAG_FF => {
                    let mut code = [0u8; 4];
                    if let Some((_, b8)) = self.sbio_ool.as_ref() {
                        self.read_b8_at(b8, gt::GT_ERR_CODE_OFF, &mut code);
                    }
                    x.gate.give_up(X2bVerdict::RefusedState, 0, u32::from_le_bytes(code))
                }
                (None, Some(t)) => {
                    let got = t.got.min(c.relay.buf.len());
                    x.gate.conclude_query(&c.relay.buf[..got])
                }
                (v, _) => {
                    c.relay.listen = true;
                    x.gate.give_up(v.unwrap_or(X2bVerdict::Interrupted), 0, 0)
                }
            };
            rec.sub = op;
            wipe(&mut c.relay.buf[..]);
            c.relay.buf.clear();
            if failed.is_none() {
                if let Some((_, b8)) = self.sbio_ool.as_ref() {
                    self.wipe_a12(b8, b8.len());
                }
            }
            Ok(rec)
        }

        /// X2-B : UNE opération scrd de la chaîne J38 (`j38_scrd_op`). Ok(None) = réponse de la forme connue ; Ok(Some) = fin
        /// du pas. A0a et B0a sont effacés dès la réponse (ils portent le contexte).
        fn x2b_policy(&self, core: &mut MutexGuard<'_, Core>, ool: &(Ool, Ool), i: usize, sub: u8) -> Result<Option<X2bRec>> {
            if self.x2b_spoiled(core) {
                return Ok(Some(core.x2b.as_mut().ok_or(EIO)?.gate.give_up(X2bVerdict::Interrupted, sub, 0)));
            }
            core.j38_ops[i] = scrd::J38Op::default();
            let ok = self.j38_scrd_op(core, &ool.0, &ool.1, i)?;
            let op = core.j38_ops[i];
            if op.replied {
                self.wipe_a12(&ool.0, scrd::SCRD_MAX_CMD_LEN);
                self.wipe_a12(&ool.1, sks_ipc::OUT_SNAP);
            }
            if ok {
                return Ok(None);
            }
            let v = if !op.replied { X2bVerdict::Silence } else if op.info != 0 { X2bVerdict::RefusedState } else { X2bVerdict::Malformed };
            Ok(Some(core.x2b.as_mut().ok_or(EIO)?.gate.give_up(v, sub, op.info)))
        }

        /// Conclut un VerifyPolicy bien formé (créneau `J38_VP2`) par son champ `satisfied`.
        fn x2b_satisfied(&self, core: &mut Core) -> Result<X2bRec> {
            let s = core.j38_ops[scrd::J38_VP2].vp.satisfied;
            Ok(core.x2b.as_mut().ok_or(EIO)?.gate.conclude_policy(s))
        }

        /// X2-B, T3 : contexte ACM crédité par le passcode. Chaîne J38 déjà jouée à l'enrôlement (J42a), mêmes fonctions scrd :
        /// INIT, ContextCreate, VerifyPolicy, Externalize, 0x8c, VerifyPolicy. Un SAVE à n'importe quel point : plus aucun mot.
        #[inline(never)]
        fn x2b_credit(&self, core: &mut MutexGuard<'_, Core>, a12: &Ool, ool: &(Ool, Ool)) -> Result<X2bRec> {
            self.scrd_context_run(core, &ool.0, &ool.1)?;
            if core.scrd_ctx_reply.is_some() {
                self.wipe_a12(&ool.1, sks_ipc::OUT_SNAP);
            }
            let spoiled = self.x2b_spoiled(core);
            let (init, reply, handle) = (core.scrd_init_ack.is_some(), core.scrd_ctx_reply, core.j37_handle);
            let x = core.x2b.as_mut().ok_or(EIO)?;
            let sub = if init { x2b_gate::X2B_SUB_CONTEXT } else { x2b_gate::X2B_SUB_INIT };
            let Some(mut h) = handle.filter(|_| !spoiled) else {
                let info = reply.map(|r| scrd::scrd_reply_info(&Word::decode(r)));
                return Ok(match info {
                    _ if spoiled => x.gate.give_up(X2bVerdict::Interrupted, sub, 0),
                    None => x.gate.give_up(X2bVerdict::Silence, sub, 0),
                    Some(0) => x.gate.give_up(X2bVerdict::Malformed, sub, 0),
                    Some(i) => x.gate.give_up(X2bVerdict::RefusedState, sub, i),
                });
            };
            let set = x.gate.set_context(&h);
            wipe(&mut h);
            if set.is_err() {
                return Ok(x.gate.give_up(X2bVerdict::Malformed, sub, 0));
            }
            for (i, sub) in [(scrd::J38_VP1, x2b_gate::X2B_SUB_POLICY1), (scrd::J38_EXT1, x2b_gate::X2B_SUB_EXTERNALIZE)] {
                if let Some(r) = self.x2b_policy(core, ool, i, sub)? {
                    return Ok(r);
                }
            }
            // verify_secret 0x8c : session et compteur de la chaîne keybag, passcode accepté au login, contexte ci-dessus.
            let spoiled = self.x2b_spoiled(core);
            let x = core.x2b.as_mut().ok_or(EIO)?;
            if spoiled {
                return Ok(x.gate.give_up(X2bVerdict::Interrupted, x2b_gate::X2B_SUB_EXTERNALIZE, 0));
            }
            let mut b = x.gate.secret_frame(x2b_now_us()).map_err(|_| EINVAL)?;
            let n = b.len();
            let put = self.x2b_put(core, a12, &b);
            wipe(&mut b);
            let x = core.x2b.as_mut().ok_or(EIO)?;
            if !put || x.gate.check_secret(&x.req[..n]).is_err() {
                self.wipe_a12(a12, n);
                dev_err!(self.dev, "X2-B : 0x8c relu dans A12 refusé par la porte : NON envoyé, phase fermée\n");
                return Err(EIO);
            }
            wipe(&mut x.req);
            let word = x.gate.arm_secret().map_err(|_| EIO)?;
            x.reply = None;
            dma_wmb();
            self.send_running(core, word, "sks X2-B verify_secret 0x8c")?;
            dev_info!(self.dev, "X2-B > EP 0x12 TAG {:#04x} TYPE {:#04x} DATA {:#010x} ; corps NON journalisé\n", word.tag, word.ty, word.data);
            let got = self.x2b_wait(core);
            let x = core.x2b.as_mut().ok_or(EIO)?;
            match got {
                Ok(raw) => {
                    let end = x.gate.conclude_secret(&Word::decode(raw));
                    self.wipe_a12(a12, n);
                    if let Some(r) = end {
                        return Ok(r);
                    }
                }
                Err(v) => return Ok(x.gate.give_up(v, x2b_gate::X2B_SUB_SECRET, 0)),
            }
            // Un SAVE a suivi le 0x7c de l'enrôlement (~110 ms) : le guetter ici, avant le mot scrd suivant.
            self.bit2_settle(core, X2A_SETTLE_MS, "SAVE X2-B après le 0x8c", |c| self.x2b_spoiled(c));
            match self.x2b_policy(core, ool, scrd::J38_VP2, x2b_gate::X2B_SUB_POLICY2)? {
                Some(r) => Ok(r),
                None => self.x2b_satisfied(core),
            }
        }

        // --- X2-C (allow_sks=37) ------------------------------------------------------------------------------

        /// X2-C : mot reçu sur 0x12 ou 0x0a. Octets pris dans le tampon séparé, B12 ou B0a effacé, mot SEUL journalisé.
        fn x2c_on_word(&self, core: &mut Core, w: &Word, raw: u64) {
            let (Some(x), Some(bufs)) = (core.x2c.as_mut(), self.ks_ool.as_ref()) else { return };
            let (i, declared) = if w.ep == EP_SKS { (KS_SKS, (w.data >> 16) as usize) } else { (KS_SCRD, usize::from(scrd::scrd_len(w))) };
            let (a, b) = &bufs[i];
            let used = declared.max(REFKEY_REPLY_MAX);
            if x.reply.is_none() && x.gate.is_reply(w) {
                self.read_b8(b, &mut x.snap);
                self.wipe_a12(b, used);
                x.reply = Some(raw);
                dev_info!(self.dev, "X2-C < réponse appariée : EP {:#04x} TAG {:#04x} TYPE {:#04x} PARAM {:#04x} DATA {:#010x} : {:#018x} ; octets NON journalisés, tampon effacé\n", w.ep, w.tag, w.ty, w.param, w.data, raw);
                self.cv.notify_all();
            } else if x.gate.late_reply(w) {
                self.wipe_a12(a, REFKEY_REQ_MAX);
                self.wipe_a12(b, used);
                dev_warn!(self.dev, "X2-C < réponse TARDIVE à une trame abandonnée, NON lue : {:#018x} ; tampons effacés\n", raw);
            }
        }

        /// X2-C : `write` de /dev/sep_x2. Ok = le pas est joué et son résultat attend `read`, ou la fenêtre d'une passe est
        /// ouverte (rien à lire). Err = aucun mot de plus n'est parti (ou driver Halted) et la phase est fermée, sauf EBUSY. Un
        /// échec ne met jamais le driver en Halted : le service des SAVE xART continue.
        fn x2c_write(&self, cmd: &[u8]) -> Result {
            let mut core = self.core.lock();
            let txn = core.relay.txn.is_some() || core.relay.reply.is_some();
            let x = core.x2c.as_mut().ok_or(EPERM)?;
            if x.busy || x.rec.is_some() || txn {
                return Err(EBUSY);
            }
            x.busy = true;
            let r = match x2c_gate::decode_cmd(cmd) {
                Ok(X2cAsk::Play(step)) => self.x2c_step(&mut core, step),
                Ok(X2cAsk::EndPass(step)) => self.x2c_pass_end(&mut core, step),
                Err(_) => Err(EINVAL),
            };
            if let Some(x) = core.x2c.as_mut() {
                x.busy = false;
                x.reply = None;
                wipe(&mut x.req);
                wipe(&mut x.snap);
                if r.is_err() || !(x.gate.is_idle() || x.gate.in_window()) {
                    x.close();
                }
            }
            r
        }

        /// X2-D `relire` : la clé et la donnée gardées, avant le premier pas. Rien n'est envoyé au SEP. Échec : phase fermée.
        fn x2d_load(&self, b: &[u8]) -> Result {
            let mut core = self.core.lock();
            let x = core.x2c.as_mut().ok_or(EPERM)?;
            if x.busy {
                return Err(EBUSY);
            }
            if let Err(e) = x.gate.load(b) {
                x.close();
                dev_err!(self.dev, "X2-D : clé ou donnée refusée ({}) : rien envoyé, phase fermée\n", why(&e));
                return Err(EINVAL);
            }
            if let Some(sha) = x.gate.key_sha8(x2c_gate::X2cKey::Bio) {
                dev_info!(self.dev, "X2-D : clé relue, sha256[0..8] {:02x?}\n", sha);
            }
            Ok(())
        }

        /// Premier pas : mêmes conditions que `x2b_open`.
        fn x2c_open(&self, core: &mut MutexGuard<'_, Core>) -> Result {
            let Some(session) = core.kbc_y else { return Err(EPERM) };
            if !core.kbc_done || core.kbc_ok != sks_keybag::KBC_STEPS || !core.relay.unlocked501 || !core.ks_open[KS_SKS] || !core.ks_open[KS_SCRD] {
                dev_err!(self.dev, "X2-C : chaîne keybag incomplète ({}/{} trames, lockState ouvert {}) ou scrd fermé : rien envoyé\n", core.kbc_ok, sks_keybag::KBC_STEPS, core.relay.unlocked501);
                return Err(EPERM);
            }
            if self.opened.load(Acquire) != 1 {
                dev_err!(self.dev, "X2-C : personne sur /dev/sep_native, un SAVE resterait sans réponse : rien envoyé\n");
                return Err(EPERM);
            }
            if !self.x2a_calm(core, X2A_CALM_MS) {
                dev_err!(self.dev, "X2-C : 0x13 pas calme ({} SAVE reçu(s), {} acquitté(s)) : rien envoyé\n", core.save_seen, core.nsave);
                return Err(ETIMEDOUT);
            }
            let (saves, last) = (core.save_seen, core.kbc_txn);
            let x = core.x2c.as_mut().ok_or(EPERM)?;
            if let Err(e) = x.gate.open(session, last) {
                dev_err!(self.dev, "X2-C : ouverture refusée ({}) : rien envoyé\n", why(&e));
                return Err(EPERM);
            }
            x.save0 = saves;
            x.t0 = Instant::now();
            dev_warn!(self.dev, "X2-C : phase ouverte, plan {}, 1re trame TYPE {:#04x}, {} SAVE déjà acquitté(s)\n", x.gate.mode().label(), last + 1, saves);
            Ok(())
        }

        /// Un SAVE xART est arrivé hors d'une passe.
        fn x2c_spoiled(&self, core: &Core) -> bool {
            core.x2c.as_ref().is_some_and(|x| core.save_seen != x.save0)
        }

        #[inline(never)]
        fn x2c_step(&self, core: &mut MutexGuard<'_, Core>, step: usize) -> Result {
            let Some(bufs) = self.ks_ool.as_ref() else { return Err(EIO) };
            if core.state != State::Running {
                return Err(EIO);
            }
            if core.x2c.as_ref().is_some_and(|x| x.gate.is_new()) {
                self.x2c_open(core)?;
            }
            if self.x2c_spoiled(core) {
                dev_err!(self.dev, "X2-C : SAVE xART hors passe : NON CONCLUANT, plus aucun mot\n");
                return Err(ECANCELED);
            }
            let opened = self.opened.load(Acquire) == 1;
            let x = core.x2c.as_mut().ok_or(EPERM)?;
            if !opened || x.t0.elapsed().as_millis() >= X2C_PHASE_MAX_MS || x.expired() {
                dev_err!(self.dev, "X2-C : démon xART parti, durée de la phase dépassée ou passe 2 vieille de 8 minutes : rien envoyé, phase fermée\n");
                return Err(ETIMEDOUT);
            }
            let act = match x.gate.begin(step) {
                Ok(a) => a,
                Err(e) => {
                    dev_err!(self.dev, "X2-C : pas {} refusé ({}) : rien envoyé, phase fermée\n", step, why(&e));
                    return Err(EINVAL);
                }
            };
            dev_info!(self.dev, "X2-C #{} ({}) : {}\n", step, x.gate.mode().plan()[step].n, x.gate.mode().plan()[step].name);
            let rec = match act {
                X2cAct::Pass(enrolled) => {
                    x.t_window = Instant::now();
                    if enrolled {
                        x.t_credit = Some(x.t_window);
                    }
                    dev_warn!(self.dev, "X2-C #{} : fenêtre de la passe OUVERTE ; {} image(s) au plus\n", step, x2c_gate::X2C_IMAGES_MAX);
                    return Ok(());
                }
                X2cAct::Query(k) => self.x2c_query(core, k)?,
                X2cAct::Create(_) | X2cAct::Encrypt(_) | X2cAct::Decrypt(..) => self.x2c_frame(core, &bufs[KS_SKS].0)?,
                X2cAct::Context(_) | X2cAct::Policy(_) | X2cAct::Externalize(_) => self.x2c_scrd(core, &bufs[KS_SCRD].0)?,
            };
            self.bit2_settle(core, X2A_SETTLE_MS, "SAVE X2-C", |c| self.x2c_spoiled(c));
            self.x2c_done(core, rec, act)
        }

        /// Fin d'une passe : attend que ses SAVE soient acquittés et que 0x13 se taise, puis rend le résultat.
        #[inline(never)]
        fn x2c_pass_end(&self, core: &mut MutexGuard<'_, Core>, step: usize) -> Result {
            let calm = self.x2a_calm(core, X2A_SETTLE_MS);
            if core.state != State::Running {
                return Err(EIO);
            }
            let (saves, acked, tail) = (core.save_seen, core.nsave, core.relay.tail);
            let x = core.x2c.as_mut().ok_or(EPERM)?;
            let (seen, acked) = (saves.saturating_sub(x.save0), acked.saturating_sub(x.save0));
            let rec = x.gate.pass_end(step, tail, seen, acked).map_err(|e| {
                dev_err!(self.dev, "X2-C : fin de passe {} refusée ({})\n", step, why(&e));
                EINVAL
            })?;
            x.save0 = saves;
            dev_info!(self.dev, "X2-C #{} : fenêtre de la passe FERMÉE ; {} SAVE reçu(s), {} acquitté(s) dans la fenêtre, 0x13 {} ; fin de passe {:#04x}\n", step, seen, acked, if calm { "calme" } else { "PAS calme" }, tail);
            let act = x.gate.mode().plan()[step].act;
            self.x2c_done(core, rec, act)
        }

        /// Range le résultat du pas, après le contrôle des SAVE hors passe et du temps écoulé.
        fn x2c_done(&self, core: &mut MutexGuard<'_, Core>, mut rec: X2cRec, act: X2cAct) -> Result {
            if self.x2c_spoiled(core) {
                // Persisté PUIS acquitté par le démon (politique du niveau 34) ; ici on attend seulement que ce soit fini.
                let done = self.x2a_calm(core, X2A_SETTLE_MS);
                let seen = core.save_seen;
                let x = core.x2c.as_mut().ok_or(EIO)?;
                let saves = seen - x.save0;
                rec = x.gate.spoiled_by_save(rec, saves);
                dev_err!(self.dev, "X2-C #{} : {} SAVE xART hors passe ({}) : NON CONCLUANT, plus aucun mot\n", rec.step, saves, if done { "tous acquittés" } else { "acquittement NON confirmé" });
            }
            let x = core.x2c.as_mut().ok_or(EIO)?;
            if x.expired() {
                rec = x.gate.too_late(rec);
                dev_err!(self.dev, "X2-C #{} : fini plus de 8 minutes après l'ouverture de la passe 2 : NON CONCLUANT, plus aucun mot\n", rec.step);
            }
            dev_warn!(self.dev, "VERDICT X2-C #{} {} : {:?}, TYPE {:#04x}, sous-code {}, PARAM {}, état {:#x}, {} SAVE, drapeaux {:#x}\n", rec.step, x.gate.mode().plan()[usize::from(rec.step)].name, rec.verdict, rec.txn, rec.sub, rec.param, rec.state, rec.saves, rec.flags);
            if let X2cAct::Create(k) = act {
                if let Some(sha) = x.gate.key_sha8(k) {
                    dev_info!(self.dev, "X2-C : clé {:?}, sha256[0..8] {:02x?}\n", k, sha);
                }
            }
            x.rec = Some(rec);
            Ok(())
        }

        /// Copie `b` dans `a` (A12 ou A0a) et le relit dans `x.req`. false = la copie relue diffère (tampon effacé).
        fn x2c_put(&self, core: &mut Core, a: &Ool, b: &[u8]) -> bool {
            let Some(x) = core.x2c.as_mut() else { return false };
            let n = b.len();
            if n > REFKEY_REQ_MAX || a.len() < n {
                return false;
            }
            // SAFETY: `a` est une allocation cohérente vivante d'au moins `n` octets (contrôlé), `x.req` aussi. Toutes les
            // trames précédentes de cet endpoint ont leur réponse (porte `Begun`), seul ce fil écrit `a`, sous `core`.
            unsafe {
                let dst = a.as_mut_ptr().cast::<u8>();
                core::ptr::copy_nonoverlapping(b.as_ptr(), dst, n);
                for (i, r) in x.req[..n].iter_mut().enumerate() {
                    *r = core::ptr::read_volatile(dst.add(i));
                }
            }
            let same = x.req[..n] == *b;
            if !same {
                self.wipe_a12(a, n);
            }
            same
        }

        /// Attend la réponse à la trame en vol. Err(verdict) = silence, signal ou driver Halted.
        fn x2c_wait(&self, core: &mut MutexGuard<'_, Core>) -> core::result::Result<u64, X2cVerdict> {
            let t0 = Instant::<Monotonic>::now();
            loop {
                if let Some(raw) = core.x2c.as_ref().and_then(|x| x.reply) {
                    return Ok(raw);
                }
                if core.state != State::Running {
                    return Err(X2cVerdict::Interrupted);
                }
                if t0.elapsed().as_millis() >= KS_LISTEN_MS {
                    return Err(X2cVerdict::Silence);
                }
                if let CondVarTimeoutResult::Signal { .. } = self.cv.wait_interruptible_timeout(core, msecs_to_jiffies(SBIO_POLL_MS)) {
                    return Err(X2cVerdict::Interrupted);
                }
            }
        }

        /// X2-C : la trame 0x22 du pas en cours, bâtie ici, contrôlée sur la copie relue de A12, envoyée une fois.
        #[inline(never)]
        fn x2c_frame(&self, core: &mut MutexGuard<'_, Core>, a12: &Ool) -> Result<X2cRec> {
            let n = self.x2c_load(core, a12)?;
            let x = core.x2c.as_mut().ok_or(EPERM)?;
            let word = x.gate.arm(n).map_err(|_| EIO)?;
            x.reply = None;
            dma_wmb();
            self.send_running(core, word, "sks X2-C 0x22")?;
            dev_info!(self.dev, "X2-C > EP 0x12 TAG {:#04x} TYPE {:#04x} DATA {:#010x} ; corps NON journalisé\n", word.tag, word.ty, word.data);
            let got = self.x2c_wait(core);
            let x: &mut X2c = core.x2c.as_mut().ok_or(EIO)?;
            match got {
                Ok(raw) => {
                    let w = Word::decode(raw);
                    let len = ((w.data >> 16) as usize).min(REFKEY_REPLY_MAX);
                    let (rec, err) = x.gate.conclude(&w, &x.snap[..len]);
                    self.wipe_a12(a12, n);
                    if let Some(e) = err {
                        dev_err!(self.dev, "X2-C #{} : réponse inconnue du codec ({})\n", rec.step, why(&e));
                    }
                    Ok(rec)
                }
                // Le SEP peut encore lire A12 : effacé seulement à sa réponse tardive (`x2c_on_word`).
                Err(v) => Ok(x.gate.give_up(v, 0)),
            }
        }

        /// Bâtit la trame du pas, la pose dans A12 et contrôle la copie relue. Fonction à part, comme `x2b_load`, pour la pile.
        #[inline(never)]
        fn x2c_load(&self, core: &mut Core, a12: &Ool) -> Result<usize> {
            let x = core.x2c.as_mut().ok_or(EPERM)?;
            let fr = x.gate.frame(x2b_now_us()).map_err(|e| {
                dev_err!(self.dev, "X2-C : trame non construite ({}) : rien envoyé, phase fermée\n", why(&e));
                EINVAL
            })?;
            let n = fr.as_bytes().len();
            if !self.x2c_put(core, a12, fr.as_bytes()) {
                dev_err!(self.dev, "X2-C : A12 relu différent de la trame : rien envoyé, phase fermée\n");
                return Err(EIO);
            }
            let x = core.x2c.as_mut().ok_or(EPERM)?;
            if let Err(e) = x.gate.check(&x.req[..n]) {
                self.wipe_a12(a12, n);
                dev_err!(self.dev, "X2-C : trame refusée par la porte ({}) : rien envoyé, phase fermée\n", why(&e));
                return Err(EINVAL);
            }
            Ok(n)
        }

        /// X2-C : les commandes scrd du pas en cours (une, ou l'INIT puis le ContextCreate de C1), chacune relue dans A0a, armée
        /// et envoyée une fois. A0a et B0a, qui portent le contexte, sont effacés dès la réponse.
        #[inline(never)]
        fn x2c_scrd(&self, core: &mut MutexGuard<'_, Core>, a0a: &Ool) -> Result<X2cRec> {
            loop {
                if self.x2c_spoiled(core) {
                    return Ok(core.x2c.as_mut().ok_or(EIO)?.gate.give_up(X2cVerdict::Interrupted, 0));
                }
                let mut f = core.x2c.as_mut().ok_or(EPERM)?.gate.scrd_frame().map_err(|_| EINVAL)?;
                let n = f.len;
                let put = self.x2c_put(core, a0a, &f.b[..n]);
                let cat = f.b[4];
                wipe(&mut f.b);
                let x: &mut X2c = core.x2c.as_mut().ok_or(EPERM)?;
                let armed = if put { x.gate.scrd_arm(&x.req[..n]).ok() } else { None };
                wipe(&mut x.req);
                let Some(word) = armed else {
                    self.wipe_a12(a0a, n);
                    dev_err!(self.dev, "X2-C : A0a relu différent de la commande : rien envoyé, phase fermée\n");
                    return Err(EIO);
                };
                x.reply = None;
                dma_wmb();
                self.send_running(core, word, "scrd X2-C (TAG 1)")?;
                dev_info!(self.dev, "X2-C > EP 0x0a TAG 1 catégorie {:#04x} longueur {:#x} ; corps NON journalisé\n", cat, n);
                let got = self.x2c_wait(core);
                let x: &mut X2c = core.x2c.as_mut().ok_or(EIO)?;
                let raw = match got {
                    Ok(raw) => raw,
                    Err(v) => return Ok(x.gate.give_up(v, 0)),
                };
                let (rec, err) = x.gate.conclude_scrd(&Word::decode(raw), &x.snap);
                wipe(&mut x.snap);
                x.reply = None;
                self.wipe_a12(a0a, n);
                if let Some(e) = err {
                    dev_err!(self.dev, "X2-C : réponse scrd inconnue du codec ({})\n", why(&e));
                }
                if let Some(rec) = rec {
                    return Ok(rec);
                }
            }
        }

        /// X2-C : une commande de passe de match peut-elle être remise aux portes habituelles ? Non : EPERM, rien envoyé, pas de
        /// Halted.
        fn x2c_pass_ok(&self, core: &mut Core, op: u8) -> Result {
            let saves = core.save_seen;
            // Un 0x0b de clôture trop tôt dans la fin de passe mettrait le driver en Halted : refusé ici, sans rien arrêter.
            let early = op == sbio_gate::OP_CANCEL && core.relay.pass_verdict && core.relay.tail & sbio_gate::TAIL_22 == 0;
            let x = core.x2c.as_mut().ok_or(EPERM)?;
            let refused = match x.gate.pass_check(op) {
                Err(why) => Some(why),
                Ok(()) if early => Some("0x0b avant 0x1f et 0x22"),
                Ok(()) if op == sbio_gate::OP_ASYNC_CAPTURE && saves != x.save0 => {
                    x.gate.pass_stop();
                    Some("SAVE xART avant le doigt")
                }
                Ok(()) if op == sbio_gate::OP_ASYNC_CAPTURE && x.t_window.elapsed().as_millis() >= X2C_WINDOW_MAX_MS => Some("fenêtre de la passe trop vieille"),
                Ok(()) => None,
            };
            if let Some(why) = refused {
                dev_err!(self.dev, "X2-C : commande sbio {:#04x} REFUSÉE, rien envoyé (pas de Halted) : {}\n", op, why);
                return Err(EPERM);
            }
            Ok(())
        }

        /// X2-C : le 0x06 de 0xa7 o. `service` (0x97 o, de sbiod) a passé la porte habituelle ; le noyau ajoute le handle de C1 et
        /// les trois autres différences, écrit A8, le relit, puis efface ses copies. Échec : rien envoyé, phase fermée.
        #[inline(never)]
        fn x2c_params(&self, core: &mut Core, service: &[u8]) -> Result {
            const N: usize = OOL_HDR + sbio_gate::MATCH_PARAMS_HANDLE_LEN;
            let Some((a8, _)) = self.sbio_ool.as_ref() else { return Err(EIO) };
            let x = core.x2c.as_mut().ok_or(EPERM)?;
            let r = x.gate.pass_params(service).map(|mut b| {
                let mut pkt = sbio_gate::match_handle_packet(&b);
                wipe(&mut b);
                self.wipe_a12(a8, a8.len());
                if a8.len() >= N {
                    // SAFETY: `a8` est une allocation cohérente vivante d'au moins `N` octets (contrôlé) ; le SEP a répondu à la
                    // commande précédente et ne lit A8 qu'après le mot suivant ; seul ce fil écrit A8, sous `core`.
                    unsafe {
                        let dst = a8.as_mut_ptr().cast::<u8>();
                        core::ptr::copy_nonoverlapping(pkt.as_ptr(), dst, N);
                        for (i, r) in x.req[..N].iter_mut().enumerate() {
                            *r = core::ptr::read_volatile(dst.add(i));
                        }
                    }
                }
                let same = x.req[..N] == pkt;
                wipe(&mut pkt);
                same
            });
            let ok = matches!(r, Ok(true)) && x.gate.pass_params_check(&x.req[OOL_HDR..N], service).is_ok();
            wipe(&mut x.req);
            if !ok {
                self.wipe_a12(a8, N);
                x.close();
                dev_err!(self.dev, "X2-C : 0x06 avec handle refusé par la porte ou relu différent : rien envoyé, phase fermée\n");
                return Err(EIO);
            }
            dev_info!(self.dev, "X2-C : 0x06 de {:#x} o posé dans A8 (matchFlags 0x89, handle de C1) ; corps NON journalisé\n", sbio_gate::MATCH_PARAMS_HANDLE_LEN);
            Ok(())
        }

        /// X2-C : UNE lecture sbio (0x33 puis 0x36, uid 1000). La valeur va dans la porte et nulle part ailleurs. Silence ou
        /// signal : pas de Halted, plus aucune commande sbio (`listen`), une réponse tardive n'est pas lue.
        #[inline(never)]
        fn x2c_query(&self, core: &mut MutexGuard<'_, Core>, rank: usize) -> Result<X2cRec> {
            let payload = X2C_UID.to_le_bytes();
            let op = sbio_gate::X2B_QUERIES.get(rank).ok_or(EINVAL)?.op;
            let step = sbio_gate::check_x2b_query(rank, op, &payload).map_err(|_| EINVAL)?;
            if core.sbio != SbioPhase::Relay || core.relay.listen || core.relay.txn.is_some() || core.relay.reply.is_some() || core.relay.match_next != 0 {
                dev_err!(self.dev, "X2-C : relais sbio occupé ou fermé : rien envoyé, phase fermée\n");
                return Err(EPERM);
            }
            self.write_a8(core, step, &payload, 0)?;
            let w = Word::new(EP_SBIO, GT_TAG_CMD, op, 0, 0);
            if core.relay.counter.check(&Msg::new(0, Dir::ToSep, w)).is_err() {
                self.halt(core, "sbio : compteur GT faux à l'envoi", None);
                return Err(EIO);
            }
            core.relay.buf.clear();
            core.relay.txn = Some(Txn {
                step, sent: false, frags_in: 1, sent_in: 0, want_next: false, want_more: false, done: false, total: None,
                got: 0, nfrag: 0, nfd: 0, last: w, bio: false,
            });
            dma_wmb();
            self.send_running(core, w, "sbio X2-C (fc)")?;
            if let Some(t) = core.relay.txn.as_mut() {
                t.sent = true;
                t.sent_in = 1;
            }
            let mut left = msecs_to_jiffies(RELAY_REPLY_TIMEOUT_MS);
            let failed = loop {
                let Some(t) = core.relay.txn.as_ref() else { break Some(X2cVerdict::Interrupted) };
                if t.done {
                    break None;
                }
                if core.state != State::Running {
                    break Some(X2cVerdict::Interrupted);
                }
                if t.want_more {
                    let more = Word::new(EP_SBIO, gt::TAG_FE, op, 0, u32::from(t.nfd) << 16);
                    if core.relay.counter.check(&Msg::new(0, Dir::ToSep, more)).is_err() {
                        self.halt(core, "sbio : compteur GT faux au > fe", None);
                        break Some(X2cVerdict::Interrupted);
                    }
                    if self.send_running(core, more, "sbio X2-C (fe)").is_err() {
                        break Some(X2cVerdict::Interrupted);
                    }
                    if let Some(t) = core.relay.txn.as_mut() {
                        t.want_more = false;
                    }
                    left = msecs_to_jiffies(RELAY_REPLY_TIMEOUT_MS);
                    continue;
                }
                match self.cv.wait_interruptible_timeout(core, left) {
                    CondVarTimeoutResult::Woken { jiffies } => left = jiffies,
                    CondVarTimeoutResult::Timeout => break Some(X2cVerdict::Silence),
                    CondVarTimeoutResult::Signal { .. } => break Some(X2cVerdict::Interrupted),
                }
            };
            let c: &mut Core = core;
            let t = c.relay.txn.take();
            let x = c.x2c.as_mut().ok_or(EIO)?;
            let mut rec = match (failed, t) {
                (None, Some(t)) if t.last.tag == gt::TAG_FF => {
                    let mut code = [0u8; 4];
                    if let Some((_, b8)) = self.sbio_ool.as_ref() {
                        self.read_b8_at(b8, gt::GT_ERR_CODE_OFF, &mut code);
                    }
                    x.gate.give_up(X2cVerdict::RefusedState, u32::from_le_bytes(code))
                }
                (None, Some(t)) => {
                    let got = t.got.min(c.relay.buf.len());
                    x.gate.conclude_query(&c.relay.buf[..got])
                }
                (v, _) => {
                    c.relay.listen = true;
                    x.gate.give_up(v.unwrap_or(X2cVerdict::Interrupted), 0)
                }
            };
            if rank == 1 && rec.verdict == X2cVerdict::Accepted {
                let [c33, c36] = x.gate.rule_sha8();
                dev_info!(self.dev, "X2-C : règle, sha256[0..8] du 0x33 {:02x?}, du 0x36 {:02x?}\n", c33, c36);
            }
            rec.sub = op;
            wipe(&mut c.relay.buf[..]);
            c.relay.buf.clear();
            if failed.is_none() {
                if let Some((_, b8)) = self.sbio_ool.as_ref() {
                    self.wipe_a12(b8, b8.len());
                }
            }
            Ok(rec)
        }

        /// Attente passive bornée (`ms`), `core` relâché pendant l'attente : laisse le work journaliser les notifications
        /// lockState arrivées juste après une étape. N'envoie rien. mk29 : sort dès que `done` est vrai (la notification
        /// attendue est là) ; sinon comme avant, à la borne, si l'état n'est plus Running ou sur signal.
        fn bit2_settle(&self, core: &mut MutexGuard<'_, Core>, ms: i64, t: &str, done: impl Fn(&Core) -> bool) {
            let t0 = Instant::<Monotonic>::now();
            while !done(core) && t0.elapsed().as_millis() < ms && core.state == State::Running {
                if let CondVarTimeoutResult::Signal { .. } = self.cv.wait_interruptible_timeout(core, msecs_to_jiffies(SBIO_POLL_MS)) {
                    break;
                }
            }
            dev_info!(self.dev, "attente {} : {} après {} ms (borne {} ms)\n", t, if done(core) { "événement reçu" } else { "borne atteinte" }, t0.elapsed().as_millis(), ms);
        }

        /// allow_sks=24 : jalon de lecture de bit2 (T0/T1/T2) — dernière notif lockState uid 501 reçue à cet instant.
        fn log_bit2(&self, core: &Core, t: &str, what: &str) {
            match core.relay.lock501 {
                Some(ls) => dev_info!(
                    self.dev,
                    "BIT2 {} ({}) : lockState uid du match = TYPE {:#04x} PARAM {:#04x} (mot {:#06x}) → bit2 = {}, bit 0x0200 = {} ({} notif(s) uid 501 depuis le début)\n",
                    t, what, ls & 0xff, ls >> 8, ls, u8::from(ls as u8 & LOCK_BIT2 != 0), u8::from(ls & LOCK_KEYBAG_OPEN != 0), core.relay.lock501_n
                ),
                None => dev_info!(self.dev, "BIT2 {} ({}) : AUCUNE notif lockState uid du match reçue jusqu'ici\n", t, what),
            }
        }

        /// J9a : attend la requête de /dev/sep_sks (KS_REQ_WAIT_MS), la recontrôle, la copie dans A12 (relue), puis
        /// envoie LE mot `> 0x12 TAG 0x4d TYPE 0x01 PARAM 0 DATA 0x00640000` (porte `GetcapGate`, une fois par boot).
        /// Pas les 3 EP ouverts, ou pas de requête à temps → rien n'est envoyé à 0x12 (`Ok`, verdict NON ENVOYÉ).
        fn sks_getcap_send(&self, core: &mut MutexGuard<'_, Core>, a12: &Ool) -> Result {
            if !(core.ks_open[KS_SKDL] && core.ks_open[KS_SKS] && core.ks_open[KS_SCRD]) {
                dev_info!(self.dev, "sks getcap : skdl/sks/scrd pas tous ouverts : rien envoyé à 0x12\n");
                return Ok(());
            }
            core.sks_gc = GcPhase::WaitReq;
            self.cv.notify_all();
            dev_info!(self.dev, "sks getcap : /dev/sep_sks attend la requête get_capabilities ({:#x} o, {} ms max)\n", sks_ipc::GETCAP_LEN, KS_REQ_WAIT_MS);
            let t0 = Instant::<Monotonic>::now();
            while core.sks_gc == GcPhase::WaitReq {
                if core.state != State::Running {
                    return Err(EIO);
                }
                if t0.elapsed().as_millis() >= KS_REQ_WAIT_MS {
                    dev_info!(self.dev, "sks getcap : aucune requête valide en {} ms : rien envoyé à 0x12\n", KS_REQ_WAIT_MS);
                    self.sks_getcap_finish(core);
                    return Ok(());
                }
                if let CondVarTimeoutResult::Signal { .. } = self.cv.wait_interruptible_timeout(core, msecs_to_jiffies(SBIO_POLL_MS)) {
                    dev_warn!(self.dev, "signal pendant l'attente de la requête get_capabilities : rien envoyé à 0x12\n");
                    self.sks_getcap_finish(core);
                    return Err(EINTR);
                }
            }
            if core.sks_gc != GcPhase::ReqReady {
                return Err(EIO);
            }
            let req = core.sks_req;
            let f = match sks_ipc::check_getcap(&req) {
                Ok(f) => f,
                Err(_) => {
                    self.halt(core, "requête get_capabilities invalide au moment de l'envoi (bug)", None);
                    return Err(EIO);
                }
            };
            if a12.len() < sks_ipc::GETCAP_LEN {
                return Err(EINVAL);
            }
            let mut back = [0u8; sks_ipc::GETCAP_LEN];
            // SAFETY: `a12` est une allocation cohérente de `a12.len()` (0x8000) octets, vivante (tenue par `self`) ;
            // on écrit puis relit `GETCAP_LEN <= a12.len()` octets (contrôlé ci-dessus). Le SEP ne lit A12 qu'après le
            // mot envoyé ci-dessous ; seul ce fil écrit A12, sous `core`.
            unsafe {
                let dst = a12.as_mut_ptr().cast::<u8>();
                core::ptr::copy_nonoverlapping(req.as_ptr(), dst, req.len());
                for (i, x) in back.iter_mut().enumerate() {
                    *x = core::ptr::read_volatile(dst.add(i));
                }
            }
            if back != req || sks_ipc::check_getcap(&back).is_err() {
                self.halt(core, "A12 relu ≠ requête get_capabilities validée", None);
                return Err(EIO);
            }
            let d = &req[sks_ipc::OFF_DIGEST..sks_ipc::OFF_DIGEST + sks_ipc::DIGEST_LEN];
            let hi = u64::from_be_bytes([d[0], d[1], d[2], d[3], d[4], d[5], d[6], d[7]]);
            let lo = u64::from_be_bytes([d[8], d[9], d[10], d[11], d[12], d[13], d[14], d[15]]);
            dma_wmb();
            core.sks_gate.arm();
            self.send_running(core, sks_ipc::getcap_word(), "sks get_capabilities (TAG 0x4d)")?;
            core.sks_gc = GcPhase::Sent;
            dev_info!(
                self.dev,
                "sks getcap > EP 0x12 TAG 0x4d TYPE 0x01 PARAM 0x00 DATA 0x00640000 ; A12 = {:#x} o (horodatage {} µs, uniqueid {:#x}, uid {}, cdhash {}, condensé {:016x}{:016x}) ; aucun autre mot vers 0x12\n",
                sks_ipc::GETCAP_LEN, f.ts_us, f.uniqueid, f.uid,
                match sks_ipc::cdhash_kind(&f) {
                    sks_ipc::CdhashKind::Sha1OfUniqueid => "SHA-1 de l'uniqueid",
                    sks_ipc::CdhashKind::Zero => "zéros",
                    sks_ipc::CdhashKind::Other => "autre (impossible)",
                },
                hi, lo
            );
            Ok(())
        }

        /// J9a/J9b : verdict du get_capabilities une seule fois (idempotent), résultat pour /dev/sep_sks, réveil d'un
        /// lecteur. Mémorise aussi la version négociée et si la réponse était RÉPONDU (état 0) : J9b n'enchaîne le
        /// set_env que si c'est le cas et que la version négociée est 2.
        fn sks_getcap_finish(&self, core: &mut Core) {
            if param_allow_sks() < 2 || core.sks_gc == GcPhase::Done {
                return;
            }
            let sent = core.sks_gc == GcPhase::Sent;
            let (kind, raw) = match (sent, core.sks_reply) {
                (false, _) => (sks_ipc::OUT_NOT_SENT, 0),
                (true, None) => (sks_ipc::OUT_SILENCE, 0),
                (true, Some(r)) => (sks_ipc::OUT_REPLIED, r),
            };
            core.sks_out = sks_ipc::encode_outcome(kind, raw, &core.sks_snap);
            core.sks_gc = GcPhase::Done;
            match kind {
                sks_ipc::OUT_NOT_SENT => dev_info!(self.dev, "VERDICT sks getcap : NON ENVOYÉ (aucun mot vers 0x12)\n"),
                sks_ipc::OUT_SILENCE => dev_info!(
                    self.dev,
                    "VERDICT sks getcap : SILENCE (aucune réponse appariée TAG bit 7 / TYPE 0x01 en {} ms ; {} mot(s) 0x12 après l'envoi)\n",
                    KS_LISTEN_MS, core.sks_rx_after
                ),
                _ => {
                    let snap = core.sks_snap;
                    let u = |o: usize| u32::from_le_bytes([snap[o], snap[o + 1], snap[o + 2], snap[o + 3]]);
                    for o in (0..sks_ipc::OUT_SNAP).step_by(16) {
                        dev_info!(self.dev, "  B12 (instantané à la réponse) +{:#05x} : {:08x} {:08x} {:08x} {:08x}\n", o, u(o), u(o + 4), u(o + 8), u(o + 12));
                    }
                    let w = Word::decode(raw);
                    let rw = sks_ipc::reply_word(&w);
                    if rw.status != 0 {
                        dev_info!(
                            self.dev,
                            "VERDICT sks getcap : ERREUR (PARAM {} = statut signé ≠ 0 ; longueur {:#x}, drapeaux d'appel {:#06x}, TAG {:#04x}) : {:#018x}\n",
                            rw.status, rw.len, rw.call_flags, w.tag, raw
                        );
                    } else {
                        match sks_ipc::decode_getcap_reply(&snap, usize::from(rw.len)) {
                            Ok(r) => {
                                let ok = r.state == 0;
                                core.gc_replied_ok = ok;
                                core.gc_negotiated = r.negotiated();
                                dev_info!(
                                self.dev,
                                "VERDICT sks getcap : {} (PARAM 0, état {:#x}, theirs {} → négociée v{} ; L {:#x}, version d'en-tête {}, condensé {}, blob {} o ; longueur {:#x}, drapeaux d'appel {:#06x}, TAG {:#04x}) : {:#018x}\n",
                                if ok { "RÉPONDU" } else { "ERREUR" },
                                r.state, r.theirs, r.negotiated(), r.hlen, r.version,
                                if r.digest_ok { "OK" } else { "FAUX" }, r.blob_len, rw.len, rw.call_flags, w.tag, raw
                                );
                            }
                            Err(e) => dev_info!(
                                self.dev,
                                "VERDICT sks getcap : ERREUR (PARAM 0 mais B12 non décodable : {} ; longueur {:#x}, drapeaux d'appel {:#06x}) : {:#018x}\n",
                                why(&e), rw.len, rw.call_flags, raw
                            ),
                        }
                    }
                }
            }
            self.cv.notify_all();
        }

        /// J9a : écriture de /dev/sep_sks (contexte processus). Acceptée seulement en `WaitReq`, après contrôle
        /// complet ; refus = rien envoyé, pas de Halted.
        fn sks_submit(&self, req: &[u8]) -> Result {
            let mut core = self.core.lock();
            if core.state != State::Running {
                return Err(EIO);
            }
            match core.sks_gc {
                GcPhase::Off => return Err(EAGAIN),
                GcPhase::WaitReq => {}
                _ => return Err(EALREADY),
            }
            let f = match sks_ipc::check_getcap(req) {
                Ok(f) => f,
                Err(e) => {
                    dev_err!(self.dev, "sks getcap : requête refusée par la porte ({}) : rien envoyé\n", why(&e));
                    return Err(EINVAL);
                }
            };
            core.sks_req.copy_from_slice(req);
            core.acm_uid = f.uid; // VU §13 : UID de session réutilisé par le cadre scrd ContextCreate (J20-A)
            core.sks_gc = GcPhase::ReqReady;
            dev_info!(self.dev, "sks getcap : requête acceptée (horodatage {} µs, uniqueid {:#x}, uid {})\n", f.ts_us, f.uniqueid, f.uid);
            self.cv.notify_all();
            Ok(())
        }

        /// J9b : la 2e transaction, set_env. Lancée seulement si le get_capabilities a RÉPONDU (état 0) et négocié la
        /// v2 ; sinon rien n'est envoyé à 0x12 (verdict NON ENVOYÉ). Attend la requête de /dev/sep_sks (2e écriture,
        /// 0x470 o), la recontrôle, la copie dans A12 (relue), envoie LE mot `> 0x12 TAG 0x2a TYPE 0x02 PARAM 0 DATA
        /// 0x04700000` (porte `SetenvGate`, une fois par boot), écoute la réponse, puis verdict.
        fn sks_setenv_run(&self, core: &mut MutexGuard<'_, Core>, a12: &Ool, b12: &Ool) -> Result {
            if !core.gc_replied_ok || core.gc_negotiated != u64::from(sks_setenv::HDR_VERSION_V2) {
                dev_info!(
                    self.dev,
                    "sks setenv : get_capabilities non RÉPONDU (état 0) ou version négociée ({}) ≠ 2 : rien envoyé à 0x12 (set_env)\n",
                    core.gc_negotiated
                );
                self.sks_setenv_finish(core);
                return Ok(());
            }
            core.sks_se = SePhase::WaitReq;
            self.cv.notify_all();
            dev_info!(self.dev, "sks setenv : /dev/sep_sks attend la requête set_env ({:#x} o, {} ms max)\n", sks_setenv::SETENV_LEN, KS_REQ_WAIT_MS);
            let t0 = Instant::<Monotonic>::now();
            while core.sks_se == SePhase::WaitReq {
                if core.state != State::Running {
                    return Err(EIO);
                }
                if t0.elapsed().as_millis() >= KS_REQ_WAIT_MS {
                    dev_info!(self.dev, "sks setenv : aucune requête valide en {} ms : rien envoyé à 0x12 (set_env)\n", KS_REQ_WAIT_MS);
                    self.sks_setenv_finish(core);
                    return Ok(());
                }
                if let CondVarTimeoutResult::Signal { .. } = self.cv.wait_interruptible_timeout(core, msecs_to_jiffies(SBIO_POLL_MS)) {
                    dev_warn!(self.dev, "signal pendant l'attente de la requête set_env : rien envoyé à 0x12 (set_env)\n");
                    self.sks_setenv_finish(core);
                    return Err(EINTR);
                }
            }
            if core.sks_se != SePhase::ReqReady {
                return Err(EIO);
            }
            let req = core.sks_se_req;
            let f = match sks_setenv::check_setenv(&req) {
                Ok(f) => f,
                Err(_) => {
                    self.halt(core, "requête set_env invalide au moment de l'envoi (bug)", None);
                    return Err(EIO);
                }
            };
            if a12.len() < sks_setenv::SETENV_LEN {
                return Err(EINVAL);
            }
            let mut back = [0u8; sks_setenv::SETENV_LEN];
            // SAFETY: `a12` est une allocation cohérente de `a12.len()` (0x8000) octets, vivante (tenue par `self`) ;
            // on écrit puis relit `SETENV_LEN <= a12.len()` octets (contrôlé ci-dessus). Le SEP ne lit A12 qu'après le
            // mot envoyé ci-dessous ; seul ce fil écrit A12, sous `core`. Le get_capabilities (0x64 o) a déjà répondu,
            // donc réécrire A12 ici est sûr.
            unsafe {
                let dst = a12.as_mut_ptr().cast::<u8>();
                core::ptr::copy_nonoverlapping(req.as_ptr(), dst, req.len());
                for (i, x) in back.iter_mut().enumerate() {
                    *x = core::ptr::read_volatile(dst.add(i));
                }
            }
            if back != req || sks_setenv::check_setenv(&back).is_err() {
                self.halt(core, "A12 relu ≠ requête set_env validée", None);
                return Err(EIO);
            }
            let d = &req[sks_ipc::OFF_DIGEST..sks_ipc::OFF_DIGEST + sks_ipc::DIGEST_LEN];
            let hi = u64::from_be_bytes([d[0], d[1], d[2], d[3], d[4], d[5], d[6], d[7]]);
            let lo = u64::from_be_bytes([d[8], d[9], d[10], d[11], d[12], d[13], d[14], d[15]]);
            dma_wmb();
            core.sks_se_gate.arm();
            self.send_running(core, sks_setenv::setenv_word(), "sks set_env (TAG 0x2a)")?;
            core.sks_se = SePhase::Sent;
            dev_info!(
                self.dev,
                "sks setenv > EP 0x12 TAG 0x2a TYPE 0x02 PARAM 0x00 DATA 0x04700000 ; A12 = {:#x} o (horodatage {} µs, uniqueid {:#x}, uid {}, cpx-encryption-mode {}, condensé v2 {:016x}{:016x}) ; aucun autre mot vers 0x12\n",
                sks_setenv::SETENV_LEN, f.ts_us, f.uniqueid, f.uid, f.cpx, hi, lo
            );
            // Écoute de la réponse (écourtée dès qu'elle arrive).
            let t0 = Instant::<Monotonic>::now();
            let mut seen = core.sks_se_rx_after;
            let mut dumps = 0u32;
            while t0.elapsed().as_millis() < KS_LISTEN_MS && core.state == State::Running && core.sks_se_reply.is_none() {
                if let CondVarTimeoutResult::Signal { .. } = self.cv.wait_interruptible_timeout(core, msecs_to_jiffies(SBIO_POLL_MS)) {
                    dev_warn!(self.dev, "signal pendant l'écoute du set_env : écoute écourtée\n");
                    break;
                }
                if core.sks_se_rx_after != seen && dumps < KS_DUMP_LIMIT {
                    seen = core.sks_se_rx_after;
                    dumps += 1;
                    self.dump_b12(b12, "B12 après un mot (set_env)", "sks ");
                }
            }
            if core.state != State::Running {
                return Err(EIO);
            }
            self.dump_b12(b12, "B12 en fin d'écoute (set_env)", "sks ");
            self.sks_setenv_finish(core);
            Ok(())
        }

        /// J9b : verdict du set_env une seule fois (idempotent), enregistrement pour /dev/sep_sks, réveil d'un lecteur.
        fn sks_setenv_finish(&self, core: &mut Core) {
            if param_allow_sks() < 3 || core.sks_se == SePhase::Done {
                return;
            }
            let sent = core.sks_se == SePhase::Sent;
            let (kind, raw) = match (sent, core.sks_se_reply) {
                (false, _) => (sks_ipc::OUT_NOT_SENT, 0),
                (true, None) => (sks_ipc::OUT_SILENCE, 0),
                (true, Some(r)) => (sks_ipc::OUT_REPLIED, r),
            };
            core.se_out = sks_ipc::encode_outcome(kind, raw, &core.sks_se_snap);
            core.sks_se = SePhase::Done;
            match kind {
                sks_ipc::OUT_NOT_SENT => dev_info!(self.dev, "VERDICT sks setenv : NON ENVOYÉ (aucun mot set_env vers 0x12)\n"),
                sks_ipc::OUT_SILENCE => dev_info!(
                    self.dev,
                    "VERDICT sks setenv : SILENCE (aucune réponse appariée TAG bit 7 / TYPE 0x02 en {} ms ; {} mot(s) 0x12 après l'envoi)\n",
                    KS_LISTEN_MS, core.sks_se_rx_after
                ),
                _ => {
                    let snap = core.sks_se_snap;
                    let u = |o: usize| u32::from_le_bytes([snap[o], snap[o + 1], snap[o + 2], snap[o + 3]]);
                    for o in (0..sks_ipc::OUT_SNAP).step_by(16) {
                        dev_info!(self.dev, "  B12 setenv (instantané à la réponse) +{:#05x} : {:08x} {:08x} {:08x} {:08x}\n", o, u(o), u(o + 4), u(o + 8), u(o + 12));
                    }
                    let w = Word::decode(raw);
                    let rw = sks_setenv::reply_word(&w);
                    if rw.status != 0 {
                        dev_info!(
                            self.dev,
                            "VERDICT sks setenv : ERREUR (PARAM {} = statut signé ≠ 0 ; longueur {:#x}, drapeaux d'appel {:#06x}, TAG {:#04x}) : {:#018x}\n",
                            rw.status, rw.len, rw.call_flags, w.tag, raw
                        );
                    } else {
                        match sks_setenv::decode_setenv_reply(&snap, usize::from(rw.len)) {
                            Ok(r) => {
                                let ok = r.state == 0;
                                core.se_accepted_ok = ok;
                                dev_info!(
                                    self.dev,
                                    "VERDICT sks setenv : {} (PARAM 0, état {:#x} ; L {:#x}, version d'en-tête {}, condensé {} ; longueur {:#x}, drapeaux d'appel {:#06x}, TAG {:#04x}) : {:#018x}\n",
                                    if ok { "ACCEPTÉ" } else { "ERREUR" },
                                    r.state, r.hlen, r.version, if r.digest_ok { "OK" } else { "FAUX" }, rw.len, rw.call_flags, w.tag, raw
                                );
                            }
                            Err(e) => dev_info!(
                                self.dev,
                                "VERDICT sks setenv : ERREUR (PARAM 0 mais B12 non décodable : {} ; longueur {:#x}, drapeaux d'appel {:#06x}) : {:#018x}\n",
                                why(&e), rw.len, rw.call_flags, raw
                            ),
                        }
                    }
                }
            }
            self.cv.notify_all();
        }

        /// J9b : 2e écriture de /dev/sep_sks (set_env, contexte processus). Acceptée seulement en `SePhase::WaitReq`
        /// (après la réponse du get_capabilities), après contrôle complet ; refus = rien envoyé, pas de Halted.
        fn sks_submit_setenv(&self, req: &[u8]) -> Result {
            let mut core = self.core.lock();
            if core.state != State::Running {
                return Err(EIO);
            }
            if param_allow_sks() < 3 {
                return Err(EINVAL);
            }
            match core.sks_se {
                // Off = le set_env n'est pas encore (ou pas du tout) attendu : le get_capabilities n'a pas fini.
                SePhase::Off => return Err(EAGAIN),
                SePhase::WaitReq => {}
                _ => return Err(EALREADY),
            }
            let f = match sks_setenv::check_setenv(req) {
                Ok(f) => f,
                Err(e) => {
                    dev_err!(self.dev, "sks setenv : requête refusée par la porte ({}) : rien envoyé\n", why(&e));
                    return Err(EINVAL);
                }
            };
            core.sks_se_req.copy_from_slice(req);
            core.sks_se = SePhase::ReqReady;
            dev_info!(
                self.dev,
                "sks setenv : requête acceptée (horodatage {} µs, uniqueid {:#x}, uid {}, cpx-encryption-mode {})\n",
                f.ts_us, f.uniqueid, f.uid, f.cpx
            );
            self.cv.notify_all();
            Ok(())
        }

        /// J9c : la 3e transaction, null_d_key. Lancée seulement si le set_env a été ACCEPTÉ (état 0) ; on SAUTE les
        /// deux perform_operation. Attend la requête de /dev/sep_sks (3e écriture, 0x60 o), la recontrôle, la copie dans
        /// A12 (relue), envoie LE mot `> 0x12 TAG 0x0a TYPE 0x03 PARAM 0 DATA 0x00600000` (porte `NulldkeyGate`, une fois
        /// par boot), écoute la réponse, puis verdict. Si le set_env n'a pas été ACCEPTÉ : rien envoyé (NON ENVOYÉ).
        fn sks_nulldkey_run(&self, core: &mut MutexGuard<'_, Core>, a12: &Ool, b12: &Ool) -> Result {
            if !core.se_accepted_ok {
                dev_info!(self.dev, "sks null_d_key : set_env non ACCEPTÉ (état 0) : rien envoyé à 0x12 (null_d_key)\n");
                self.sks_nulldkey_finish(core);
                return Ok(());
            }
            core.sks_ndk = NdkPhase::WaitReq;
            self.cv.notify_all();
            dev_info!(self.dev, "sks null_d_key : /dev/sep_sks attend la requête null_d_key ({:#x} o, {} ms max)\n", sks_nulldkey::NULLDKEY_LEN, KS_REQ_WAIT_MS);
            let t0 = Instant::<Monotonic>::now();
            while core.sks_ndk == NdkPhase::WaitReq {
                if core.state != State::Running {
                    return Err(EIO);
                }
                if t0.elapsed().as_millis() >= KS_REQ_WAIT_MS {
                    dev_info!(self.dev, "sks null_d_key : aucune requête valide en {} ms : rien envoyé à 0x12 (null_d_key)\n", KS_REQ_WAIT_MS);
                    self.sks_nulldkey_finish(core);
                    return Ok(());
                }
                if let CondVarTimeoutResult::Signal { .. } = self.cv.wait_interruptible_timeout(core, msecs_to_jiffies(SBIO_POLL_MS)) {
                    dev_warn!(self.dev, "signal pendant l'attente de la requête null_d_key : rien envoyé à 0x12 (null_d_key)\n");
                    self.sks_nulldkey_finish(core);
                    return Err(EINTR);
                }
            }
            if core.sks_ndk != NdkPhase::ReqReady {
                return Err(EIO);
            }
            let req = core.sks_ndk_req;
            let f = match sks_nulldkey::check_nulldkey(&req) {
                Ok(f) => f,
                Err(_) => {
                    self.halt(core, "requête null_d_key invalide au moment de l'envoi (bug)", None);
                    return Err(EIO);
                }
            };
            if a12.len() < sks_nulldkey::NULLDKEY_LEN {
                return Err(EINVAL);
            }
            let mut back = [0u8; sks_nulldkey::NULLDKEY_LEN];
            // SAFETY: `a12` est une allocation cohérente de `a12.len()` (0x8000) octets, vivante (tenue par `self`) ;
            // on écrit puis relit `NULLDKEY_LEN <= a12.len()` octets (contrôlé ci-dessus). Le SEP ne lit A12 qu'après le
            // mot envoyé ci-dessous ; seul ce fil écrit A12, sous `core`. Le set_env (0x470 o) a déjà répondu, donc
            // réécrire A12 ici est sûr.
            unsafe {
                let dst = a12.as_mut_ptr().cast::<u8>();
                core::ptr::copy_nonoverlapping(req.as_ptr(), dst, req.len());
                for (i, x) in back.iter_mut().enumerate() {
                    *x = core::ptr::read_volatile(dst.add(i));
                }
            }
            if back != req || sks_nulldkey::check_nulldkey(&back).is_err() {
                self.halt(core, "A12 relu ≠ requête null_d_key validée", None);
                return Err(EIO);
            }
            let d = &req[sks_ipc::OFF_DIGEST..sks_ipc::OFF_DIGEST + sks_ipc::DIGEST_LEN];
            let hi = u64::from_be_bytes([d[0], d[1], d[2], d[3], d[4], d[5], d[6], d[7]]);
            let lo = u64::from_be_bytes([d[8], d[9], d[10], d[11], d[12], d[13], d[14], d[15]]);
            dma_wmb();
            core.sks_ndk_gate.arm();
            self.send_running(core, sks_nulldkey::nulldkey_word(), "sks null_d_key (TAG 0x0a)")?;
            core.sks_ndk = NdkPhase::Sent;
            dev_info!(
                self.dev,
                "sks null_d_key > EP 0x12 TAG 0x0a TYPE 0x03 PARAM 0x00 DATA 0x00600000 ; A12 = {:#x} o (horodatage {} µs, uniqueid {:#x}, uid {}, condensé v2 {:016x}{:016x}) ; perform_operation SAUTÉS ; aucun autre mot vers 0x12\n",
                sks_nulldkey::NULLDKEY_LEN, f.ts_us, f.uniqueid, f.uid, hi, lo
            );
            // Écoute de la réponse (écourtée dès qu'elle arrive).
            let t0 = Instant::<Monotonic>::now();
            let mut seen = core.sks_ndk_rx_after;
            let mut dumps = 0u32;
            while t0.elapsed().as_millis() < KS_LISTEN_MS && core.state == State::Running && core.sks_ndk_reply.is_none() {
                if let CondVarTimeoutResult::Signal { .. } = self.cv.wait_interruptible_timeout(core, msecs_to_jiffies(SBIO_POLL_MS)) {
                    dev_warn!(self.dev, "signal pendant l'écoute du null_d_key : écoute écourtée\n");
                    break;
                }
                if core.sks_ndk_rx_after != seen && dumps < KS_DUMP_LIMIT {
                    seen = core.sks_ndk_rx_after;
                    dumps += 1;
                    self.dump_b12(b12, "B12 après un mot (null_d_key)", "sks ");
                }
            }
            if core.state != State::Running {
                return Err(EIO);
            }
            self.dump_b12(b12, "B12 en fin d'écoute (null_d_key)", "sks ");
            self.sks_nulldkey_finish(core);
            Ok(())
        }

        /// J9c : verdict du null_d_key une seule fois (idempotent), enregistrement pour /dev/sep_sks, réveil d'un
        /// lecteur. À la différence de getcap/setenv, un PARAM ≠ 0 n'est PAS une erreur ici : macOS répond PARAM 0xff
        /// (pas de d-key à annuler, bénin). Le verdict RÉPONDU rapporte donc le PARAM tel quel ; c'est l'interprétation
        /// (perform_operation prérequis ou non) qui se fait à la lecture.
        fn sks_nulldkey_finish(&self, core: &mut Core) {
            if param_allow_sks() != 4 || core.sks_ndk == NdkPhase::Done {
                return;
            }
            let sent = core.sks_ndk == NdkPhase::Sent;
            let (kind, raw) = match (sent, core.sks_ndk_reply) {
                (false, _) => (sks_ipc::OUT_NOT_SENT, 0),
                (true, None) => (sks_ipc::OUT_SILENCE, 0),
                (true, Some(r)) => (sks_ipc::OUT_REPLIED, r),
            };
            core.ndk_out = sks_ipc::encode_outcome(kind, raw, &core.sks_ndk_snap);
            core.sks_ndk = NdkPhase::Done;
            match kind {
                sks_ipc::OUT_NOT_SENT => dev_info!(self.dev, "VERDICT sks null_d_key : NON ENVOYÉ (aucun mot null_d_key vers 0x12)\n"),
                sks_ipc::OUT_SILENCE => dev_info!(
                    self.dev,
                    "VERDICT sks null_d_key : SILENCE (aucune réponse appariée TAG bit 7 / TYPE 0x03 en {} ms ; {} mot(s) 0x12 après l'envoi)\n",
                    KS_LISTEN_MS, core.sks_ndk_rx_after
                ),
                _ => {
                    let snap = core.sks_ndk_snap;
                    let u = |o: usize| u32::from_le_bytes([snap[o], snap[o + 1], snap[o + 2], snap[o + 3]]);
                    for o in (0..sks_ipc::OUT_SNAP).step_by(16) {
                        dev_info!(self.dev, "  B12 null_d_key (instantané à la réponse) +{:#05x} : {:08x} {:08x} {:08x} {:08x}\n", o, u(o), u(o + 4), u(o + 8), u(o + 12));
                    }
                    let w = Word::decode(raw);
                    let rw = sks_nulldkey::reply_word(&w);
                    // PARAM ≠ 0 (ex. 0xff de macOS) : pas de corps à décoder (DATA 0). RÉPONDU avec le PARAM rapporté.
                    if rw.status != 0 {
                        let like_macos = if rw.status == -1 { "PARAM 0xff = comme macOS" } else { "PARAM ≠ 0xff (≠ macOS)" };
                        dev_info!(
                            self.dev,
                            "VERDICT sks null_d_key : RÉPONDU (PARAM {} = statut signé ; pas de corps ; longueur {:#x}, drapeaux d'appel {:#06x}, TAG {:#04x}) : {:#018x} ; {}\n",
                            rw.status, rw.len, rw.call_flags, w.tag, raw, like_macos
                        );
                    } else {
                        match sks_nulldkey::decode_nulldkey_reply(&snap, usize::from(rw.len)) {
                            Ok(r) => dev_info!(
                                self.dev,
                                "VERDICT sks null_d_key : RÉPONDU (PARAM 0, état {:#x} ; L {:#x}, version d'en-tête {}, condensé {} ; longueur {:#x}, drapeaux d'appel {:#06x}, TAG {:#04x}) : {:#018x}\n",
                                r.state, r.hlen, r.version, if r.digest_ok { "OK" } else { "FAUX" }, rw.len, rw.call_flags, w.tag, raw
                            ),
                            Err(e) => dev_info!(
                                self.dev,
                                "VERDICT sks null_d_key : RÉPONDU (PARAM 0 mais B12 non décodable : {} ; longueur {:#x}, drapeaux d'appel {:#06x}) : {:#018x}\n",
                                why(&e), rw.len, rw.call_flags, raw
                            ),
                        }
                    }
                }
            }
            self.cv.notify_all();
        }

        /// J9c : 3e écriture de /dev/sep_sks (null_d_key, contexte processus). Acceptée seulement en `NdkPhase::WaitReq`
        /// (après l'acceptation du set_env), après contrôle complet ; refus = rien envoyé, pas de Halted.
        fn sks_submit_nulldkey(&self, req: &[u8]) -> Result {
            let mut core = self.core.lock();
            if core.state != State::Running {
                return Err(EIO);
            }
            if param_allow_sks() != 4 {
                return Err(EINVAL);
            }
            match core.sks_ndk {
                // Off = le null_d_key n'est pas encore (ou pas du tout) attendu : le set_env n'a pas fini.
                NdkPhase::Off => return Err(EAGAIN),
                NdkPhase::WaitReq => {}
                _ => return Err(EALREADY),
            }
            let f = match sks_nulldkey::check_nulldkey(req) {
                Ok(f) => f,
                Err(e) => {
                    dev_err!(self.dev, "sks null_d_key : requête refusée par la porte ({}) : rien envoyé\n", why(&e));
                    return Err(EINVAL);
                }
            };
            core.sks_ndk_req.copy_from_slice(req);
            core.sks_ndk = NdkPhase::ReqReady;
            dev_info!(
                self.dev,
                "sks null_d_key : requête acceptée (horodatage {} µs, uniqueid {:#x}, uid {})\n",
                f.ts_us, f.uniqueid, f.uid
            );
            self.cv.notify_all();
            Ok(())
        }

        /// J14 : la voie identité (corps réel VU 2026-12-06). Lancée seulement si le set_env a été ACCEPTÉ (état 0) ;
        /// on SAUTE perform_operation ET null_d_key. Enchaîne `create_keybag` (TAG fil 0x01, rend un handle) puis
        /// `make_system_keybag` (TAG 0x0d, lie l'identité). NOTE J14 : la séquence HV réussie insère `copy_keybag`
        /// (TAG 0x02) entre les deux ; son câblage dans cette machine à états reste à faire. L'espace utilisateur
        /// fournit le nom de compte (blob1, non vide) et l'uid (→ neg_uid) ; handle_y a un défaut 0.
        fn sks_keybag_run(&self, core: &mut MutexGuard<'_, Core>, a12: &Ool, b12: &Ool) -> Result {
            if !core.se_accepted_ok {
                dev_info!(self.dev, "sks keybag : set_env non ACCEPTÉ (état 0) : rien envoyé à 0x12 (create_keybag/make_system_keybag)\n");
                self.sks_createkeybag_finish(core);
                self.sks_mskb_finish(core);
                return Ok(());
            }
            // --- 1) create_keybag (TAG fil 0x01, TYPE 0x03) ---
            core.sks_ckb = CkbPhase::WaitReq;
            self.cv.notify_all();
            dev_info!(self.dev, "sks create_keybag : /dev/sep_sks attend la requête create_keybag ({:#x} o, {} ms max ; class+field2+handle_y userland)\n", sks_keybag::CKB_LEN, KS_REQ_WAIT_MS);
            let t0 = Instant::<Monotonic>::now();
            while core.sks_ckb == CkbPhase::WaitReq {
                if core.state != State::Running {
                    return Err(EIO);
                }
                if t0.elapsed().as_millis() >= KS_REQ_WAIT_MS {
                    dev_info!(self.dev, "sks create_keybag : aucune requête valide en {} ms : rien envoyé à 0x12 (voie keybag non lancée)\n", KS_REQ_WAIT_MS);
                    self.sks_createkeybag_finish(core);
                    self.sks_mskb_finish(core);
                    return Ok(());
                }
                if let CondVarTimeoutResult::Signal { .. } = self.cv.wait_interruptible_timeout(core, msecs_to_jiffies(SBIO_POLL_MS)) {
                    dev_warn!(self.dev, "signal pendant l'attente de la requête create_keybag : rien envoyé à 0x12\n");
                    self.sks_createkeybag_finish(core);
                    self.sks_mskb_finish(core);
                    return Err(EINTR);
                }
            }
            if core.sks_ckb != CkbPhase::ReqReady {
                return Err(EIO);
            }
            let req = core.sks_ckb_req;
            let f = match sks_keybag::check_createkeybag(&req) {
                Ok(f) => f,
                Err(_) => {
                    self.halt(core, "requête create_keybag invalide au moment de l'envoi (bug)", None);
                    return Err(EIO);
                }
            };
            if !ckb_pass_ok(&req, &f.account[..f.account_len]) {
                self.halt(core, "blob1 du create_keybag : passcode refusé au moment de l'envoi (bug)", None);
                return Err(EIO);
            }
            if a12.len() < sks_keybag::CKB_LEN {
                return Err(EINVAL);
            }
            let mut back = [0u8; sks_keybag::CKB_LEN];
            // SAFETY: `a12` est une allocation cohérente de `a12.len()` (0x8000) octets, vivante (tenue par `self`) ;
            // on écrit puis relit `CKB_LEN <= a12.len()` octets (contrôlé ci-dessus). Le SEP ne lit A12 qu'après le mot
            // envoyé ci-dessous ; seul ce fil écrit A12, sous `core`. Les transactions précédentes ont déjà répondu.
            unsafe {
                let dst = a12.as_mut_ptr().cast::<u8>();
                core::ptr::copy_nonoverlapping(req.as_ptr(), dst, req.len());
                for (i, x) in back.iter_mut().enumerate() {
                    *x = core::ptr::read_volatile(dst.add(i));
                }
            }
            if back != req || sks_keybag::check_createkeybag(&back).is_err() {
                self.halt(core, "A12 relu ≠ requête create_keybag validée", None);
                return Err(EIO);
            }
            let d = &req[sks_ipc::OFF_DIGEST..sks_ipc::OFF_DIGEST + sks_ipc::DIGEST_LEN];
            let hi = u64::from_be_bytes([d[0], d[1], d[2], d[3], d[4], d[5], d[6], d[7]]);
            let lo = u64::from_be_bytes([d[8], d[9], d[10], d[11], d[12], d[13], d[14], d[15]]);
            let hy = f.handle_y;
            let alen = f.account_len;
            dma_wmb();
            core.sks_ckb_gate.arm();
            self.send_running(core, sks_keybag::createkeybag_word(), "sks create_keybag (TAG fil 0x01)")?;
            core.sks_ckb = CkbPhase::Sent;
            dev_info!(
                self.dev,
                "sks create_keybag > EP 0x12 TAG 0x01 TYPE 0x03 PARAM 0x00 DATA 0x00780000 ; A12 = {:#x} o (corps réel VU 2026-12-06 001759 : discriminant 1, handle_y {:#018x}, 0x60=0, 0x64=0xffffffff, blob1 nom de compte {} o, blob2 vide, condensé v2 {:016x}{:016x}) ; aucun autre mot vers 0x12\n",
                sks_keybag::CKB_LEN, hy, alen, hi, lo
            );
            let t0 = Instant::<Monotonic>::now();
            let mut seen = core.sks_ckb_rx_after;
            let mut dumps = 0u32;
            while t0.elapsed().as_millis() < KS_LISTEN_MS && core.state == State::Running && core.sks_ckb_reply.is_none() {
                if let CondVarTimeoutResult::Signal { .. } = self.cv.wait_interruptible_timeout(core, msecs_to_jiffies(SBIO_POLL_MS)) {
                    dev_warn!(self.dev, "signal pendant l'écoute du create_keybag : écoute écourtée\n");
                    break;
                }
                if core.sks_ckb_rx_after != seen && dumps < KS_DUMP_LIMIT {
                    seen = core.sks_ckb_rx_after;
                    dumps += 1;
                    self.dump_b12(b12, "B12 après un mot (create_keybag)", "sks ");
                }
            }
            if core.state != State::Running {
                return Err(EIO);
            }
            self.dump_b12(b12, "B12 en fin d'écoute (create_keybag)", "sks ");
            self.sks_createkeybag_finish(core);
            // J27 (allow_sks=18) : on s'ARRÊTE après create_keybag — ni copy_keybag, ni make_system_keybag (chaîne
            // minimale §13.7). La suite (change_secret puis verify_secret sur le handle de create) est dans
            // `sks_setpass_after_create`, appelée par `run_keystore` juste après ce retour.
            if setpass_level() {
                return Ok(());
            }
            // --- 2) copy_keybag (TAG fil 0x02, TYPE 0x04) — J16/J19 (allow_sks=9/10/11), inséré entre create et make_system ---
            if sks_full_identity() {
                self.sks_copykeybag_run(core, a12, b12)?;
            }
            // --- 3) make_system_keybag (TAG 0x0d ; TYPE 0x04 en allow_sks=5, TYPE 0x05 après copy en allow_sks=9) ---
            self.sks_mskb_run(core, a12, b12)
        }

        /// J27 (allow_sks=18) : après `create_keybag`(type=0) — SANS copy_keybag ni make_system_keybag — poser un secret
        /// clair choisi via `change_secret` SUR LE HANDLE que create a rendu, puis (seulement si change_secret a répondu
        /// PARAM 0) présenter ce même secret + un credential 16 o via `verify_secret`, toujours sur ce handle. Lit et
        /// journalise le verdict BRUT de chacun. Chaîne minimale de `sks_keybag_unlock.md` §13.7 : tranche si le SEP
        /// POSE (PARAM 0 vs −13) puis RECONNAÎT (PARAM 0 vs −5) un passcode clair sur un keybag FRAIS type=0. Jamais de
        /// 0x08/0x03/doigt. Chaque chemin de sortie clôt les deux verdicts (idempotent) pour /dev/sep_sks.
        fn sks_setpass_after_create(&self, core: &mut MutexGuard<'_, Core>, a12: &Ool, b12: &Ool) -> Result {
            if !core.ckb_replied_ok {
                dev_info!(self.dev, "sks setpass : create_keybag n'a pas rendu de handle (PARAM 0) : rien envoyé à 0x12 (change_secret/verify_secret sans objet)\n");
                self.sks_change_secret_finish(core);
                self.sks_verify_secret_finish(core);
                return Ok(());
            }
            // change_secret SUR le handle de create (le noyau le branche via `finalize_change_secret`, cf. sks_change_secret_run).
            self.sks_change_secret_run(core, a12, b12)?;
            let cs_posted = core
                .sks_cs_reply
                .is_some_and(|r| sks_keybag::reply_word(&Word::decode(r)).status == 0);
            if !cs_posted {
                dev_info!(self.dev, "sks setpass : change_secret n'a PAS posé de secret (PARAM ≠ 0, ex. −13) : verify_secret SANS OBJET, arrêt propre (verdict change_secret lu)\n");
                self.sks_verify_secret_finish(core);
                return Ok(());
            }
            // verify_secret présente le MÊME secret + le credential 16 o, sur le même handle (branché par le noyau).
            self.sks_verify_secret_run(core, a12, b12)
        }

        /// J29 (allow_sks=19) : IMPORT NATIF du keybag/escrow macOS. Après get_capabilities + set_env : rejoue le CORPS
        /// capturé de `load_keybag` (0x03, ~0x678 o), lit son PARAM ; PUIS (seulement si PARAM 0) rejoue `fv_unwrap_vek`
        /// (0x41, ~0x1c0 o) avec le handle que load_keybag a rendu branché par le noyau, lit son PARAM. Chaque chemin de
        /// sortie clôt les deux verdicts (idempotent). Jamais de 0x08/0x03/doigt. `sks_keybag_unlock.md` §15.8.
        fn sks_import_run(&self, core: &mut MutexGuard<'_, Core>, a12: &Ool, b12: &Ool) -> Result {
            if !core.se_accepted_ok {
                dev_info!(self.dev, "sks import : set_env non ACCEPTÉ : rien envoyé à 0x12 (load_keybag/fv_unwrap_vek sans objet)\n");
                self.sks_imp_lkb_finish(core);
                self.sks_fv_finish(core);
                return Ok(());
            }
            self.sks_imp_lkb_run(core, a12, b12)?;
            if !core.imp_lkb_replied_ok {
                dev_info!(self.dev, "sks import : load_keybag n'a PAS chargé le keybag (PARAM ≠ 0) : fv_unwrap_vek SANS OBJET, arrêt propre (verdict load_keybag lu)\n");
                self.sks_fv_finish(core);
                return Ok(());
            }
            self.sks_fv_run(core, a12, b12)
        }

        /// J29 : rejoue le corps capturé de `load_keybag` d'import (longueur variable). L'outil a reconstruit l'en-tête IPC
        /// (ts/cdhash/uid/uniqueid + condensé v2) et choisi le handle_y @0x58 (session natif, INCONNU §15.9) ; le noyau
        /// recontrôle la FORME (`check_import_frame`), recopie dans A12, relit (fail-closed A12 ≠ requête → Halted), envoie,
        /// écoute. L'escrow est transporté verbatim — jamais interprété.
        fn sks_imp_lkb_run(&self, core: &mut MutexGuard<'_, Core>, a12: &Ool, b12: &Ool) -> Result {
            core.sks_imp_lkb = ImpLkbPhase::WaitReq;
            self.cv.notify_all();
            dev_info!(self.dev, "sks load_keybag (import) : /dev/sep_sks attend la requête ({:#x} o max ; keybag disque macOS rejoué, en-tête reconstruit)\n", sks_keybag::IMPORT_FRAME_MAX);
            let t0 = Instant::<Monotonic>::now();
            while core.sks_imp_lkb == ImpLkbPhase::WaitReq {
                if core.state != State::Running {
                    return Err(EIO);
                }
                if t0.elapsed().as_millis() >= KS_REQ_WAIT_MS {
                    dev_info!(self.dev, "sks load_keybag (import) : aucune requête valide en {} ms : rien envoyé à 0x12\n", KS_REQ_WAIT_MS);
                    self.sks_imp_lkb_finish(core);
                    return Ok(());
                }
                if let CondVarTimeoutResult::Signal { .. } = self.cv.wait_interruptible_timeout(core, msecs_to_jiffies(SBIO_POLL_MS)) {
                    dev_warn!(self.dev, "signal pendant l'attente de load_keybag (import) : rien envoyé à 0x12\n");
                    self.sks_imp_lkb_finish(core);
                    return Err(EINTR);
                }
            }
            if core.sks_imp_lkb != ImpLkbPhase::ReqReady {
                return Err(EIO);
            }
            let n = core.sks_imp_lkb_len;
            let mut req = [0u8; sks_keybag::IMPORT_FRAME_MAX];
            req.copy_from_slice(&core.sks_imp_lkb_req);
            let f = match sks_keybag::check_import_frame(&req[..n]) {
                Ok(f) => f,
                Err(_) => {
                    self.halt(core, "requête load_keybag (import) invalide au moment de l'envoi (bug)", None);
                    return Err(EIO);
                }
            };
            if a12.len() < n {
                return Err(EINVAL);
            }
            let mut back = [0u8; sks_keybag::IMPORT_FRAME_MAX];
            // SAFETY: cf. `sks_keybag_run` ; on écrit/relit `n <= a12.len()` octets ; les transactions précédentes ont répondu.
            unsafe {
                let dst = a12.as_mut_ptr().cast::<u8>();
                core::ptr::copy_nonoverlapping(req.as_ptr(), dst, n);
                for (i, x) in back[..n].iter_mut().enumerate() {
                    *x = core::ptr::read_volatile(dst.add(i));
                }
            }
            if back[..n] != req[..n] || sks_keybag::check_import_frame(&back[..n]).is_err() {
                self.halt(core, "A12 relu ≠ requête load_keybag (import) validée", None);
                return Err(EIO);
            }
            let word = sks_keybag::loadkeybag_import_word(n);
            dma_wmb();
            core.sks_imp_lkb_gate.arm(word);
            self.send_running(core, word, "sks load_keybag (import, TAG fil 0x03)")?;
            core.sks_imp_lkb = ImpLkbPhase::Sent;
            dev_info!(
                self.dev,
                "sks load_keybag (import) > EP 0x12 TAG 0x03 TYPE 0x03 PARAM 0x00 DATA {:#010x} ; A12 = {:#x} o (handle_y {:#018x}, blob keybag {:#x} o, en-tête reconstruit + condensé v2) ; aucun autre mot vers 0x12\n",
                (n as u32) << 16, n, f.handle_y, f.blob_len
            );
            let t0 = Instant::<Monotonic>::now();
            let mut seen = core.sks_imp_lkb_rx_after;
            let mut dumps = 0u32;
            while t0.elapsed().as_millis() < KS_LISTEN_MS && core.state == State::Running && core.sks_imp_lkb_reply.is_none() {
                if let CondVarTimeoutResult::Signal { .. } = self.cv.wait_interruptible_timeout(core, msecs_to_jiffies(SBIO_POLL_MS)) {
                    dev_warn!(self.dev, "signal pendant l'écoute de load_keybag (import) : écoute écourtée\n");
                    break;
                }
                if core.sks_imp_lkb_rx_after != seen && dumps < KS_DUMP_LIMIT {
                    seen = core.sks_imp_lkb_rx_after;
                    dumps += 1;
                    dev_info!(self.dev, "sks load_keybag import : {} mot(s) 0x12 reçu(s) depuis l'envoi (B12 NON journalisé : ligne rouge secret)\n", seen);
                }
            }
            if core.state != State::Running {
                return Err(EIO);
            }
            let _ = b12; // B12 jamais journalisé (réponse EP 0x12 pouvant porter une clé) : résumé caviardé à la réception.
            self.sks_imp_lkb_finish(core);
            Ok(())
        }

        /// J29 : verdict du load_keybag d'import (idempotent). PARAM 0 → le SEP a CHARGÉ le keybag disque macOS en
        /// session native et rendu un handle (OOL B +0x58) ; on l'enregistre (branché ensuite dans fv_unwrap). PARAM ≠ 0
        /// → REFUS (le SEP rejette l'escrow disque hors cérémonie userland, ou couplage xART, §15.6) — PAS un Halted.
        fn sks_imp_lkb_finish(&self, core: &mut Core) {
            if !import_level() || core.sks_imp_lkb == ImpLkbPhase::Done {
                return;
            }
            let sent = core.sks_imp_lkb == ImpLkbPhase::Sent;
            let (kind, raw) = match (sent, core.sks_imp_lkb_reply) {
                (false, _) => (sks_ipc::OUT_NOT_SENT, 0),
                (true, None) => (sks_ipc::OUT_SILENCE, 0),
                (true, Some(r)) => (sks_ipc::OUT_REPLIED, r),
            };
            core.imp_lkb_out = sks_ipc::encode_outcome(kind, raw, &core.sks_imp_lkb_snap);
            core.sks_imp_lkb = ImpLkbPhase::Done;
            match kind {
                sks_ipc::OUT_NOT_SENT => dev_info!(self.dev, "VERDICT sks load_keybag (import) : NON ENVOYÉ (set_env non ACCEPTÉ, ou requête manquante)\n"),
                sks_ipc::OUT_SILENCE => dev_info!(self.dev, "VERDICT sks load_keybag (import) : REFUS/SILENCE (aucune réponse appariée TAG bit 7 / TYPE 0x03 en {} ms ; {} mot(s) 0x12 après)\n", KS_LISTEN_MS, core.sks_imp_lkb_rx_after),
                _ => {
                    let w = Word::decode(raw);
                    let rw = sks_keybag::reply_word(&w);
                    if rw.status != 0 {
                        dev_info!(self.dev, "VERDICT sks load_keybag (import) : REFUS (PARAM {} ≠ 0 ; le SEP refuse le keybag disque macOS en session native ; TAG {:#04x}) : {:#018x}\n", rw.status, w.tag, raw);
                    } else {
                        let handle = sks_keybag::RedactedReply::decode(&core.sks_imp_lkb_snap).and_then(|r| r.handle).unwrap_or(0);
                        core.imp_lkb_replied_ok = true;
                        core.imp_handle = handle;
                        dev_info!(self.dev, "VERDICT sks load_keybag (import) : CHARGÉ handle={:#010x} (PARAM 0 ; lu OOL B +0x58, grandeur INCONNUE §15.9 ; TAG {:#04x}) : {:#018x}\n", handle, w.tag, raw);
                    }
                }
            }
            self.cv.notify_all();
        }

        /// J29 : rejoue le corps capturé de `fv_unwrap_vek` (longueur variable). L'outil a reconstruit l'en-tête avec un
        /// handle_y PLACEHOLDER 0 ; le noyau branche le handle que load_keybag a rendu (`finalize_fv_unwrap`, DÉCISION
        /// documentée §15.9) et recalcule le condensé — jamais inventé. Recontrôle, A12 relu, envoie, écoute. PARAM 0 =
        /// VEK désenveloppé (ou notif unlock) ; PARAM ≠ 0 = REFUS. L'escrow VEK/KEK est transporté verbatim.
        fn sks_fv_run(&self, core: &mut MutexGuard<'_, Core>, a12: &Ool, b12: &Ool) -> Result {
            core.sks_fv = FvPhase::WaitReq;
            self.cv.notify_all();
            dev_info!(self.dev, "sks fv_unwrap_vek : /dev/sep_sks attend la requête ({:#x} o max ; escrow VEK/KEK macOS rejoué, handle branché par le noyau)\n", sks_keybag::IMPORT_FRAME_MAX);
            let t0 = Instant::<Monotonic>::now();
            while core.sks_fv == FvPhase::WaitReq {
                if core.state != State::Running {
                    return Err(EIO);
                }
                if t0.elapsed().as_millis() >= KS_REQ_WAIT_MS {
                    dev_info!(self.dev, "sks fv_unwrap_vek : aucune requête valide en {} ms : rien envoyé à 0x12\n", KS_REQ_WAIT_MS);
                    self.sks_fv_finish(core);
                    return Ok(());
                }
                if let CondVarTimeoutResult::Signal { .. } = self.cv.wait_interruptible_timeout(core, msecs_to_jiffies(SBIO_POLL_MS)) {
                    dev_warn!(self.dev, "signal pendant l'attente de fv_unwrap_vek : rien envoyé à 0x12\n");
                    self.sks_fv_finish(core);
                    return Err(EINTR);
                }
            }
            if core.sks_fv != FvPhase::ReqReady {
                return Err(EIO);
            }
            let n = core.sks_fv_len;
            let mut req = [0u8; sks_keybag::IMPORT_FRAME_MAX];
            req.copy_from_slice(&core.sks_fv_req);
            if sks_keybag::check_import_frame(&req[..n]).is_err() {
                self.halt(core, "requête fv_unwrap_vek invalide au moment de l'envoi (bug)", None);
                return Err(EIO);
            }
            // Brancher le handle que load_keybag a rendu (OOL B +0x58), étendu en signe vers u64, puis recalculer le condensé.
            let h = core.imp_handle as i32 as i64 as u64;
            sks_keybag::finalize_fv_unwrap(&mut req[..n], n, h);
            let f = match sks_keybag::check_import_frame(&req[..n]) {
                Ok(f) => f,
                Err(_) => {
                    self.halt(core, "fv_unwrap_vek incohérent après insertion du handle de load_keybag (bug)", None);
                    return Err(EIO);
                }
            };
            if a12.len() < n {
                return Err(EINVAL);
            }
            let mut back = [0u8; sks_keybag::IMPORT_FRAME_MAX];
            // SAFETY: cf. `sks_keybag_run` ; on écrit/relit `n <= a12.len()` octets ; les transactions précédentes ont répondu.
            unsafe {
                let dst = a12.as_mut_ptr().cast::<u8>();
                core::ptr::copy_nonoverlapping(req.as_ptr(), dst, n);
                for (i, x) in back[..n].iter_mut().enumerate() {
                    *x = core::ptr::read_volatile(dst.add(i));
                }
            }
            if back[..n] != req[..n] || sks_keybag::check_import_frame(&back[..n]).is_err() {
                self.halt(core, "A12 relu ≠ requête fv_unwrap_vek validée", None);
                return Err(EIO);
            }
            let word = sks_keybag::fv_unwrap_word(n);
            dma_wmb();
            core.sks_fv_gate.arm(word);
            self.send_running(core, word, "sks fv_unwrap_vek (TAG fil 0x41)")?;
            core.sks_fv = FvPhase::Sent;
            dev_info!(
                self.dev,
                "sks fv_unwrap_vek > EP 0x12 TAG 0x41 TYPE 0x04 PARAM 0x00 DATA {:#010x} ; A12 = {:#x} o (handle {:#018x} branché, escrow VEK/KEK {:#x} o, en-tête reconstruit + condensé v2) ; aucun autre mot vers 0x12\n",
                (n as u32) << 16, n, f.handle_y, f.blob_len
            );
            let t0 = Instant::<Monotonic>::now();
            let mut seen = core.sks_fv_rx_after;
            let mut dumps = 0u32;
            while t0.elapsed().as_millis() < KS_LISTEN_MS && core.state == State::Running && core.sks_fv_reply.is_none() {
                if let CondVarTimeoutResult::Signal { .. } = self.cv.wait_interruptible_timeout(core, msecs_to_jiffies(SBIO_POLL_MS)) {
                    dev_warn!(self.dev, "signal pendant l'écoute de fv_unwrap_vek : écoute écourtée\n");
                    break;
                }
                if core.sks_fv_rx_after != seen && dumps < KS_DUMP_LIMIT {
                    seen = core.sks_fv_rx_after;
                    dumps += 1;
                    dev_info!(self.dev, "sks fv_unwrap_vek : {} mot(s) 0x12 reçu(s) depuis l'envoi (B12 NON journalisé : ligne rouge secret)\n", seen);
                }
            }
            if core.state != State::Running {
                return Err(EIO);
            }
            let _ = b12; // B12 jamais journalisé (réponse EP 0x12 pouvant porter une clé) : résumé caviardé à la réception.
            self.sks_fv_finish(core);
            Ok(())
        }

        /// J29 : verdict de fv_unwrap_vek (idempotent). PARAM 0 → le SEP a désenveloppé le VEK (escrow macOS accepté en
        /// session native) ; PARAM ≠ 0 → REFUS. Une notif unlock `< TAG 0x00` peut aussi avoir été journalisée. PAS un Halted.
        fn sks_fv_finish(&self, core: &mut Core) {
            if !import_level() || core.sks_fv == FvPhase::Done {
                return;
            }
            let sent = core.sks_fv == FvPhase::Sent;
            let (kind, raw) = match (sent, core.sks_fv_reply) {
                (false, _) => (sks_ipc::OUT_NOT_SENT, 0),
                (true, None) => (sks_ipc::OUT_SILENCE, 0),
                (true, Some(r)) => (sks_ipc::OUT_REPLIED, r),
            };
            core.fv_out = sks_ipc::encode_outcome(kind, raw, &core.sks_fv_snap);
            core.sks_fv = FvPhase::Done;
            match kind {
                sks_ipc::OUT_NOT_SENT => dev_info!(self.dev, "VERDICT sks fv_unwrap_vek : NON ENVOYÉ (load_keybag refusé → sans objet, ou requête manquante)\n"),
                sks_ipc::OUT_SILENCE => dev_info!(self.dev, "VERDICT sks fv_unwrap_vek : SILENCE (aucune réponse appariée TAG bit 7 / TYPE 0x04 en {} ms ; une notif unlock a pu passer ; {} mot(s) 0x12 après)\n", KS_LISTEN_MS, core.sks_fv_rx_after),
                _ => {
                    let w = Word::decode(raw);
                    let rw = sks_keybag::reply_word(&w);
                    if rw.status == 0 {
                        dev_info!(self.dev, "VERDICT sks fv_unwrap_vek : DÉSENVELOPPÉ (PARAM 0 ; le SEP accepte l'escrow VEK/KEK macOS en session native, VEK rendu RÉDIGÉ ; TAG {:#04x}) : {:#018x}\n", w.tag, raw);
                    } else {
                        dev_info!(self.dev, "VERDICT sks fv_unwrap_vek : REFUS (PARAM {} ≠ 0 ; TAG {:#04x}) : {:#018x}\n", rw.status, w.tag, raw);
                    }
                }
            }
            self.cv.notify_all();
        }

        /// allow_sks=23 (sonde bit2 media-key, docs/bit2_native_probe_design.md) : après get_capabilities + set_env,
        /// REJOUE le corps `unwrap_media_key` (TAG fil 0x32, TYPE 3) reconstruit offline (gabarit l4 `000431` + media-key
        /// enveloppée 40 o LUE EN CLAIR SUR DISQUE @0x64). L'outil a reconstruit l'en-tête IPC (ts/cdhash/uid/uniqueid +
        /// condensé v2) et choisi le handle_y @0x58 ; le noyau recontrôle la FORME (`check_media_frame`, trame FIXE 0x94),
        /// recopie dans A12, relit (fail-closed A12 ≠ requête → Halted), envoie, écoute. La media-key est transportée
        /// VERBATIM — jamais lue/dérivée. Aucun handle à brancher (pas de load_keybag préalable), aucun 2e op. PARAM 0 =
        /// désenveloppé ; le VRAI signal de bit2 est la notif lockState EP 0x08 à T1 (après cet envoi). CLASSE NEUVE.
        fn sks_mediakey_run(&self, core: &mut MutexGuard<'_, Core>, a12: &Ool, b12: &Ool) -> Result {
            if !mediakey_step_enabled() {
                // allow_sks=24, bit2_steps bit0 = 0 : run de contrôle SANS 0x32 (départage 0x32 vs 0x71). Rien envoyé.
                dev_info!(self.dev, "sks unwrap_media_key : SAUTÉ (allow_sks=24, bit2_steps bit0=0) : rien envoyé à 0x12\n");
                self.sks_media_finish(core);
                return Ok(());
            }
            if !core.se_accepted_ok {
                dev_info!(self.dev, "sks unwrap_media_key : set_env non ACCEPTÉ : rien envoyé à 0x12 (sonde media-key sans objet)\n");
                self.sks_media_finish(core);
                return Ok(());
            }
            core.sks_media = MediaPhase::WaitReq;
            self.cv.notify_all();
            dev_info!(self.dev, "sks unwrap_media_key : /dev/sep_sks attend la requête ({:#x} o ; media-key disque rejouée, en-tête reconstruit)\n", sks_keybag::MK_LEN);
            let t0 = Instant::<Monotonic>::now();
            while core.sks_media == MediaPhase::WaitReq {
                if core.state != State::Running {
                    return Err(EIO);
                }
                if t0.elapsed().as_millis() >= KS_REQ_WAIT_MS {
                    dev_info!(self.dev, "sks unwrap_media_key : aucune requête valide en {} ms : rien envoyé à 0x12\n", KS_REQ_WAIT_MS);
                    self.sks_media_finish(core);
                    return Ok(());
                }
                if let CondVarTimeoutResult::Signal { .. } = self.cv.wait_interruptible_timeout(core, msecs_to_jiffies(SBIO_POLL_MS)) {
                    dev_warn!(self.dev, "signal pendant l'attente d'unwrap_media_key : rien envoyé à 0x12\n");
                    self.sks_media_finish(core);
                    return Err(EINTR);
                }
            }
            if core.sks_media != MediaPhase::ReqReady {
                return Err(EIO);
            }
            let n = sks_keybag::MK_LEN;
            let mut req = [0u8; sks_keybag::MK_LEN];
            req.copy_from_slice(&core.sks_media_req);
            let f = match sks_keybag::check_media_frame(&req) {
                Ok(f) => f,
                Err(_) => {
                    self.halt(core, "requête unwrap_media_key invalide au moment de l'envoi (bug)", None);
                    return Err(EIO);
                }
            };
            if a12.len() < n {
                return Err(EINVAL);
            }
            let mut back = [0u8; sks_keybag::MK_LEN];
            // SAFETY: cf. `sks_imp_lkb_run` ; on écrit/relit `n <= a12.len()` octets ; les transactions précédentes ont répondu.
            unsafe {
                let dst = a12.as_mut_ptr().cast::<u8>();
                core::ptr::copy_nonoverlapping(req.as_ptr(), dst, n);
                for (i, x) in back.iter_mut().enumerate() {
                    *x = core::ptr::read_volatile(dst.add(i));
                }
            }
            if back != req || sks_keybag::check_media_frame(&back).is_err() {
                self.halt(core, "A12 relu ≠ requête unwrap_media_key validée", None);
                return Err(EIO);
            }
            let word = sks_keybag::media_unwrap_word();
            dma_wmb();
            core.sks_media_gate.arm(word);
            self.send_running(core, word, "sks unwrap_media_key (TAG fil 0x32)")?;
            core.sks_media = MediaPhase::Sent;
            dev_info!(
                self.dev,
                "sks unwrap_media_key > EP 0x12 TAG 0x32 TYPE 0x03 PARAM 0x00 DATA {:#010x} ; A12 = {:#x} o (handle_y {:#018x}, media-key enveloppée {:#x} o, en-tête reconstruit + condensé v2) ; aucun autre mot vers 0x12\n",
                sks_keybag::MK_DATA, n, f.handle_y, f.blob_len
            );
            let t0 = Instant::<Monotonic>::now();
            let mut seen = core.sks_media_rx_after;
            let mut dumps = 0u32;
            while t0.elapsed().as_millis() < KS_LISTEN_MS && core.state == State::Running && core.sks_media_reply.is_none() {
                if let CondVarTimeoutResult::Signal { .. } = self.cv.wait_interruptible_timeout(core, msecs_to_jiffies(SBIO_POLL_MS)) {
                    dev_warn!(self.dev, "signal pendant l'écoute d'unwrap_media_key : écoute écourtée\n");
                    break;
                }
                // LIGNE ROUGE SECRET : avec PARAM 0, B12 contient la media-key EN CLAIR. On ne journalise JAMAIS son
                // contenu (pas de dump_ool) — seulement le nombre de mots reçus ; la réponse est résumée (longueur +
                // sha256 tronqué) par le gestionnaire de réception.
                if core.sks_media_rx_after != seen && dumps < KS_DUMP_LIMIT {
                    seen = core.sks_media_rx_after;
                    dumps += 1;
                    dev_info!(self.dev, "sks unwrap_media_key : {} mot(s) 0x12 reçu(s) depuis l'envoi (B12 NON journalisé : secret)\n", seen);
                }
            }
            if core.state != State::Running {
                return Err(EIO);
            }
            let _ = b12;
            self.sks_media_finish(core);
            // T1 : après l'envoi d'unwrap_media_key, la (les) notif(s) lockState uid 501 EP 0x08 journalisée(s) par le
            // relais donnent le verdict bit2 (design doc §20/§39). Marqueur pour comparer T0 (avant) et T1 (ici).
            dev_info!(self.dev, "unwrap_media_key : T1 — comparer la notif lockState uid du match EP 0x08 (< TAG 0x01 ... DATA 0x000001f5) à T0 : bit2 0x15/0x55 → 0x11 = LEVÉ\n");
            Ok(())
        }

        /// allow_sks=23 : verdict d'unwrap_media_key (idempotent). PARAM 0 → le SEP a désenveloppé la media-key ; PARAM ≠ 0
        /// → REFUS (lire le code). PAS un Halted. Le signal de bit2 lui-même est la notif lockState EP 0x08 à T1.
        fn sks_media_finish(&self, core: &mut Core) {
            if !mediakey_level() || core.sks_media == MediaPhase::Done {
                return;
            }
            let sent = core.sks_media == MediaPhase::Sent;
            let (kind, raw) = match (sent, core.sks_media_reply) {
                (false, _) => (sks_ipc::OUT_NOT_SENT, 0),
                (true, None) => (sks_ipc::OUT_SILENCE, 0),
                (true, Some(r)) => (sks_ipc::OUT_REPLIED, r),
            };
            core.media_out = sks_ipc::encode_outcome(kind, raw, &core.sks_media_snap);
            core.media_sent = sent;
            core.sks_media = MediaPhase::Done;
            match kind {
                sks_ipc::OUT_NOT_SENT => dev_info!(self.dev, "VERDICT sks unwrap_media_key : NON ENVOYÉ (set_env non ACCEPTÉ, ou requête manquante)\n"),
                sks_ipc::OUT_SILENCE => dev_info!(self.dev, "VERDICT sks unwrap_media_key : REFUS/SILENCE (aucune réponse appariée TAG bit 7 / TYPE 0x03 en {} ms ; {} mot(s) 0x12 après)\n", KS_LISTEN_MS, core.sks_media_rx_after),
                _ => {
                    let w = Word::decode(raw);
                    let rw = sks_keybag::reply_word(&w);
                    if rw.status == 0 {
                        dev_info!(self.dev, "VERDICT sks unwrap_media_key : DÉSENVELOPPÉ (PARAM 0 ; le SEP accepte la media-key disque en session native ; TAG {:#04x}) : {:#018x}\n", w.tag, raw);
                    } else {
                        dev_info!(self.dev, "VERDICT sks unwrap_media_key : REFUS (PARAM {} ≠ 0 ; TAG {:#04x}) : {:#018x}\n", rw.status, w.tag, raw);
                    }
                }
            }
            self.cv.notify_all();
        }

        /// J10 : `make_system_keybag`. Lancée seulement si `create_keybag` a RÉPONDU (PARAM 0) et rendu un handle. Le
        /// noyau place ce handle (OOL 0x60) dans la requête userland et recalcule le condensé v2 (`finalize_mskb`)
        /// avant l'envoi : il n'invente jamais le handle. type et handle_y restent les valeurs userland.
        fn sks_mskb_run(&self, core: &mut MutexGuard<'_, Core>, a12: &Ool, b12: &Ool) -> Result {
            // allow_sks=7 : le handle vient de load_keybag ; allow_sks=5 : de create_keybag.
            let prelim = if param_allow_sks() == 7 { "load_keybag" } else { "create_keybag" };
            let (replied_ok, prelim_handle) =
                if param_allow_sks() == 7 { (core.lkb_replied_ok, core.lkb_handle) } else { (core.ckb_replied_ok, core.ckb_handle) };
            if !replied_ok {
                dev_info!(self.dev, "sks make_system_keybag : {} n'a pas rendu de handle (PARAM 0) : rien envoyé à 0x12\n", prelim);
                self.sks_mskb_finish(core);
                return Ok(());
            }
            core.sks_mskb = MskbPhase::WaitReq;
            self.cv.notify_all();
            dev_info!(self.dev, "sks make_system_keybag : /dev/sep_sks attend la requête make_system_keybag ({:#x} o, {} ms max ; handle_y+neg_uid userland)\n", sks_keybag::MSKB_LEN, KS_REQ_WAIT_MS);
            let t0 = Instant::<Monotonic>::now();
            while core.sks_mskb == MskbPhase::WaitReq {
                if core.state != State::Running {
                    return Err(EIO);
                }
                if t0.elapsed().as_millis() >= KS_REQ_WAIT_MS {
                    dev_info!(self.dev, "sks make_system_keybag : aucune requête valide en {} ms : rien envoyé à 0x12\n", KS_REQ_WAIT_MS);
                    self.sks_mskb_finish(core);
                    return Ok(());
                }
                if let CondVarTimeoutResult::Signal { .. } = self.cv.wait_interruptible_timeout(core, msecs_to_jiffies(SBIO_POLL_MS)) {
                    dev_warn!(self.dev, "signal pendant l'attente de la requête make_system_keybag : rien envoyé à 0x12\n");
                    self.sks_mskb_finish(core);
                    return Err(EINTR);
                }
            }
            if core.sks_mskb != MskbPhase::ReqReady {
                return Err(EIO);
            }
            // Requête userland validée (handle placeholder) ; le noyau y place le vrai handle et recalcule le condensé.
            let mut req = core.sks_mskb_req;
            if sks_keybag::check_mskb(&req).is_err() {
                self.halt(core, "requête make_system_keybag invalide au moment de l'envoi (bug)", None);
                return Err(EIO);
            }
            let handle = prelim_handle;
            sks_keybag::finalize_mskb(&mut req, handle);
            let f = match sks_keybag::check_mskb(&req) {
                Ok(f) => f,
                Err(_) => {
                    self.halt(core, "make_system_keybag incohérent après insertion du handle (bug)", None);
                    return Err(EIO);
                }
            };
            if a12.len() < sks_keybag::MSKB_LEN {
                return Err(EINVAL);
            }
            let mut back = [0u8; sks_keybag::MSKB_LEN];
            // SAFETY: cf. `sks_keybag_run` ; on écrit/relit `MSKB_LEN <= a12.len()` octets ; create_keybag a déjà répondu.
            unsafe {
                let dst = a12.as_mut_ptr().cast::<u8>();
                core::ptr::copy_nonoverlapping(req.as_ptr(), dst, req.len());
                for (i, x) in back.iter_mut().enumerate() {
                    *x = core::ptr::read_volatile(dst.add(i));
                }
            }
            if back != req || sks_keybag::check_mskb(&back).is_err() {
                self.halt(core, "A12 relu ≠ requête make_system_keybag finalisée", None);
                return Err(EIO);
            }
            let d = &req[sks_ipc::OFF_DIGEST..sks_ipc::OFF_DIGEST + sks_ipc::DIGEST_LEN];
            let hi = u64::from_be_bytes([d[0], d[1], d[2], d[3], d[4], d[5], d[6], d[7]]);
            let lo = u64::from_be_bytes([d[8], d[9], d[10], d[11], d[12], d[13], d[14], d[15]]);
            dma_wmb();
            // J16 (allow_sks=9) : make_system suit copy_keybag → c'est la 5e transaction, mot TYPE 0x05 (porte dédiée).
            // Sinon (allow_sks=5/7) : TYPE 0x04 (porte `sks_mskb_gate`). Le corps OOL est identique (le compteur n'est
            // pas dans les octets condensés).
            let (word, txn) = if sks_full_identity() {
                core.sks_mskb_copy_gate.arm();
                (sks_keybag::mskb_word_after_copy(), sks_keybag::MSKB_TXN_AFTER_COPY)
            } else {
                core.sks_mskb_gate.arm();
                (sks_keybag::mskb_word(), sks_keybag::MSKB_TXN)
            };
            self.send_running(core, word, "sks make_system_keybag (TAG 0x0d)")?;
            core.sks_mskb = MskbPhase::Sent;
            dev_info!(
                self.dev,
                "sks make_system_keybag > EP 0x12 TAG 0x0d TYPE {:#04x} PARAM 0x00 DATA 0x006c0000 ; A12 = {:#x} o (corps réel VU 2026-12-06 : état 0, handle_y {:#018x}, handle chargé {:#010x}, neg_uid {:#010x}, blob vide, condensé v2 {:016x}{:016x}) ; aucun autre mot vers 0x12\n",
                txn, sks_keybag::MSKB_LEN, f.handle_y, f.loaded_handle, f.neg_uid, hi, lo
            );
            let t0 = Instant::<Monotonic>::now();
            let mut seen = core.sks_mskb_rx_after;
            let mut dumps = 0u32;
            while t0.elapsed().as_millis() < KS_LISTEN_MS && core.state == State::Running && core.sks_mskb_reply.is_none() {
                if let CondVarTimeoutResult::Signal { .. } = self.cv.wait_interruptible_timeout(core, msecs_to_jiffies(SBIO_POLL_MS)) {
                    dev_warn!(self.dev, "signal pendant l'écoute du make_system_keybag : écoute écourtée\n");
                    break;
                }
                if core.sks_mskb_rx_after != seen && dumps < KS_DUMP_LIMIT {
                    seen = core.sks_mskb_rx_after;
                    dumps += 1;
                    self.dump_b12(b12, "B12 après un mot (make_system_keybag)", "sks ");
                }
            }
            if core.state != State::Running {
                return Err(EIO);
            }
            self.dump_b12(b12, "B12 en fin d'écoute (make_system_keybag)", "sks ");
            self.sks_mskb_finish(core);
            Ok(())
        }

        /// J16 (allow_sks=9) : `copy_keybag` (TAG fil 0x02, TYPE 0x04), inséré entre `create_keybag` et
        /// `make_system_keybag` (séquence HV VU 2026-12-06 : create 001759 → copy 001763 → make_system 001765). Lancé
        /// seulement si `create_keybag` a RÉPONDU PARAM 0 et rendu un handle. Le noyau place CE handle (celui de create,
        /// OOL 0x60) dans la requête userland et recalcule le condensé v2 (`finalize_copykeybag`) : jamais inventé.
        /// `copy_keybag` ne rend PAS de handle (sa réponse porte le keybag sérialisé) → make_system réutilise le handle
        /// de create. Même discipline que `sks_mskb_run` : seul `WaitReq` accepte l'écriture, seul `ReqReady` arme la
        /// porte `CopyKeybagGate` pour UN mot. Fail-closed à la 1re incohérence (A12 relu ≠ requête).
        fn sks_copykeybag_run(&self, core: &mut MutexGuard<'_, Core>, a12: &Ool, b12: &Ool) -> Result {
            if !core.ckb_replied_ok {
                dev_info!(self.dev, "sks copy_keybag : create_keybag n'a pas rendu de handle (PARAM 0) : rien envoyé à 0x12\n");
                self.sks_copykeybag_finish(core);
                return Ok(());
            }
            core.sks_copy = CopyPhase::WaitReq;
            self.cv.notify_all();
            dev_info!(self.dev, "sks copy_keybag : /dev/sep_sks attend la requête copy_keybag ({:#x} o, {} ms max ; handle_y userland, handle chargé posé par le noyau)\n", sks_keybag::COPY_LEN, KS_REQ_WAIT_MS);
            let t0 = Instant::<Monotonic>::now();
            while core.sks_copy == CopyPhase::WaitReq {
                if core.state != State::Running {
                    return Err(EIO);
                }
                if t0.elapsed().as_millis() >= KS_REQ_WAIT_MS {
                    dev_info!(self.dev, "sks copy_keybag : aucune requête valide en {} ms : rien envoyé à 0x12 (voie identité arrêtée avant make_system)\n", KS_REQ_WAIT_MS);
                    self.sks_copykeybag_finish(core);
                    return Ok(());
                }
                if let CondVarTimeoutResult::Signal { .. } = self.cv.wait_interruptible_timeout(core, msecs_to_jiffies(SBIO_POLL_MS)) {
                    dev_warn!(self.dev, "signal pendant l'attente de la requête copy_keybag : rien envoyé à 0x12\n");
                    self.sks_copykeybag_finish(core);
                    return Err(EINTR);
                }
            }
            if core.sks_copy != CopyPhase::ReqReady {
                return Err(EIO);
            }
            // Requête userland validée (handle placeholder) ; le noyau y place le vrai handle (celui de create) et
            // recalcule le condensé v2.
            let mut req = core.sks_copy_req;
            if sks_keybag::check_copykeybag(&req).is_err() {
                self.halt(core, "requête copy_keybag invalide au moment de l'envoi (bug)", None);
                return Err(EIO);
            }
            let handle = core.ckb_handle;
            sks_keybag::finalize_copykeybag(&mut req, handle);
            let f = match sks_keybag::check_copykeybag(&req) {
                Ok(f) => f,
                Err(_) => {
                    self.halt(core, "copy_keybag incohérent après insertion du handle (bug)", None);
                    return Err(EIO);
                }
            };
            if a12.len() < sks_keybag::COPY_LEN {
                return Err(EINVAL);
            }
            let mut back = [0u8; sks_keybag::COPY_LEN];
            // SAFETY: cf. `sks_keybag_run` ; on écrit/relit `COPY_LEN <= a12.len()` octets ; create_keybag a déjà répondu.
            unsafe {
                let dst = a12.as_mut_ptr().cast::<u8>();
                core::ptr::copy_nonoverlapping(req.as_ptr(), dst, req.len());
                for (i, x) in back.iter_mut().enumerate() {
                    *x = core::ptr::read_volatile(dst.add(i));
                }
            }
            if back != req || sks_keybag::check_copykeybag(&back).is_err() {
                self.halt(core, "A12 relu ≠ requête copy_keybag finalisée", None);
                return Err(EIO);
            }
            let d = &req[sks_ipc::OFF_DIGEST..sks_ipc::OFF_DIGEST + sks_ipc::DIGEST_LEN];
            let hi = u64::from_be_bytes([d[0], d[1], d[2], d[3], d[4], d[5], d[6], d[7]]);
            let lo = u64::from_be_bytes([d[8], d[9], d[10], d[11], d[12], d[13], d[14], d[15]]);
            dma_wmb();
            core.sks_copy_gate.arm();
            self.send_running(core, sks_keybag::copykeybag_word(sks_keybag::COPY_TXN), "sks copy_keybag (TAG fil 0x02)")?;
            core.sks_copy = CopyPhase::Sent;
            dev_info!(
                self.dev,
                "sks copy_keybag > EP 0x12 TAG 0x02 TYPE 0x04 PARAM 0x00 DATA 0x00640000 ; A12 = {:#x} o (corps réel VU 2026-12-06 001763 : état 0, handle_y {:#018x}, handle chargé {:#010x} = celui de create, condensé v2 {:016x}{:016x}) ; aucun autre mot vers 0x12\n",
                sks_keybag::COPY_LEN, f.handle_y, f.loaded_handle, hi, lo
            );
            let t0 = Instant::<Monotonic>::now();
            let mut seen = core.sks_copy_rx_after;
            let mut dumps = 0u32;
            while t0.elapsed().as_millis() < KS_LISTEN_MS && core.state == State::Running && core.sks_copy_reply.is_none() {
                if let CondVarTimeoutResult::Signal { .. } = self.cv.wait_interruptible_timeout(core, msecs_to_jiffies(SBIO_POLL_MS)) {
                    dev_warn!(self.dev, "signal pendant l'écoute du copy_keybag : écoute écourtée\n");
                    break;
                }
                if core.sks_copy_rx_after != seen && dumps < KS_DUMP_LIMIT {
                    seen = core.sks_copy_rx_after;
                    dumps += 1;
                    self.dump_b12(b12, "B12 après un mot (copy_keybag)", "sks ");
                }
            }
            if core.state != State::Running {
                return Err(EIO);
            }
            self.dump_b12(b12, "B12 en fin d'écoute (copy_keybag)", "sks ");
            self.sks_copykeybag_finish(core);
            Ok(())
        }

        /// J16 : verdict du copy_keybag (idempotent), enregistrement pour /dev/sep_sks. Verdict « copié (PARAM 0) /
        /// REFUS (PARAM …) ». copy_keybag est bénin (relecture du keybag frais) ; make_system suit quoi qu'il arrive.
        fn sks_copykeybag_finish(&self, core: &mut Core) {
            if !sks_full_identity() || core.sks_copy == CopyPhase::Done {
                return;
            }
            let sent = core.sks_copy == CopyPhase::Sent;
            let (kind, raw) = match (sent, core.sks_copy_reply) {
                (false, _) => (sks_ipc::OUT_NOT_SENT, 0),
                (true, None) => (sks_ipc::OUT_SILENCE, 0),
                (true, Some(r)) => (sks_ipc::OUT_REPLIED, r),
            };
            core.copy_out = sks_ipc::encode_outcome(kind, raw, &core.sks_copy_snap);
            core.sks_copy = CopyPhase::Done;
            match kind {
                sks_ipc::OUT_NOT_SENT => dev_info!(self.dev, "VERDICT sks copy_keybag : NON ENVOYÉ (create_keybag sans handle, ou requête copy_keybag manquante)\n"),
                sks_ipc::OUT_SILENCE => dev_info!(
                    self.dev,
                    "VERDICT sks copy_keybag : SILENCE (aucune réponse appariée TAG bit 7 / TYPE 0x04 en {} ms ; {} mot(s) 0x12 après l'envoi)\n",
                    KS_LISTEN_MS, core.sks_copy_rx_after
                ),
                _ => {
                    let w = Word::decode(raw);
                    let rw = sks_keybag::reply_word(&w);
                    if rw.status == 0 {
                        dev_info!(
                            self.dev,
                            "VERDICT sks copy_keybag : copié (PARAM 0 ; keybag sérialisé rendu ; longueur {:#x}, drapeaux d'appel {:#06x}, TAG {:#04x}) : {:#018x}\n",
                            rw.len, rw.call_flags, w.tag, raw
                        );
                    } else {
                        dev_info!(
                            self.dev,
                            "VERDICT sks copy_keybag : REFUS (PARAM {} = statut signé ≠ 0 ; longueur {:#x}, drapeaux d'appel {:#06x}, TAG {:#04x}) : {:#018x}\n",
                            rw.status, rw.len, rw.call_flags, w.tag, raw
                        );
                    }
                }
            }
            self.cv.notify_all();
        }

        /// J19 (allow_sks=10/11) : déverrouillage NATIF de NOTRE keybag (chaîne identité J16), OFFLINE. Lancé seulement si
        /// make_system a été marqué system (PARAM 0) — sinon le keybag n'existe pas. A2 (11) pose d'abord un secret S
        /// (`change_secret`), puis A1/A2 émettent `change_lock_state`(cible 0). JAMAIS combiné au relais/`allow_sbio_bio`
        /// (garanti par le probe). Fail-closed à la 1re incohérence (A12 relu ≠ requête).
        fn sks_unlock_run(&self, core: &mut MutexGuard<'_, Core>, a12: &Ool, b12: &Ool) -> Result {
            let system_ok = core.sks_mskb_reply.is_some_and(|r| sks_keybag::reply_word(&Word::decode(r)).status == 0);
            if !system_ok {
                dev_info!(self.dev, "sks unlock : make_system non marqué system (PARAM 0) : rien envoyé à 0x12 (change_secret/change_lock_state)\n");
                self.sks_change_secret_finish(core);
                self.sks_change_lock_state_finish(core);
                return Ok(());
            }
            if cs_level() {
                self.sks_change_secret_run(core, a12, b12)?;
            }
            self.sks_change_lock_state_run(core, a12, b12)
        }

        /// J19-A2 (allow_sks=11) : `change_secret` (TAG fil 0x07, TYPE 0x06). L'espace utilisateur écrit le corps (S =
        /// NOS octets, blob#2 ; blob#1 ancien secret VIDE ; blob#3/#4 VIDES par défaut, rôle INCONNU) sur /dev/sep_sks ;
        /// la porte `check_change_secret` le valide (forme/longueur, PAS le contenu) ; on l'ENVOIE une fois, on écoute.
        fn sks_change_secret_run(&self, core: &mut MutexGuard<'_, Core>, a12: &Ool, b12: &Ool) -> Result {
            core.sks_cs = CsPhase::WaitReq;
            self.cv.notify_all();
            dev_info!(self.dev, "sks change_secret : /dev/sep_sks attend la requête change_secret ({:#x} o max ; S = nos octets, blob#3/#4 INCONNU vides par défaut)\n", sks_keybag::CS_BUF_LEN);
            let t0 = Instant::<Monotonic>::now();
            while core.sks_cs == CsPhase::WaitReq {
                if core.state != State::Running {
                    return Err(EIO);
                }
                if t0.elapsed().as_millis() >= KS_REQ_WAIT_MS {
                    dev_info!(self.dev, "sks change_secret : aucune requête valide en {} ms : rien envoyé à 0x12\n", KS_REQ_WAIT_MS);
                    self.sks_change_secret_finish(core);
                    return Ok(());
                }
                if let CondVarTimeoutResult::Signal { .. } = self.cv.wait_interruptible_timeout(core, msecs_to_jiffies(SBIO_POLL_MS)) {
                    dev_warn!(self.dev, "signal pendant l'attente de la requête change_secret : rien envoyé à 0x12\n");
                    self.sks_change_secret_finish(core);
                    return Err(EINTR);
                }
            }
            if core.sks_cs != CsPhase::ReqReady {
                return Err(EIO);
            }
            let n = core.sks_cs_len;
            let mut req = [0u8; sks_keybag::CS_BUF_LEN];
            req.copy_from_slice(&core.sks_cs_req);
            if sks_keybag::check_change_secret(&req[..n]).is_err() {
                self.halt(core, "requête change_secret invalide au moment de l'envoi (bug)", None);
                return Err(EIO);
            }
            // J27 (allow_sks=18) : brancher le handle que create_keybag a rendu dans le champ handle (0x58), puis
            // recalculer le condensé v2 (`finalize_change_secret`) — le noyau n'invente jamais le handle (§13.7 : « SUR
            // CE HANDLE »). Le handle u32 de la réponse create est étendu en signe vers u64 (handle conceptuellement signé).
            if setpass_level() {
                let h = core.ckb_handle as i32 as i64 as u64;
                sks_keybag::finalize_change_secret(&mut req, n, h);
                if sks_keybag::check_change_secret(&req[..n]).is_err() {
                    self.halt(core, "change_secret incohérent après insertion du handle de create (bug)", None);
                    return Err(EIO);
                }
            }
            let f = match sks_keybag::check_change_secret(&req[..n]) {
                Ok(f) => f,
                Err(_) => {
                    self.halt(core, "requête change_secret invalide au moment de l'envoi (bug)", None);
                    return Err(EIO);
                }
            };
            if a12.len() < n {
                return Err(EINVAL);
            }
            let mut back = [0u8; sks_keybag::CS_BUF_LEN];
            // SAFETY: cf. `sks_keybag_run` ; on écrit/relit `n <= a12.len()` octets ; les transactions précédentes ont répondu.
            unsafe {
                let dst = a12.as_mut_ptr().cast::<u8>();
                core::ptr::copy_nonoverlapping(req.as_ptr(), dst, n);
                for (i, x) in back[..n].iter_mut().enumerate() {
                    *x = core::ptr::read_volatile(dst.add(i));
                }
            }
            if back[..n] != req[..n] || sks_keybag::check_change_secret(&back[..n]).is_err() {
                self.halt(core, "A12 relu ≠ requête change_secret validée", None);
                return Err(EIO);
            }
            let word = sks_keybag::change_secret_word_txn(n, cs_txn());
            dma_wmb();
            core.sks_cs_gate.arm(word);
            self.send_running(core, word, "sks change_secret (TAG fil 0x07)")?;
            core.sks_cs = CsPhase::Sent;
            dev_info!(
                self.dev,
                "sks change_secret > EP 0x12 TAG 0x07 TYPE {:#04x} PARAM 0x00 DATA {:#010x} ; A12 = {:#x} o (handle {:#018x}, blob#1 ancien {} o, blob#2 nouveau S {} o, blob#3 {} o, blob#4 {} o ; INTERPRÉTÉ) ; aucun autre mot vers 0x12\n",
                cs_txn(), (n as u32) << 16, n, f.handle, f.old_len, f.new_len, f.aux3_len, f.aux4_len
            );
            let t0 = Instant::<Monotonic>::now();
            let mut seen = core.sks_cs_rx_after;
            let mut dumps = 0u32;
            while t0.elapsed().as_millis() < KS_LISTEN_MS && core.state == State::Running && core.sks_cs_reply.is_none() {
                if let CondVarTimeoutResult::Signal { .. } = self.cv.wait_interruptible_timeout(core, msecs_to_jiffies(SBIO_POLL_MS)) {
                    dev_warn!(self.dev, "signal pendant l'écoute du change_secret : écoute écourtée\n");
                    break;
                }
                if core.sks_cs_rx_after != seen && dumps < KS_DUMP_LIMIT {
                    seen = core.sks_cs_rx_after;
                    dumps += 1;
                    self.dump_b12(b12, "B12 après un mot (change_secret)", "sks ");
                }
            }
            if core.state != State::Running {
                return Err(EIO);
            }
            self.dump_b12(b12, "B12 en fin d'écoute (change_secret)", "sks ");
            self.sks_change_secret_finish(core);
            Ok(())
        }

        /// J19-A2 : verdict du change_secret (idempotent). PARAM 0 = secret posé ; PARAM ≠ 0 = refusé (pas un arrêt : on
        /// tente quand même le change_lock_state, le but étant de trancher la politique SEP).
        fn sks_change_secret_finish(&self, core: &mut Core) {
            if (!cs_level() && !setpass_level()) || core.sks_cs == CsPhase::Done {
                return;
            }
            let sent = core.sks_cs == CsPhase::Sent;
            let (kind, raw) = match (sent, core.sks_cs_reply) {
                (false, _) => (sks_ipc::OUT_NOT_SENT, 0),
                (true, None) => (sks_ipc::OUT_SILENCE, 0),
                (true, Some(r)) => (sks_ipc::OUT_REPLIED, r),
            };
            core.cs_out = sks_ipc::encode_outcome(kind, raw, &core.sks_cs_snap);
            core.sks_cs = CsPhase::Done;
            match kind {
                sks_ipc::OUT_NOT_SENT => dev_info!(self.dev, "VERDICT sks change_secret : NON ENVOYÉ (keybag non marqué system, ou requête manquante)\n"),
                sks_ipc::OUT_SILENCE => dev_info!(self.dev, "VERDICT sks change_secret : SILENCE (aucune réponse appariée TAG bit 7 / TYPE {:#04x} en {} ms ; {} mot(s) 0x12 après)\n", cs_txn(), KS_LISTEN_MS, core.sks_cs_rx_after),
                _ => {
                    let w = Word::decode(raw);
                    let rw = sks_keybag::reply_word(&w);
                    if rw.status == 0 {
                        dev_info!(self.dev, "VERDICT sks change_secret : secret posé (PARAM 0 ; TAG {:#04x}) : {:#018x}\n", w.tag, raw);
                    } else {
                        dev_info!(self.dev, "VERDICT sks change_secret : REFUS (PARAM {} ≠ 0 ; TAG {:#04x} ; politique SEP ou rôle blob#3/#4 INCONNU) : {:#018x}\n", rw.status, w.tag, raw);
                    }
                }
            }
            self.cv.notify_all();
        }

        /// J21 phase 1 (allow_sks=13) : `verify_secret` (TAG fil 0x21, TYPE 8), posé APRÈS l'unlock. L'espace utilisateur
        /// écrit le corps fixe 0x8c (secret 6 o = S posé via change_secret ; credential 16 o = NOTRE jeton) sur
        /// /dev/sep_sks ; `check_verify_secret` le valide (forme, PAS le contenu) ; on l'ENVOIE une fois, on écoute.
        /// PARAM 0 = jeton accepté SANS ACM (§18). Fail-closed (A12 relu ≠ requête → Halted). AUCUN 0x03, AUCUNE pose.
        fn sks_verify_secret_run(&self, core: &mut MutexGuard<'_, Core>, a12: &Ool, b12: &Ool) -> Result {
            core.sks_vs = VsPhase::WaitReq;
            self.cv.notify_all();
            let nocred = vs_nocred(core);
            if nocred {
                dev_info!(self.dev, "sks verify_secret ({}) : /dev/sep_sks attend la requête verify_secret ({:#x} o ; secret 6 o = passcode de test, SANS credential)\n", if j37_level() { "J37, 1er temps" } else { "J35" }, sks_keybag::VS_NC_LEN);
            } else {
                dev_info!(self.dev, "sks verify_secret : /dev/sep_sks attend la requête verify_secret ({:#x} o ; secret 6 o + credential 16 o = notre jeton)\n", sks_keybag::VS_LEN);
            }
            let t0 = Instant::<Monotonic>::now();
            while core.sks_vs == VsPhase::WaitReq {
                if core.state != State::Running {
                    return Err(EIO);
                }
                if t0.elapsed().as_millis() >= KS_REQ_WAIT_MS {
                    dev_info!(self.dev, "sks verify_secret : aucune requête valide en {} ms : rien envoyé à 0x12\n", KS_REQ_WAIT_MS);
                    self.sks_verify_secret_finish(core);
                    return Ok(());
                }
                if let CondVarTimeoutResult::Signal { .. } = self.cv.wait_interruptible_timeout(core, msecs_to_jiffies(SBIO_POLL_MS)) {
                    dev_warn!(self.dev, "signal pendant l'attente de la requête verify_secret : rien envoyé à 0x12\n");
                    self.sks_verify_secret_finish(core);
                    return Err(EINTR);
                }
            }
            if core.sks_vs != VsPhase::ReqReady {
                return Err(EIO);
            }
            let mut req = core.sks_vs_req;
            // J35 (allow_sks=26) et 1er temps de J37 : trame 0x7c sans credential ; partout ailleurs la trame 0x8c.
            let n = if nocred { sks_keybag::VS_NC_LEN } else { sks_keybag::VS_LEN };
            let cls_req = core.sks_cls_req;
            // J37, 2e temps (0x8c) : l'espace utilisateur a écrit le credential de test J36 (contrôlé à l'écriture) ; si le
            // scrd ContextCreate a rendu un handle, le noyau le SUBSTITUE ici (condensé recalculé) et la porte attend ce
            // handle ; sinon le credential de test part tel quel. Le handle n'est jamais journalisé.
            let j37_cred: Option<[u8; sks_keybag::VS_CRED_LEN]> =
                if j37_level() && !nocred { Some(core.j37_handle.unwrap_or(sbio_gate::J36_ENROLL_CRED)) } else { None };
            if let (Some(h), Some(_)) = (core.j37_handle, j37_cred) {
                sks_keybag::set_vs_credential(&mut req, &h);
            }
            let pass = expected_pass(core);
            let form_ok = |b: &[u8]| -> bool {
                let Some(pass) = pass else { return false };
                if nocred {
                    match (sks_keybag::check_verify_secret_nocred(b), sks_keybag::check_change_lock_state(&cls_req)) {
                        (Ok(v), Ok(c)) => sks_keybag::check_j35_vs_against_cls(&c, &v, &pass).is_ok(),
                        _ => false,
                    }
                } else if let Some(cred) = j37_cred {
                    // J37 : 0x8c, passcode de test + (handle scrd | credential de test J36), même keybag/session.
                    match (sks_keybag::check_verify_secret(b), sks_keybag::check_change_lock_state(&cls_req)) {
                        (Ok(v), Ok(c)) => sks_keybag::check_vs_cred_against_cls(&c, &v, &cred, &pass).is_ok(),
                        _ => false,
                    }
                } else if j36_level() {
                    // J36 : 0x8c, passcode de test + credential de test J36, même keybag/session que l'unlock accepté.
                    match (sks_keybag::check_verify_secret(b), sks_keybag::check_change_lock_state(&cls_req)) {
                        (Ok(v), Ok(c)) => sks_keybag::check_j36_vs_against_cls(&c, &v, &pass).is_ok(),
                        _ => false,
                    }
                } else {
                    sks_keybag::check_verify_secret(b).is_ok()
                }
            };
            if core.sks_vs_len != n || !form_ok(&req[..n]) {
                self.halt(core, "requête verify_secret invalide au moment de l'envoi (bug)", None);
                return Err(EIO);
            }
            // J27 (allow_sks=18) : brancher le handle que create_keybag a rendu (handle_y 0x58 ET neg_uid 0x60), puis
            // recalculer le condensé v2 (`finalize_verify_secret`) — même handle que change_secret, jamais inventé (§13.7).
            if setpass_level() {
                let h = core.ckb_handle as i32 as i64 as u64;
                sks_keybag::finalize_verify_secret(&mut req, h, core.ckb_handle);
                if sks_keybag::check_verify_secret(&req).is_err() {
                    self.halt(core, "verify_secret incohérent après insertion du handle de create (bug)", None);
                    return Err(EIO);
                }
            }
            if a12.len() < n {
                return Err(EINVAL);
            }
            let mut back = [0u8; sks_keybag::VS_LEN];
            // SAFETY: cf. `sks_change_secret_run` ; on écrit puis relit `n <= a12.len()` octets dans A12 ; les
            // transactions précédentes ont toutes répondu (A12 n'est pas en cours d'usage par le SEP).
            unsafe {
                let dst = a12.as_mut_ptr().cast::<u8>();
                core::ptr::copy_nonoverlapping(req.as_ptr(), dst, n);
                for (i, x) in back.iter_mut().enumerate() {
                    *x = core::ptr::read_volatile(dst.add(i));
                }
            }
            if back[..n] != req[..n] || !form_ok(&back[..n]) {
                self.halt(core, "A12 relu ≠ requête verify_secret validée", None);
                return Err(EIO);
            }
            let word = if nocred { sks_keybag::verify_secret_nc_word(vs_txn(core)) } else { sks_keybag::verify_secret_word(vs_txn(core)) };
            dma_wmb();
            core.sks_vs_gate.arm(word);
            self.send_running(core, word, "sks verify_secret (TAG fil 0x21)")?;
            core.sks_vs = VsPhase::Sent;
            dev_info!(
                self.dev,
                "sks verify_secret > EP 0x12 TAG 0x21 TYPE {:#04x} PARAM 0x00 DATA {:#010x} ; A12 = {:#x} o ({}) ; aucun autre mot vers 0x12\n",
                vs_txn(core), word.data, n,
                if j37_level() && nocred { "J37 1er temps : secret 6 o = passcode de test, SANS credential (= J35)" } else if j37_level() && core.j37_handle.is_some() { "J37 2e temps : secret 6 o = passcode de test, credential 16 o = handle du scrd ContextCreate (CAVIARDÉ)" } else if j37_level() { "J37 2e temps : secret 6 o = passcode de test, credential 16 o = credential de test J36 (ContextCreate sans handle)" } else if passcode_level() { "J35 : secret 6 o = passcode de test = blob1 du create, SANS credential" } else if j36_level() { "J36 : secret 6 o = passcode de test, credential 16 o = credential de test J36 (= celui du 0x03 à venir)" } else { "secret 6 o + credential 16 o = notre jeton" }
            );
            let t0 = Instant::<Monotonic>::now();
            let mut seen = core.sks_vs_rx_after;
            let mut dumps = 0u32;
            while t0.elapsed().as_millis() < KS_LISTEN_MS && core.state == State::Running && core.sks_vs_reply.is_none() {
                if let CondVarTimeoutResult::Signal { .. } = self.cv.wait_interruptible_timeout(core, msecs_to_jiffies(SBIO_POLL_MS)) {
                    dev_warn!(self.dev, "signal pendant l'écoute du verify_secret : écoute écourtée\n");
                    break;
                }
                if core.sks_vs_rx_after != seen && dumps < KS_DUMP_LIMIT {
                    seen = core.sks_vs_rx_after;
                    dumps += 1;
                    self.dump_b12(b12, "B12 après un mot (verify_secret)", "sks ");
                }
            }
            if core.state != State::Running {
                return Err(EIO);
            }
            if core.sks_vs_reply.is_some() {
                dev_info!(self.dev, "sks verify_secret : réponse en {} ms après l'envoi ({} SAVE xART différé(s) à cet instant)\n", t0.elapsed().as_millis(), core.save_deferred);
            }
            self.dump_b12(b12, "B12 en fin d'écoute (verify_secret)", "sks ");
            self.sks_verify_secret_finish(core);
            Ok(())
        }

        /// J37 (allow_sks=28, `docs/native_enroll_gate_j37.md`) : après l'unlock A1 (chaîne J35), (1) verify_secret 0x7c
        /// (7e transaction) ; seulement si PARAM 0 : (2) attente bornée du SAVE qu'il déclenche (différé), (3) scrd INIT
        /// + ContextCreate uid 1000 sous l'enveloppe macOS (TAG 1), (4) verify_secret 0x8c (8e transaction) avec le handle
        /// rendu (ou, à défaut, le credential de test J36). `j37_done` est posé quelle que soit l'issue ; `j37_vs2_ok`
        /// seulement si le 0x8c a rendu PARAM 0 sous unlock. Aucun autre mot.
        /// J40 : attente bornée (`J40_ACK_SETTLE_MS`, verrou relâché pendant l'attente) que chaque SAVE remis au démon
        /// soit acquitté (`nsave == save_seen` ; le démon persiste AVANT l'ACK). `expect_new` (juste après le 0x7c) :
        /// attendre aussi l'arrivée d'au moins un SAVE (VU ~110 ms, J35-J39) ; s'il n'en vient aucun dans le délai, rien
        /// n'est à acquitter → vrai. Faux si un SAVE remis reste sans ACK au délai, ou si le pilote n'est plus Running.
        fn j40_wait_acked(&self, core: &mut MutexGuard<'_, Core>, expect_new: bool) -> bool {
            let seen0 = core.save_seen;
            let t0 = Instant::<Monotonic>::now();
            loop {
                if core.state != State::Running {
                    return false;
                }
                let arrived = !expect_new || core.save_seen > seen0;
                let all_acked = core.nsave >= core.save_seen;
                if arrived && all_acked {
                    break;
                }
                if t0.elapsed().as_millis() >= J40_ACK_SETTLE_MS {
                    if !all_acked {
                        return false;
                    }
                    break;
                }
                if let CondVarTimeoutResult::Signal { .. } = self.cv.wait_interruptible_timeout(core, msecs_to_jiffies(SBIO_POLL_MS)) {
                    return false;
                }
            }
            dev_warn!(self.dev, "J40 : {} SAVE remis au démon, {} acquitté(s) ({} nouveau(x) en {} ms)\n",
                      core.save_seen, core.nsave, core.save_seen - seen0, t0.elapsed().as_millis());
            true
        }

        fn j37_chain(&self, core: &mut MutexGuard<'_, Core>, a12: &Ool, b12: &Ool, a0a: &Ool, b0a: &Ool) -> Result {
            let vs_ok = |c: &Core| -> bool {
                c.sks_cls_unlock.is_some()
                    && c.sks_vs_reply.is_some_and(|r| {
                        let w = Word::decode(r);
                        w.tag == sks_keybag::VS_REPLY_TAG && sks_keybag::reply_word(&w).status == 0
                    })
            };
            core.j37_stage = 0;
            let r = self.sks_verify_secret_run(core, a12, b12);
            core.vs1_out = core.vs_out;
            if j42a_level() && core.sks_vs_reply.is_some() {
                self.wipe_a12(a12, sks_keybag::VS_LEN);
            }
            if r.is_err() || !vs_ok(&**core) {
                dev_err!(self.dev, "J37 : verify_secret 0x7c non accepté (ou déverrouillage absent) : scrd, 0x8c et 0x03 NON envoyés\n");
                self.scrd_context_finish(core);
                core.vs_out = sks_ipc::encode_outcome(sks_ipc::OUT_NOT_SENT, 0, &[0; sks_ipc::OUT_SNAP]);
                core.j37_done = true;
                self.cv.notify_all();
                return r;
            }
            if j40_level() {
                core.j40_window = true;
                dev_warn!(self.dev, "J40 : FENÊTRE D'ACK OUVERTE (verify_secret 0x7c PARAM 0 sous déverrouillage) ; les SAVE xART sont désormais remis au démon, persistés PUIS acquittés, au plus {} dans la session ({} déjà remis)\n",
                          j40_budget(), core.save_seen);
                if !self.j40_wait_acked(core, true) {
                    dev_err!(self.dev, "J40 : SAVE remis au démon NON acquitté en {} ms ({} remis, {} acquitté(s), {} requête(s) 0x13 chez le démon) : scrd, 0x8c et 0x03 NON envoyés\n",
                             J40_ACK_SETTLE_MS, core.save_seen, core.nsave, core.n_pend);
                    self.scrd_context_finish(core);
                    core.vs_out = sks_ipc::encode_outcome(sks_ipc::OUT_NOT_SENT, 0, &[0; sks_ipc::OUT_SNAP]);
                    core.j37_done = true;
                    self.cv.notify_all();
                    return if core.state == State::Running { Ok(()) } else { Err(EIO) };
                }
            }
            let saves0 = core.save_deferred;
            let t0 = Instant::<Monotonic>::now();
            while !j40_level() && core.save_deferred == saves0 && core.state == State::Running && t0.elapsed().as_millis() < J37_SAVE_SETTLE_MS {
                if let CondVarTimeoutResult::Signal { .. } = self.cv.wait_interruptible_timeout(core, msecs_to_jiffies(SBIO_POLL_MS)) {
                    break;
                }
            }
            if core.state != State::Running {
                core.j37_done = true;
                self.cv.notify_all();
                return Err(EIO);
            }
            dev_info!(self.dev, "J37 : après le 0x7c, {} SAVE xART différé(s) en {} ms (attente bornée {} ms) ; scrd INIT + ContextCreate (TAG 1, uid {})\n",
                      core.save_deferred - saves0, t0.elapsed().as_millis(), J37_SAVE_SETTLE_MS, core.acm_uid);
            if let Err(e) = self.scrd_context_run(core, a0a, b0a) {
                self.j38_finish(core);
                core.j37_done = true;
                self.cv.notify_all();
                return Err(e);
            }
            // J38 (allow_sks=29) : AVANT le 0x8c, la paire macOS VerifyPolicy(TouchIdEnrollment) → ExternalizeContext sur le
            // handle du ContextCreate. Sans handle : rien d'autre (pas de repli sur le credential de test). Silence d'une
            // op, ou Externalize ≠ forme macOS → arrêt de la chaîne (0x8c et 0x03 non envoyés). VerifyPolicy info ≠ 0 :
            // journalisé, la chaîne continue (requête de lecture ; le 0x8c ne dépend que de l'externalisation, cf. doc §2).
            if j38_level() {
                if core.j37_handle.is_none() {
                    self.j38_stop(core, "ContextCreate sans handle");
                    return Ok(());
                }
                let vp1 = self.j38_scrd_op(core, a0a, b0a, scrd::J38_VP1);
                match vp1 {
                    Err(e) => {
                        self.j38_stop(core, "pilote arrêté pendant VerifyPolicy (1)");
                        return Err(e);
                    }
                    Ok(false) if !core.j38_ops[scrd::J38_VP1].replied => {
                        self.j38_stop(core, "VerifyPolicy (1) sans réponse");
                        return Ok(());
                    }
                    Ok(false) if core.j38_ops[scrd::J38_VP1].info == 0 => {
                        self.j38_stop(core, "VerifyPolicy (1) info 0 mais longueur ≠ 0x18 (forme inattendue)");
                        return Ok(());
                    }
                    _ => {}
                }
                match self.j38_scrd_op(core, a0a, b0a, scrd::J38_EXT1) {
                    Err(e) => {
                        self.j38_stop(core, "pilote arrêté pendant ExternalizeContext (1)");
                        return Err(e);
                    }
                    Ok(false) => {
                        self.j38_stop(core, "ExternalizeContext (1) pas à la forme macOS (silence, info ≠ 0 ou longueur ≠ 0)");
                        return Ok(());
                    }
                    Ok(true) => {}
                }
            }
            core.j37_stage = 1;
            core.sks_vs = VsPhase::Off;
            core.sks_vs_reply = None;
            core.sks_vs_snap = [0; sks_ipc::OUT_SNAP];
            core.sks_vs_gate = VarWordGate::closed();
            core.sks_vs_len = sks_keybag::VS_LEN;
            core.sks_vs_rx_after = 0;
            dev_info!(self.dev, "J37 : 2e verify_secret (0x8c, 8e transaction) avec {}\n",
                      if core.j37_handle.is_some() { "le handle du ContextCreate (CAVIARDÉ)" } else { "le credential de test J36 (ContextCreate sans handle)" });
            let r = self.sks_verify_secret_run(core, a12, b12);
            core.j37_vs2_ok = r.is_ok() && vs_ok(&**core);
            if j42a_level() && core.sks_vs_reply.is_some() {
                self.wipe_a12(a12, sks_keybag::VS_LEN);
            }
            // J38 : APRÈS un 0x8c accepté, la même paire (VerifyPolicy → ExternalizeContext), comme macOS avant son 0x03.
            // Le 0x03 n'est admis que si l'Externalize (2) a la forme macOS ; VerifyPolicy (2) est journalisé (satisfied).
            if j38_level() && core.j37_vs2_ok {
                let vp2 = self.j38_scrd_op(core, a0a, b0a, scrd::J38_VP2);
                let go = match vp2 {
                    Err(_) => false,
                    Ok(false) => core.j38_ops[scrd::J38_VP2].replied && core.j38_ops[scrd::J38_VP2].info != 0,
                    Ok(true) => true,
                };
                let ext2 = if go { self.j38_scrd_op(core, a0a, b0a, scrd::J38_EXT2) } else { Ok(false) };
                if !matches!(ext2, Ok(true)) {
                    dev_err!(self.dev, "J38 : paire scrd après le 0x8c incomplète (VerifyPolicy 2 / ExternalizeContext 2) : 0x03 NON admis\n");
                    core.j37_vs2_ok = false;
                }
                if let Err(e) = vp2.and(ext2) {
                    self.j38_finish(core);
                    core.j37_done = true;
                    self.cv.notify_all();
                    return Err(e);
                }
            }
            self.j38_finish(core);
            core.j37_done = true;
            self.cv.notify_all();
            r
        }

        /// J21 phase 1 : verdict du verify_secret (idempotent). PARAM 0 = jeton 16 o accepté SANS ACM → la boucle de
        /// poses (phase 2) vaut le coup ; PARAM ≠ 0 = refus — NE conclut PAS le mur §16 (cf. sks_keybag_unlock.md §9 :
        /// un −5 en aval d'un change_secret −13 = secret non posé, pas un jeton gated ACM ; trancher la classe du
        /// keybag d'abord) ; SILENCE / NON ENVOYÉ.
        fn sks_verify_secret_finish(&self, core: &mut Core) {
            if (!enroll_level() && !setpass_level()) || core.sks_vs == VsPhase::Done {
                return;
            }
            let sent = core.sks_vs == VsPhase::Sent;
            let (kind, raw) = match (sent, core.sks_vs_reply) {
                (false, _) => (sks_ipc::OUT_NOT_SENT, 0),
                (true, None) => (sks_ipc::OUT_SILENCE, 0),
                (true, Some(r)) => (sks_ipc::OUT_REPLIED, r),
            };
            core.vs_out = sks_ipc::encode_outcome(kind, raw, &core.sks_vs_snap);
            core.sks_vs = VsPhase::Done;
            match kind {
                sks_ipc::OUT_NOT_SENT => dev_info!(self.dev, "VERDICT sks verify_secret : NON ENVOYÉ (keybag non déverrouillé, ou requête manquante)\n"),
                sks_ipc::OUT_SILENCE => dev_info!(self.dev, "VERDICT sks verify_secret : SILENCE (aucune réponse appariée TAG bit 7 / TYPE {} en {} ms ; {} mot(s) 0x12 après)\n", vs_txn(core), KS_LISTEN_MS, core.sks_vs_rx_after),
                _ => {
                    let w = Word::decode(raw);
                    let rw = sks_keybag::reply_word(&w);
                    if j37_level() && core.j37_stage == 0 {
                        let lecture = if rw.status == 0 { "passcode du create_keybag reconnu ; suite : scrd ContextCreate" } else { "refus (J35 rendait 0) : la suite n'est PAS jouée" };
                        dev_info!(self.dev, "VERDICT sks verify_secret 0x7c (J37, 1er temps) : PARAM {} (TAG {:#04x}) → {} : {:#018x}\n", rw.status, w.tag, lecture, raw);
                    } else if j37_level() {
                        let src = if core.j37_handle.is_some() { "handle scrd (b)" } else { "credential de test J36 après 0x7c (a)" };
                        if rw.status == 0 {
                            dev_info!(self.dev, "VERDICT sks verify_secret 0x8c (J37, {}) : ACCEPTÉ (PARAM 0 ; TAG {:#04x}) → le 0x03 (uid 1000, MÊME credential) est admis : {:#018x}\n", src, w.tag, raw);
                        } else {
                            dev_info!(self.dev, "VERDICT sks verify_secret 0x8c (J37, {}) : REFUS (PARAM {} ; TAG {:#04x}) → 0x03 NON envoyé : {:#018x}\n", src, rw.status, w.tag, raw);
                        }
                    } else if passcode_level() {
                        // J35 : lecture dans docs/native_keybag_passcode.md §5 (rien n'est vérifié avant ce run).
                        if rw.status == 0 {
                            dev_info!(self.dev, "VERDICT sks verify_secret (J35) : ACCEPTÉ (PARAM 0 ; TAG {:#04x}) → le SEP a RECONNU le passcode de test posé au create_keybag (blob1) ; J21/J22 (secret ≠ blob1) rendaient −5 : {:#018x}\n", w.tag, raw);
                        } else {
                            dev_info!(self.dev, "VERDICT sks verify_secret (J35) : REFUS (PARAM {} ≠ 0 ; TAG {:#04x}) → −5 = même refus que J21/J22 malgré secret = blob1 du create ; −1 = keybag introuvable (comme macOS avant chargement) ; autre = neuf : {:#018x}\n", rw.status, w.tag, raw);
                        }
                    } else if j36_level() {
                        if rw.status == 0 {
                            dev_info!(self.dev, "VERDICT sks verify_secret (J36) : ACCEPTÉ (PARAM 0 ; TAG {:#04x}) → passcode de test reconnu ET credential de test J36 présenté ; le 0x03 (même credential, uid 1000) est maintenant admis : {:#018x}\n", w.tag, raw);
                        } else {
                            dev_info!(self.dev, "VERDICT sks verify_secret (J36) : REFUS (PARAM {} ≠ 0 ; TAG {:#04x}) → le credential 16 o change la réponse (J35 sans credential : PARAM 0) ; le 0x03 NE SERA PAS envoyé : {:#018x}\n", rw.status, w.tag, raw);
                        }
                    } else if rw.status == 0 {
                        dev_info!(self.dev, "VERDICT sks verify_secret : ACCEPTÉ (PARAM 0 ; TAG {:#04x}) → jeton 16 o accepté SANS ACM ; la boucle de poses (J21 phase 2) vaut le coup : {:#018x}\n", w.tag, raw);
                    } else {
                        dev_info!(self.dev, "VERDICT sks verify_secret : REFUS (PARAM {} ≠ 0 ; TAG {:#04x}) → NE PAS conclure le mur ACM §16 : vérifier d'ABORD que change_secret a RÉUSSI (pas de −13) et la classe du keybag (sks_keybag_unlock.md §9). Un −5 en aval d'un change_secret raté = « pas de secret posé », PAS un jeton gated ACM : {:#018x}\n", rw.status, w.tag, raw);
                    }
                }
            }
            self.cv.notify_all();
        }

        /// J24 (allow_sks=15) : `kc_wrap` (TAG fil 0x08, TYPE 7), posé APRÈS l'unlock A1 (SANS change_secret). L'espace
        /// utilisateur écrit le corps fixe 0x90 (keyclass 7 + 32 o de matière bio constante + queue u32) sur /dev/sep_sks ;
        /// `check_kc_wrap` le valide (forme, PAS le contenu) ; on l'ENVOIE une fois, on écoute. PARAM 0 = scellement
        /// keyclass 7 accepté sur un keybag sans passcode (voie native ouverte, §10) ; PARAM ≠ 0 = mur ACM. Fail-closed
        /// (A12 relu ≠ requête → Halted). AUCUN 0x03, AUCUNE pose, AUCUN doigt (c'est l'acceptation qu'on teste).
        fn sks_kc_wrap_run(&self, core: &mut MutexGuard<'_, Core>, a12: &Ool, b12: &Ool) -> Result {
            core.sks_kcw = KcwPhase::WaitReq;
            self.cv.notify_all();
            dev_info!(self.dev, "sks kc_wrap : /dev/sep_sks attend la requête kc_wrap ({:#x} o ; keyclass 7 + matière bio 32 o constante)\n", sks_keybag::KCW_LEN);
            let t0 = Instant::<Monotonic>::now();
            while core.sks_kcw == KcwPhase::WaitReq {
                if core.state != State::Running {
                    return Err(EIO);
                }
                if t0.elapsed().as_millis() >= KS_REQ_WAIT_MS {
                    dev_info!(self.dev, "sks kc_wrap : aucune requête valide en {} ms : rien envoyé à 0x12\n", KS_REQ_WAIT_MS);
                    self.sks_kc_wrap_finish(core);
                    return Ok(());
                }
                if let CondVarTimeoutResult::Signal { .. } = self.cv.wait_interruptible_timeout(core, msecs_to_jiffies(SBIO_POLL_MS)) {
                    dev_warn!(self.dev, "signal pendant l'attente de la requête kc_wrap : rien envoyé à 0x12\n");
                    self.sks_kc_wrap_finish(core);
                    return Err(EINTR);
                }
            }
            if core.sks_kcw != KcwPhase::ReqReady {
                return Err(EIO);
            }
            let req = core.sks_kcw_req;
            if sks_keybag::check_kc_wrap(&req).is_err() {
                self.halt(core, "requête kc_wrap invalide au moment de l'envoi (bug)", None);
                return Err(EIO);
            }
            let n = sks_keybag::KCW_LEN;
            if a12.len() < n {
                return Err(EINVAL);
            }
            let mut back = [0u8; sks_keybag::KCW_LEN];
            // SAFETY: cf. `sks_verify_secret_run` ; on écrit puis relit `n <= a12.len()` octets dans A12 ; les
            // transactions précédentes ont toutes répondu (A12 n'est pas en cours d'usage par le SEP).
            unsafe {
                let dst = a12.as_mut_ptr().cast::<u8>();
                core::ptr::copy_nonoverlapping(req.as_ptr(), dst, n);
                for (i, x) in back.iter_mut().enumerate() {
                    *x = core::ptr::read_volatile(dst.add(i));
                }
            }
            if back[..] != req[..] || sks_keybag::check_kc_wrap(&back).is_err() {
                self.halt(core, "A12 relu ≠ requête kc_wrap validée", None);
                return Err(EIO);
            }
            let word = sks_keybag::kc_wrap_word(sks_keybag::KCW_TXN);
            dma_wmb();
            core.sks_kcw_gate.arm(word);
            self.send_running(core, word, "sks kc_wrap (TAG fil 0x08)")?;
            core.sks_kcw = KcwPhase::Sent;
            dev_info!(
                self.dev,
                "sks kc_wrap > EP 0x12 TAG 0x08 TYPE {:#04x} PARAM 0x00 DATA {:#010x} ; A12 = {:#x} o (keyclass 7 + matière bio 32 o constante) ; aucun autre mot vers 0x12\n",
                sks_keybag::KCW_TXN, sks_keybag::KCW_DATA, n
            );
            let t0 = Instant::<Monotonic>::now();
            let mut seen = core.sks_kcw_rx_after;
            let mut dumps = 0u32;
            while t0.elapsed().as_millis() < KS_LISTEN_MS && core.state == State::Running && core.sks_kcw_reply.is_none() {
                if let CondVarTimeoutResult::Signal { .. } = self.cv.wait_interruptible_timeout(core, msecs_to_jiffies(SBIO_POLL_MS)) {
                    dev_warn!(self.dev, "signal pendant l'écoute du kc_wrap : écoute écourtée\n");
                    break;
                }
                if core.sks_kcw_rx_after != seen && dumps < KS_DUMP_LIMIT {
                    seen = core.sks_kcw_rx_after;
                    dumps += 1;
                    self.dump_b12(b12, "B12 après un mot (kc_wrap)", "sks ");
                }
            }
            if core.state != State::Running {
                return Err(EIO);
            }
            self.dump_b12(b12, "B12 en fin d'écoute (kc_wrap)", "sks ");
            self.sks_kc_wrap_finish(core);
            Ok(())
        }

        /// J24 : verdict du kc_wrap (idempotent). PARAM 0 = scellement keyclass 7 accepté sur un keybag sans passcode →
        /// voie keystore-directe native OUVERTE (§10) ; PARAM ≠ 0 = mur ACM (le SEP exige un keybag à passcode/credential
        /// ACM pour sceller une clé bio keyclass 7) ; SILENCE / NON ENVOYÉ.
        fn sks_kc_wrap_finish(&self, core: &mut Core) {
            if !kcwrap_level() || core.sks_kcw == KcwPhase::Done {
                return;
            }
            let sent = core.sks_kcw == KcwPhase::Sent;
            let (kind, raw) = match (sent, core.sks_kcw_reply) {
                (false, _) => (sks_ipc::OUT_NOT_SENT, 0),
                (true, None) => (sks_ipc::OUT_SILENCE, 0),
                (true, Some(r)) => (sks_ipc::OUT_REPLIED, r),
            };
            core.kcw_out = sks_ipc::encode_outcome(kind, raw, &core.sks_kcw_snap);
            core.sks_kcw = KcwPhase::Done;
            match kind {
                sks_ipc::OUT_NOT_SENT => dev_info!(self.dev, "VERDICT sks kc_wrap : NON ENVOYÉ (keybag non déverrouillé, ou requête manquante)\n"),
                sks_ipc::OUT_SILENCE => dev_info!(self.dev, "VERDICT sks kc_wrap : SILENCE (aucune réponse appariée TAG bit 7 / TYPE {} en {} ms ; {} mot(s) 0x12 après)\n", sks_keybag::KCW_TXN, KS_LISTEN_MS, core.sks_kcw_rx_after),
                _ => {
                    let w = Word::decode(raw);
                    let rw = sks_keybag::reply_word(&w);
                    if rw.status == 0 {
                        dev_info!(self.dev, "VERDICT sks kc_wrap : ACCEPTÉ (PARAM 0 ; TAG {:#04x}) → scellement keyclass 7 accepté sur un keybag SANS passcode → voie keystore-directe native OUVERTE (§10) : {:#018x}\n", w.tag, raw);
                    } else {
                        dev_info!(self.dev, "VERDICT sks kc_wrap : REFUS (PARAM {} ≠ 0 ; TAG {:#04x}) → le SEP refuse de sceller keyclass 7 sans passcode/credential ACM → mur ACM confirmé (attaquer verify_secret/PasscodeValidated, acm_token.md ; §10.7) : {:#018x}\n", rw.status, w.tag, raw);
                    }
                }
            }
            self.cv.notify_all();
        }

        /// J25 (allow_sks=16) : CHAÎNE un `kc_unwrap` (TAG fil 0x45, TYPE 8) du blob enveloppé 40 o rendu par le kc_wrap
        /// précédent (PARAM 0). La trame est bâtie par le NOYAU (jamais par l'espace utilisateur) à partir des champs de
        /// la requête kc_wrap validée + du blob 40 o capté à la réponse kc_wrap. On écoute la réponse, on lit la clé
        /// claire 32 o rendue (@B+0x5c) et on la compare aux 32 o d'entrée du kc_wrap → ROUND-TRIP. Fail-closed (A12 relu
        /// ≠ requête → Halted). Ne fait RIEN si kc_wrap n'a pas réussi (blob absent) : verdict NON ENVOYÉ.
        fn sks_kc_unwrap_run(&self, core: &mut MutexGuard<'_, Core>, a12: &Ool, b12: &Ool) -> Result {
            // Prérequis : kc_wrap a réussi (PARAM 0) et le blob enveloppé 40 o a été capté.
            let Some(wrapped) = core.sks_kcw_wrapped else {
                dev_info!(self.dev, "sks kc_unwrap : kc_wrap n'a pas rendu de blob enveloppé (PARAM ≠ 0 ou non envoyé) : rien envoyé à 0x12\n");
                self.sks_kc_unwrap_finish(core);
                return Ok(());
            };
            // Champs réutilisés de la requête kc_wrap validée (session, handle keybag, en-tête/cdhash).
            let kcw = match sks_keybag::check_kc_wrap(&core.sks_kcw_req) {
                Ok(r) => r,
                Err(_) => {
                    self.halt(core, "requête kc_wrap mémorisée invalide (bug) : kc_unwrap impossible", None);
                    return Err(EIO);
                }
            };
            let req = match sks_keybag::encode_kc_unwrap(&kcw.fields, kcw.handle_y, kcw.neg_uid, &wrapped) {
                Ok(b) => b,
                Err(_) => {
                    self.halt(core, "encode_kc_unwrap a échoué (blob 40 o inattendu, bug)", None);
                    return Err(EIO);
                }
            };
            if sks_keybag::check_kc_unwrap(&req).is_err() {
                self.halt(core, "trame kc_unwrap bâtie invalide (bug)", None);
                return Err(EIO);
            }
            core.sks_kcu_req = req;
            core.sks_kcu = KcuPhase::ReqReady;
            self.cv.notify_all();
            let n = sks_keybag::KCU_LEN;
            if a12.len() < n {
                return Err(EINVAL);
            }
            let mut back = [0u8; sks_keybag::KCU_LEN];
            // SAFETY: cf. `sks_kc_wrap_run` ; on écrit puis relit `n <= a12.len()` octets dans A12 ; les transactions
            // précédentes (dont le kc_wrap) ont toutes répondu (A12 n'est pas en cours d'usage par le SEP).
            unsafe {
                let dst = a12.as_mut_ptr().cast::<u8>();
                core::ptr::copy_nonoverlapping(req.as_ptr(), dst, n);
                for (i, x) in back.iter_mut().enumerate() {
                    *x = core::ptr::read_volatile(dst.add(i));
                }
            }
            if back[..] != req[..] || sks_keybag::check_kc_unwrap(&back).is_err() {
                self.halt(core, "A12 relu ≠ requête kc_unwrap bâtie", None);
                return Err(EIO);
            }
            let word = sks_keybag::kc_unwrap_word(sks_keybag::KCU_TXN);
            dma_wmb();
            core.sks_kcu_gate.arm(word);
            self.send_running(core, word, "sks kc_unwrap (TAG fil 0x45)")?;
            core.sks_kcu = KcuPhase::Sent;
            dev_info!(
                self.dev,
                "sks kc_unwrap > EP 0x12 TAG 0x45 TYPE {:#04x} PARAM 0x00 DATA {:#010x} ; A12 = {:#x} o (keyclass 7 + blob enveloppé 40 o chaîné du kc_wrap) ; aucun autre mot vers 0x12\n",
                sks_keybag::KCU_TXN, sks_keybag::KCU_DATA, n
            );
            let t0 = Instant::<Monotonic>::now();
            let mut seen = core.sks_kcu_rx_after;
            let mut dumps = 0u32;
            while t0.elapsed().as_millis() < KS_LISTEN_MS && core.state == State::Running && core.sks_kcu_reply.is_none() {
                if let CondVarTimeoutResult::Signal { .. } = self.cv.wait_interruptible_timeout(core, msecs_to_jiffies(SBIO_POLL_MS)) {
                    dev_warn!(self.dev, "signal pendant l'écoute du kc_unwrap : écoute écourtée\n");
                    break;
                }
                if core.sks_kcu_rx_after != seen && dumps < KS_DUMP_LIMIT {
                    seen = core.sks_kcu_rx_after;
                    dumps += 1;
                    self.dump_b12(b12, "B12 après un mot (kc_unwrap)", "sks ");
                }
            }
            if core.state != State::Running {
                return Err(EIO);
            }
            self.dump_b12(b12, "B12 en fin d'écoute (kc_unwrap)", "sks ");
            self.sks_kc_unwrap_finish(core);
            Ok(())
        }

        /// J25 : verdict du round-trip kc_wrap/kc_unwrap (idempotent). ROUND-TRIP OK = kc_unwrap PARAM 0 ET la clé claire
        /// 32 o rendue (@B+0x5c) == les 32 o d'entrée du kc_wrap → l'aller-retour natif est prouvé octet-près (le scellé
        /// est RELISABLE). Sinon : clé ≠ entrée / REFUS (PARAM ≠ 0) / SILENCE / NON ENVOYÉ.
        fn sks_kc_unwrap_finish(&self, core: &mut Core) {
            if !roundtrip_level() || core.sks_kcu == KcuPhase::Done {
                return;
            }
            let sent = core.sks_kcu == KcuPhase::Sent;
            let (kind, raw) = match (sent, core.sks_kcu_reply) {
                (false, _) => (sks_ipc::OUT_NOT_SENT, 0),
                (true, None) => (sks_ipc::OUT_SILENCE, 0),
                (true, Some(r)) => (sks_ipc::OUT_REPLIED, r),
            };
            // Comparaison octet-près de la clé rendue aux 32 o d'entrée du kc_wrap (seulement si PARAM 0).
            if kind == sks_ipc::OUT_REPLIED {
                let rw = sks_keybag::reply_word(&Word::decode(raw));
                if rw.status == 0 {
                    let input = sks_keybag::check_kc_wrap(&core.sks_kcw_req).ok().map(|r| r.bio);
                    let got = sks_keybag::kc_unwrap_reply_key(&core.sks_kcu_snap).ok();
                    core.sks_kcu_key_match = match (input, got) {
                        (Some(inp), Some(key)) => Some(inp == key),
                        _ => None,
                    };
                }
            }
            core.kcu_out = sks_ipc::encode_outcome(kind, raw, &core.sks_kcu_snap);
            core.sks_kcu = KcuPhase::Done;
            match kind {
                sks_ipc::OUT_NOT_SENT => dev_info!(self.dev, "VERDICT sks kc_unwrap : NON ENVOYÉ (kc_wrap n'a pas rendu de blob enveloppé)\n"),
                sks_ipc::OUT_SILENCE => dev_info!(self.dev, "VERDICT sks kc_unwrap : SILENCE (aucune réponse appariée TAG bit 7 / TYPE {} en {} ms ; {} mot(s) 0x12 après)\n", sks_keybag::KCU_TXN, KS_LISTEN_MS, core.sks_kcu_rx_after),
                _ => {
                    let w = Word::decode(raw);
                    let rw = sks_keybag::reply_word(&w);
                    if rw.status != 0 {
                        dev_info!(self.dev, "VERDICT sks kc_unwrap : REFUS (PARAM {} ≠ 0 ; TAG {:#04x}) → le SEP refuse de désenvelopper le scellé keyclass 7 : {:#018x}\n", rw.status, w.tag, raw);
                    } else {
                        match core.sks_kcu_key_match {
                            Some(true) => dev_info!(self.dev, "VERDICT sks kc_unwrap : ROUND-TRIP OK (PARAM 0 ; TAG {:#04x} ; clé claire 32 o rendue == les 32 o d'entrée du kc_wrap) → le scellé natif keyclass 7 est RELISABLE octet-près (§10.2) : {:#018x}\n", w.tag, raw),
                            Some(false) => dev_info!(self.dev, "VERDICT sks kc_unwrap : clé ≠ entrée (PARAM 0 mais la clé claire 32 o rendue DIFFÈRE des 32 o d'entrée du kc_wrap) : {:#018x}\n", raw),
                            None => dev_info!(self.dev, "VERDICT sks kc_unwrap : PARAM 0 mais clé claire illisible @B+0x5c (longueur ≠ 32 ou instantané court) : {:#018x}\n", raw),
                        }
                    }
                }
            }
            self.cv.notify_all();
        }

        /// J19 (allow_sks=10/11) : `change_lock_state` (TAG fil 0x04, cible 0 = UNLOCK). A1 = TYPE 0x06 (6e transaction,
        /// pas de secret posé) ; A2 = TYPE 0x07 (credential = S). L'espace utilisateur écrit le corps ; la porte
        /// `check_change_lock_state` le valide. Le SUCCÈS = NOTIFICATION `< TAG 0x00` (déverrouillage) ; une réponse
        /// appariée 0x84 PARAM ≠ 0 = un secret est requis. Fail-closed (A12 relu ≠ requête → Halted).
        fn sks_change_lock_state_run(&self, core: &mut MutexGuard<'_, Core>, a12: &Ool, b12: &Ool) -> Result {
            let txn = if cs_level() { sks_keybag::CLS_TXN_A2 } else { sks_keybag::CLS_TXN_A1 };
            core.sks_cls_txn = txn;
            core.sks_cls = ClsPhase::WaitReq;
            self.cv.notify_all();
            let variant = if param_allow_sks() == 11 { "A2 (secret posé avant)" } else { "A1 (replay VU 001769)" };
            dev_info!(self.dev, "sks change_lock_state : /dev/sep_sks attend la requête change_lock_state ({:#x} o ; cible 0 = UNLOCK, handle keybag = neg_uid @0x60, blob = short name, PAS de credential ; {})\n", sks_keybag::CLS_LEN, variant);
            let t0 = Instant::<Monotonic>::now();
            while core.sks_cls == ClsPhase::WaitReq {
                if core.state != State::Running {
                    return Err(EIO);
                }
                if t0.elapsed().as_millis() >= KS_REQ_WAIT_MS {
                    dev_info!(self.dev, "sks change_lock_state : aucune requête valide en {} ms : rien envoyé à 0x12\n", KS_REQ_WAIT_MS);
                    self.sks_change_lock_state_finish(core);
                    return Ok(());
                }
                if let CondVarTimeoutResult::Signal { .. } = self.cv.wait_interruptible_timeout(core, msecs_to_jiffies(SBIO_POLL_MS)) {
                    dev_warn!(self.dev, "signal pendant l'attente de la requête change_lock_state : rien envoyé à 0x12\n");
                    self.sks_change_lock_state_finish(core);
                    return Err(EINTR);
                }
            }
            if core.sks_cls != ClsPhase::ReqReady {
                return Err(EIO);
            }
            let n = core.sks_cls_len;
            let mut req = [0u8; sks_keybag::CLS_LEN];
            req.copy_from_slice(&core.sks_cls_req);
            let f = match sks_keybag::check_change_lock_state(&req[..n]) {
                Ok(f) => f,
                Err(_) => {
                    self.halt(core, "requête change_lock_state invalide au moment de l'envoi (bug)", None);
                    return Err(EIO);
                }
            };
            if pinned_pass_level() && expected_pass(core).as_ref().map(|p| &p[..]) != Some(&f.account[..f.account_len]) {
                self.halt(core, "blob du change_lock_state != passcode attendu au moment de l'envoi (bug)", None);
                return Err(EIO);
            }
            if a12.len() < n {
                return Err(EINVAL);
            }
            let mut back = [0u8; sks_keybag::CLS_LEN];
            // SAFETY: cf. `sks_keybag_run` ; on écrit/relit `n <= a12.len()` octets ; les transactions précédentes ont répondu.
            unsafe {
                let dst = a12.as_mut_ptr().cast::<u8>();
                core::ptr::copy_nonoverlapping(req.as_ptr(), dst, n);
                for (i, x) in back[..n].iter_mut().enumerate() {
                    *x = core::ptr::read_volatile(dst.add(i));
                }
            }
            if back[..n] != req[..n] || sks_keybag::check_change_lock_state(&back[..n]).is_err() {
                self.halt(core, "A12 relu ≠ requête change_lock_state validée", None);
                return Err(EIO);
            }
            let word = sks_keybag::change_lock_state_word(txn);
            dma_wmb();
            core.sks_cls_gate.arm(word);
            self.send_running(core, word, "sks change_lock_state (TAG fil 0x04)")?;
            core.sks_cls = ClsPhase::Sent;
            dev_info!(
                self.dev,
                "sks change_lock_state > EP 0x12 TAG 0x04 TYPE {:#04x} PARAM 0x00 DATA {:#010x} ; A12 = {:#x} o (état 0, handle_y {:#018x}, neg_uid {:#010x} = handle keybag, cible 0 = UNLOCK, blob short name {} o ; PAS de credential, replay VU 001769) ; aucun autre mot vers 0x12\n",
                txn, (n as u32) << 16, n, f.handle_y, f.neg_uid, f.account_len
            );
            let t0 = Instant::<Monotonic>::now();
            let mut seen = core.sks_cls_rx_after;
            let mut dumps = 0u32;
            // On écourte dès la NOTIF de déverrouillage (succès) ; sinon on écoute jusqu'au bout (capter un refus apparié).
            while t0.elapsed().as_millis() < KS_LISTEN_MS && core.state == State::Running && core.sks_cls_unlock.is_none() {
                if let CondVarTimeoutResult::Signal { .. } = self.cv.wait_interruptible_timeout(core, msecs_to_jiffies(SBIO_POLL_MS)) {
                    dev_warn!(self.dev, "signal pendant l'écoute du change_lock_state : écoute écourtée\n");
                    break;
                }
                if core.sks_cls_rx_after != seen && dumps < KS_DUMP_LIMIT {
                    seen = core.sks_cls_rx_after;
                    dumps += 1;
                    self.dump_b12(b12, "B12 après un mot (change_lock_state)", "sks ");
                }
            }
            if core.state != State::Running {
                return Err(EIO);
            }
            self.dump_b12(b12, "B12 en fin d'écoute (change_lock_state)", "sks ");
            self.sks_change_lock_state_finish(core);
            Ok(())
        }

        /// J19 : verdict du change_lock_state (idempotent). DÉVERROUILLÉ si la NOTIF `< TAG 0x00` est arrivée ; sinon, une
        /// réponse appariée 0x84 PARAM ≠ 0 = un secret est requis (A1 → tenter A2) ; sinon SILENCE / NON ENVOYÉ.
        fn sks_change_lock_state_finish(&self, core: &mut Core) {
            if !sks_unlock_level() || core.sks_cls == ClsPhase::Done {
                return;
            }
            let sent = core.sks_cls == ClsPhase::Sent;
            let (kind, raw) = if !sent {
                (sks_ipc::OUT_NOT_SENT, 0)
            } else if let Some(u) = core.sks_cls_unlock {
                (sks_ipc::OUT_REPLIED, u)
            } else if let Some(r) = core.sks_cls_reply {
                (sks_ipc::OUT_REPLIED, r)
            } else {
                (sks_ipc::OUT_SILENCE, 0)
            };
            core.cls_out = sks_ipc::encode_outcome(kind, raw, &core.sks_cls_snap);
            core.sks_cls = ClsPhase::Done;
            if !sent {
                dev_info!(self.dev, "VERDICT sks change_lock_state : NON ENVOYÉ (keybag non marqué system, ou requête manquante)\n");
            } else if core.sks_cls_unlock.is_some() {
                dev_info!(self.dev, "VERDICT sks change_lock_state : DÉVERROUILLÉ (NOTIF < TAG 0x00) : {:#018x}\n", raw);
            } else if let Some(r) = core.sks_cls_reply {
                let rw = sks_keybag::reply_word(&Word::decode(r));
                dev_info!(self.dev, "VERDICT sks change_lock_state : réponse appariée PARAM {} (≠ succès : un secret est probablement requis — A1 → tenter A2) : {:#018x}\n", rw.status, r);
            } else {
                dev_info!(self.dev, "VERDICT sks change_lock_state : SILENCE (ni NOTIF 0x00 ni réponse appariée en {} ms ; {} mot(s) 0x12 après)\n", KS_LISTEN_MS, core.sks_cls_rx_after);
            }
            self.cv.notify_all();
        }

        /// J20-A (allow_sks=12) : séquence scrd sur EP 0x0a (VU `acm_token.md` §12). D'ABORD l'INIT obligatoire (8 o VU
        /// `44 52 43 53 0A 28 00 00`, mot TAG 1, longueur 8 en bits 16-31, DATA 0 — fire-and-forget, AUCUNE réponse
        /// attendue), PUIS ContextCreate (12 o VU §13 `44 52 43 53 24 00 00 01` + UID u32 LE, mot TAG 3, longueur 12,
        /// DATA 0 — réponse attendue). Le noyau fournit lui-même les octets (aucune écriture userland), les écrit dans
        /// A0a et les RELIT avant chaque envoi (A0a relu ≠ cadre → Halted). OOL = cadre SCRD BRUT (pas d'en-tête IPC v2,
        /// pas de digest, VU §12.3). Réponse EP 0x0a TAG 3 (écho) : champ `info` (DATA) 0 → succès (21 o en B0a, handle
        /// 16 o au début) ; info ≠ 0 → erreur SEP (J20-A : 94, cadre sans UID). VU §13.
        fn scrd_context_run(&self, core: &mut MutexGuard<'_, Core>, a0a: &Ool, b0a: &Ool) -> Result {
            if !core.ks_open[KS_SCRD] {
                dev_info!(self.dev, "scrd : scrd (0x0a) non ouvert : rien envoyé à 0x0a\n");
                self.scrd_context_finish(core);
                return Ok(());
            }
            // --- (0) INIT scrd obligatoire (une seule fois), fire-and-forget (TAG 1), VU §12.5 ---
            let init = scrd::init_cmd();
            // UID de session (VU §13 : CreateCredentialSet lit uid = *(u32 LE) ; cadre sans UID → erreur SEP 94).
            // Override param module si non nul, sinon l'UID du get_capabilities (notre compte).
            let acm_uid = if param_scrd_acm_uid() != 0 { param_scrd_acm_uid() } else { core.acm_uid };
            let ctx = scrd::context_create_cmd(acm_uid);
            if a0a.len() < init.len() || a0a.len() < ctx.len() {
                return Err(EINVAL);
            }
            if !self.scrd_put_frame(core, a0a, &init) {
                return Err(EIO);
            }
            let wi = scrd::scrd_word(scrd::TAG_INIT, init.len());
            core.scrd_ctx = ScrdPhase::InitReqReady;
            dma_wmb();
            core.scrd_gate.arm(wi);
            self.send_running(core, wi, "scrd INIT (EP 0x0a, TAG 1)")?;
            core.scrd_ctx = ScrdPhase::InitSent;
            dev_info!(
                self.dev,
                "scrd INIT > EP 0x0a TAG 1 longueur {:#x} DATA 0 ; A0a = 8 o VU (44 52 43 53 0A 28 00 00 ; cat 0x0a, cmd 0x28, ver 0) ; fire-and-forget\n",
                init.len()
            );
            // Court délai pour laisser le SEP traiter l'init (macOS n'attend PAS de réponse, §12.5) ; on reste réactif
            // au signal / au Halted. J37 : l'écho de l'INIT (TAG 1) est ATTENDU et capté (même TAG que le ContextCreate
            // macOS : sans lui, un écho tardif serait pris pour la réponse) ; on sort dès qu'il est là.
            let t0 = Instant::<Monotonic>::now();
            while t0.elapsed().as_millis() < SCRD_INIT_SETTLE_MS && core.state == State::Running && !(scrd_macos() && core.scrd_init_ack.is_some()) {
                if let CondVarTimeoutResult::Signal { .. } = self.cv.wait_interruptible_timeout(core, msecs_to_jiffies(SBIO_POLL_MS)) {
                    dev_warn!(self.dev, "signal pendant le délai post-init scrd : séquence écourtée\n");
                    break;
                }
            }
            if core.state != State::Running {
                return Err(EIO);
            }
            if scrd_macos() {
                match core.scrd_init_ack {
                    Some(r) => dev_info!(self.dev, "scrd INIT < écho TAG 1 en {} ms : {:#018x}\n", t0.elapsed().as_millis(), r),
                    None => {
                        dev_err!(self.dev, "J37 : pas d'écho de l'INIT scrd en {} ms : ContextCreate NON envoyé\n", SCRD_INIT_SETTLE_MS);
                        core.scrd_ctx = ScrdPhase::InitSent;
                        self.scrd_context_finish(core);
                        return Ok(());
                    }
                }
            }
            // X2-B : un SAVE xART arrivé depuis le début de la phase interdit tout nouveau mot.
            if self.x2b_spoiled(core) {
                self.scrd_context_finish(core);
                return Ok(());
            }
            // --- (1) ContextCreate (réponse attendue). J20-A : TAG 3 (§12.6). J37 : TAG 1 = l'enveloppe que macOS met
            // réellement sur ses ContextCreate (VU trace ENR, 46 × `> TAG 1 longueur 0x0c` → `< TAG 1 longueur 0x15`). ---
            if !self.scrd_put_frame(core, a0a, &ctx) {
                return Err(EIO);
            }
            let ctx_tag = scrd_ctx_tag();
            let wc = scrd::scrd_word(ctx_tag, ctx.len());
            core.scrd_ctx = ScrdPhase::CtxReqReady;
            dma_wmb();
            core.scrd_gate.arm(wc);
            self.send_running(core, wc, if scrd_macos() { "scrd ContextCreate (EP 0x0a, TAG 1 = macOS)" } else { "scrd ContextCreate (EP 0x0a, TAG 3)" })?;
            core.scrd_ctx = ScrdPhase::CtxSent;
            dev_info!(
                self.dev,
                "scrd ContextCreate > EP 0x0a TAG {} longueur {:#x} DATA 0 ; A0a = 12 o VU §13 (44 52 43 53 24 00 00 01 + UID {} u32 LE) ; réponse attendue EP 0x0a TAG {} (écho), info=0 → succès (21 o OOL, handle 16 o) / info≠0 → erreur SEP ; aucun autre mot vers 0x0a\n",
                ctx_tag, ctx.len(), acm_uid, ctx_tag
            );
            let t0 = Instant::<Monotonic>::now();
            let mut seen = core.scrd_rx_after;
            let mut dumps = 0u32;
            while t0.elapsed().as_millis() < KS_LISTEN_MS && core.state == State::Running && core.scrd_ctx_reply.is_none() {
                if let CondVarTimeoutResult::Signal { .. } = self.cv.wait_interruptible_timeout(core, msecs_to_jiffies(SBIO_POLL_MS)) {
                    dev_warn!(self.dev, "signal pendant l'écoute du scrd ContextCreate : écoute écourtée\n");
                    break;
                }
                if core.scrd_rx_after != seen && dumps < KS_DUMP_LIMIT {
                    seen = core.scrd_rx_after;
                    dumps += 1;
                    self.dump_b0a(b0a, "B0a après un mot (scrd ContextCreate)");
                }
            }
            if core.state != State::Running {
                return Err(EIO);
            }
            if core.scrd_ctx_reply.is_some() {
                dev_info!(self.dev, "scrd ContextCreate : réponse en {} ms après l'envoi\n", t0.elapsed().as_millis());
            }
            self.dump_b0a(b0a, "B0a en fin d'écoute (scrd ContextCreate)");
            self.scrd_context_finish(core);
            Ok(())
        }

        /// Journal de B0a (scrd). J20-A : `dump_ool` inchangé. J37 : JAMAIS d'octets (le handle de contexte y est), seulement
        /// le résumé caviardé des 0x80 premiers octets (non nuls + sha256/8).
        fn dump_b0a(&self, b0a: &Ool, label: &str) {
            if !scrd_macos() {
                self.dump_ool(b0a, label, "scrd");
                return;
            }
            let mut snap = [0u8; sks_ipc::OUT_SNAP];
            self.read_b8(b0a, &mut snap);
            let sum = sks_keybag::redact_reply(&snap, snap.len());
            snap.fill(0);
            dev_info!(self.dev, "scrd {} : B0a CAVIARDÉ : {} o lus, {} non nuls, sha256[0..8] {:02x?}\n", label, sum.len, sum.nonzero, sum.sha8);
        }

        /// Écrit un cadre SCRD de 8 octets dans A0a et le RELIT (fail-closed : A0a relu ≠ cadre → Halted). `true` si OK.
        fn scrd_put_frame(&self, core: &mut Core, a0a: &Ool, frame: &[u8]) -> bool {
            // Tampon de relecture dimensionné sur le plus grand cadre (VerifyPolicy J38, 51 o) ; INIT 8, ContextCreate 12.
            let mut back = [0u8; scrd::SCRD_MAX_CMD_LEN];
            if frame.len() > back.len() || frame.len() > a0a.len() {
                self.halt(core, "cadre SCRD trop grand pour A0a / le tampon (bug)", None);
                return false;
            }
            // SAFETY: cf. `sks_change_lock_state_run` ; on écrit puis relit `frame.len() <= a0a.len()` octets dans A0a ;
            // les transactions précédentes ont toutes répondu (A0a n'est pas en cours d'usage par le SEP).
            unsafe {
                let dst = a0a.as_mut_ptr().cast::<u8>();
                core::ptr::copy_nonoverlapping(frame.as_ptr(), dst, frame.len());
                for (i, x) in back.iter_mut().take(frame.len()).enumerate() {
                    *x = core::ptr::read_volatile(dst.add(i));
                }
            }
            let ok = back[..frame.len()] == *frame;
            // J38 : le cadre peut porter le handle de contexte : la copie de relecture est effacée.
            back.fill(0);
            if !ok {
                self.halt(core, "A0a relu ≠ cadre SCRD VU (bug)", None);
                return false;
            }
            true
        }

        /// J38 (allow_sks=29) : UNE opération scrd après un ContextCreate réussi — VerifyPolicy(« TouchIdEnrollment ») si
        /// `i` est `J38_VP1`/`J38_VP2`, ExternalizeContext si `J38_EXT1`/`J38_EXT2`. Le noyau bâtit le cadre à partir
        /// du handle qu'il garde (jamais journalisé), le pose dans A0a et le relit, arme la porte pour CE mot (TAG 1,
        /// longueur 51 ou 24, DATA 0), l'envoie et attend l'écho TAG 1 (`KS_LISTEN_MS`). Retour : `Ok(true)` si la forme
        /// de la réponse est celle de macOS (info 0 et longueur 0x18 pour VerifyPolicy / 0 pour Externalize),
        /// `Ok(false)` sinon (silence, info ≠ 0 ou longueur inattendue : l'appelant décide), `Err` si le pilote s'arrête.
        fn j38_scrd_op(&self, core: &mut MutexGuard<'_, Core>, a0a: &Ool, b0a: &Ool, i: usize) -> Result<bool> {
            let Some(mut h) = core.j37_handle else {
                return Ok(false);
            };
            let vp = matches!(i, scrd::J38_VP1 | scrd::J38_VP2);
            let mut fr = [0u8; scrd::SCRD_MAX_CMD_LEN];
            let n = if vp {
                fr[..scrd::VP_CMD_LEN].copy_from_slice(&scrd::verify_policy_cmd(&h, false, scrd::VP_MAX_USAGE_ANY));
                scrd::VP_CMD_LEN
            } else {
                fr[..scrd::EXT_CMD_LEN].copy_from_slice(&scrd::externalize_cmd(&h));
                scrd::EXT_CMD_LEN
            };
            h.fill(0);
            let put = self.scrd_put_frame(core, a0a, &fr[..n]);
            fr.fill(0);
            if !put {
                return Err(EIO);
            }
            let what = if vp { "VerifyPolicy TouchIdEnrollment (cat 3)" } else { "ExternalizeContext (cat 0x13)" };
            let w = scrd::scrd_word(scrd::TAG_CMD_MACOS, n);
            core.j38_cur = i;
            core.j38_reply = None;
            core.j38_ops[i].sent = false;
            core.j38_phase = J38Phase::ReqReady;
            dma_wmb();
            core.scrd_gate.arm(w);
            if let Err(e) = self.send_running(core, w, "scrd J38 (EP 0x0a, TAG 1)") {
                core.j38_phase = J38Phase::Off;
                return Err(e);
            }
            core.j38_ops[i].sent = true;
            core.j38_phase = J38Phase::Sent;
            dev_info!(
                self.dev,
                "scrd J38 op {} > EP 0x0a TAG 1 longueur {:#x} DATA 0 : {} ; A0a = cadre {} o (en-tête 44 52 43 53 {:02x} 00 00 01 + handle CAVIARDÉ{}) ; réponse attendue écho TAG 1, info 0, longueur {:#x}\n",
                i, n, what, n, if vp { scrd::CAT_VERIFY_POLICY } else { scrd::CAT_EXTERNALIZE_CONTEXT },
                if vp { " + TouchIdEnrollment\\0 + preflight 0 + maxUsage 0xffffffff + 0 paramètre" } else { "" },
                if vp { scrd::VP_REPLY_LEN } else { scrd::EXT_REPLY_LEN }
            );
            let t0 = Instant::<Monotonic>::now();
            while t0.elapsed().as_millis() < KS_LISTEN_MS && core.state == State::Running && core.j38_reply.is_none() {
                if let CondVarTimeoutResult::Signal { .. } = self.cv.wait_interruptible_timeout(core, msecs_to_jiffies(SBIO_POLL_MS)) {
                    dev_warn!(self.dev, "signal pendant l'écoute scrd J38 : écoute écourtée\n");
                    break;
                }
            }
            core.j38_phase = J38Phase::Off;
            if core.state != State::Running {
                return Err(EIO);
            }
            self.dump_b0a(b0a, "B0a en fin d'écoute (scrd J38)");
            let op = core.j38_ops[i];
            let want = if vp { scrd::VP_REPLY_LEN } else { scrd::EXT_REPLY_LEN };
            let ok = op.replied && op.info == 0 && usize::from(op.len) == want;
            if !op.replied {
                dev_err!(self.dev, "VERDICT scrd J38 op {} ({}) : SILENCE en {} ms\n", i, what, KS_LISTEN_MS);
            } else if vp && op.info == 0 {
                dev_info!(
                    self.dev,
                    "VERDICT scrd J38 op {} ({}) : info 0, réponse {:#x} o en {} ms ; satisfied {} ; exigence type {} état {} (2 = satisfaite) longueur de données {}{}\n",
                    i, what, op.len, t0.elapsed().as_millis(), op.vp.satisfied, op.vp.req_type, op.vp.req_state, op.vp.req_data_len,
                    if ok { "" } else { " — LONGUEUR ≠ 0x18 (forme inattendue)" }
                );
            } else {
                dev_info!(self.dev, "VERDICT scrd J38 op {} ({}) : info {} ({:#x}), length16 {:#x} en {} ms{}\n",
                          i, what, op.info as i32, op.info, op.len, t0.elapsed().as_millis(), if ok { " → forme macOS" } else { " → PAS la forme macOS" });
            }
            Ok(ok)
        }

        /// J38 : arrêt de la chaîne avant le 0x8c (verdict NON ENVOYÉ pour le 0x8c, résumé posé, chaîne terminée).
        fn j38_stop(&self, core: &mut Core, why: &str) {
            dev_err!(self.dev, "J38 : {} : 0x8c et 0x03 NON envoyés\n", why);
            core.vs_out = sks_ipc::encode_outcome(sks_ipc::OUT_NOT_SENT, 0, &[0; sks_ipc::OUT_SNAP]);
            self.j38_finish(core);
            core.j37_done = true;
            self.cv.notify_all();
        }

        /// J38 : pose le 10e enregistrement (résumé des 4 opérations).
        fn j38_finish(&self, core: &mut Core) {
            if !j38_level() {
                return;
            }
            let any = core.j38_ops.iter().any(|o| o.sent);
            let raw = core.j38_reply.unwrap_or(0);
            core.j38_out = sks_ipc::encode_outcome(if any { sks_ipc::OUT_REPLIED } else { sks_ipc::OUT_NOT_SENT }, raw, &scrd::encode_j38(&core.j38_ops));
        }

        /// J20-A : verdict du scrd ContextCreate (idempotent). RÉPONDU (+ handle 16 o si la réponse fait ≥ 21 o) /
        /// REFUS (réponse appariée info/status ≠ 0) / SILENCE / NON ENVOYÉ.
        fn scrd_context_finish(&self, core: &mut Core) {
            if !(scrd_context_level() || x2b_level()) || core.scrd_ctx == ScrdPhase::Done {
                return;
            }
            let sent = core.scrd_ctx == ScrdPhase::CtxSent;
            let (kind, raw) = match (sent, core.scrd_ctx_reply) {
                (false, _) => (sks_ipc::OUT_NOT_SENT, 0),
                (true, None) => (sks_ipc::OUT_SILENCE, 0),
                (true, Some(r)) => (sks_ipc::OUT_REPLIED, r),
            };
            core.scrd_out = sks_ipc::encode_outcome(kind, raw, &core.scrd_ctx_snap);
            core.scrd_ctx = ScrdPhase::Done;
            match kind {
                sks_ipc::OUT_NOT_SENT => dev_info!(self.dev, "VERDICT scrd ContextCreate : NON ENVOYÉ (scrd non ouvert, ou chaîne J19-A1 incomplète)\n"),
                sks_ipc::OUT_SILENCE => dev_info!(
                    self.dev,
                    "VERDICT scrd ContextCreate : SILENCE (aucun mot EP 0x0a TAG {} en {} ms ; {} mot(s) 0x0a après)\n",
                    scrd_ctx_tag(), KS_LISTEN_MS, core.scrd_rx_after
                ),
                _ => {
                    // VU §13 (`handleSEPMessage`) : le champ `info` du mot (bits 32-63 = DATA) est le code retour SEP.
                    //   info == 0 → SUCCÈS : 21 o en OOL B, handle = 16 premiers octets, statut à +0x10.
                    //   info != 0 → ERREUR SEP (run J20-A : info=94, car le cadre 8 o sans UID était malformé).
                    // L'octet `param` (0x40 en J20-A) n'est PAS un flag : c'est l'octet haut de length16 (0x4000), non
                    // significatif sur erreur.
                    let rw = Word::decode(raw);
                    let info = scrd::scrd_reply_info(&rw);
                    if info != 0 {
                        dev_info!(
                            self.dev,
                            "VERDICT scrd ContextCreate : ERREUR SEP info={} ({:#x}) (length16 {:#x} = écho non significatif ; OOL B0a vide attendu) : {:#018x}\n",
                            info, info, scrd::scrd_len(&rw), raw
                        );
                    } else if scrd_macos() {
                        // J37 : le handle reste dans le noyau (`j37_handle`) ; l'instantané est déjà un résumé caviardé.
                        match (core.j37_handle, sks_keybag::RedactedReply::decode(&core.scrd_ctx_snap)) {
                            (Some(_), Some(r)) => dev_info!(
                                self.dev,
                                "VERDICT scrd ContextCreate (J37, TAG 1) : SUCCÈS info 0, length16 {:#x} ; handle 16 o CAVIARDÉ (réponse {} o lus, {} non nuls, sha256[0..8] {:02x?}) → credential du 0x8c : {:#018x}\n",
                                scrd::scrd_len(&rw), r.len, r.nonzero, r.sha8, raw
                            ),
                            _ => dev_info!(
                                self.dev,
                                "VERDICT scrd ContextCreate (J37, TAG 1) : info 0 mais length16 {:#x} < 0x15 (aucun handle) → credential de test J36 au 0x8c : {:#018x}\n",
                                scrd::scrd_len(&rw), raw
                            ),
                        }
                    } else {
                        match scrd::parse_context_create_reply(&core.scrd_ctx_snap) {
                            Some(h) => {
                                let status = core.scrd_ctx_snap[scrd::CTX_CREATE_HANDLE_LEN];
                                dev_info!(
                                    self.dev,
                                    "VERDICT scrd ContextCreate : RÉPONDU info 0 → SUCCÈS ; handle={:02x}{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}{:02x} (statut OOL +0x10 = {:#04x}) : {:#018x}\n",
                                    h[0], h[1], h[2], h[3], h[4], h[5], h[6], h[7], h[8], h[9], h[10], h[11], h[12], h[13], h[14], h[15], status, raw
                                );
                            }
                            None => dev_info!(
                                self.dev,
                                "VERDICT scrd ContextCreate : RÉPONDU info 0 (succès) mais instantané B0a < 21 o (handle non lu) : {:#018x}\n",
                                raw
                            ),
                        }
                    }
                }
            }
            self.cv.notify_all();
        }

        /// J10 : verdict du create_keybag (idempotent), enregistrement pour /dev/sep_sks. Si PARAM 0, lit le handle rendu
        /// à OOL B +0x58 (`reply_handle`) et le mémorise pour make_system_keybag. Verdict « handle=0x… / REFUS ».
        fn sks_createkeybag_finish(&self, core: &mut Core) {
            if (param_allow_sks() != 5 && !sks_full_identity() && !setpass_level()) || core.sks_ckb == CkbPhase::Done {
                return;
            }
            let sent = core.sks_ckb == CkbPhase::Sent;
            let (kind, raw) = match (sent, core.sks_ckb_reply) {
                (false, _) => (sks_ipc::OUT_NOT_SENT, 0),
                (true, None) => (sks_ipc::OUT_SILENCE, 0),
                (true, Some(r)) => (sks_ipc::OUT_REPLIED, r),
            };
            core.ckb_out = sks_ipc::encode_outcome(kind, raw, &core.sks_ckb_snap);
            core.sks_ckb = CkbPhase::Done;
            match kind {
                sks_ipc::OUT_NOT_SENT => dev_info!(self.dev, "VERDICT sks create_keybag : NON ENVOYÉ (aucun mot create_keybag vers 0x12 ; valeurs userland manquantes ?)\n"),
                sks_ipc::OUT_SILENCE => dev_info!(
                    self.dev,
                    "VERDICT sks create_keybag : REFUS/SILENCE (aucune réponse appariée TAG bit 7 / TYPE 0x03 en {} ms ; {} mot(s) 0x12 après l'envoi)\n",
                    KS_LISTEN_MS, core.sks_ckb_rx_after
                ),
                _ => {
                    let snap = core.sks_ckb_snap;
                    let u = |o: usize| u32::from_le_bytes([snap[o], snap[o + 1], snap[o + 2], snap[o + 3]]);
                    for o in (0..sks_ipc::OUT_SNAP).step_by(16) {
                        dev_info!(self.dev, "  B12 create_keybag (instantané à la réponse) +{:#05x} : {:08x} {:08x} {:08x} {:08x}\n", o, u(o), u(o + 4), u(o + 8), u(o + 12));
                    }
                    let w = Word::decode(raw);
                    let rw = sks_keybag::reply_word(&w);
                    if rw.status != 0 {
                        dev_info!(
                            self.dev,
                            "VERDICT sks create_keybag : REFUS (PARAM {} = statut signé ≠ 0 ; longueur {:#x}, drapeaux d'appel {:#06x}, TAG {:#04x}) : {:#018x}\n",
                            rw.status, rw.len, rw.call_flags, w.tag, raw
                        );
                    } else {
                        let handle = if pinned_pass_level() {
                            sks_keybag::RedactedReply::decode(&snap).and_then(|r| r.handle).unwrap_or(0)
                        } else {
                            sks_keybag::reply_handle(&snap).unwrap_or(0)
                        };
                        core.ckb_replied_ok = true;
                        core.ckb_handle = handle;
                        dev_info!(
                            self.dev,
                            "VERDICT sks create_keybag : handle={:#010x} (PARAM 0 ; lu à OOL B +0x58, offset DÉDUIT à confirmer matériel ; longueur {:#x}, drapeaux d'appel {:#06x}, TAG {:#04x}) : {:#018x}\n",
                            handle, rw.len, rw.call_flags, w.tag, raw
                        );
                    }
                }
            }
            self.cv.notify_all();
        }

        /// J10 : verdict du make_system_keybag (idempotent), enregistrement pour /dev/sep_sks. Verdict « marqué system
        /// (PARAM 0) / REFUS (PARAM …) ».
        fn sks_mskb_finish(&self, core: &mut Core) {
            if (param_allow_sks() != 5 && param_allow_sks() != 7 && !sks_full_identity()) || core.sks_mskb == MskbPhase::Done {
                return;
            }
            let sent = core.sks_mskb == MskbPhase::Sent;
            let (kind, raw) = match (sent, core.sks_mskb_reply) {
                (false, _) => (sks_ipc::OUT_NOT_SENT, 0),
                (true, None) => (sks_ipc::OUT_SILENCE, 0),
                (true, Some(r)) => (sks_ipc::OUT_REPLIED, r),
            };
            core.mskb_out = sks_ipc::encode_outcome(kind, raw, &core.sks_mskb_snap);
            core.sks_mskb = MskbPhase::Done;
            match kind {
                sks_ipc::OUT_NOT_SENT => dev_info!(self.dev, "VERDICT sks make_system_keybag : NON ENVOYÉ (create_keybag/load_keybag sans handle, ou valeurs userland manquantes)\n"),
                sks_ipc::OUT_SILENCE => dev_info!(
                    self.dev,
                    "VERDICT sks make_system_keybag : SILENCE (aucune réponse appariée TAG bit 7 / TYPE 0x04 en {} ms ; {} mot(s) 0x12 après l'envoi)\n",
                    KS_LISTEN_MS, core.sks_mskb_rx_after
                ),
                _ => {
                    let snap = core.sks_mskb_snap;
                    let u = |o: usize| u32::from_le_bytes([snap[o], snap[o + 1], snap[o + 2], snap[o + 3]]);
                    for o in (0..sks_ipc::OUT_SNAP).step_by(16) {
                        dev_info!(self.dev, "  B12 make_system_keybag (instantané à la réponse) +{:#05x} : {:08x} {:08x} {:08x} {:08x}\n", o, u(o), u(o + 4), u(o + 8), u(o + 12));
                    }
                    let w = Word::decode(raw);
                    let rw = sks_keybag::reply_word(&w);
                    if rw.status == 0 {
                        dev_info!(
                            self.dev,
                            "VERDICT sks make_system_keybag : marqué system (PARAM 0 ; longueur {:#x}, drapeaux d'appel {:#06x}, TAG {:#04x}) : {:#018x}\n",
                            rw.len, rw.call_flags, w.tag, raw
                        );
                    } else {
                        dev_info!(
                            self.dev,
                            "VERDICT sks make_system_keybag : REFUS (PARAM {} = statut signé ≠ 0 ; longueur {:#x}, drapeaux d'appel {:#06x}, TAG {:#04x}) : {:#018x}\n",
                            rw.status, rw.len, rw.call_flags, w.tag, raw
                        );
                    }
                }
            }
            self.cv.notify_all();
        }

        /// J13 (allow_sks=8) : BALAYAGE de `create_keybag`. Lancé seulement si le set_env a été ACCEPTÉ ; on SAUTE
        /// perform_operation, null_d_key ET load_keybag. L'espace utilisateur (`sks_setenv`) écrit des `create_keybag`
        /// UN PAR UN (chacun un nom de compte candidat de sa liste de balayage) dans `/dev/sep_sks` ; pour chacun : la
        /// porte `check_createkeybag` le valide, on l'ENVOIE, on lit la réponse appariée (instantané de B12), puis selon
        /// la réponse. ÉCHEC (PARAM ≠ 0, p.ex. −0xb) ou SILENCE : on journalise et on RÉ-ARME (`WaitReq`) pour
        /// l'enregistrement suivant, aucun SAVE attendu (un create échoué est bénin, VU J9-J12). SUCCÈS (PARAM 0) : on
        /// lit le handle (OOL B +0x58), on journalise « create sweep SUCCÈS … » et on STOPPE — pas de ré-armement, pas de
        /// `make_system_keybag` (jamais plus d'UN keybag créé), puis le 0x73. Liste épuisée (plus d'écriture pendant
        /// `KS_REQ_WAIT_MS`) : `WaitReq` → terminal, aucun keybag créé, puis le 0x73.
        /// Lockstep : `ckb_sweep_fresh` tient un résultat non lu ; la porte d'écriture refuse tant qu'il est vrai (la
        /// lecture de /dev/sep_sks le consomme et réveille ce fil). Fail-closed sur incohérence (A12 relu ≠ requête).
        fn sks_keybag_sweep_run(&self, core: &mut MutexGuard<'_, Core>, a12: &Ool, b12: &Ool) -> Result {
            if !core.se_accepted_ok {
                dev_info!(self.dev, "sks create_keybag (balayage) : set_env non ACCEPTÉ (état 0) : rien envoyé à 0x12\n");
                core.sks_ckb = CkbPhase::Done;
                core.ckb_sweep_done = true;
                self.cv.notify_all();
                return Ok(());
            }
            dev_info!(
                self.dev,
                "sks create_keybag BALAYAGE : /dev/sep_sks attend des create_keybag UN PAR UN ({:#x} o ; class+field2 variés) ; STOP au 1er PARAM 0 (jamais plus d'UN keybag)\n",
                sks_keybag::CKB_LEN
            );
            loop {
                // (Ré-)armement : on attend l'enregistrement suivant. La porte d'écriture refuse tant que le résultat
                // précédent n'est pas lu (`ckb_sweep_fresh`), donc on ne peut pas écraser `ckb_out`.
                core.sks_ckb = CkbPhase::WaitReq;
                core.sks_ckb_reply = None;
                core.sks_ckb_snap = [0; sks_ipc::OUT_SNAP];
                self.cv.notify_all();
                let t0 = Instant::<Monotonic>::now();
                while core.sks_ckb == CkbPhase::WaitReq {
                    if core.state != State::Running {
                        return Err(EIO);
                    }
                    if t0.elapsed().as_millis() >= KS_REQ_WAIT_MS {
                        dev_info!(
                            self.dev,
                            "sks create_keybag BALAYAGE : plus d'écriture en {} ms (liste épuisée) : terminé, {} essai(s), aucun keybag créé\n",
                            KS_REQ_WAIT_MS, core.ckb_sweep_n
                        );
                        core.sks_ckb = CkbPhase::Done;
                        core.ckb_sweep_done = true;
                        self.cv.notify_all();
                        return Ok(());
                    }
                    if let CondVarTimeoutResult::Signal { .. } = self.cv.wait_interruptible_timeout(core, msecs_to_jiffies(SBIO_POLL_MS)) {
                        dev_warn!(self.dev, "signal pendant l'attente d'un enregistrement de balayage : arrêt du balayage\n");
                        core.sks_ckb = CkbPhase::Done;
                        core.ckb_sweep_done = true;
                        self.cv.notify_all();
                        return Err(EINTR);
                    }
                }
                if core.sks_ckb != CkbPhase::ReqReady {
                    return Err(EIO);
                }
                // Envoi de l'enregistrement (identique au chemin allow_sks=5, mais la porte est ré-armée à neuf).
                let req = core.sks_ckb_req;
                let f = match sks_keybag::check_createkeybag(&req) {
                    Ok(f) => f,
                    Err(_) => {
                        self.halt(core, "requête create_keybag (balayage) invalide au moment de l'envoi (bug)", None);
                        return Err(EIO);
                    }
                };
                if a12.len() < sks_keybag::CKB_LEN {
                    return Err(EINVAL);
                }
                let mut back = [0u8; sks_keybag::CKB_LEN];
                // SAFETY: `a12` est une allocation cohérente de `a12.len()` (0x8000) octets, vivante (tenue par `self`) ;
                // on écrit puis relit `CKB_LEN <= a12.len()` octets (contrôlé ci-dessus). Le SEP ne lit A12 qu'après le
                // mot envoyé ci-dessous ; seul ce fil écrit A12, sous `core`. La réponse de l'itération précédente est
                // déjà arrivée (lockstep) avant tout nouvel envoi, donc réécrire A12 ici est sûr.
                unsafe {
                    let dst = a12.as_mut_ptr().cast::<u8>();
                    core::ptr::copy_nonoverlapping(req.as_ptr(), dst, req.len());
                    for (i, x) in back.iter_mut().enumerate() {
                        *x = core::ptr::read_volatile(dst.add(i));
                    }
                }
                if back != req || sks_keybag::check_createkeybag(&back).is_err() {
                    self.halt(core, "A12 relu ≠ requête create_keybag (balayage) validée", None);
                    return Err(EIO);
                }
                let alen = f.account_len;
                // Le compteur de transaction (TYPE) incrémente à chaque create : 3 (après getcap=1, set_env=2), puis
                // 4, 5, … Le corps A12 est identique (le compteur n'est pas dans l'OOL : pas de re-digest). La porte
                // d'envoi est ré-armée à neuf pour le mot EXACT de CE compteur (anti-rejeu respecté).
                let ty = core.ckb_sweep_txn;
                dma_wmb();
                core.sks_ckb_sweep_gate = CreatekeybagSweepGate::closed();
                core.sks_ckb_sweep_gate.arm(ty);
                self.send_running(core, sks_keybag::createkeybag_word_txn(ty), "sks create_keybag (balayage)")?;
                core.sks_ckb = CkbPhase::Sent;
                core.ckb_sweep_n = core.ckb_sweep_n.saturating_add(1);
                dev_info!(
                    self.dev,
                    "sks create_keybag balayage n°{} > EP 0x12 TAG 0x01 TYPE {:#04x} (compteur de transaction) PARAM 0x00 DATA 0x00780000 ; A12 = {:#x} o (nom de compte {} o)\n",
                    core.ckb_sweep_n, ty, sks_keybag::CKB_LEN, alen
                );
                // Écoute de la réponse appariée (écourtée dès qu'elle arrive).
                let t0 = Instant::<Monotonic>::now();
                let mut seen = core.sks_ckb_rx_after;
                let mut dumps = 0u32;
                while t0.elapsed().as_millis() < KS_LISTEN_MS && core.state == State::Running && core.sks_ckb_reply.is_none() {
                    if let CondVarTimeoutResult::Signal { .. } = self.cv.wait_interruptible_timeout(core, msecs_to_jiffies(SBIO_POLL_MS)) {
                        dev_warn!(self.dev, "signal pendant l'écoute d'une réponse de balayage : arrêt du balayage\n");
                        core.ckb_sweep_done = true;
                        return Err(EINTR);
                    }
                    if core.sks_ckb_rx_after != seen && dumps < KS_DUMP_LIMIT {
                        seen = core.sks_ckb_rx_after;
                        dumps += 1;
                        self.dump_b12(b12, "B12 après un mot (create_keybag balayage)", "sks ");
                    }
                }
                if core.state != State::Running {
                    return Err(EIO);
                }
                // Verdict de CETTE itération, posé pour l'espace utilisateur (un enregistrement OUT_SIZE).
                let (kind, raw) = match core.sks_ckb_reply {
                    None => (sks_ipc::OUT_SILENCE, 0),
                    Some(r) => (sks_ipc::OUT_REPLIED, r),
                };
                core.ckb_out = sks_ipc::encode_outcome(kind, raw, &core.sks_ckb_snap);
                core.ckb_sweep_fresh = true;
                let success = kind == sks_ipc::OUT_REPLIED && sks_keybag::reply_word(&Word::decode(raw)).status == 0;
                if success {
                    let handle = sks_keybag::reply_handle(&core.sks_ckb_snap).unwrap_or(0);
                    core.ckb_replied_ok = true;
                    core.ckb_handle = handle;
                    core.sks_ckb = CkbPhase::Done;
                    core.ckb_sweep_done = true;
                    dev_info!(
                        self.dev,
                        "create sweep SUCCÈS nom de compte {} o handle={:#010x} (PARAM 0 ; lu à OOL B +0x58, VU capture) : {:#018x} ; STOP (pas de make_system, jamais plus d'UN keybag)\n",
                        alen, handle, raw
                    );
                    self.cv.notify_all();
                    return Ok(());
                }
                let status = if kind == sks_ipc::OUT_REPLIED { i64::from(sks_keybag::reply_word(&Word::decode(raw)).status) } else { 0 };
                if kind == sks_ipc::OUT_REPLIED {
                    dev_info!(
                        self.dev,
                        "create sweep (nom de compte {} o) → PARAM={} (échec ; {:#018x}) ; ré-armement pour l'enregistrement suivant\n",
                        alen, status, raw
                    );
                } else {
                    dev_info!(
                        self.dev,
                        "create sweep (nom de compte {} o) → SILENCE (aucune réponse appariée en {} ms) ; ré-armement pour l'enregistrement suivant\n",
                        alen, KS_LISTEN_MS
                    );
                }
                // Le prochain create portera le compteur de transaction suivant (modulo 256).
                core.ckb_sweep_txn = core.ckb_sweep_txn.wrapping_add(1);
                self.cv.notify_all();
                // Boucle : le haut ré-arme `WaitReq`. La porte d'écriture reste fermée tant que `ckb_sweep_fresh` (le
                // résultat de CETTE itération) n'est pas lu, ce qui garantit le lockstep.
            }
        }

        /// J13 : clôture du balayage (idempotent), réveil d'un lecteur bloqué. Sûreté : si le balayage n'a pas atteint un
        /// état terminal par ses chemins normaux (erreur ou boot sans balayage), on marque `ckb_sweep_done`.
        fn sks_sweep_finish(&self, core: &mut Core) {
            if param_allow_sks() != 8 || core.ckb_sweep_done {
                return;
            }
            core.ckb_sweep_done = true;
            dev_info!(
                self.dev,
                "VERDICT sks create_keybag BALAYAGE : terminé ({} essai(s) ; {})\n",
                core.ckb_sweep_n, if core.ckb_replied_ok { "SUCCÈS (1 keybag créé)" } else { "aucun PARAM 0, aucun keybag créé" }
            );
            self.cv.notify_all();
        }

        /// J13 : écriture d'un enregistrement de balayage (create_keybag 0x80 o) pour allow_sks=8. Acceptée seulement en
        /// `CkbPhase::WaitReq` ET quand le résultat précédent a été lu (`!ckb_sweep_fresh`) : lockstep. Refus de la porte
        /// = rien envoyé, pas de Halted. EALREADY une fois le balayage terminé ; EAGAIN tant que le noyau n'est pas prêt.
        fn sks_submit_sweep(&self, req: &[u8]) -> Result {
            let mut core = self.core.lock();
            if core.state != State::Running {
                return Err(EIO);
            }
            if param_allow_sks() != 8 {
                return Err(EINVAL);
            }
            if core.ckb_sweep_done {
                return Err(EALREADY);
            }
            if core.sks_ckb != CkbPhase::WaitReq || core.ckb_sweep_fresh {
                return Err(EAGAIN);
            }
            let f = match sks_keybag::check_createkeybag(req) {
                Ok(f) => f,
                Err(e) => {
                    dev_err!(self.dev, "sks create_keybag (balayage) : requête refusée par la porte ({}) : rien envoyé\n", why(&e));
                    return Err(EINVAL);
                }
            };
            core.sks_ckb_req.copy_from_slice(req);
            core.sks_ckb = CkbPhase::ReqReady;
            dev_info!(
                self.dev,
                "sks create_keybag balayage : enregistrement accepté (nom de compte {} o, horodatage {} µs)\n",
                f.account_len, f.fields.ts_us
            );
            self.cv.notify_all();
            Ok(())
        }

        /// J12 (allow_sks=7) : voie identité par `load_keybag`. Lancée seulement si le set_env a été ACCEPTÉ ; on SAUTE
        /// perform_operation, null_d_key ET create_keybag. Émet `load_keybag` (TAG fil 0x03, uuid → handle) puis, si la
        /// réponse est PARAM 0, enchaîne `make_system_keybag` CHAÎNÉ (le noyau pose le handle rendu en 0x60 et recalcule
        /// le condensé, comme allow_sks=5). **SQUELETTE** : rien ne part tant que l'espace utilisateur ne fournit pas
        /// l'uuid (16 o) ; sans requête à temps = rien envoyé (NON ENVOYÉ).
        fn sks_loadkeybag_run(&self, core: &mut MutexGuard<'_, Core>, a12: &Ool, b12: &Ool) -> Result {
            if !core.se_accepted_ok {
                dev_info!(self.dev, "sks keybag : set_env non ACCEPTÉ (état 0) : rien envoyé à 0x12 (load_keybag/make_system_keybag)\n");
                self.sks_loadkeybag_finish(core);
                self.sks_mskb_finish(core);
                return Ok(());
            }
            // --- 1) load_keybag (TAG fil 0x03, TYPE 0x03) ---
            core.sks_lkb = LkbPhase::WaitReq;
            self.cv.notify_all();
            dev_info!(self.dev, "sks load_keybag : /dev/sep_sks attend la requête load_keybag ({:#x} o, {} ms max ; uuid+handle_y userland)\n", sks_keybag::LKB_LEN, KS_REQ_WAIT_MS);
            let t0 = Instant::<Monotonic>::now();
            while core.sks_lkb == LkbPhase::WaitReq {
                if core.state != State::Running {
                    return Err(EIO);
                }
                if t0.elapsed().as_millis() >= KS_REQ_WAIT_MS {
                    dev_info!(self.dev, "sks load_keybag : aucune requête valide en {} ms : rien envoyé à 0x12 (voie keybag non lancée)\n", KS_REQ_WAIT_MS);
                    self.sks_loadkeybag_finish(core);
                    self.sks_mskb_finish(core);
                    return Ok(());
                }
                if let CondVarTimeoutResult::Signal { .. } = self.cv.wait_interruptible_timeout(core, msecs_to_jiffies(SBIO_POLL_MS)) {
                    dev_warn!(self.dev, "signal pendant l'attente de la requête load_keybag : rien envoyé à 0x12\n");
                    self.sks_loadkeybag_finish(core);
                    self.sks_mskb_finish(core);
                    return Err(EINTR);
                }
            }
            if core.sks_lkb != LkbPhase::ReqReady {
                return Err(EIO);
            }
            let req = core.sks_lkb_req;
            let f = match sks_keybag::check_loadkeybag(&req) {
                Ok(f) => f,
                Err(_) => {
                    self.halt(core, "requête load_keybag invalide au moment de l'envoi (bug)", None);
                    return Err(EIO);
                }
            };
            if a12.len() < sks_keybag::LKB_LEN {
                return Err(EINVAL);
            }
            let mut back = [0u8; sks_keybag::LKB_LEN];
            // SAFETY: `a12` est une allocation cohérente de `a12.len()` (0x8000) octets, vivante (tenue par `self`) ;
            // on écrit puis relit `LKB_LEN <= a12.len()` octets (contrôlé ci-dessus). Le SEP ne lit A12 qu'après le mot
            // envoyé ci-dessous ; seul ce fil écrit A12, sous `core`. Les transactions précédentes ont déjà répondu.
            unsafe {
                let dst = a12.as_mut_ptr().cast::<u8>();
                core::ptr::copy_nonoverlapping(req.as_ptr(), dst, req.len());
                for (i, x) in back.iter_mut().enumerate() {
                    *x = core::ptr::read_volatile(dst.add(i));
                }
            }
            if back != req || sks_keybag::check_loadkeybag(&back).is_err() {
                self.halt(core, "A12 relu ≠ requête load_keybag validée", None);
                return Err(EIO);
            }
            let d = &req[sks_ipc::OFF_DIGEST..sks_ipc::OFF_DIGEST + sks_ipc::DIGEST_LEN];
            let hi = u64::from_be_bytes([d[0], d[1], d[2], d[3], d[4], d[5], d[6], d[7]]);
            let lo = u64::from_be_bytes([d[8], d[9], d[10], d[11], d[12], d[13], d[14], d[15]]);
            let hy = f.handle_y;
            dma_wmb();
            core.sks_lkb_gate.arm();
            self.send_running(core, sks_keybag::loadkeybag_word(), "sks load_keybag (TAG fil 0x03)")?;
            core.sks_lkb = LkbPhase::Sent;
            dev_info!(
                self.dev,
                "sks load_keybag > EP 0x12 TAG 0x03 TYPE 0x03 PARAM 0x00 DATA 0x00740000 ; A12 = {:#x} o (handle_y {:#018x}, blob uuid 0x10 o [uuid[0..4]={:02x}{:02x}{:02x}{:02x}…], condensé v2 {:016x}{:016x}) ; aucun autre mot vers 0x12\n",
                sks_keybag::LKB_LEN, hy, f.uuid[0], f.uuid[1], f.uuid[2], f.uuid[3], hi, lo
            );
            let t0 = Instant::<Monotonic>::now();
            let mut seen = core.sks_lkb_rx_after;
            let mut dumps = 0u32;
            while t0.elapsed().as_millis() < KS_LISTEN_MS && core.state == State::Running && core.sks_lkb_reply.is_none() {
                if let CondVarTimeoutResult::Signal { .. } = self.cv.wait_interruptible_timeout(core, msecs_to_jiffies(SBIO_POLL_MS)) {
                    dev_warn!(self.dev, "signal pendant l'écoute du load_keybag : écoute écourtée\n");
                    break;
                }
                if core.sks_lkb_rx_after != seen && dumps < KS_DUMP_LIMIT {
                    seen = core.sks_lkb_rx_after;
                    dumps += 1;
                    self.dump_b12(b12, "B12 après un mot (load_keybag)", "sks ");
                }
            }
            if core.state != State::Running {
                return Err(EIO);
            }
            self.dump_b12(b12, "B12 en fin d'écoute (load_keybag)", "sks ");
            self.sks_loadkeybag_finish(core);
            // --- 2) make_system_keybag chaîné (TAG 0x0d, TYPE 0x04) ---
            self.sks_mskb_run(core, a12, b12)
        }

        /// J12 : verdict du load_keybag (idempotent), enregistrement pour /dev/sep_sks. Si PARAM 0, lit le handle rendu
        /// à OOL B +0x58 (`reply_handle`) et le mémorise pour make_system_keybag chaîné. Verdict « handle=0x… / REFUS ».
        fn sks_loadkeybag_finish(&self, core: &mut Core) {
            if param_allow_sks() != 7 || core.sks_lkb == LkbPhase::Done {
                return;
            }
            let sent = core.sks_lkb == LkbPhase::Sent;
            let (kind, raw) = match (sent, core.sks_lkb_reply) {
                (false, _) => (sks_ipc::OUT_NOT_SENT, 0),
                (true, None) => (sks_ipc::OUT_SILENCE, 0),
                (true, Some(r)) => (sks_ipc::OUT_REPLIED, r),
            };
            core.lkb_out = sks_ipc::encode_outcome(kind, raw, &core.sks_lkb_snap);
            core.sks_lkb = LkbPhase::Done;
            match kind {
                sks_ipc::OUT_NOT_SENT => dev_info!(self.dev, "VERDICT sks load_keybag : NON ENVOYÉ (aucun mot load_keybag vers 0x12 ; uuid manquant ?)\n"),
                sks_ipc::OUT_SILENCE => dev_info!(
                    self.dev,
                    "VERDICT sks load_keybag : REFUS/SILENCE (aucune réponse appariée TAG bit 7 / TYPE 0x03 en {} ms ; {} mot(s) 0x12 après l'envoi)\n",
                    KS_LISTEN_MS, core.sks_lkb_rx_after
                ),
                _ => {
                    let snap = core.sks_lkb_snap;
                    let u = |o: usize| u32::from_le_bytes([snap[o], snap[o + 1], snap[o + 2], snap[o + 3]]);
                    for o in (0..sks_ipc::OUT_SNAP).step_by(16) {
                        dev_info!(self.dev, "  B12 load_keybag (instantané à la réponse) +{:#05x} : {:08x} {:08x} {:08x} {:08x}\n", o, u(o), u(o + 4), u(o + 8), u(o + 12));
                    }
                    let w = Word::decode(raw);
                    let rw = sks_keybag::reply_word(&w);
                    if rw.status != 0 {
                        dev_info!(
                            self.dev,
                            "VERDICT sks load_keybag : REFUS (PARAM {} = statut signé ≠ 0 ; une identité pré-existante [postée par macOS] est peut-être requise — voir docs/sks_native_plan.md §11 ; longueur {:#x}, drapeaux d'appel {:#06x}, TAG {:#04x}) : {:#018x}\n",
                            rw.status, rw.len, rw.call_flags, w.tag, raw
                        );
                    } else {
                        let handle = sks_keybag::reply_handle(&snap).unwrap_or(0);
                        core.lkb_replied_ok = true;
                        core.lkb_handle = handle;
                        dev_info!(
                            self.dev,
                            "VERDICT sks load_keybag : handle={:#010x} (PARAM 0 ; lu à OOL B +0x58, offset DÉDUIT à confirmer matériel ; cercle brisé → make_system_keybag chaîné ; longueur {:#x}, drapeaux d'appel {:#06x}, TAG {:#04x}) : {:#018x}\n",
                            handle, rw.len, rw.call_flags, w.tag, raw
                        );
                    }
                }
            }
            self.cv.notify_all();
        }

        /// J11 PIVOT : `make_system_keybag` STANDALONE (allow_sks=6). Lancée seulement si le set_env a été ACCEPTÉ ;
        /// on SAUTE perform_operation, null_d_key ET create_keybag. Aucun handle rendu par une op préalable : le
        /// `loaded_handle` (OOL 0x60) et `handle_y` (OOL 0x58) sont des valeurs USERLAND (défaut 0) ; le noyau N'insère
        /// PAS de handle et NE recalcule PAS le condensé (contrairement au chemin chaîné) — il envoie la requête telle
        /// que l'espace utilisateur l'a fournie (condensé userland déjà contrôlé par la porte). Mot TYPE 0x03.
        fn sks_mskb_std_run(&self, core: &mut MutexGuard<'_, Core>, a12: &Ool, b12: &Ool) -> Result {
            if !core.se_accepted_ok {
                dev_info!(self.dev, "sks make_system_keybag (standalone) : set_env non ACCEPTÉ (état 0) : rien envoyé à 0x12\n");
                self.sks_mskb_std_finish(core);
                return Ok(());
            }
            core.sks_mskb = MskbPhase::WaitReq;
            self.cv.notify_all();
            dev_info!(self.dev, "sks make_system_keybag (standalone) : /dev/sep_sks attend la requête ({:#x} o, {} ms max ; neg_uid+handle_y userland, handle chargé défaut 0 — handle INCONNU, testé à 0)\n", sks_keybag::MSKB_LEN, KS_REQ_WAIT_MS);
            let t0 = Instant::<Monotonic>::now();
            while core.sks_mskb == MskbPhase::WaitReq {
                if core.state != State::Running {
                    return Err(EIO);
                }
                if t0.elapsed().as_millis() >= KS_REQ_WAIT_MS {
                    dev_info!(self.dev, "sks make_system_keybag (standalone) : aucune requête valide en {} ms : rien envoyé à 0x12\n", KS_REQ_WAIT_MS);
                    self.sks_mskb_std_finish(core);
                    return Ok(());
                }
                if let CondVarTimeoutResult::Signal { .. } = self.cv.wait_interruptible_timeout(core, msecs_to_jiffies(SBIO_POLL_MS)) {
                    dev_warn!(self.dev, "signal pendant l'attente de la requête make_system_keybag (standalone) : rien envoyé à 0x12\n");
                    self.sks_mskb_std_finish(core);
                    return Err(EINTR);
                }
            }
            if core.sks_mskb != MskbPhase::ReqReady {
                return Err(EIO);
            }
            // Requête userland validée, ENVOYÉE TELLE QUELLE (pas de finalize : le handle chargé est userland).
            let req = core.sks_mskb_req;
            let f = match sks_keybag::check_mskb(&req) {
                Ok(f) => f,
                Err(_) => {
                    self.halt(core, "requête make_system_keybag (standalone) invalide au moment de l'envoi (bug)", None);
                    return Err(EIO);
                }
            };
            if a12.len() < sks_keybag::MSKB_LEN {
                return Err(EINVAL);
            }
            let mut back = [0u8; sks_keybag::MSKB_LEN];
            // SAFETY: cf. `sks_keybag_run` ; on écrit/relit `MSKB_LEN <= a12.len()` octets ; set_env a déjà répondu.
            unsafe {
                let dst = a12.as_mut_ptr().cast::<u8>();
                core::ptr::copy_nonoverlapping(req.as_ptr(), dst, req.len());
                for (i, x) in back.iter_mut().enumerate() {
                    *x = core::ptr::read_volatile(dst.add(i));
                }
            }
            if back != req || sks_keybag::check_mskb(&back).is_err() {
                self.halt(core, "A12 relu ≠ requête make_system_keybag (standalone) validée", None);
                return Err(EIO);
            }
            let d = &req[sks_ipc::OFF_DIGEST..sks_ipc::OFF_DIGEST + sks_ipc::DIGEST_LEN];
            let hi = u64::from_be_bytes([d[0], d[1], d[2], d[3], d[4], d[5], d[6], d[7]]);
            let lo = u64::from_be_bytes([d[8], d[9], d[10], d[11], d[12], d[13], d[14], d[15]]);
            dma_wmb();
            core.sks_mskb_std_gate.arm();
            self.send_running(core, sks_keybag::mskb_word_standalone(), "sks make_system_keybag STANDALONE (TAG 0x0d, TYPE 0x03)")?;
            core.sks_mskb = MskbPhase::Sent;
            dev_info!(
                self.dev,
                "sks make_system_keybag STANDALONE > EP 0x12 TAG 0x0d TYPE 0x03 PARAM 0x00 DATA 0x006c0000 ; A12 = {:#x} o (état 0, handle_y {:#018x} USERLAND, handle chargé {:#010x} USERLAND [INCONNU, défaut 0], neg_uid {:#010x}, blob vide, condensé v2 {:016x}{:016x}) ; aucun autre mot vers 0x12\n",
                sks_keybag::MSKB_LEN, f.handle_y, f.loaded_handle, f.neg_uid, hi, lo
            );
            let t0 = Instant::<Monotonic>::now();
            let mut seen = core.sks_mskb_rx_after;
            let mut dumps = 0u32;
            while t0.elapsed().as_millis() < KS_LISTEN_MS && core.state == State::Running && core.sks_mskb_reply.is_none() {
                if let CondVarTimeoutResult::Signal { .. } = self.cv.wait_interruptible_timeout(core, msecs_to_jiffies(SBIO_POLL_MS)) {
                    dev_warn!(self.dev, "signal pendant l'écoute du make_system_keybag (standalone) : écoute écourtée\n");
                    break;
                }
                if core.sks_mskb_rx_after != seen && dumps < KS_DUMP_LIMIT {
                    seen = core.sks_mskb_rx_after;
                    dumps += 1;
                    self.dump_b12(b12, "B12 après un mot (make_system_keybag standalone)", "sks ");
                }
            }
            if core.state != State::Running {
                return Err(EIO);
            }
            self.dump_b12(b12, "B12 en fin d'écoute (make_system_keybag standalone)", "sks ");
            self.sks_mskb_std_finish(core);
            Ok(())
        }

        /// J11 : verdict du make_system_keybag STANDALONE (idempotent), enregistrement pour /dev/sep_sks. Verdict
        /// « marqué system (PARAM 0) / REFUS (PARAM …) » ; sur PARAM 0, lit aussi un éventuel handle à OOL B +0x58
        /// (offset DÉDUIT : on ne sait pas si un make_system standalone rend un handle — rapporté « si rendu »).
        fn sks_mskb_std_finish(&self, core: &mut Core) {
            if param_allow_sks() != 6 || core.sks_mskb == MskbPhase::Done {
                return;
            }
            let sent = core.sks_mskb == MskbPhase::Sent;
            let (kind, raw) = match (sent, core.sks_mskb_reply) {
                (false, _) => (sks_ipc::OUT_NOT_SENT, 0),
                (true, None) => (sks_ipc::OUT_SILENCE, 0),
                (true, Some(r)) => (sks_ipc::OUT_REPLIED, r),
            };
            core.mskb_out = sks_ipc::encode_outcome(kind, raw, &core.sks_mskb_snap);
            core.sks_mskb = MskbPhase::Done;
            match kind {
                sks_ipc::OUT_NOT_SENT => dev_info!(self.dev, "VERDICT sks make_system_keybag (standalone) : NON ENVOYÉ (set_env non ACCEPTÉ, ou valeurs userland manquantes)\n"),
                sks_ipc::OUT_SILENCE => dev_info!(
                    self.dev,
                    "VERDICT sks make_system_keybag (standalone) : SILENCE (aucune réponse appariée TAG bit 7 / TYPE 0x03 en {} ms ; {} mot(s) 0x12 après l'envoi)\n",
                    KS_LISTEN_MS, core.sks_mskb_rx_after
                ),
                _ => {
                    let snap = core.sks_mskb_snap;
                    let u = |o: usize| u32::from_le_bytes([snap[o], snap[o + 1], snap[o + 2], snap[o + 3]]);
                    for o in (0..sks_ipc::OUT_SNAP).step_by(16) {
                        dev_info!(self.dev, "  B12 make_system_keybag standalone (instantané à la réponse) +{:#05x} : {:08x} {:08x} {:08x} {:08x}\n", o, u(o), u(o + 4), u(o + 8), u(o + 12));
                    }
                    let w = Word::decode(raw);
                    let rw = sks_keybag::reply_word(&w);
                    if rw.status == 0 {
                        let handle = sks_keybag::reply_handle(&snap).unwrap_or(0);
                        dev_info!(
                            self.dev,
                            "VERDICT sks make_system_keybag (standalone) : marqué system (PARAM 0 ; handle=0x{:08x} si rendu [OOL B +0x58, DÉDUIT ; un make_system ne rend normalement PAS de handle] ; longueur {:#x}, drapeaux d'appel {:#06x}, TAG {:#04x}) : {:#018x}\n",
                            handle, rw.len, rw.call_flags, w.tag, raw
                        );
                    } else {
                        dev_info!(
                            self.dev,
                            "VERDICT sks make_system_keybag (standalone) : REFUS (PARAM {} = statut signé ≠ 0 ; un handle valide est peut-être requis AVANT — voir docs/sks_native_plan.md §10 ; longueur {:#x}, drapeaux d'appel {:#06x}, TAG {:#04x}) : {:#018x}\n",
                            rw.status, rw.len, rw.call_flags, w.tag, raw
                        );
                    }
                }
            }
            self.cv.notify_all();
        }

        /// J11 : écriture de /dev/sep_sks du make_system_keybag STANDALONE (0x84 o) pour allow_sks=6. Acceptée seulement
        /// en `MskbPhase::WaitReq`, après la porte complète ; refus = rien envoyé, pas de Halted. EAGAIN tant qu'elle
        /// n'est pas attendue ; EALREADY une fois finie.
        fn sks_submit_mskb_std(&self, req: &[u8]) -> Result {
            let mut core = self.core.lock();
            if core.state != State::Running {
                return Err(EIO);
            }
            if param_allow_sks() != 6 {
                return Err(EINVAL);
            }
            if core.sks_mskb == MskbPhase::WaitReq {
                let f = match sks_keybag::check_mskb(req) {
                    Ok(f) => f,
                    Err(e) => {
                        dev_err!(self.dev, "sks make_system_keybag (standalone) : requête refusée par la porte ({}) : rien envoyé\n", why(&e));
                        return Err(EINVAL);
                    }
                };
                core.sks_mskb_req.copy_from_slice(req);
                core.sks_mskb = MskbPhase::ReqReady;
                dev_info!(self.dev, "sks make_system_keybag (standalone) : requête acceptée (handle_y {:#018x}, handle chargé {:#010x}, neg_uid {:#010x}, horodatage {} µs)\n", f.handle_y, f.loaded_handle, f.neg_uid, f.fields.ts_us);
                self.cv.notify_all();
                return Ok(());
            }
            if core.sks_mskb == MskbPhase::Done {
                Err(EALREADY)
            } else {
                Err(EAGAIN)
            }
        }

        /// J10 : 4e/5e écriture de /dev/sep_sks (create_keybag 0x80 variante 4 puis make_system_keybag 0x84 ; la phase du
        /// fil du probe les distingue). Acceptée seulement dans la bonne `WaitReq`, après contrôle complet ; refus de la
        /// porte = rien envoyé, pas de Halted. EAGAIN tant qu'aucune n'est attendue ; EALREADY une fois la voie finie.
        fn sks_submit_keybag(&self, req: &[u8]) -> Result {
            let mut core = self.core.lock();
            if core.state != State::Running {
                return Err(EIO);
            }
            if param_allow_sks() != 5 {
                return Err(EINVAL);
            }
            if core.sks_ckb == CkbPhase::WaitReq {
                let f = match sks_keybag::check_createkeybag(req) {
                    Ok(f) => f,
                    Err(e) => {
                        dev_err!(self.dev, "sks create_keybag : requête refusée par la porte ({}) : rien envoyé\n", why(&e));
                        return Err(EINVAL);
                    }
                };
                // Passcode du create_keybag (blob1) : J35PRB de 26 à 32, forme seule en 33 (`ckb_pass_ok`).
                if !ckb_pass_ok(req, &f.account[..f.account_len]) {
                    dev_err!(self.dev, "sks create_keybag : passcode refusé (test J35PRB attendu de 26 à 32, 6 caractères imprimables en 33) : rien envoyé\n");
                    return Err(EINVAL);
                }
                core.sks_ckb_req.copy_from_slice(req);
                core.sks_ckb = CkbPhase::ReqReady;
                dev_info!(self.dev, "sks create_keybag : requête acceptée (handle_y {:#018x}, nom de compte {} o, horodatage {} µs)\n", f.handle_y, f.account_len, f.fields.ts_us);
                self.cv.notify_all();
                return Ok(());
            }
            if core.sks_mskb == MskbPhase::WaitReq {
                let f = match sks_keybag::check_mskb(req) {
                    Ok(f) => f,
                    Err(e) => {
                        dev_err!(self.dev, "sks make_system_keybag : requête refusée par la porte ({}) : rien envoyé\n", why(&e));
                        return Err(EINVAL);
                    }
                };
                core.sks_mskb_req.copy_from_slice(req);
                core.sks_mskb = MskbPhase::ReqReady;
                dev_info!(self.dev, "sks make_system_keybag : requête acceptée (handle_y {:#018x}, neg_uid {:#010x}, horodatage {} µs)\n", f.handle_y, f.neg_uid, f.fields.ts_us);
                self.cv.notify_all();
                return Ok(());
            }
            // Aucune phase n'attend une écriture : la voie est finie (EALREADY) ou encore en route (EAGAIN).
            if core.sks_mskb == MskbPhase::Done {
                Err(EALREADY)
            } else {
                Err(EAGAIN)
            }
        }

        /// J16 (allow_sks=9) : écriture de /dev/sep_sks de la voie identité COMPLÈTE : get_capabilities (0x64) →
        /// set_env (0x470) → create_keybag (0x78) → copy_keybag (0x64) → make_system_keybag (0x6c). Une seule porte,
        /// routée par (longueur, phase courante du fil du probe). La collision de longueur 0x64 (get_capabilities ET
        /// copy_keybag) est levée par la phase : `GcPhase::WaitReq` ⇒ get_capabilities, sinon (getcap déjà fait)
        /// `CopyPhase::WaitReq` ⇒ copy_keybag. Chaque op est recontrôlée par sa propre porte (refus = EINVAL, rien
        /// envoyé, pas de Halted). EAGAIN tant qu'aucune phase n'attend cette écriture ; EALREADY une fois la voie finie.
        fn sks_submit_identity(&self, req: &[u8]) -> Result {
            let mut core = self.core.lock();
            if core.state != State::Running {
                return Err(EIO);
            }
            if !sks_full_identity() && !setpass_level() && !import_level() && !mediakey_level() {
                return Err(EINVAL);
            }
            let n = req.len();
            // get_capabilities (0x64) — uniquement tant que la phase getcap l'attend (AVANT copy_keybag, même longueur).
            if n == sks_ipc::GETCAP_LEN && core.sks_gc == GcPhase::WaitReq {
                let f = match sks_ipc::check_getcap(req) {
                    Ok(f) => f,
                    Err(e) => {
                        dev_err!(self.dev, "sks getcap : requête refusée par la porte ({}) : rien envoyé\n", why(&e));
                        return Err(EINVAL);
                    }
                };
                core.sks_req.copy_from_slice(req);
                core.acm_uid = f.uid; // VU §13 : UID de session réutilisé par le cadre scrd ContextCreate (J20-A, chaîne identité)
                core.sks_gc = GcPhase::ReqReady;
                dev_info!(self.dev, "sks getcap : requête acceptée (horodatage {} µs, uniqueid {:#x}, uid {})\n", f.ts_us, f.uniqueid, f.uid);
                self.cv.notify_all();
                return Ok(());
            }
            // set_env (0x470).
            if n == sks_setenv::SETENV_LEN && core.sks_se == SePhase::WaitReq {
                let f = match sks_setenv::check_setenv(req) {
                    Ok(f) => f,
                    Err(e) => {
                        dev_err!(self.dev, "sks set_env : requête refusée par la porte ({}) : rien envoyé\n", why(&e));
                        return Err(EINVAL);
                    }
                };
                core.sks_se_req.copy_from_slice(req);
                core.sks_se = SePhase::ReqReady;
                dev_info!(self.dev, "sks set_env : requête acceptée (cpx {}, horodatage {} µs)\n", f.cpx, f.ts_us);
                self.cv.notify_all();
                return Ok(());
            }
            // create_keybag (0x78).
            if n == sks_keybag::CKB_LEN && core.sks_ckb == CkbPhase::WaitReq {
                let f = match sks_keybag::check_createkeybag(req) {
                    Ok(f) => f,
                    Err(e) => {
                        dev_err!(self.dev, "sks create_keybag : requête refusée par la porte ({}) : rien envoyé\n", why(&e));
                        return Err(EINVAL);
                    }
                };
                // Passcode du create_keybag (blob1) : J35PRB de 26 à 32, forme seule en 33 (`ckb_pass_ok`).
                if !ckb_pass_ok(req, &f.account[..f.account_len]) {
                    dev_err!(self.dev, "sks create_keybag : passcode refusé (test J35PRB attendu de 26 à 32, 6 caractères imprimables en 33) : rien envoyé\n");
                    return Err(EINVAL);
                }
                core.sks_ckb_req.copy_from_slice(req);
                core.sks_ckb = CkbPhase::ReqReady;
                dev_info!(self.dev, "sks create_keybag : requête acceptée (handle_y {:#018x}, nom de compte {} o, horodatage {} µs)\n", f.handle_y, f.account_len, f.fields.ts_us);
                self.cv.notify_all();
                return Ok(());
            }
            // copy_keybag (0x64) — après que get_capabilities est fait.
            if n == sks_keybag::COPY_LEN && core.sks_copy == CopyPhase::WaitReq {
                let f = match sks_keybag::check_copykeybag(req) {
                    Ok(f) => f,
                    Err(e) => {
                        dev_err!(self.dev, "sks copy_keybag : requête refusée par la porte ({}) : rien envoyé\n", why(&e));
                        return Err(EINVAL);
                    }
                };
                core.sks_copy_req.copy_from_slice(req);
                core.sks_copy = CopyPhase::ReqReady;
                dev_info!(self.dev, "sks copy_keybag : requête acceptée (handle_y {:#018x}, handle chargé {:#010x} placeholder, horodatage {} µs)\n", f.handle_y, f.loaded_handle, f.fields.ts_us);
                self.cv.notify_all();
                return Ok(());
            }
            // make_system_keybag (0x6c).
            if n == sks_keybag::MSKB_LEN && core.sks_mskb == MskbPhase::WaitReq {
                let f = match sks_keybag::check_mskb(req) {
                    Ok(f) => f,
                    Err(e) => {
                        dev_err!(self.dev, "sks make_system_keybag : requête refusée par la porte ({}) : rien envoyé\n", why(&e));
                        return Err(EINVAL);
                    }
                };
                core.sks_mskb_req.copy_from_slice(req);
                core.sks_mskb = MskbPhase::ReqReady;
                dev_info!(self.dev, "sks make_system_keybag : requête acceptée (handle_y {:#018x}, neg_uid {:#010x}, horodatage {} µs)\n", f.handle_y, f.neg_uid, f.fields.ts_us);
                self.cv.notify_all();
                return Ok(());
            }
            // J19-A2 (allow_sks=11) : change_secret (TAG 0x07) — routé par PHASE (longueur variable, et 0x6c collisionne
            // avec make_system). Ne devient WaitReq qu'APRÈS make_system → les branches ci-dessus ne s'appliquent plus.
            if (cs_level() || setpass_level()) && core.sks_cs == CsPhase::WaitReq {
                let f = match sks_keybag::check_change_secret(req) {
                    Ok(f) => f,
                    Err(e) => {
                        dev_err!(self.dev, "sks change_secret : requête refusée par la porte ({}) : rien envoyé\n", why(&e));
                        return Err(EINVAL);
                    }
                };
                core.sks_cs_req[..n].copy_from_slice(req);
                core.sks_cs_len = n;
                core.sks_cs = CsPhase::ReqReady;
                dev_info!(self.dev, "sks change_secret : requête acceptée ({} o ; handle {:#018x}, S {} o ; horodatage {} µs)\n", n, f.handle, f.new_len, f.fields.ts_us);
                self.cv.notify_all();
                return Ok(());
            }
            // J35 (allow_sks=26) : verify_secret SANS credential (0x7c) — ne devient WaitReq qu'APRÈS l'unlock. Porte de forme
            // + épinglage du passcode de test + cohérence (neg_uid, handle_y) avec le change_lock_state ACCEPTÉ. La trame
            // 0x8c (à jeton) est REFUSÉE à ce niveau (elle tombe dans le refus générique plus bas : longueur ≠ 0x7c).
            if vs_nocred(&core) && core.sks_vs == VsPhase::WaitReq {
                let f = match sks_keybag::check_verify_secret_nocred(req) {
                    Ok(f) => f,
                    Err(e) => {
                        dev_err!(self.dev, "sks verify_secret (J35, 0x7c) : requête refusée par la porte ({}) : rien envoyé\n", why(&e));
                        return Err(EINVAL);
                    }
                };
                let cls = match sks_keybag::check_change_lock_state(&core.sks_cls_req) {
                    Ok(c) => c,
                    Err(e) => {
                        dev_err!(self.dev, "sks verify_secret (J35) : change_lock_state de référence illisible ({}) : rien envoyé\n", why(&e));
                        return Err(EINVAL);
                    }
                };
                let Some(pass) = expected_pass(&core) else { return Err(EINVAL) };
                if let Err(e) = sks_keybag::check_j35_vs_against_cls(&cls, &f, &pass) {
                    dev_err!(self.dev, "sks verify_secret (J35) : forme refusée ({}) : rien envoyé\n", why(&e));
                    return Err(EINVAL);
                }
                core.sks_vs_req[..n].copy_from_slice(req);
                core.sks_vs_len = n;
                core.sks_vs = VsPhase::ReqReady;
                dev_info!(self.dev, "sks verify_secret (J35) : requête acceptée (0x7c, SANS credential ; handle_y {:#018x}, neg_uid {:#010x}, secret = passcode attendu, 6 o ; horodatage {} µs)\n", f.handle_y, f.neg_uid, f.fields.ts_us);
                self.cv.notify_all();
                return Ok(());
            }
            // J21 phase 1 (allow_sks=13) : verify_secret (TAG 0x21, fixe 0x8c) — ne devient WaitReq qu'APRÈS l'unlock.
            if (enroll_level() || setpass_level()) && !vs_nocred(&core) && core.sks_vs == VsPhase::WaitReq && n == sks_keybag::VS_LEN {
                let f = match sks_keybag::check_verify_secret(req) {
                    Ok(f) => f,
                    Err(e) => {
                        dev_err!(self.dev, "sks verify_secret : requête refusée par la porte ({}) : rien envoyé\n", why(&e));
                        return Err(EINVAL);
                    }
                };
                // J36 (allow_sks=27) : secret = passcode de test, credential = credential de test J36, neg_uid de l'uid 1000,
                // même neg_uid/handle_y que le change_lock_state ACCEPTÉ. Rien d'autre ne part. J37 (28) : même porte à
                // l'écriture (credential de test) ; la substitution éventuelle du handle scrd se fait à l'envoi.
                if enroll_gate_level() {
                    let cls = match sks_keybag::check_change_lock_state(&core.sks_cls_req) {
                        Ok(c) => c,
                        Err(e) => {
                            dev_err!(self.dev, "sks verify_secret (J36) : change_lock_state de référence illisible ({}) : rien envoyé\n", why(&e));
                            return Err(EINVAL);
                        }
                    };
                    let Some(pass) = expected_pass(&core) else { return Err(EINVAL) };
                    if let Err(e) = sks_keybag::check_j36_vs_against_cls(&cls, &f, &pass) {
                        dev_err!(self.dev, "sks verify_secret (J36) : requête refusée ({}) : rien envoyé\n", why(&e));
                        return Err(EINVAL);
                    }
                }
                core.sks_vs_req.copy_from_slice(req);
                core.sks_vs_len = sks_keybag::VS_LEN;
                core.sks_vs = VsPhase::ReqReady;
                dev_info!(self.dev, "sks verify_secret : requête acceptée (handle_y {:#018x}, neg_uid {:#010x}, secret 6 o, credential 16 o = notre jeton ; horodatage {} µs)\n", f.handle_y, f.neg_uid, f.fields.ts_us);
                self.cv.notify_all();
                return Ok(());
            }
            // J24 (allow_sks=15) : kc_wrap (TAG 0x08, fixe 0x90) — ne devient WaitReq qu'APRÈS l'unlock A1.
            if kcwrap_level() && core.sks_kcw == KcwPhase::WaitReq && n == sks_keybag::KCW_LEN {
                let f = match sks_keybag::check_kc_wrap(req) {
                    Ok(f) => f,
                    Err(e) => {
                        dev_err!(self.dev, "sks kc_wrap : requête refusée par la porte ({}) : rien envoyé\n", why(&e));
                        return Err(EINVAL);
                    }
                };
                core.sks_kcw_req.copy_from_slice(req);
                core.sks_kcw = KcwPhase::ReqReady;
                dev_info!(self.dev, "sks kc_wrap : requête acceptée (handle_y {:#018x}, neg_uid {:#010x}, keyclass {}, matière bio 32 o ; horodatage {} µs)\n", f.handle_y, f.neg_uid, f.keyclass, f.fields.ts_us);
                self.cv.notify_all();
                return Ok(());
            }
            // J19 (allow_sks=10/11) : change_lock_state (TAG 0x04, cible 0) — routé par PHASE (longueur variable).
            if sks_unlock_level() && core.sks_cls == ClsPhase::WaitReq {
                let f = match sks_keybag::check_change_lock_state(req) {
                    Ok(f) => f,
                    Err(e) => {
                        dev_err!(self.dev, "sks change_lock_state : requête refusée par la porte ({}) : rien envoyé\n", why(&e));
                        return Err(EINVAL);
                    }
                };
                // Même passcode que le blob1 du create_keybag (`expected_pass`).
                if pinned_pass_level() && expected_pass(&core).as_ref().map(|p| &p[..]) != Some(&f.account[..f.account_len]) {
                    dev_err!(self.dev, "sks change_lock_state : passcode != celui attendu (create_keybag de la session) : rien envoyé\n");
                    return Err(EINVAL);
                }
                core.sks_cls_req[..n].copy_from_slice(req);
                core.sks_cls_len = n;
                core.sks_cls = ClsPhase::ReqReady;
                dev_info!(self.dev, "sks change_lock_state : requête acceptée ({} o ; handle_y {:#018x}, neg_uid {:#010x} = handle keybag, cible 0 = UNLOCK, blob short name {} o ; horodatage {} µs)\n", n, f.handle_y, f.neg_uid, f.account_len, f.fields.ts_us);
                self.cv.notify_all();
                return Ok(());
            }
            // J29 (allow_sks=19) : load_keybag d'import (TAG 0x03, longueur variable) — routé par PHASE. Ne devient WaitReq
            // qu'APRÈS set_env. Longueur et contenu validés par `check_import_frame` (en-tête reconstruit, escrow verbatim).
            if import_level() && core.sks_imp_lkb == ImpLkbPhase::WaitReq {
                let f = match sks_keybag::check_import_frame(req) {
                    Ok(f) => f,
                    Err(e) => {
                        dev_err!(self.dev, "sks load_keybag (import) : requête refusée par la porte ({}) : rien envoyé\n", why(&e));
                        return Err(EINVAL);
                    }
                };
                core.sks_imp_lkb_req[..n].copy_from_slice(req);
                core.sks_imp_lkb_len = n;
                core.sks_imp_lkb = ImpLkbPhase::ReqReady;
                dev_info!(self.dev, "sks load_keybag (import) : requête acceptée ({} o ; handle_y {:#018x}, blob keybag {:#x} o ; horodatage {} µs)\n", n, f.handle_y, f.blob_len, f.fields.ts_us);
                self.cv.notify_all();
                return Ok(());
            }
            // J29 : fv_unwrap_vek (TAG 0x41, longueur variable) — routé par PHASE. Ne devient WaitReq qu'APRÈS load_keybag.
            if import_level() && core.sks_fv == FvPhase::WaitReq {
                let f = match sks_keybag::check_import_frame(req) {
                    Ok(f) => f,
                    Err(e) => {
                        dev_err!(self.dev, "sks fv_unwrap_vek : requête refusée par la porte ({}) : rien envoyé\n", why(&e));
                        return Err(EINVAL);
                    }
                };
                core.sks_fv_req[..n].copy_from_slice(req);
                core.sks_fv_len = n;
                core.sks_fv = FvPhase::ReqReady;
                dev_info!(self.dev, "sks fv_unwrap_vek : requête acceptée ({} o ; handle_y {:#018x} placeholder, escrow VEK/KEK {:#x} o ; horodatage {} µs)\n", n, f.handle_y, f.blob_len, f.fields.ts_us);
                self.cv.notify_all();
                return Ok(());
            }
            // allow_sks=23 : unwrap_media_key (TAG 0x32, trame FIXE 0x94) — routé par PHASE. Ne devient WaitReq qu'APRÈS set_env.
            // Longueur et contenu validés par `check_media_frame` (en-tête reconstruit, media-key enveloppée verbatim).
            if mediakey_level() && core.sks_media == MediaPhase::WaitReq {
                let f = match sks_keybag::check_media_frame(req) {
                    Ok(f) => f,
                    Err(e) => {
                        dev_err!(self.dev, "sks unwrap_media_key : requête refusée par la porte ({}) : rien envoyé\n", why(&e));
                        return Err(EINVAL);
                    }
                };
                core.sks_media_req.copy_from_slice(req);
                core.sks_media = MediaPhase::ReqReady;
                dev_info!(self.dev, "sks unwrap_media_key : requête acceptée ({} o ; handle_y {:#018x}, media-key enveloppée {:#x} o ; horodatage {} µs)\n", n, f.handle_y, f.blob_len, f.fields.ts_us);
                self.cv.notify_all();
                return Ok(());
            }
            // allow_sks=25 (match_variant bit4) : la trame COURANTE de la chaîne keybag — routée par PHASE (longueurs
            // 0x630/0x6c/0x64/0x6c/0x7c), validée par `check_kbc_frame` pour le rang attendu (ordre imposé, uid 501
            // épinglé, u64 @0x58 identique à la 1re trame, handle @0x60 = placeholder 0). Ne devient WaitReq qu'APRÈS le 0x71.
            if kbchain_enabled() && core.kbc == KbcPhase::WaitReq {
                let idx = core.kbc_idx;
                let session = if idx == 0 { None } else { core.kbc_y };
                let f = match sks_keybag::check_kbc_frame(idx, req, match_uid(), session, None) {
                    Ok(f) => f,
                    Err(e) => {
                        dev_err!(self.dev, "sks chaîne keybag #{} : requête refusée par la porte ({}) : rien envoyé\n", idx, why(&e));
                        return Err(EINVAL);
                    }
                };
                // J44 : le blob du device_state_transition (le passcode natif) : forme seule. Aucune autre trame de ce
                // niveau ne le porte, le noyau ne peut donc pas dire si c'est le bon ; `sepd serve` contrôle avant que le
                // fichier du passcode va avec l'enrôlement (identifiant du MANIFEST). Jamais journalisé.
                if j42b_level() && idx == sks_keybag::KBC_STEPS - 1 {
                    let form = sks_keybag::check_native_passcode(&req[sks_keybag::KBC_DST_FIXED..sks_keybag::KBC_DST_FIXED + f.blob_len]);
                    if let Err(e) = form {
                        dev_err!(self.dev, "sks chaîne keybag #{} : {} : rien envoyé\n", idx, why(&e));
                        return Err(EINVAL);
                    }
                }
                core.kbc_req[..n].copy_from_slice(req);
                core.kbc_len = n;
                core.kbc = KbcPhase::ReqReady;
                dev_info!(self.dev, "sks chaîne keybag #{} {} : requête acceptée ({:#x} o ; u64 @0x58 {:#018x} ; horodatage {} µs ; corps NON journalisé)\n", idx, sks_keybag::KBC_NAMES[idx], n, f.session_y, f.fields.ts_us);
                self.cv.notify_all();
                return Ok(());
            }
            // allow_sks=25 avec chaîne keybag : un corps 0x32 arrivé alors que l'étape media-key est close (0x32 SAUTÉ
            // ou déjà joué) n'est plus attendu — EALREADY, comme en 24 — même si la chaîne, elle, reste à venir.
            if kbchain_enabled() && n == sks_keybag::MK_LEN && core.sks_media == MediaPhase::Done {
                return Err(EALREADY);
            }
            // Aucune phase n'attend cette écriture : voie finie (EALREADY) ou encore en route (EAGAIN). La phase finale est
            // make_system (J16) ou change_lock_state (J19) ou fv_unwrap_vek (J29) ou la chaîne keybag (mk25).
            let finished = if kbchain_enabled() {
                core.kbc_done
            } else if mediakey_level() { core.sks_media == MediaPhase::Done } else if import_level() { core.sks_fv == FvPhase::Done } else if roundtrip_level() { core.sks_kcu == KcuPhase::Done } else if kcwrap_level() { core.sks_kcw == KcwPhase::Done } else if j37_level() { core.j37_done } else if enroll_level() || setpass_level() { core.sks_vs == VsPhase::Done } else if sks_unlock_level() { core.sks_cls == ClsPhase::Done } else { core.sks_mskb == MskbPhase::Done };
            if finished {
                Err(EALREADY)
            } else {
                Err(EAGAIN)
            }
        }

        /// J12 : écriture de /dev/sep_sks (load_keybag 0x74 puis make_system_keybag chaîné 0x84 ; la phase du fil du
        /// probe les distingue, et les longueurs diffèrent de toute façon). Acceptée seulement dans la bonne `WaitReq`,
        /// après contrôle complet ; refus de la porte = rien envoyé, pas de Halted. EAGAIN tant qu'aucune n'est attendue ;
        /// EALREADY une fois la voie finie.
        fn sks_submit_loadkeybag(&self, req: &[u8]) -> Result {
            let mut core = self.core.lock();
            if core.state != State::Running {
                return Err(EIO);
            }
            if param_allow_sks() != 7 {
                return Err(EINVAL);
            }
            if core.sks_lkb == LkbPhase::WaitReq {
                let f = match sks_keybag::check_loadkeybag(req) {
                    Ok(f) => f,
                    Err(e) => {
                        dev_err!(self.dev, "sks load_keybag : requête refusée par la porte ({}) : rien envoyé\n", why(&e));
                        return Err(EINVAL);
                    }
                };
                core.sks_lkb_req.copy_from_slice(req);
                core.sks_lkb = LkbPhase::ReqReady;
                dev_info!(self.dev, "sks load_keybag : requête acceptée (handle_y {:#018x}, uuid[0..4]={:02x}{:02x}{:02x}{:02x}…, horodatage {} µs)\n", f.handle_y, f.uuid[0], f.uuid[1], f.uuid[2], f.uuid[3], f.fields.ts_us);
                self.cv.notify_all();
                return Ok(());
            }
            if core.sks_mskb == MskbPhase::WaitReq {
                let f = match sks_keybag::check_mskb(req) {
                    Ok(f) => f,
                    Err(e) => {
                        dev_err!(self.dev, "sks make_system_keybag : requête refusée par la porte ({}) : rien envoyé\n", why(&e));
                        return Err(EINVAL);
                    }
                };
                core.sks_mskb_req.copy_from_slice(req);
                core.sks_mskb = MskbPhase::ReqReady;
                dev_info!(self.dev, "sks make_system_keybag : requête acceptée (handle_y {:#018x}, neg_uid {:#010x}, horodatage {} µs)\n", f.handle_y, f.neg_uid, f.fields.ts_us);
                self.cv.notify_all();
                return Ok(());
            }
            if core.sks_mskb == MskbPhase::Done {
                Err(EALREADY)
            } else {
                Err(EAGAIN)
            }
        }

        /// Une commande du relais (`write` de /dev/sep_sbio, contexte processus) : contrôle (ordre, longueur exacte,
        /// charge fixe, niveau `allow_sbio_params`), gt_packet dans A8, `> fc`, puis pour 0x5b seulement les fragments
        /// suivants (`> fd`, chacun après le `< fe` du SEP), puis attente des fragments de la réponse (`> fe` demandés
        /// par le work), 6 s par mot attendu. Toute incohérence, délai ou signal → Halted.
        fn relay_cmd(&self, op: u8, payload: &[u8]) -> Result {
            let mut core = self.core.lock();
            if core.state != State::Running || core.sbio != SbioPhase::Relay {
                return Err(EIO);
            }
            if core.relay.txn.is_some() || core.relay.reply.is_some() {
                // Réponse précédente pas encore lue : le relais est strictement en lockstep.
                return Err(EBUSY);
            }
            if core.relay.listen {
                // Écoute (après le 0x03) : plus aucune commande, sans Halted (rien n'est envoyé).
                dev_err!(self.dev, "sbio écoute : commande {:#04x} refusée (plus aucun envoi après le 0x03)\n", op);
                return Err(EPERM);
            }
            // J31 : une fois la 2e passe finie (next >= LIMIT_PASS2) et allow_catacomb=1, la porte catacombe admet
            // UNIQUEMENT les 0x6d LoadCatacomb (frag_in), dans l'ordre, structure LTFC pinée ; tout le reste est
            // refusé (fail-closed). Sinon, la porte habituelle (relais capteur / bio).
            // Étape 2 : une fois les 2 imports catacombe acquittés (cat_done >= CATACOMB_IMPORTS) et allow_sbio_match=1,
            // la porte de match admet UNIQUEMENT la passe ordonnée MATCH_SEQUENCE (fail-closed). Elle a priorité sur la
            // porte catacombe (qui n'admet plus rien après les 2 imports de toute façon).
            // J32 (allow_sks=21) : la passe de match ne doit démarrer qu'APRÈS le déverrouillage natif DIFFÉRÉ. Une fois
            // les deux imports catacombe faits, si l'unlock n'est pas encore terminé, ATTENDRE (en bloquant l'écriture de
            // sbiod DANS le noyau, exactement comme une transaction du relais) que `run_keystore_deferred` pose
            // `sks_cls == Done`. Attente bornée : si l'unlock échoue/traîne, run_keystore_deferred Halt → on sort en EIO.
            // Pour 10/17/20, sks_cls est déjà Done (l'unlock a eu lieu AVANT le 0x73) : cette attente ne les concerne pas.
            if defer_keystore() && param_allow_sbio_match() != 0 && core.relay.cat_done >= sbio_gate::CATACOMB_IMPORTS {
                let t0 = Instant::<Monotonic>::now();
                // 21 attend `sks_cls == Done` (unlock) ; 22 attend `sks_fv == Done` (import load_keybag+fv_unwrap) ; 24
                // attend `sks_media == Done` (getcap/set_env/[0x32]) — ce qui ordonne aussi le 0x71 APRÈS T1.
                while !(if mediakey_level() {
                    // 24/25 : de plus, T1 doit avoir été échantillonné AVANT que le 0x71 (ou la passe) ne parte.
                    core.sks_media == MediaPhase::Done && (!bit2_match_level() || core.bit2_t1_done)
                } else if import_level() {
                    core.sks_fv == FvPhase::Done
                } else {
                    core.sks_cls == ClsPhase::Done
                }) {
                    if core.state != State::Running {
                        return Err(EIO);
                    }
                    if t0.elapsed().as_millis() >= SBIO_WAIT_MAX_MS {
                        self.halt(&mut core, "chaîne EP 0x12 différée non terminée : passe de match refusée", None);
                        return Err(ETIMEDOUT);
                    }
                    if let CondVarTimeoutResult::Signal { .. } = self.cv.wait_interruptible_timeout(&mut core, msecs_to_jiffies(SBIO_POLL_MS)) {
                        self.halt(&mut core, "J32 : signal pendant l'attente de l'unlock différé", None);
                        return Err(EINTR);
                    }
                }
            }
            // J36 (allow_sks=27) : après la 2e passe, la seule commande admise est le 0x03 (porte bio level 3). Elle attend ICI
            // (verrou relâché) la fin de la chaîne EP 0x12 différée, puis n'est admise QUE si le change_lock_state a rendu sa
            // notification de déverrouillage ET si le verify_secret 0x8c (même credential) a rendu PARAM 0. Sinon : rien
            // n'est envoyé (EPERM), écoute seule, pas de Halted (les verdicts EP 0x12 restent lisibles).
            let j41_on = core.relay.j41.is_some();
            if enroll_gate_level() && !j41_on && core.relay.next >= sbio_gate::LIMIT_PASS2 + j39_pre() {
                let t0 = Instant::<Monotonic>::now();
                // J37 : la chaîne compte DEUX verify_secret (sks_vs repasse par Done entre les deux) : attendre `j37_done`.
                while !(if j37_level() { core.j37_done } else { core.sks_vs == VsPhase::Done }) {
                    if core.state != State::Running {
                        return Err(EIO);
                    }
                    if t0.elapsed().as_millis() >= 2 * SBIO_WAIT_MAX_MS {
                        self.halt(&mut core, "J36 : chaîne EP 0x12 différée non terminée : 0x03 jamais envoyé", None);
                        return Err(ETIMEDOUT);
                    }
                    if let CondVarTimeoutResult::Signal { .. } = self.cv.wait_interruptible_timeout(&mut core, msecs_to_jiffies(SBIO_POLL_MS)) {
                        self.halt(&mut core, "J36 : signal pendant l'attente de la chaîne EP 0x12", None);
                        return Err(EINTR);
                    }
                }
                let vs_ok = if j37_level() {
                    core.j37_vs2_ok
                } else {
                    core.sks_vs_reply.is_some_and(|r| {
                        let w = Word::decode(r);
                        w.tag == sks_keybag::VS_REPLY_TAG && sks_keybag::reply_word(&w).status == 0
                    })
                };
                if !vs_ok || core.sks_cls_unlock.is_none() {
                    dev_err!(self.dev, "VERDICT sbio 0x03 (J36) : NON ENVOYÉ — prérequis EP 0x12 absent (déverrouillage {}, verify_secret 0x8c PARAM 0 {}) ; écoute seule, pas de Halted\n",
                             if core.sks_cls_unlock.is_some() { "oui" } else { "NON" }, if vs_ok { "oui" } else { "NON" });
                    core.relay.listen = true;
                    return Err(EPERM);
                }
                if j40_level() && !self.j40_wait_acked(&mut core, false) {
                    dev_err!(self.dev, "VERDICT sbio 0x03 (J40) : NON ENVOYÉ — {} SAVE remis au démon, {} acquitté(s) en {} ms ({} requête(s) 0x13 chez le démon) ; écoute seule, pas de Halted\n",
                             core.save_seen, core.nsave, J40_ACK_SETTLE_MS, core.n_pend);
                    if core.state != State::Running {
                        return Err(EIO);
                    }
                    core.relay.listen = true;
                    return Err(EPERM);
                }
                if j40_level() {
                    dev_warn!(self.dev, "J40 : avant le 0x03 : {} SAVE remis au démon, {} acquitté(s) (persistés AVANT l'ACK), budget {}\n", core.save_seen, core.nsave, j40_budget());
                }
                dev_warn!(self.dev, "{} : verify_secret 0x8c PARAM 0 lu ; 0x03 (uid 1000, {}) admis ; {} SAVE xART différé(s) en attente à cet instant\n",
                          if j37_level() { "J37" } else { "J36" },
                          if core.j37_handle.is_some() { "credential = handle scrd CAVIARDÉ, substitué par le noyau" } else { "credential de test J36" },
                          core.save_deferred);
            }
            // allow_sks=24 : UN 0x71 LoadBioLockoutRecord admis entre la chaîne EP 0x12 différée (attendue ci-dessus) et la
            // 1re étape de la passe de match, SEULEMENT si bit2_steps bit1 ; hors de cette fenêtre, un 0x71 tombe dans la
            // porte de match (qui le refuse → Halted). Sans bit1, un 0x71 est refusé ici même (Halted).
            let bl_window = bit2_match_level()
                && param_allow_sbio_match() != 0
                && core.relay.cat_done >= sbio_gate::CATACOMB_IMPORTS
                && core.relay.match_next == 0
                && !core.relay.bl_done
                && op == sbio_gate::OP_LOAD_BIOLOCKOUT;
            if bl_window && !biolockout_step_enabled() {
                dev_err!(self.dev, "sbio relais : 0x71 LoadBioLockoutRecord refusé (bit2_steps bit1=0)\n");
                self.halt(&mut core, "0x71 non autorisé par bit2_steps", None);
                return Err(EPERM);
            }
            // X2-C : hors de la fenêtre d'une des deux passes prévues, plus rien ne part. Avant toute porte qui change d'état.
            let x2c_on = x2c_level() && !bl_window && param_allow_sbio_match() != 0 && core.relay.cat_done >= sbio_gate::CATACOMB_IMPORTS;
            if x2c_on {
                self.x2c_pass_ok(&mut core, op)?;
            }
            // mk28 (`multi_pass`) : une fois le verdict de la passe courante journalisé, on est en FIN DE PASSE. Un 0x23
            // y demande la passe SUIVANTE : admis seulement si `check_next_pass` l'accepte (plafond match_passes, fin de
            // passe complète, lockState uid 501 en 0x02xx sans bit de verrouillage bio), sinon REFUSÉ sans rien envoyer
            // et sans Halted (refus définitif). Tout autre mot passe par `check_pass_tail`.
            let multi = multi_pass() && param_allow_sbio_match() != 0 && core.relay.cat_done >= sbio_gate::CATACOMB_IMPORTS;
            let mut tail_cmd = multi && core.relay.pass_verdict;
            if tail_cmd && op == sbio_gate::OP_ASYNC_CAPTURE {
                let asked = core.relay.pass_no + 1;
                let refused = if core.relay.passes_closed {
                    Some("passes déjà fermées (raison journalisée plus haut)")
                } else {
                    sbio_gate::check_next_pass(&match_variant(), param_match_passes(), core.relay.pass_no, core.relay.tail, core.relay.lock501).err()
                };
                if let Some(why) = refused {
                    core.relay.passes_closed = true;
                    dev_err!(self.dev, "PASSE {}/{} REFUSÉE, rien envoyé (pas de Halted) : {} ; lockState uid du match {:04x?} ; plus aucune passe de match dans cette session\n", asked, param_match_passes(), why, core.relay.lock501);
                    return Err(EPERM);
                }
                // Passe suivante admise : la porte de match repart du rang 0, la fin de passe est refermée.
                // Les trois verrous « une passe » redeviennent des drapeaux PAR PASSE : rang de la porte de match, fenêtre
                // du verdict (pass_verdict remplace verdict_logged ici), 0x70 (bit TAIL_70 de `tail` ; sb_done suit).
                core.relay.match_next = 0;
                core.relay.pass_verdict = false;
                core.relay.sb_done = false;
                core.relay.tail = 0;
                core.relay.tag03 = false;
                tail_cmd = false;
            }
            // Fin de passe macOS : le 0x21 ne part qu'après la notification < TAG 0x03 (résultat des bg ops ouvertes par
            // le 0x22). On l'attend ici, verrou relâché ; sans elle : EAGAIN, rien envoyé, pas de Halted.
            if tail_cmd && op == sbio_gate::OP_BGOPS_RESULT && match_variant().tail_macos && core.relay.tail & sbio_gate::TAIL_22 != 0 && !core.relay.tag03 {
                let t0 = Instant::<Monotonic>::now();
                while !core.relay.tag03 && t0.elapsed().as_millis() < BGOPS_WAIT_MS {
                    if core.state != State::Running {
                        return Err(EIO);
                    }
                    if let CondVarTimeoutResult::Signal { .. } = self.cv.wait_interruptible_timeout(&mut core, msecs_to_jiffies(SBIO_POLL_MS)) {
                        return Err(EINTR);
                    }
                }
                if !core.relay.tag03 {
                    dev_warn!(self.dev, "PASSE {}/{} : 0x21 NON émis : aucune notification < TAG 0x03 en {} ms après le 0x22 (rien envoyé, pas de Halted)\n", core.relay.pass_no, param_match_passes(), BGOPS_WAIT_MS);
                    return Err(EAGAIN);
                }
            }
            // mk27 (xart_save_policy=2 + match_variant bit5) : UN 0x70 SaveBioLockoutRecord, seulement APRÈS qu'une
            // réponse au 0x09 a été résumée dans dmesg (« VERDICT 0x09 »). Hors de cette fenêtre, un 0x70 tombe dans la
            // porte de match, qui le refuse (Halted).
            let sb_window = !multi
                && ack_epoch()
                && match_variant().play_70
                && param_allow_sbio_match() != 0
                && core.verdict_logged != 0
                && op == sbio_gate::OP_SAVE_BIOLOCKOUT;
            let match_mode = !bl_window && !sb_window && !tail_cmd && param_allow_sbio_match() != 0 && core.relay.cat_done >= sbio_gate::CATACOMB_IMPORTS;
            // X2-A (allow_sks=35) : aucune passe de match, rien envoyé, pas de Halted (xART reste servi).
            if match_mode && x2a_level() {
                dev_err!(self.dev, "sbio relais : commande {:#04x} REFUSÉE, rien envoyé : pas de passe de match en allow_sks=35 (X2-A)\n", op);
                return Err(EPERM);
            }
            // X2-B (allow_sks=36) : de même. Les 0x33 / 0x36 partent de /dev/sep_x2 (`x2b_query`), jamais d'ici.
            if match_mode && x2b_level() {
                dev_err!(self.dev, "sbio relais : commande {:#04x} REFUSÉE, rien envoyé : pas de passe de match en allow_sks=36 (X2-B)\n", op);
                return Err(EPERM);
            }
            // mk30 : `0x22` de reprise après une image refusée au `0x07` (VU macOS 13.5 ×15 : `0x07` → `0x22` → `0x23`).
            // Admis seulement par `check_retry_bgops` (juste après le `0x07`, image `Retry`, vide) ; sinon Halted.
            let retry22 = match_mode && multi && mk25_level() && op == sbio_gate::OP_BGOPS_ENABLE;
            // mk30 : le `0x23` qui suit une reprise ouvre une passe : plafond match_passes et lockState comme la passe
            // suivante d'après verdict ; refus = rien envoyé, pas de Halted, plus aucune passe.
            if match_mode && multi && op == sbio_gate::OP_ASYNC_CAPTURE && core.relay.retried {
                let refused = if core.relay.passes_closed {
                    Some("passes déjà fermées (raison journalisée plus haut)")
                } else {
                    sbio_gate::check_retry_pass(param_match_passes(), core.relay.pass_no, core.relay.lock501).err()
                };
                if let Some(why) = refused {
                    core.relay.passes_closed = true;
                    dev_err!(self.dev, "PASSE {}/{} (après reprise) REFUSÉE, rien envoyé (pas de Halted) : {} ; lockState uid du match {:04x?} ; plus aucune passe de match dans cette session\n", core.relay.pass_no + 1, param_match_passes(), why, core.relay.lock501);
                    return Err(EPERM);
                }
                core.relay.retried = false;
            }
            // allow_sks=25 (match_variant bit4) : la passe de match ne démarre qu'une fois la chaîne keybag close, et
            // SEULEMENT si ses 5 trames ont été ACCEPTÉES. Sinon la commande est REFUSÉE sans rien envoyer (fail-closed ;
            // pas de Halted : les verdicts de la chaîne restent lisibles sur /dev/sep_sks).
            if match_mode && kbchain_enabled() {
                let t0 = Instant::<Monotonic>::now();
                while !core.kbc_done {
                    if core.state != State::Running {
                        return Err(EIO);
                    }
                    if t0.elapsed().as_millis() >= 2 * SBIO_WAIT_MAX_MS {
                        self.halt(&mut core, "chaîne keybag non terminée : passe de match refusée", None);
                        return Err(ETIMEDOUT);
                    }
                    if let CondVarTimeoutResult::Signal { .. } = self.cv.wait_interruptible_timeout(&mut core, msecs_to_jiffies(SBIO_POLL_MS)) {
                        self.halt(&mut core, "signal pendant l'attente de la chaîne keybag", None);
                        return Err(EINTR);
                    }
                }
                if core.kbc_ok != sks_keybag::KBC_STEPS {
                    dev_err!(self.dev, "sbio relais : commande {:#04x} REFUSÉE, rien envoyé : chaîne keybag arrêtée à {}/{} trames (fail-closed, pas de passe de match)\n", op, core.kbc_ok, sks_keybag::KBC_STEPS);
                    return Err(EPERM);
                }
            }
            // J41 : un 0x23 (nouvelle capture / nouvelle passe) que la porte refuse (budget de captures ou de passes, lockState
            // uid 1000 absent ou verrouillé) n'est PAS envoyé et ne provoque pas de Halted : seul le 0x0b de clôture reste.
            if let Some(g) = core.relay.j41.as_ref() {
                if op == sbio_gate::OP_ASYNC_CAPTURE && g.rank == 0 {
                    if let Err(e) = g.admit(op, payload, core.relay.lock1000) {
                        dev_err!(self.dev, "J41 : 0x23 REFUSÉ, rien envoyé (pas de Halted) : {:?} ; phase {:?}, {} capture(s), {} passe(s), lockState uid 1000 {:04x?}\n",
                                 e, g.phase, g.attempts, g.passes, core.relay.lock1000);
                        return Err(EPERM);
                    }
                }
            }
            let catacomb = !bl_window && !match_mode && !tail_cmd && param_allow_catacomb() != 0 && core.relay.next >= sbio_gate::LIMIT_PASS2;
            let mut tail_bit = 0u8;
            let gated = if tail_cmd {
                sbio_gate::check_pass_tail(&match_variant(), core.relay.tail, core.relay.tag03, op, payload).map(|(s, bit)| {
                    tail_bit = bit;
                    s
                })
            } else if sb_window {
                sbio_gate::check_save_biolockout(core.relay.sb_done, op, payload)
            } else if bl_window {
                sbio_gate::check_biolockout(core.relay.bl_done, op, payload)
            } else if retry22 {
                sbio_gate::check_retry_bgops(core.relay.match_next, core.relay.img, op, payload)
            } else if match_mode && mk25_level() {
                // allow_sks=25 : 0x06 EXACTEMENT de la forme déclarée par match_variant (token-less), 0x28 sauté si bit3.
                // mk30 : 0x28 / 0x09 seulement après un 0x07 exploitable (`check_match_img`).
                sbio_gate::check_match_v(core.relay.match_next, op, payload, match_uid(), &match_variant())
                    .and_then(|s| sbio_gate::check_match_img(op, core.relay.img).map(|()| s))
            } else if match_mode {
                sbio_gate::check_match(core.relay.match_next, op, payload)
            } else if catacomb {
                // J42b : le 2e import est la catacombe de l'uid natif 1000 (exportée par J42a), rien d'autre.
                sbio_gate::check_catacomb(core.relay.cat_done, op, payload).and_then(|s| {
                    if j42b_level() && core.relay.cat_done == 1 && sbio_gate::catacomb_uid(payload).ok() != Some(sbio_gate::J36_ENROLL_UID) {
                        Err(crate::Error::Unexpected("J42b : 2e import catacombe d'un autre uid que 1000"))
                    } else {
                        Ok(s)
                    }
                })
            } else if let Some(g) = core.relay.j41.as_ref() {
                // J41 : après l'ACK du 0x03, SEULE la porte d'enrôlement (sbio_gate::J41Gate) admet ; lockState uid 1000.
                g.admit(op, payload, core.relay.lock1000)
            } else if j39_level() && core.relay.next >= sbio_gate::LIMIT_PASS2 {
                // J39 : 0x6b, 0x2d(-1), 0x6b, puis le 0x03 (bio level 3), dans cet ordre, rien d'autre.
                sbio_gate::check_j39(core.relay.next - sbio_gate::LIMIT_PASS2, op, payload)
            } else {
                sbio_gate::check_next(core.relay.next, relay_limit(), param_sbio_bio(), op, payload)
            };
            let step = match gated {
                Ok(s) => s,
                Err(e) => {
                    dev_err!(self.dev, "sbio relais : commande {:#04x} ({} o) refusée à l'étape {} (catacombe={})\n", op, payload.len(), core.relay.next, catacomb as u32);
                    self.halt(&mut core, why(&e), None);
                    return Err(EINVAL);
                }
            };
            if bl_window {
                // mk29 : référence du jalon T2 (la notification lockState qui suit CE 0x71).
                core.relay.bl_lock_n = core.relay.lock501_n;
            }
            // J37 : le 0x03 a passé la porte avec le credential de test J36 (écrit par sbiod) ; si le 0x8c accepté portait
            // le handle scrd, le noyau le SUBSTITUE ici (même 16 o que le 0x8c, VU macOS 003319 → 003329), re-contrôlé.
            let spliced: [u8; sbio_gate::ENROLL_INDATA_LEN];
            let payload: &[u8] = match (j37_level() && core::ptr::eq(step, &sbio_gate::ENROLL_GATE), core.j37_handle) {
                (true, Some(h)) => match sbio_gate::with_enroll_token(payload, &h) {
                    Ok(b) => {
                        spliced = b;
                        &spliced
                    }
                    Err(e) => {
                        self.halt(&mut core, why(&e), None);
                        return Err(EINVAL);
                    }
                },
                _ => payload,
            };
            let frags_in = sbio_gate::cmd_frags(step, payload.len());
            if x2c_on {
                // `core` a pu être relâché depuis le premier contrôle (attente du TAG 0x03).
                self.x2c_pass_ok(&mut core, op)?;
            }
            if x2c_on && op == sbio_gate::OP_IMG_PARAMS {
                self.x2c_params(&mut core, payload)?;
            } else if self.write_a8(&mut core, step, payload, 0).is_err() {
                return Err(EIO);
            }
            // mk28 : un 0x23 admis par la porte de match ouvre une passe (rang journalisé, compteurs de SAVE relevés).
            if multi && match_mode && op == sbio_gate::OP_ASYNC_CAPTURE {
                core.relay.pass_no += 1;
                core.relay.img = None;
                core.relay.pass_save0 = (core.save_seen, core.nsave);
                core.relay.tag03 = false;
                dev_warn!(self.dev, "PASSE {}/{} : 0x23 admis ; lockState uid du match {:04x?} ; {} SAVE reçu(s), {} acquitté(s) jusqu'ici (budget {})\n", core.relay.pass_no, param_match_passes(), core.relay.lock501, core.save_seen, core.nsave, save_budget_live(core.relay.pass_no));
            }
            let w = Word::new(EP_SBIO, GT_TAG_CMD, op, 0, 0);
            if core.relay.counter.check(&Msg::new(0, Dir::ToSep, w)).is_err() {
                self.halt(&mut core, "sbio : compteur GT faux à l'envoi", None);
                return Err(EIO);
            }
            // A 0x03 (E-ENROLL-START all-zero, OR the J26 faithful enroll probe): its reply is taken raw by
            // `on_bio_answer`, never reassembled as a normal relay reply.
            let bio = core::ptr::eq(step, &sbio_gate::ENROLL_START) || core::ptr::eq(step, &sbio_gate::ENROLL_PROBE) || core::ptr::eq(step, &sbio_gate::ENROLL_GATE);
            core.relay.buf.clear();
            core.relay.txn = Some(Txn {
                step, sent: false, frags_in, sent_in: 0, want_next: false, want_more: false, done: false, total: None,
                got: 0, nfrag: 0, nfd: 0, last: w, bio,
            });
            if bio {
                let kind = match param_sbio_bio() {
                    3 if j37_level() && core.j37_handle.is_some() => "J37 : 68 o fidèles, uid 1000 + handle scrd CAVIARDÉ = blob#2 du verify_secret 0x8c accepté",
                    3 => "J36/J37 : 68 o fidèles, uid 1000 + credential de test J36 = blob#2 du verify_secret 0x8c accepté",
                    2 => "68 o fidèles : uid + CredentialSet SONDE marquée",
                    _ => "68 o à zéro",
                };
                dev_warn!(self.dev, "sbio E-ENROLL-START : envoi du 0x03 commandStartEnroll (allow_sbio_bio={}, {}), une seule fois\n", param_sbio_bio(), kind);
            }
            dev_info!(self.dev, "sbio relais > {} ({:#04x}) : charge {} o en {} fragment(s), tête {:02x?}\n",
                      step.name, op, payload.len(), frags_in, &payload[..payload.len().min(if op == sbio_gate::OP_TEMPLATE_TOPOLOGY { 4 } else { 8 })]);
            dma_wmb();
            self.send_running(&mut core, w, "sbio relais (fc)")?;
            if x2c_on {
                if let Some(x) = core.x2c.as_mut() {
                    x.gate.pass_sent(op);
                }
            }
            if let Some(t) = core.relay.txn.as_mut() {
                t.sent = true;
                t.sent_in = 1;
            }
            // xart_save_policy=2 : le 0x09 attend un SAVE USER-xART acquitté par le démon avant de rendre son verdict.
            let verdict_wait = ack_epoch() && match_mode && op == sbio_gate::OP_HANDLE_MATCH;
            // Le 0x70 d'après verdict : envoyé une seule fois, et lui aussi rendu sous macOS après l'ACK d'un SAVE USER.
            // mk28 : mot de fin de passe envoyé (au plus une fois par passe) ; le 0x21 consomme la notification TAG 0x03.
            if tail_cmd {
                core.relay.tail |= tail_bit;
                if tail_bit == sbio_gate::TAIL_21 {
                    core.relay.tag03 = false;
                }
                dev_info!(self.dev, "PASSE {}/{} fin de passe : {:#04x} envoyé (mots déjà envoyés : masque {:#04x})\n", core.relay.pass_no, param_match_passes(), op, core.relay.tail);
            }
            let sb_window = sb_window || (tail_cmd && tail_bit == sbio_gate::TAIL_70);
            if sb_window {
                core.relay.sb_done = true;
                dev_warn!(self.dev, "sbio relais : 0x70 SaveBioLockoutRecord APRÈS le verdict (déjà journalisé) ; un échec ici ne change pas le verdict\n");
            }
            // J41 : 0x08 et 0x09 peuvent attendre un SAVE acquitté par le démon (comme le 0x09 de mk27) : délai du verdict.
            let j41_slow = core.relay.j41.is_some() && (op == sbio_gate::OP_HANDLE_ENROLL || op == sbio_gate::OP_HANDLE_MATCH || sbio_gate::is_j42a_step(step));
            let reply_ms = if verdict_wait || sb_window || j41_slow { RELAY_VERDICT_TIMEOUT_MS } else { RELAY_REPLY_TIMEOUT_MS };
            if verdict_wait {
                dev_info!(self.dev, "sbio relais : 0x09 envoyé, attente du verdict jusqu'à {} ms par mot (xart_save_policy=2 ; {} SAVE acquitté(s) jusqu'ici)\n", reply_ms, core.nsave);
            }
            let mut left = msecs_to_jiffies(reply_ms);
            loop {
                // xart_save_policy=2 : une réponse déjà COMPLÈTE est rendue à sbiod même si un mot arrivé juste après
                // a fait passer le noyau en Halted (le verdict n'est pas perdu ; plus rien n'est envoyé ensuite).
                let complete = core.relay.txn.as_ref().is_some_and(|t| t.done);
                if core.state == State::Halted && !(ack_epoch() && complete) {
                    return Err(EIO);
                }
                let Some(t) = core.relay.txn.as_ref() else { return Err(EIO) };
                if t.done {
                    break;
                }
                let is_bio = t.bio;
                if t.want_next {
                    // Fragment `k` (1..frags_in) : A8 réécrit (le SEP a fini de lire le précédent : il a répondu fe).
                    let k = t.sent_in;
                    if k >= t.frags_in || self.write_a8(&mut core, step, payload, k).is_err() {
                        self.halt(&mut core, "sbio : fragment AP→SEP hors bornes", None);
                        return Err(EIO);
                    }
                    let fd = Word::new(EP_SBIO, gt::TAG_FD, op, 0, (k as u32) << 16);
                    if core.relay.counter.check(&Msg::new(0, Dir::ToSep, fd)).is_err() {
                        self.halt(&mut core, "sbio : compteur GT faux au > fd", None);
                        return Err(EIO);
                    }
                    dma_wmb();
                    self.send_running(&mut core, fd, "sbio relais (fd, fragment AP→SEP)")?;
                    if let Some(t) = core.relay.txn.as_mut() {
                        t.want_next = false;
                        t.sent_in = k + 1;
                    }
                    left = msecs_to_jiffies(reply_ms);
                    continue;
                }
                if t.want_more {
                    let more = Word::new(EP_SBIO, gt::TAG_FE, op, 0, u32::from(t.nfd) << 16);
                    if core.relay.counter.check(&Msg::new(0, Dir::ToSep, more)).is_err() {
                        self.halt(&mut core, "sbio : compteur GT faux au > fe", None);
                        return Err(EIO);
                    }
                    // A8 inchangé (c12 seq 315 : A identique).
                    self.send_running(&mut core, more, "sbio relais (fe, fragment suivant)")?;
                    if let Some(t) = core.relay.txn.as_mut() {
                        t.want_more = false;
                    }
                    left = msecs_to_jiffies(reply_ms);
                    continue;
                }
                match self.cv.wait_interruptible_timeout(&mut core, left) {
                    CondVarTimeoutResult::Woken { jiffies } => left = jiffies,
                    CondVarTimeoutResult::Timeout if is_bio => {
                        // Silence du SEP au 0x03 : pas de Halted (rien de plus ne sera envoyé) ; écoute, une réponse
                        // tardive arrivera comme mot spontané.
                        core.relay.txn = None;
                        core.relay.next += 1;
                        core.relay.listen = true;
                        dev_warn!(self.dev, "sbio E-ENROLL-START : AUCUNE réponse au 0x03 en 6 s (silence ; {} SAVE xART différé(s) en attente ; {} remis au démon, {} acquitté(s)) ; ÉCOUTE seule désormais\n", core.save_deferred, core.save_seen, core.nsave);
                        return Err(ETIMEDOUT);
                    }
                    CondVarTimeoutResult::Timeout if verdict_wait => {
                        dev_err!(
                            self.dev,
                            "sbio : SILENCE au 0x09 après {} ms : {} SAVE reçu(s), {} acquitté(s), {} requête(s) 0x13 encore chez le démon (0 attendu : sinon sepd est arrêté ou en retard), lockState uid du match {:04x?}\n",
                            reply_ms, core.save_seen, core.nsave, core.n_pend, core.relay.lock501
                        );
                        self.halt(&mut core, SBIO_SILENCE_VERDICT, None);
                        return Err(ETIMEDOUT);
                    }
                    CondVarTimeoutResult::Timeout if sb_window => {
                        dev_err!(self.dev, "sbio : SILENCE au 0x70 après {} ms ({} SAVE reçu(s), {} acquitté(s), {} requête(s) 0x13 chez le démon) ; le verdict 0x09 déjà journalisé reste valable\n", reply_ms, core.save_seen, core.nsave, core.n_pend);
                        self.halt(&mut core, SBIO_SILENCE_70, None);
                        return Err(ETIMEDOUT);
                    }
                    CondVarTimeoutResult::Timeout => {
                        let reason = if core.save_deferred != 0 { SBIO_SILENCE_SAVE_PENDING } else { SBIO_SILENCE };
                        self.halt(&mut core, reason, None);
                        return Err(ETIMEDOUT);
                    }
                    CondVarTimeoutResult::Signal { .. } => {
                        self.halt(&mut core, "sbio : signal pendant une transaction du relais", None);
                        return Err(EINTR);
                    }
                }
            }
            let Some(t) = core.relay.txn.take() else { return Err(EIO) };
            if !t.bio {
                self.j41_reply(&mut core, op, t.got);
            }
            if x2c_on && op == sbio_gate::OP_IMG_PARAMS {
                // Le SEP a répondu : A8, qui porte le handle du contexte, n'est plus lu.
                if let Some((a8, _)) = self.sbio_ool.as_ref() {
                    self.wipe_a12(a8, OOL_HDR + sbio_gate::MATCH_PARAMS_HANDLE_LEN);
                }
            }
            if core.state != State::Running {
                dev_warn!(self.dev, "sbio relais : réponse {:#04x} complète rendue au démon ALORS QUE le noyau est Halted (xart_save_policy=2) ; plus aucun envoi\n", op);
            }
            core.relay.next += 1;
            // J39 : réponse de l'init catacombe journalisée (ids et états seulement : aucune donnée de gabarit).
            if j39_level() && (core::ptr::eq(step, &sbio_gate::GET_CATACOMB_STATE) || core::ptr::eq(step, &sbio_gate::NO_CATACOMB)) {
                self.log_j39_step(&mut core, step, t.got);
            }
            // J31 : un import catacombe acquitté avance le compteur d'imports (borne la porte à deux 0x6d).
            if core::ptr::eq(step, &sbio_gate::LOAD_CATACOMB) {
                core.relay.cat_done += 1;
            }
            // Étape 2 : si cette commande a été admise par la PORTE DE MATCH (match_mode capturé à l'admission, AVANT
            // que le 2e 0x6d n'incrémente cat_done), elle est une étape de MATCH_SEQUENCE → avance le compteur de passe.
            // (On n'utilise PAS cat_done ici : juste après le 2e import cat_done vaut 2 mais ce 0x6d n'est PAS un match.)
            if match_mode {
                core.relay.match_next += 1;
            }
            // mk30 : réponse au 0x07 classée (seuls +0x02 et +0x06/+0x07 sont lus) ; 0x22 de reprise → la porte de match
            // repart du rang 0 pour le 0x23 suivant (compté comme une passe, sous `check_retry_pass`).
            if match_mode && core::ptr::eq(step, &sbio_gate::MATCH_SEQUENCE[3]) {
                let (img, n, m2, f67) = {
                    let r = &core.relay.buf[..t.got.min(core.relay.buf.len())];
                    let f67 = r.get(6..8).map(|f| [f[0], f[1]]);
                    (sbio_gate::classify_img_result(r), r.len(), r.get(2).copied(), f67)
                };
                core.relay.img = Some(img);
                dev_warn!(self.dev, "PASSE {}/{} : 0x07 {} o, +0x02 {:?}, +0x06/+0x07 {:02x?} → image {:?}\n", core.relay.pass_no, param_match_passes(), n, m2, f67, img);
            }
            if retry22 {
                core.relay.match_next = 0;
                core.relay.img = None;
                core.relay.retried = true;
                dev_warn!(self.dev, "PASSE {}/{} : REPRISE (image refusée) — 0x22 acquitté, aucun 0x28/0x09 ; le prochain 0x23 ouvre la passe {}\n", core.relay.pass_no, param_match_passes(), core.relay.pass_no + 1);
            }
            // allow_sks=24 : 0x71 acquitté (`< fc 0x71` vide) → jalon T2 (la notif lockState, si elle vient, arrive
            // entre la requête et l'ACK sous macOS ; on laisse encore BIT2_SETTLE_MS pour une notif tardive).
            if core::ptr::eq(step, &sbio_gate::LOAD_BIOLOCKOUT) {
                core.relay.bl_done = true;
                // mk29 : sortie dès la 1re notification lockState uid 501 qui suit le 0x71 (VU 7/7 : elle arrive avant
                // son ACK). La passe de match, elle, attend toujours la fin de la chaîne keybag (porte de match).
                self.bit2_settle(&mut core, BIT2_SETTLE_MS, "T2", |c| c.relay.lock501_n > c.relay.bl_lock_n);
                if core.state != State::Running {
                    return Err(EIO);
                }
                self.log_bit2(&core, "T2", "après 0x71 LoadBioLockoutRecord (ACK reçu), AVANT la passe de match");
            }
            core.relay.reply = Some(t.last);
            core.relay.reply_kind = if t.bio { KIND_BIO_REPLY } else { KIND_REPLY };
            // mk30 : un lecteur peut déjà dormir dans read_iter (fil de lecture permanent de sepd serve) : le réveiller,
            // sinon la réponse reste en attente (run 03:54, réponse du 0x65 jamais lue).
            self.cv.notify_all();
            dev_info!(
                self.dev,
                "sbio relais : {} ({:#04x}) terminé, réponse {} o en {} fragment(s), tête {:02x?}\n",
                step.name, op, t.got, t.nfrag, &core.relay.buf[..t.got.min(if op == sbio_gate::OP_HANDLE_MATCH { 4 } else { 8 })]
            );
            Ok(())
        }

        /// J41 : réponse complète d'une commande admise par la porte d'enrôlement → avance l'état et journalise (champs de
        /// structure seulement : progression, uid ; jamais le gabarit, l'image ni l'identifiant de gabarit).
        fn j41_reply(&self, core: &mut Core, op: u8, got: usize) {
            let Some(mut g) = core.relay.j41 else { return };
            let ev = g.on_reply(op, &core.relay.buf[..got.min(core.relay.buf.len())]);
            core.relay.j41 = Some(g);
            match ev {
                sbio_gate::J41Event::Image(img) => dev_warn!(self.dev, "J41 : 0x07 → image {:?} ({:?}, capture {}, passe {})\n", img, g.phase, g.attempts, g.passes),
                sbio_gate::J41Event::Fold(sbio_gate::EnrollFold::Progress(p)) => {
                    dev_warn!(self.dev, "J41 : 0x08 POSE INTÉGRÉE n°{} (capture {}) ; progression {:#06x}\n", g.folds, g.attempts, p)
                }
                sbio_gate::J41Event::Fold(sbio_gate::EnrollFold::Complete { uid, progress }) if g.enrolled => dev_warn!(
                    self.dev,
                    "J41 : ENRÔLEMENT COMPLET — enrollment_info_t « complete » pour uid {} après {} capture(s), {} pose(s) intégrée(s), progression {:#06x} ; lockState uid 1000 {:04x?} ; {} SAVE reçu(s), {} acquitté(s)\n",
                    uid, g.attempts, g.folds, progress, core.relay.lock1000, core.save_seen, core.nsave
                ),
                sbio_gate::J41Event::Fold(f) => dev_err!(self.dev, "J41 : 0x08 → {:?} ({} o) : seule la clôture 0x0b reste admise\n", f, got),
                sbio_gate::J41Event::Verdict(v) => dev_warn!(
                    self.dev,
                    "J41 : VERDICT passe de match {} : {:?} ({} o) ; {} match(s), {} refus ; lockState uid 1000 {:04x?}\n",
                    g.passes, v, got, g.matches, g.refus, core.relay.lock1000
                ),
                sbio_gate::J41Event::Closed => dev_warn!(
                    self.dev,
                    "J41 : 0x0b — session close ; {} capture(s), {} pose(s) intégrée(s), enrôlé {}, {} passe(s), {} match(s), {} refus ; {} SAVE reçu(s), {} acquitté(s)\n",
                    g.attempts, g.folds, g.enrolled, g.passes, g.matches, g.refus, core.save_seen, core.nsave
                ),
                sbio_gate::J41Event::AttemptEnd if g.phase == sbio_gate::J41Phase::Match => {
                    dev_warn!(self.dev, "J41 : fin de la dernière capture d'enrôlement ; passes de match admises (lockState uid 1000 {:04x?})\n", core.relay.lock1000)
                }
                // J42a : finalisation (longueurs seulement ; jamais le contenu d'une catacombe, d'un HRLB ou d'un gabarit).
                sbio_gate::J41Event::FinStep(o) => dev_warn!(
                    self.dev,
                    "J42a : finalisation pas {}/{} : {:#04x} → réponse {} o ; {} SAVE reçu(s), {} acquitté(s)\n",
                    g.fin, sbio_gate::J42A_FINALIZE.len(), o, got, core.save_seen, core.nsave
                ),
                sbio_gate::J41Event::Exported { system, len } => dev_warn!(
                    self.dev,
                    "J42a : EXPORT catacombe {} : LTFC {} o (pas {}/{}) ; {} SAVE reçu(s), {} acquitté(s)\n",
                    if system { "SYSTÈME (0xffffffff)" } else { "uid 1000" }, len, g.fin, sbio_gate::J42A_FINALIZE.len(), core.save_seen, core.nsave
                ),
                sbio_gate::J41Event::Hrlb(len) => dev_warn!(
                    self.dev,
                    "J42a : FINALISATION COMPLÈTE — 0x70 → HRLB {} o ; exports uid {} système {} ; {} SAVE reçu(s), {} acquitté(s) ; seul le 0x0b reste\n",
                    len, g.exported_user, g.exported_system, core.save_seen, core.nsave
                ),
                _ => {}
            }
            if g.phase == sbio_gate::J41Phase::Closing && !matches!(ev, sbio_gate::J41Event::Fold(_) | sbio_gate::J41Event::Hrlb(_)) {
                dev_err!(self.dev, "J41 : réponse au {:#04x} hors forme ({} o) : seule la clôture 0x0b reste admise\n", op, got);
            }
        }

        /// J39 : journal d'une étape de l'init catacombe. 0x6b : chaque entrée {id, état} ; la 2e lecture compare l'état
        /// de la catacombe système (0xffffffff) à la 1re (bit 0x2 attendu, VU ENR 1 → 3). 0x2d : ack vide.
        fn log_j39_step(&self, core: &mut Core, step: &Step, got: usize) {
            let r = &core.relay.buf[..got.min(core.relay.buf.len())];
            if core::ptr::eq(step, &sbio_gate::NO_CATACOMB) {
                dev_warn!(self.dev, "J39 : 0x2d NoCatacomb(0xffffffff) ACQUITTÉ (réponse {} o)\n", got);
                return;
            }
            let second = core.relay.next > sbio_gate::LIMIT_PASS2 + 1;
            let Some(n) = sbio_gate::catacomb_state_count(r) else {
                dev_err!(self.dev, "J39 : 0x6b réponse {} o : pas une liste d'entrées de 8 o\n", got);
                return;
            };
            for i in 0..n {
                if let Some((id, st)) = sbio_gate::catacomb_state_entry(r, i) {
                    dev_warn!(self.dev, "J39 : 0x6b ({}) entrée {}/{} : catacombe {:#010x} état {:#x}\n", if second { "APRÈS 0x2d" } else { "AVANT 0x2d" }, i + 1, n, id, st);
                }
            }
            let sys = sbio_gate::catacomb_state_of(r, sbio_gate::CATACOMB_UID_NONE);
            if !second {
                core.j39_sys_before = sys;
                return;
            }
            let loaded = sys.is_some_and(|s| s & sbio_gate::CATACOMB_LOADED_BIT != 0);
            dev_warn!(self.dev, "VERDICT sbio J39 init catacombe : catacombe système {:x?} → {:x?} ; bit 0x2 {} (macOS ENR : 0x1 → 0x3) ; la chaîne EP 0x12 puis le 0x03 suivent dans tous les cas\n",
                      core.j39_sys_before, sys, if loaded { "POSÉ" } else { "ABSENT" });
        }

        /// A8 = gt_packet du fragment `k` de la commande (k = 0 : commande entière si elle tient en un morceau), reste
        /// à zéro ; relit `+0x00`, `+0x08` (offset) et `+0x14`. Erreur → Halted.
        fn write_a8(&self, core: &mut Core, step: &Step, payload: &[u8], k: usize) -> Result {
            let Some((a8, _)) = self.sbio_ool.as_ref() else {
                self.halt(core, "sbio : A8 absent", None);
                return Err(EIO);
            };
            let mut hdr = [0u8; OOL_HDR];
            let range = if step.frag_in {
                match sbio_gate::fragment_header(step.op, payload.len(), k) {
                    Ok((h, r)) => {
                        hdr = h;
                        r
                    }
                    Err(e) => {
                        self.halt(core, why(&e), None);
                        return Err(EINVAL);
                    }
                }
            } else {
                let mut pkt = [0u8; OOL_HDR + sbio_gate::MAX_CMD];
                if k != 0 || sbio_gate::build_packet(step.op, payload, &mut pkt).is_err() {
                    self.halt(core, "sbio : gt_packet impossible", None);
                    return Err(EINVAL);
                }
                hdr.copy_from_slice(&pkt[..OOL_HDR]);
                0..payload.len()
            };
            let chunk = &payload[range.clone()];
            if OOL_HDR + chunk.len() > a8.len() {
                self.halt(core, "sbio : fragment plus grand que A8", None);
                return Err(EINVAL);
            }
            // SAFETY: `a8` est une allocation cohérente de SBIO_OOL_SIZE octets, vivante (tenue par `self`) ;
            // `OOL_HDR + chunk.len() <= a8.len()` (contrôlé ci-dessus). Le SEP ne lit A8 qu'après le mot envoyé
            // ensuite (`> fc`, ou `> fd` qui suit son `< fe` : il a fini de lire le fragment précédent) ; seul le fil
            // d'écriture écrit A8, sous `core`.
            let (v0, off, o14) = unsafe {
                let dst = a8.as_mut_ptr().cast::<u8>();
                core::ptr::write_bytes(dst, 0, a8.len());
                core::ptr::copy_nonoverlapping(hdr.as_ptr(), dst, OOL_HDR);
                core::ptr::copy_nonoverlapping(chunk.as_ptr(), dst.add(OOL_HDR), chunk.len());
                let rd = |o: usize| core::ptr::read_volatile(dst.add(o));
                (rd(0), u32::from_le_bytes([rd(8), rd(9), rd(10), rd(11)]), rd(0x14))
            };
            if v0 != 1 || o14 != step.op || off as usize != range.start {
                self.halt(core, "A8 relu : pas le gt_packet de la commande", None);
                return Err(EIO);
            }
            Ok(())
        }

        /// Journalise les `SBIO_DUMP_LEN` premiers octets de B8 (mots u32 petit-boutistes), l'en-tête gt_packet et le
        /// nombre d'octets non nuls ; renvoie (B8[0x00], B8[0x14]).
        fn dump_b8(&self, b8: &Ool, label: &'static str) -> (u8, u8) {
            self.dump_ool(b8, label, "B8")
        }

        /// Dump d'un tampon OOL (≥ SBIO_DUMP_LEN octets) : octets non nuls, champs gt_packet, 0x80 premiers octets.
        fn dump_ool(&self, b8: &Ool, label: &str, prefix: &str) -> (u8, u8) {
            let mut buf = [0u8; SBIO_DUMP_LEN];
            dma_rmb();
            if b8.len() < SBIO_DUMP_LEN {
                return (0, 0);
            }
            // SAFETY: `b8` est une allocation cohérente d'au moins SBIO_DUMP_LEN octets (contrôlé ci-dessus), vivante (tenue par
            // `self`). Le SEP peut l'écrire en même temps : lecture octet par octet en volatile (instantané sans
            // garantie de cohérence, journal seulement).
            let nz = unsafe {
                let src = b8.as_ptr().cast::<u8>();
                for (i, x) in buf.iter_mut().enumerate() {
                    *x = core::ptr::read_volatile(src.add(i));
                }
                (0..b8.len()).filter(|&i| core::ptr::read_volatile(src.add(i)) != 0).count()
            };
            let u = |o: usize| u32::from_le_bytes([buf[o], buf[o + 1], buf[o + 2], buf[o + 3]]);
            dev_info!(
                self.dev,
                "{} : {} octet(s) non nul(s) sur {:#x} ; en-tête version {:#x} total {:#x} offset {:#x} opcode {:#x} fragment {:#x}\n",
                label, nz, b8.len(), u(0), u(4), u(8), u(0x14), u(0x18)
            );
            for o in (0..SBIO_DUMP_LEN).step_by(16) {
                dev_info!(self.dev, "  {}+{:#05x} : {:08x} {:08x} {:08x} {:08x}\n", prefix, o, u(o), u(o + 4), u(o + 8), u(o + 12));
            }
            (buf[0], buf[0x14])
        }

        /// Réponse du démon (`write`) : contrôle contre la requête en attente, écriture de A, envoi. Toute
        /// incohérence → Halted (rien n'est envoyé).
        fn submit_reply(&self, rec: &[u8]) -> Result {
            let mut core = self.core.lock();
            if core.state != State::Running || !core.xart_open {
                return Err(EIO);
            }
            let (h, a) = match RecHdr::decode(rec) {
                Ok(x) => x,
                Err(e) => {
                    self.halt(&mut core, why(&e), None);
                    return Err(EINVAL);
                }
            };
            let Some(i) = core.pend_index(h.seq).filter(|&i| core.pend[i].is_some_and(|p| p.delivered)) else {
                self.halt(&mut core, "réponse à une requête inconnue ou non lue", Some(h.w.encode()));
                return Err(EINVAL);
            };
            let Some(req) = core.pend[i].map(|p| p.w) else { return Err(EINVAL) };
            let aw = match check_reply(&req, &h.w, a, param_allow_save_ack()) {
                Ok(aw) => aw,
                Err(e) => {
                    dev_err!(self.dev, "réponse refusée seq {} : requête {:#018x}\n", h.seq, req.encode());
                    self.halt(&mut core, why(&e), Some(h.w.encode()));
                    return Err(EINVAL);
                }
            };
            if aw == AWrite::Replace {
                let Some((abuf, _)) = self.ool.as_ref() else { return Err(EIO) };
                // SAFETY: `abuf` est une allocation cohérente de `abuf.len()` (= OOL_SIZE) octets, vivante ;
                // `a.len() <= OOL_SIZE` (check_reply). Le SEP ne lit A qu'après le mot de réponse envoyé
                // ci-dessous ; les écritures sont sérialisées par `core`.
                unsafe {
                    let dst = abuf.as_mut_ptr().cast::<u8>();
                    core::ptr::write_bytes(dst, 0, abuf.len());
                    core::ptr::copy_nonoverlapping(a.as_ptr(), dst, a.len());
                }
            }
            dma_wmb();
            self.send_running(&mut core, h.w, "réponse xarm")?;
            core.xart_last = Some(Instant::now());
            dev_info!(self.dev, "xarm > seq {} TYPE {:#04x} PARAM {:#04x} DATA {:#010x} (A {} o)\n", h.seq, h.w.ty, h.w.param, h.w.data, a.len());
            core.pend_remove(i);
            if core.b_owner == Some(h.seq) {
                core.b_owner = None;
            }
            if req.ty == OP_EP_ANNOUNCE {
                let name = ks_gate::announce_name(&req);
                if let Some(i) = KS_EPS.iter().position(|e| e.name == name) {
                    core.ks_acked[i] = true;
                    if param_allow_sks() != 0 {
                        dev_info!(self.dev, "annonce 0x1d '{}' acquittée\n", KS_EPS[i].name_str());
                        self.cv.notify_all();
                    }
                }
            }
            if req.ty == OP_EP_ANNOUNCE && req.param == SBIO_ANNOUNCE_PARAM && req.data & 0x00FF_FFFF == SBIO_ANNOUNCE_DATA {
                core.sbio_ack_sent = true;
                dev_info!(self.dev, "annonce 0x1d 'sbio' acquittée (déclencheur de l'ouverture précoce)\n");
                // Réveille run_sbio tout de suite (ouverture précoce ~ms après l'ack, comme macOS ~35 ms).
                self.cv.notify_all();
            }
            if is_save(req.ty) {
                core.nsave += 1;
                // mk31 : en service (match_passes > 1) le budget suit les passes ouvertes (8 + 4 par passe) ; sinon 48 fixe.
                let budget = if j40_level() { j40_budget() } else if param_match_passes() > 1 { save_budget_live(core.relay.pass_no) } else { save_budget(1) };
                dev_warn!(self.dev, "SAVE acquitté #{}/{} (compteur scellé avancé)\n", core.nsave, budget);
                let (blen, s8) = match core.save_sum {
                    Some((sq, n, s8)) if sq == h.seq => (n, s8),
                    _ => (0, [0u8; 8]),
                };
                dev_warn!(
                    self.dev,
                    "SAVE acquitté #{} détail : seq {} requête {:#018x} = TAG {:#04x} TYPE {:#04x} sélecteur {:#04x} longueur {} o ; B13 {} o sha256[0..8] {:02x?} ; ACK envoyé {:#018x} (persisté par le démon AVANT l'ACK)\n",
                    core.nsave, h.seq, req.encode(), req.tag, req.ty, selector(req.data), declen(&req), blen, &s8, h.w.encode()
                );
                // J40 : le budget est appliqué à la RÉCEPTION (`j40_save_admit` : le 9e SAVE = Halted sans ACK), pas ici :
                // le 8e ACK ne coupe pas l'écoute.
                if core.nsave >= budget && !j40_level() {
                    self.halt(&mut core, "budget de SAVE atteint (48, ou 8 + 4 par passe ouverte si match_passes > 1) sans stabilisation", None);
                }
            }
            Ok(())
        }

        fn state(&self) -> State {
            self.core.lock().state
        }

        fn log_table(&self) {
            let core = self.core.lock();
            dev_info!(self.dev, "table de découverte : {} EP (état {:?}, {} message(s) ignoré(s))\n", core.n_eps, core.state, core.ignored);
            for e in core.eps[..core.n_eps].iter().flatten() {
                match e.pages() {
                    Some(p) => dev_info!(self.dev, "  EP {:#04x} '{}' pages {:?}\n", e.ep, e.name_str(), p),
                    None => dev_info!(self.dev, "  EP {:#04x} '{}'\n", e.ep, e.name_str()),
                }
            }
            if core.state == State::Halted {
                dev_info!(self.dev, "raison du Halted : {}\n", core.halt_reason);
            }
        }

        /// Attend la prochaine réponse de la ROM et la contrôle. Tout écart → Halted.
        fn expect_rom(&self, want_ty: u8, want_data: Option<u32>, step: &'static str) -> Result<Word> {
            let mut core = self.core.lock();
            let mut left = msecs_to_jiffies(BOOT_REPLY_TIMEOUT_MS);
            loop {
                if core.state == State::Halted {
                    return Err(EIO);
                }
                if let Some(w) = core.rom_pop() {
                    if w.ty != want_ty || want_data.is_some_and(|d| d != w.data) {
                        dev_err!(
                            self.dev,
                            "{} : attendu TYPE {:#04x} DATA {:?}, reçu TAG {:#04x} TYPE {:#04x} DATA {:#x}\n",
                            step, want_ty, want_data, w.tag, w.ty, w.data
                        );
                        self.halt(&mut core, "réponse ROM inattendue", Some(w.encode()));
                        return Err(EIO);
                    }
                    dev_info!(self.dev, "{} : TAG {:#04x} TYPE {:#04x} DATA {:#x} (OK)\n", step, w.tag, w.ty, w.data);
                    return Ok(w);
                }
                match self.cv.wait_interruptible_timeout(&mut core, left) {
                    CondVarTimeoutResult::Woken { jiffies } => left = jiffies,
                    CondVarTimeoutResult::Timeout => {
                        dev_err!(self.dev, "{} : pas de réponse en {} ms\n", step, BOOT_REPLY_TIMEOUT_MS);
                        self.halt(&mut core, "timeout d'une réponse ROM", None);
                        return Err(ETIMEDOUT);
                    }
                    CondVarTimeoutResult::Signal { .. } => {
                        self.halt(&mut core, "signal reçu pendant le boot", None);
                        return Err(EINTR);
                    }
                }
            }
        }

        /// Laisse le work remplir la table de découverte jusqu'à sa fin (`boot_discovery_done`), au plus `ms`
        /// millisecondes (mk29 ; avant : `ms` entières). Le work réveille `cv` après chaque lot de mots.
        fn settle(&self, ms: u32) {
            let mut core = self.core.lock();
            let t0 = Instant::<Monotonic>::now();
            let mut left = msecs_to_jiffies(ms);
            while !core.boot_discovery_done() && core.state == State::Running {
                match self.cv.wait_interruptible_timeout(&mut core, left) {
                    CondVarTimeoutResult::Woken { jiffies } => left = jiffies,
                    _ => break,
                }
            }
            dev_info!(
                self.dev,
                "découverte de boot : {} après {} ms (borne {} ms)\n",
                if core.boot_discovery_done() { "close (xarm + CNTL 0x10)" } else { "NON close (borne atteinte)" },
                t0.elapsed().as_millis(), ms
            );
        }
    }

    /// Barrière d'écriture DMA (`dma_wmb()`, arm64 `dmb oshst`) avant le mot mailbox qui annonce un tampon,
    /// comme `apple_rtkit_send_message` (`rtkit.c:628`) : `apple_mbox_send` écrit par `writeq_relaxed`, sans
    /// barrière. Pas de `dma_wmb` dans le Rust de cet arbre (seulement `smp_*`), d'où l'assembleur.
    fn dma_wmb() {
        // SAFETY: `dmb oshst` est une barrière mémoire : aucun accès mémoire, aucun registre modifié, aucun
        // effet sur la pile ; elle ne fait qu'ordonner les écritures précédentes avant les suivantes.
        unsafe { core::arch::asm!("dmb oshst", options(nostack, preserves_flags)) };
    }

    /// Barrière de lecture DMA (`dma_rmb()`, arm64 `dmb oshld`) entre la réception d'une requête et la lecture de B.
    fn dma_rmb() {
        // SAFETY: `dmb oshld` est une barrière mémoire : aucun accès mémoire, aucun registre modifié, aucun
        // effet sur la pile ; elle ne fait qu'ordonner les lectures précédentes avant les suivantes.
        unsafe { core::arch::asm!("dmb oshld", options(nostack, preserves_flags)) };
    }

    /// Envoie un mot de boot (EP 0xFF / 0xFE) au SEP ; refuse hors de l'état Booting. Après le boot, le seul
    /// chemin d'envoi est `SepData::send_running`.
    fn send(data: &SepData, ep: u8, ty: u8, payload: u32, what: &str) -> Result {
        if data.state() != State::Booting || (ep != EP_BOOT && ep != EP_SHMEM) {
            dev_err!(data.dev, "envoi {} refusé : état {:?}\n", what, data.state());
            return Err(EIO);
        }
        let w = Word::new(ep, BOOT_TAG, ty, 0, payload).encode();
        dev_info!(data.dev, "> {} : {:#018x}\n", what, w);
        let r = match data.tx.lock().as_ref() {
            Some(m) => m.send(Message { msg0: w, msg1: 0 }, false),
            None => Err(EIO),
        };
        if let Err(e) = r {
            dev_err!(data.dev, "envoi {} : erreur mailbox {:?}\n", what, e);
            data.halt(&mut data.core.lock(), "erreur d'envoi mailbox", Some(w));
            return Err(e);
        }
        Ok(())
    }

    /// Marque le SEP comme touché AVANT le premier envoi : module non déchargeable, unbind = fuite.
    fn mark_touched() {
        if TOUCHED.xchg(1, Full) == 0 {
            // SAFETY: `THIS_MODULE` est le pointeur `struct module` de ce module, valide tant que le module est
            // chargé (on y est). `__module_get` ne fait qu'incrémenter son compteur de références ; la
            // référence n'est jamais rendue, exprès (rmmod → EBUSY jusqu'au reboot).
            unsafe { bindings::__module_get(kernel::module::this_module::<crate::LocalModule>().as_ptr()) };
        }
    }

    /// Mapping DMA du firmware `sepfw` sur le device (donc sur le DART du SEP).
    ///
    /// Sens BIDIRECTIONAL (lecture + écriture pour le SEP), comme le `dart_map` de m1n1 (PTE sans bit de
    /// protection, `m1n1/src/dart.c`), et non DMA_TO_DEVICE comme `sep.rs` : `io-pgtable-dart.c` poserait
    /// alors NO_WRITE, configuration jamais essayée sur cette machine.
    fn map_fw(data: &SepData) -> Result<u64> {
        // SAFETY: `dev` est un device lié (on est dans probe) ; `phys`/`size` décrivent la région réservée
        // `sepfw` (RAM réservée par m1n1, jamais libérée par Linux) ; le résultat est contrôlé juste après
        // par `dma_mapping_error`.
        let iova = unsafe {
            bindings::dma_map_resource(
                data.dev.as_raw(),
                data.fw.phys,
                data.fw.size,
                bindings::dma_data_direction::DMA_BIDIRECTIONAL,
                0,
            )
        };
        // SAFETY: même device, `iova` vient de `dma_map_resource` ci-dessus.
        if unsafe { bindings::dma_mapping_error(data.dev.as_raw(), iova) } != 0 {
            dev_err!(data.dev, "mapping DMA du firmware impossible\n");
            return Err(ENOMEM);
        }
        Ok(iova)
    }

    fn unmap_fw(data: &SepData, iova: u64) {
        // SAFETY: `iova`/`size` sont exactement ceux du `dma_map_resource` réussi de `map_fw` sur ce device ;
        // appelé une seule fois, après 0x6A (le SEP a fini de lire le firmware, m1n1 `sep.py` démappe ici).
        // (`sep.rs::remove` passe l'adresse physique à `dma_unmap_resource` : on passe bien l'IOVA.)
        unsafe {
            bindings::dma_unmap_resource(
                data.dev.as_raw(),
                iova,
                data.fw.size,
                bindings::dma_data_direction::DMA_BIDIRECTIONAL,
                0,
            )
        };
    }

    /// IOVA >> 12, à condition qu'elle soit alignée sur 4 Ko et tienne dans le champ DATA (32 bits).
    fn iova_page(iova: u64) -> Option<u32> {
        if iova & ((1 << IOVA_SHIFT) - 1) != 0 {
            return None;
        }
        u32::try_from(iova >> IOVA_SHIFT).ok()
    }

    /// Séquence de m1n1 `hw/sep.py` `SEP.boot()`. Toute erreur laisse l'état en Halted ; l'appelant ne
    /// libère jamais rien après le premier envoi.
    fn boot(data: &SepData) -> Result {
        let shmem_page = iova_page(data.shmem.dma_address()).ok_or_else(|| {
            dev_err!(data.dev, "IOVA shmem {:#x} inutilisable (alignement / 32 bits)\n", data.shmem.dma_address());
            EINVAL
        })?;
        {
            let mut core = data.core.lock();
            if core.state != State::Idle {
                dev_err!(data.dev, "boot refusé : état {:?} (raison : {})\n", core.state, core.halt_reason);
                return Err(EIO);
            }
            core.state = State::Booting;
        }
        mark_touched();

        send(data, EP_BOOT, ROM_GET_STATUS, 0, "GET_STATUS")?;
        data.expect_rom(ROM_STATUS_OK, Some(STATUS_BEFORE_TZ0), "GET_STATUS #1")?;

        send(data, EP_BOOT, ROM_BOOT_TZ0, 0, "BOOT_TZ0")?;
        data.expect_rom(ROM_TZ0_DONE, None, "BOOT_TZ0 ack 0x69")?;
        data.expect_rom(ROM_UNK_DONE, None, "BOOT_TZ0 ack 0xD2")?;

        send(data, EP_BOOT, ROM_GET_STATUS, 0, "GET_STATUS")?;
        data.expect_rom(ROM_STATUS_OK, Some(STATUS_AFTER_TZ0), "GET_STATUS #2")?;

        // m1n1 mappe le firmware avant le 1er GET_STATUS ; ici juste avant IMG4 (différence côté AP
        // seulement : le SEP ne voit l'IOVA qu'avec BOOT_IMG4).
        let fw_iova = match map_fw(data) {
            Ok(i) => i,
            Err(e) => {
                data.halt(&mut data.core.lock(), "mapping firmware impossible après TZ0", None);
                return Err(e);
            }
        };
        dev_info!(data.dev, "firmware mappé : phys {:#x} taille {:#x} → IOVA {:#x}\n", data.fw.phys, data.fw.size, fw_iova);
        let Some(fw_page) = iova_page(fw_iova) else {
            // Rien n'a été annoncé au SEP : on peut démapper.
            unmap_fw(data, fw_iova);
            data.halt(&mut data.core.lock(), "IOVA firmware inutilisable (alignement / 32 bits)", None);
            return Err(EINVAL);
        };

        dma_wmb();
        send(data, EP_BOOT, ROM_BOOT_IMG4, fw_page, "BOOT_IMG4")?;
        send(data, EP_SHMEM, ROM_SET_SHMEM, shmem_page, "SET_SHMEM")?;
        {
            let mut core = data.core.lock();
            core.shmem_sent = true;
            // 0x6A déjà arrivé entre les deux envois (encore dans la file ROM) : Running dès maintenant.
            if core.state == State::Booting && core.rom[..core.rom_len].iter().any(|&r| Word::decode(r).ty == ROM_IMG4_DONE) {
                core.state = State::Running;
            }
        }
        // En cas d'échec à partir d'ici, le firmware RESTE mappé (le SEP peut le lire) : fuite voulue.
        data.expect_rom(ROM_IMG4_DONE, None, "BOOT_IMG4 ack 0x6A")?;

        unmap_fw(data, fw_iova);
        dev_info!(data.dev, "firmware démappé après 0x6A (comme m1n1)\n");
        // L'état est passé à Running dans le work, à la réception de 0x6A (cf. `Core::shmem_sent`).
        if data.state() == State::Running {
            dev_info!(data.dev, "SEPOS lancé\n");
            Ok(())
        } else {
            Err(EIO)
        }
    }

    fn put(s: &mut [u8], off: usize, src: &[u8]) -> Result {
        let end = off.checked_add(src.len()).ok_or(EINVAL)?;
        s.get_mut(off..end).ok_or(EINVAL)?.copy_from_slice(src);
        Ok(())
    }

    fn align_up(v: usize, a: usize) -> Result<usize> {
        Ok(v.checked_add(a - 1).ok_or(EINVAL)? & !(a - 1))
    }

    fn put_entry(s: &mut [u8], i: usize, name: [u8; 4], size: usize, off: usize) -> Result {
        let base = i * 16;
        put(s, base, &name)?;
        put(s, base + 4, &u32::try_from(size)?.to_le_bytes())?;
        put(s, base + 8, &u32::try_from(off)?.to_le_bytes())
    }

    /// Shmem selon m1n1 `SEPShMem` : CINP (0x4000, 0x8000, contenu u32 1 + octet 0), OPLA (lpol), IPIS (ibot).
    fn build_shmem(dev: &device::Device<device::Bound>, lpol: &[u8], ibot: &[u8]) -> Result<dma::Coherent<[u8]>> {
        let lpol_off = SHMEM_PANIC_OFFSET + SHMEM_PANIC_SIZE;
        let lpol_size = align_up(lpol.len() + 4, SHMEM_ALIGN)?;
        let ibot_off = lpol_off + lpol_size;
        let ibot_size = align_up(ibot.len() + 4, SHMEM_ALIGN)?;
        let end = ibot_off.checked_add(ibot_size).ok_or(EINVAL)?;
        if end > SHMEM_SIZE {
            dev_err!(dev, "manifestes trop gros pour la shmem ({:#x} > {:#x})\n", end, SHMEM_SIZE);
            return Err(EINVAL);
        }
        let mut b = dma::CoherentBox::<[u8]>::zeroed_slice(dev, SHMEM_SIZE, GFP_KERNEL)?;
        let s: &mut [u8] = &mut b;
        // CINP : longueur 1, un octet 0 (déjà nul).
        put(s, SHMEM_PANIC_OFFSET, &1u32.to_le_bytes())?;
        put(s, lpol_off, &u32::try_from(lpol.len())?.to_le_bytes())?;
        put(s, lpol_off + 4, lpol)?;
        put(s, ibot_off, &u32::try_from(ibot.len())?.to_le_bytes())?;
        put(s, ibot_off + 4, ibot)?;
        put_entry(s, 0, SHMEM_MAGIC_PANIC, SHMEM_PANIC_SIZE, SHMEM_PANIC_OFFSET)?;
        put_entry(s, 1, SHMEM_MAGIC_LPOL, lpol_size, lpol_off)?;
        put_entry(s, 2, SHMEM_MAGIC_IBOT, ibot_size, ibot_off)?;
        put(s, 3 * 16, &SHMEM_MAGIC_END)?;
        Ok(b.into())
    }

    fn prop_is(node: &of::Node, name: &CStr, want: &[u8]) -> bool {
        matches!(node.get_property::<KVec<u8>>(name), Ok(v) if v[..] == *want)
    }

    // --- /dev/sep_native (allow_xart=1) -------------------------------------------------------------------
    // read  : bloque jusqu'à une requête 0x13 non lue ; renvoie un enregistrement `xart_gate::RecHdr` + copie de B.
    //         Tampon utilisateur >= REC_MAX exigé (EINVAL sinon). EIO une fois Halted.
    // write : UN enregistrement de réponse (en-tête + octets pour A) par appel ; contrôlé par `check_reply`.
    // Pas d'ioctl ; un seul ouvreur (EBUSY). Le périphérique n'existe qu'après l'ouverture réussie de 0x13.

    /// Enregistrement du miscdevice, jamais libéré (le SEP a été touché : rien n'est rendu avant le power-cycle).
    #[pin_data]
    struct XartDev {
        #[pin]
        reg: MiscDeviceRegistration<SepData>,
        data: Arc<SepData>,
    }

    #[vtable]
    impl MiscDevice for SepData {
        type Ptr = Arc<SepData>;

        fn open(_file: &File, misc: &MiscDeviceRegistration<SepData>) -> Result<Arc<SepData>> {
            // SAFETY: le seul `MiscDeviceRegistration<SepData>` enregistré est le champ `reg` d'un `XartDev`
            // épinglé dans un `KBox` oublié (`core::mem::forget`) : jamais libéré, donc `container_of` donne un
            // pointeur valide pour toujours.
            let x: &XartDev = unsafe { &*kernel::container_of!(core::ptr::from_ref(misc).cast_mut(), XartDev, reg) };
            let d = &x.data;
            if d.opened.cmpxchg(0, 1, Full).is_err() {
                return Err(EBUSY);
            }
            let mut core = d.core.lock();
            let n = core.n_pend;
            // Un démon relancé revoit les requêtes lues mais pas acquittées.
            for p in core.pend[..n].iter_mut().flatten() {
                p.delivered = false;
            }
            dev_info!(d.dev, "/dev/sep_native ouvert ({} requête(s) en attente)\n", n);
            drop(core);
            Ok(d.clone())
        }

        fn release(device: Arc<SepData>, _file: &File) {
            // X2-B : sans démon xART, plus aucun pas ne peut partir : le passcode gardé pour le 0x8c est effacé.
            if x2b_level() {
                device.x2b_close(&mut device.core.lock());
            }
            if let Some(x) = device.core.lock().x2c.as_mut() {
                x.close();
            }
            device.opened.store(0, Release);
        }

        fn read_iter(kiocb: Kiocb<'_, Arc<SepData>>, iov: &mut IovIterDest<'_>) -> Result<usize> {
            let me = kiocb.file();
            if iov.len() < REC_MAX {
                return Err(EINVAL);
            }
            let mut core = me.core.lock();
            loop {
                if core.state == State::Halted {
                    return Err(EIO);
                }
                let n = core.n_pend;
                if let Some(i) = core.pend[..n].iter().position(|p| p.is_some_and(|p| !p.delivered)) {
                    let Some(p) = core.pend[i] else { return Err(EIO) };
                    let b: &[u8] = if core.b_owner == Some(p.seq) { &core.bsnap } else { &[] };
                    let hdr = RecHdr { seq: p.seq, w: p.w, len: b.len() as u32 }.encode();
                    if iov.copy_to_iter(&hdr) != REC_HDR || iov.copy_to_iter(b) != b.len() {
                        return Err(EFAULT);
                    }
                    let total = REC_HDR + b.len();
                    if let Some(q) = core.pend[i].as_mut() {
                        q.delivered = true;
                    }
                    return Ok(total);
                }
                if me.cv.wait_interruptible(&mut core) {
                    return Err(ERESTARTSYS);
                }
            }
        }

        fn write_iter(kiocb: Kiocb<'_, Arc<SepData>>, iov: &mut IovIterSource<'_>) -> Result<usize> {
            let me = kiocb.file();
            let n = iov.len();
            if !(REC_HDR..=REC_MAX).contains(&n) {
                return Err(EINVAL);
            }
            let mut buf = KVec::with_capacity(n, GFP_KERNEL)?;
            if iov.copy_from_iter_vec(&mut buf, GFP_KERNEL)? != n {
                return Err(EFAULT);
            }
            me.submit_reply(&buf)?;
            Ok(n)
        }
    }

    fn register_xart_dev(data: &Arc<SepData>) -> Result {
        let reg = KBox::pin_init(
            try_pin_init!(XartDev {
                reg <- MiscDeviceRegistration::register(MiscDeviceOptions { name: c_str!("sep_native") }),
                data: data.clone(),
            }),
            GFP_KERNEL,
        )?;
        // Jamais libéré (cf. `XartDev`) : `open` s'appuie dessus.
        core::mem::forget(reg);
        Ok(())
    }

    // --- /dev/sep_sbio (allow_sbio_relay=1) ----------------------------------------------------------------
    // write : UNE commande `sbio_gate` (MAGIC, opcode, longueur, charge) ; bloque jusqu'à la réponse complète
    //         (réassemblée) ; contrôlée par `check_cmd` (liste, ordre, longueur exacte, charge fixe, niveau
    //         `allow_sbio_params` ; 0x5b : blob capturé seulement, CRC-32). Refus/délai → Halted.
    // read  : bloque jusqu'à un événement : notification TAG 0x01-0x04 (d'abord) ou la réponse de la dernière
    //         commande. Tampon >= EVT_MAX exigé. EIO une fois Halted. Un seul ouvreur (EBUSY).
    // N'existe qu'après « VERDICT sbio : VIVANT » avec allow_sbio_relay=1. Jamais de mot brut.

    /// Type de l'interface de relais (aucune donnée propre : tout est dans `SepData`).
    struct SbioFile;

    #[pin_data]
    struct SbioDev {
        #[pin]
        reg: MiscDeviceRegistration<SbioFile>,
        data: Arc<SepData>,
    }

    #[vtable]
    impl MiscDevice for SbioFile {
        type Ptr = Arc<SepData>;

        fn open(_file: &File, misc: &MiscDeviceRegistration<SbioFile>) -> Result<Arc<SepData>> {
            // SAFETY: le seul `MiscDeviceRegistration<SbioFile>` enregistré est le champ `reg` d'un `SbioDev`
            // épinglé dans un `KBox` oublié (`core::mem::forget`) : jamais libéré, `container_of` reste valide.
            let x: &SbioDev = unsafe { &*kernel::container_of!(core::ptr::from_ref(misc).cast_mut(), SbioDev, reg) };
            let d = &x.data;
            if d.sbio_opened.cmpxchg(0, 1, Full).is_err() {
                return Err(EBUSY);
            }
            dev_info!(d.dev, "/dev/sep_sbio ouvert (étape suivante {})\n", d.core.lock().relay.next);
            Ok(d.clone())
        }

        fn release(device: Arc<SepData>, _file: &File) {
            device.sbio_opened.store(0, Release);
        }

        fn read_iter(kiocb: Kiocb<'_, Arc<SepData>>, iov: &mut IovIterDest<'_>) -> Result<usize> {
            let me = kiocb.file();
            if iov.len() < EVT_MAX {
                return Err(EINVAL);
            }
            let mut core = me.core.lock();
            loop {
                // xart_save_policy=2 : une réponse complète en attente de lecture (le verdict 0x09) reste lisible après
                // un Halted ; tout le reste rend EIO comme avant.
                if core.state == State::Halted && !(ack_epoch() && core.relay.reply.is_some()) {
                    return Err(EIO);
                }
                if core.relay.n_notes > 0 {
                    let w = core.relay.notes[0];
                    let n = core.relay.n_notes;
                    core.relay.notes.copy_within(1..n, 0);
                    core.relay.n_notes -= 1;
                    let h = EvtHdr { kind: KIND_NOTIFY, tag: w.tag, ty: w.ty, param: w.param, data: w.data, len: 0 }.encode();
                    if iov.copy_to_iter(&h) != EVT_HDR {
                        return Err(EFAULT);
                    }
                    return Ok(EVT_HDR);
                }
                if let Some(w) = core.relay.reply {
                    let b: &[u8] = &core.relay.buf;
                    let kind = core.relay.reply_kind;
                    let h = EvtHdr { kind, tag: w.tag, ty: w.ty, param: w.param, data: w.data, len: b.len() as u32 }.encode();
                    if iov.copy_to_iter(&h) != EVT_HDR || iov.copy_to_iter(b) != b.len() {
                        return Err(EFAULT);
                    }
                    let total = EVT_HDR + b.len();
                    core.relay.reply = None;
                    return Ok(total);
                }
                if core.relay.n_spont > 0 {
                    let r = &mut core.relay;
                    let slot = r.spont_head;
                    let (w, n) = r.spont[slot];
                    let base = slot * SBIO_OOL_SIZE;
                    let h = EvtHdr { kind: KIND_SPONT, tag: w.tag, ty: w.ty, param: w.param, data: w.data, len: n as u32 }.encode();
                    if iov.copy_to_iter(&h) != EVT_HDR || iov.copy_to_iter(&r.spont_buf[base..base + n]) != n {
                        return Err(EFAULT);
                    }
                    r.spont_head = (slot + 1) % SPONT_LEN;
                    r.n_spont -= 1;
                    return Ok(EVT_HDR + n);
                }
                if me.cv.wait_interruptible(&mut core) {
                    return Err(ERESTARTSYS);
                }
            }
        }

        fn write_iter(kiocb: Kiocb<'_, Arc<SepData>>, iov: &mut IovIterSource<'_>) -> Result<usize> {
            let me = kiocb.file();
            let n = iov.len();
            if !(sbio_gate::CMD_HDR..=sbio_gate::CMD_MAX).contains(&n) {
                return Err(EINVAL);
            }
            let mut buf = KVec::with_capacity(n, GFP_KERNEL)?;
            if iov.copy_from_iter_vec(&mut buf, GFP_KERNEL)? != n {
                return Err(EFAULT);
            }
            let (op, payload) = match sbio_gate::decode_cmd(&buf) {
                Ok(x) => x,
                Err(e) => {
                    let mut core = me.core.lock();
                    me.halt(&mut core, why(&e), None);
                    return Err(EINVAL);
                }
            };
            me.relay_cmd(op, payload)?;
            Ok(n)
        }
    }

    fn register_sbio_dev(data: &Arc<SepData>) -> Result {
        let reg = KBox::pin_init(
            try_pin_init!(SbioDev {
                reg <- MiscDeviceRegistration::register(MiscDeviceOptions { name: c_str!("sep_sbio") }),
                data: data.clone(),
            }),
            GFP_KERNEL,
        )?;
        // Jamais libéré (cf. `SbioDev`) : `open` s'appuie dessus.
        core::mem::forget(reg);
        Ok(())
    }

    // --- /dev/sep_sks (allow_sks=2, J9a) --------------------------------------------------------------------
    // write : exactement les 0x64 o de la requête get_capabilities, UNE fois, seulement quand le fil du probe l'attend
    //         (sinon EAGAIN avant, EALREADY après) ; contrôlée par `sks_ipc::check_getcap` (refus = EINVAL, rien envoyé).
    // read  : bloque jusqu'au verdict ; rend l'enregistrement `sks_ipc::encode_outcome` (OUT_SIZE o). EIO une fois Halted.
    // Un seul ouvreur (EBUSY). Créé au probe si allow_sks=2, après l'ouverture de 0x13.

    struct SksFile;

    #[pin_data]
    struct SksDev {
        #[pin]
        reg: MiscDeviceRegistration<SksFile>,
        data: Arc<SepData>,
    }

    #[vtable]
    impl MiscDevice for SksFile {
        type Ptr = Arc<SepData>;

        fn open(_file: &File, misc: &MiscDeviceRegistration<SksFile>) -> Result<Arc<SepData>> {
            // SAFETY: le seul `MiscDeviceRegistration<SksFile>` enregistré est le champ `reg` d'un `SksDev` épinglé
            // dans un `KBox` oublié (`core::mem::forget`) : jamais libéré, `container_of` reste valide.
            let x: &SksDev = unsafe { &*kernel::container_of!(core::ptr::from_ref(misc).cast_mut(), SksDev, reg) };
            let d = &x.data;
            if d.sks_opened.cmpxchg(0, 1, Full).is_err() {
                return Err(EBUSY);
            }
            dev_info!(d.dev, "/dev/sep_sks ouvert\n");
            Ok(d.clone())
        }

        fn release(device: Arc<SepData>, _file: &File) {
            device.sks_opened.store(0, Release);
        }

        // allow_sks=2 : lecture = l'enregistrement get_capabilities (OUT_SIZE), prêt en `GcPhase::Done`.
        // allow_sks=3 : lecture = get_capabilities SUIVI de set_env (2 × OUT_SIZE), prêt en `SePhase::Done`.
        // allow_sks=4 : lecture = get_capabilities, set_env, PUIS null_d_key (3 × OUT_SIZE), prêt en `NdkPhase::Done`
        //               (toujours atteint, même si une transaction n'est pas envoyée).
        // allow_sks=5 : lecture = get_capabilities, set_env, create_keybag, make_system_keybag (4 × OUT_SIZE), prêt en
        //               `MskbPhase::Done` (toujours atteint).
        // allow_sks=6 : lecture = get_capabilities, set_env, make_system_keybag STANDALONE (3 × OUT_SIZE), prêt en
        //               `MskbPhase::Done` (le 3e enregistrement est make_system standalone, ndk_out/ckb_out jamais remplis).
        // allow_sks=9 : lecture = get_capabilities, set_env, create_keybag, copy_keybag, make_system_keybag (5 × OUT_SIZE),
        //               prêt en `MskbPhase::Done` (voie identité complète J16).
        fn read_iter(kiocb: Kiocb<'_, Arc<SepData>>, iov: &mut IovIterDest<'_>) -> Result<usize> {
            let me = kiocb.file();
            // J13 (allow_sks=8) : lecture PAR ITÉRATION du balayage. Chaque lecture bloque jusqu'au verdict de
            // l'enregistrement create_keybag en cours et rend UN enregistrement (OUT_SIZE). Elle consomme le résultat
            // (`ckb_sweep_fresh` → false) et réveille le fil du balayage pour qu'il ré-arme (sur échec). Une lecture
            // après la fin du balayage sans résultat frais rend 0 o.
            if param_allow_sks() == 8 {
                let need = sks_ipc::OUT_SIZE;
                if iov.len() < need {
                    return Err(EINVAL);
                }
                let mut core = me.core.lock();
                loop {
                    if core.state == State::Halted {
                        return Err(EIO);
                    }
                    if core.ckb_sweep_fresh {
                        let rec = core.ckb_out;
                        core.ckb_sweep_fresh = false;
                        me.cv.notify_all();
                        if iov.copy_to_iter(&rec) != rec.len() {
                            return Err(EFAULT);
                        }
                        return Ok(rec.len());
                    }
                    if core.ckb_sweep_done {
                        return Ok(0);
                    }
                    if me.cv.wait_interruptible(&mut core) {
                        return Err(ERESTARTSYS);
                    }
                }
            }
            // J19 : 10 (A1) = 6 enregistrements (identité 5 + change_lock_state) ; 11 (A2) = 7 (+ change_secret).
            // J20-A : 12 = 7 (identité 5 + change_lock_state A1 + scrd ContextCreate).
            let records = match param_allow_sks() {
                // J37 (28) : identité 5 + change_lock_state + verify_secret 0x7c + scrd ContextCreate + verify_secret 0x8c = 9.
                28 => 9,
                // J38 (29) : les 9 de J37 + le résumé des 4 opérations scrd J38 (VerifyPolicy/Externalize ×2) = 10.
                // J39 (30) : EP 0x12 identique à J38 (l'init catacombe est côté sbio) = 10.
                // J40 (31) : EP 0x12 identique à J39 = 10.
                29 | 30 | 31 | 32 | 33 => 10,
                13 | 16 => 8,
                // J35 (26) = J22 : identité 5 + change_lock_state + verify_secret (0x7c) = 7 records.
                // J36 (27) = J35 : identité 5 + change_lock_state + verify_secret (0x8c) = 7 records.
                11 | 12 | 14 | 15 | 26 | 27 => 7,
                // J26 (17), J-match (20) and J32 (21) = J19-A1 keystore half: identity 5 + change_lock_state unlock = 6 records (like 10).
                10 | 17 | 20 | 21 => 6,
                // J27 (18) = getcap, set_env, create_keybag, change_secret, verify_secret = 5 records (distinct layout from 9).
                9 | 18 => 5,
                // J29 (19) / J34 (22) = getcap, set_env, load_keybag (import), fv_unwrap_vek = 4 records (distinct layout from 5/7).
                5 | 7 | 19 | 22 => 4,
                // allow_sks=25 avec chaîne keybag (match_variant bit4) = les 3 de 24 + 5 trames = 8 records.
                25 | 34 | 35 | 36 | 37 if kbchain_enabled() => 3 + sks_keybag::KBC_STEPS,
                // allow_sks=23 (media-key) = getcap, set_env, unwrap_media_key = 3 records.
                4 | 6 | 23 | 24 | 25 | 34 | 35 | 36 | 37 => 3,
                3 => 2,
                _ => 1,
            };
            let need = sks_ipc::OUT_SIZE * records;
            // J42a : après les 10 enregistrements, u32 LE longueur du blob keybag (0 = absent) puis le blob.
            if iov.len() < need + if j42a_level() { 4 + sks_keybag::NATIVE_KEYBAG_MAX } else { 0 } {
                return Err(EINVAL);
            }
            let mut core = me.core.lock();
            loop {
                if core.state == State::Halted {
                    return Err(EIO);
                }
                let ready = match param_allow_sks() {
                    16 => core.sks_kcu == KcuPhase::Done,
                    15 => core.sks_kcw == KcwPhase::Done,
                    19 | 22 => core.sks_fv == FvPhase::Done,
                    28 | 29 | 30 | 31 | 32 | 33 => core.j37_done,
                    13 | 14 | 18 | 26 | 27 => core.sks_vs == VsPhase::Done,
                    12 => core.scrd_ctx == ScrdPhase::Done,
                    10 | 11 | 17 | 20 | 21 => core.sks_cls == ClsPhase::Done,
                    5..=7 | 9 => core.sks_mskb == MskbPhase::Done,
                    4 => core.sks_ndk == NdkPhase::Done,
                    25 | 34 | 35 | 36 | 37 if kbchain_enabled() => core.sks_media == MediaPhase::Done && core.kbc_done,
                    23 | 24 | 25 | 34 | 35 | 36 | 37 => core.sks_media == MediaPhase::Done,
                    3 => core.sks_se == SePhase::Done,
                    _ => core.sks_gc == GcPhase::Done,
                };
                if ready {
                    let mut rec = [0u8; sks_ipc::OUT_SIZE * 10];
                    rec[..sks_ipc::OUT_SIZE].copy_from_slice(&core.sks_out);
                    if records >= 2 {
                        rec[sks_ipc::OUT_SIZE..sks_ipc::OUT_SIZE * 2].copy_from_slice(&core.se_out);
                    }
                    // allow_sks=4 : le 3e enregistrement est null_d_key ; allow_sks=6 : c'est make_system_keybag
                    // standalone ; allow_sks=5 : create_keybag puis make_system_keybag (ndk_out jamais rempli en 5/6).
                    if param_allow_sks() == 4 {
                        rec[sks_ipc::OUT_SIZE * 2..sks_ipc::OUT_SIZE * 3].copy_from_slice(&core.ndk_out);
                    }
                    if param_allow_sks() == 6 {
                        rec[sks_ipc::OUT_SIZE * 2..sks_ipc::OUT_SIZE * 3].copy_from_slice(&core.mskb_out);
                    }
                    // allow_sks=23 : le 3e enregistrement est unwrap_media_key (media-key).
                    if mediakey_level() {
                        rec[sks_ipc::OUT_SIZE * 2..sks_ipc::OUT_SIZE * 3].copy_from_slice(&core.media_out);
                    }
                    // allow_sks=25 avec chaîne keybag : enregistrements 3..8 = les 5 trames (réponses CAVIARDÉES).
                    if kbchain_enabled() && records == 3 + sks_keybag::KBC_STEPS {
                        for i in 0..sks_keybag::KBC_STEPS {
                            rec[sks_ipc::OUT_SIZE * (3 + i)..sks_ipc::OUT_SIZE * (4 + i)].copy_from_slice(&core.kbc_out[i]);
                        }
                    }
                    if records == 4 && import_level() {
                        // J29 (allow_sks=19) : 3e = load_keybag (import), 4e = fv_unwrap_vek.
                        rec[sks_ipc::OUT_SIZE * 2..sks_ipc::OUT_SIZE * 3].copy_from_slice(&core.imp_lkb_out);
                        rec[sks_ipc::OUT_SIZE * 3..sks_ipc::OUT_SIZE * 4].copy_from_slice(&core.fv_out);
                    } else if records == 4 {
                        // allow_sks=5 : 3e = create_keybag ; allow_sks=7 : 3e = load_keybag. 4e = make_system_keybag.
                        let third = if param_allow_sks() == 7 { &core.lkb_out } else { &core.ckb_out };
                        rec[sks_ipc::OUT_SIZE * 2..sks_ipc::OUT_SIZE * 3].copy_from_slice(third);
                        rec[sks_ipc::OUT_SIZE * 3..sks_ipc::OUT_SIZE * 4].copy_from_slice(&core.mskb_out);
                    }
                    // J27 (allow_sks=18) : getcap, set_env, create_keybag, change_secret, verify_secret (PAS de copy/make_system).
                    // Disposition distincte des 5 enregistrements de J16 ci-dessous.
                    if setpass_level() {
                        rec[sks_ipc::OUT_SIZE * 2..sks_ipc::OUT_SIZE * 3].copy_from_slice(&core.ckb_out);
                        rec[sks_ipc::OUT_SIZE * 3..sks_ipc::OUT_SIZE * 4].copy_from_slice(&core.cs_out);
                        rec[sks_ipc::OUT_SIZE * 4..sks_ipc::OUT_SIZE * 5].copy_from_slice(&core.vs_out);
                    }
                    // J16/J19 (allow_sks=9/10/11) : getcap, set_env, create_keybag, copy_keybag, make_system (records 0..5),
                    // puis pour J19 change_lock_state (A1) ou change_secret + change_lock_state (A2).
                    if records >= 5 && !setpass_level() && !mk25_level() {
                        rec[sks_ipc::OUT_SIZE * 2..sks_ipc::OUT_SIZE * 3].copy_from_slice(&core.ckb_out);
                        rec[sks_ipc::OUT_SIZE * 3..sks_ipc::OUT_SIZE * 4].copy_from_slice(&core.copy_out);
                        rec[sks_ipc::OUT_SIZE * 4..sks_ipc::OUT_SIZE * 5].copy_from_slice(&core.mskb_out);
                    }
                    if records == 6 {
                        // J19-A1 (allow_sks=10) : 6e = change_lock_state.
                        rec[sks_ipc::OUT_SIZE * 5..sks_ipc::OUT_SIZE * 6].copy_from_slice(&core.cls_out);
                    }
                    if records == 7 {
                        if param_allow_sks() == 12 {
                            // J20-A (allow_sks=12) : 6e = change_lock_state (A1), 7e = scrd ContextCreate.
                            rec[sks_ipc::OUT_SIZE * 5..sks_ipc::OUT_SIZE * 6].copy_from_slice(&core.cls_out);
                            rec[sks_ipc::OUT_SIZE * 6..sks_ipc::OUT_SIZE * 7].copy_from_slice(&core.scrd_out);
                        } else if matches!(param_allow_sks(), 14 | 26 | 27) {
                            // J22 (allow_sks=14) / J35 (26) : PAS de change_secret. 6e = change_lock_state (A1), 7e = verify_secret.
                            rec[sks_ipc::OUT_SIZE * 5..sks_ipc::OUT_SIZE * 6].copy_from_slice(&core.cls_out);
                            rec[sks_ipc::OUT_SIZE * 6..sks_ipc::OUT_SIZE * 7].copy_from_slice(&core.vs_out);
                        } else if param_allow_sks() == 15 {
                            // J24 (allow_sks=15) : PAS de change_secret. 6e = change_lock_state (A1), 7e = kc_wrap.
                            rec[sks_ipc::OUT_SIZE * 5..sks_ipc::OUT_SIZE * 6].copy_from_slice(&core.cls_out);
                            rec[sks_ipc::OUT_SIZE * 6..sks_ipc::OUT_SIZE * 7].copy_from_slice(&core.kcw_out);
                        } else {
                            // J19-A2 (allow_sks=11) : 6e = change_secret, 7e = change_lock_state.
                            rec[sks_ipc::OUT_SIZE * 5..sks_ipc::OUT_SIZE * 6].copy_from_slice(&core.cs_out);
                            rec[sks_ipc::OUT_SIZE * 6..sks_ipc::OUT_SIZE * 7].copy_from_slice(&core.cls_out);
                        }
                    }
                    if (records == 9 || records == 10) && j37_level() {
                        // J37 (28) : 6e change_lock_state, 7e verify_secret 0x7c, 8e scrd ContextCreate (résumé caviardé), 9e 0x8c.
                        rec[sks_ipc::OUT_SIZE * 5..sks_ipc::OUT_SIZE * 6].copy_from_slice(&core.cls_out);
                        rec[sks_ipc::OUT_SIZE * 6..sks_ipc::OUT_SIZE * 7].copy_from_slice(&core.vs1_out);
                        rec[sks_ipc::OUT_SIZE * 7..sks_ipc::OUT_SIZE * 8].copy_from_slice(&core.scrd_out);
                        rec[sks_ipc::OUT_SIZE * 8..sks_ipc::OUT_SIZE * 9].copy_from_slice(&core.vs_out);
                        // J38 (29) : 10e = résumé des 4 opérations scrd (mot + champs non secrets de VerifyPolicy).
                        if records == 10 {
                            rec[sks_ipc::OUT_SIZE * 9..sks_ipc::OUT_SIZE * 10].copy_from_slice(&core.j38_out);
                        }
                    }
                    if records == 8 && !mk25_level() {
                        if param_allow_sks() == 16 {
                            // J25 (allow_sks=16) : PAS de change_secret. 6e = change_lock_state (A1), 7e = kc_wrap, 8e = kc_unwrap.
                            rec[sks_ipc::OUT_SIZE * 5..sks_ipc::OUT_SIZE * 6].copy_from_slice(&core.cls_out);
                            rec[sks_ipc::OUT_SIZE * 6..sks_ipc::OUT_SIZE * 7].copy_from_slice(&core.kcw_out);
                            rec[sks_ipc::OUT_SIZE * 7..sks_ipc::OUT_SIZE * 8].copy_from_slice(&core.kcu_out);
                        } else {
                            // J21 phase 1 (allow_sks=13) : 6e = change_secret, 7e = change_lock_state, 8e = verify_secret.
                            rec[sks_ipc::OUT_SIZE * 5..sks_ipc::OUT_SIZE * 6].copy_from_slice(&core.cs_out);
                            rec[sks_ipc::OUT_SIZE * 6..sks_ipc::OUT_SIZE * 7].copy_from_slice(&core.cls_out);
                            rec[sks_ipc::OUT_SIZE * 7..sks_ipc::OUT_SIZE * 8].copy_from_slice(&core.vs_out);
                        }
                    }
                    let rec = &rec[..need];
                    if iov.copy_to_iter(rec) != rec.len() {
                        return Err(EFAULT);
                    }
                    if j42a_level() {
                        let kb = &core.kb_blob[..];
                        let len = (kb.len() as u32).to_le_bytes();
                        if iov.copy_to_iter(&len) != 4 || iov.copy_to_iter(kb) != kb.len() {
                            return Err(EFAULT);
                        }
                        return Ok(rec.len() + 4 + kb.len());
                    }
                    return Ok(rec.len());
                }
                if me.cv.wait_interruptible(&mut core) {
                    return Err(ERESTARTSYS);
                }
            }
        }

        // write : get_capabilities (0x64 o) → `sks_submit` ; set_env (0x470 o, allow_sks>=3) → `sks_submit_setenv` ;
        //         null_d_key (0x60 o, allow_sks=4) → `sks_submit_nulldkey` ; keybag (0x80 o create_keybag OU 0x84 o
        //         make_system_keybag, allow_sks=5) → `sks_submit_keybag` (la phase du fil du probe les distingue ; la
        //         porte recontrôle la longueur par op). Longueurs toutes distinctes : aucune ambiguïté.
        fn write_iter(kiocb: Kiocb<'_, Arc<SepData>>, iov: &mut IovIterSource<'_>) -> Result<usize> {
            let me = kiocb.file();
            let n = iov.len();
            // J16 (allow_sks=9) : voie identité complète, routée par une seule porte (`sks_submit_identity`). Les
            // longueurs admises sont getcap/copy 0x64, set_env 0x470, create 0x78, make_system 0x6c (copy et getcap
            // partagent 0x64 ; la porte tranche par la phase courante). PRIORITAIRE sur `getcap` (même longueur 0x64).
            // J19 (allow_sks=10/11) adds variable-length unlock bodies (change_secret / change_lock_state) that cannot be
            // enumerated by length, so for 10/11 EVERY write routes to `sks_submit_identity`, which validates by phase.
            // J20-A (allow_sks=12): the userland writes are EXACTLY the J19-A1 ones (identity chain + change_lock_state);
            // the scrd ContextCreate is sent by the kernel itself (no userland write), so 12 routes like 10/11.
            // J24 (allow_sks=15): the userland writes are the J22 A1 chain (identity + change_lock_state) plus the fixed
            // 0x90 kc_wrap body; all routed by phase through `sks_submit_identity`, so 15 routes like 10..=14.
            let identity = match param_allow_sks() {
                9 => {
                    n == sks_ipc::GETCAP_LEN
                        || n == sks_setenv::SETENV_LEN
                        || n == sks_keybag::CKB_LEN
                        || n == sks_keybag::COPY_LEN
                        || n == sks_keybag::MSKB_LEN
                }
                // J26 (17), J-match (20) and J32 (21) write the EXACT J19-A1 bodies (identity chain + change_lock_state), all phase-routed.
                // J35 (26) writes the J22 bodies (identity + change_lock_state) then verify_secret 0x7c, phase-routed.
                // J36 (27) writes the J35 bodies (identity + change_lock_state) then verify_secret 0x8c, phase-routed.
                // J37 (28) writes the J35 bodies, then verify_secret 0x7c, then verify_secret 0x8c (test credential), phase-routed.
                10 | 11 | 12 | 13 | 14 | 15 | 16 | 17 | 20 | 21 | 26 | 27 | 28 | 29 | 30 | 31 | 32 | 33 => true,
                // J27 (18): writes create_keybag (0x78), change_secret (variable), verify_secret (0x8c), all phase-routed.
                18 => true,
                // J29 (19) / J34 (22): write load_keybag import (~0x630) then fv_unwrap_vek (~0x1ec), both variable, phase-routed.
                19 | 22 => true,
                // allow_sks=23 (media-key): writes getcap (0x64), set_env (0x470), unwrap_media_key (0x94), all phase-routed
                // through `sks_submit_identity` (like import), so set_env and the 0x32 body are accepted in mode 23.
                // allow_sks=25 : comme 24, plus (match_variant bit4) les 5 trames de la chaîne keybag, routées par phase.
                23 | 24 | 25 | 34 | 35 | 36 | 37 => true,
                _ => false,
            };
            let getcap = n == sks_ipc::GETCAP_LEN && !sks_full_identity();
            let setenv = n == sks_setenv::SETENV_LEN && (3..=8).contains(&param_allow_sks());
            let nulldkey = n == sks_nulldkey::NULLDKEY_LEN && param_allow_sks() == 4;
            let keybag = (n == sks_keybag::CKB_LEN || n == sks_keybag::MSKB_LEN) && param_allow_sks() == 5;
            let mskb_std = n == sks_keybag::MSKB_LEN && param_allow_sks() == 6;
            let loadkeybag = (n == sks_keybag::LKB_LEN || n == sks_keybag::MSKB_LEN) && param_allow_sks() == 7;
            // J13 : balayage create_keybag (0x80 o, un enregistrement par couple class/field2) pour allow_sks=8.
            let sweep = n == sks_keybag::CKB_LEN && param_allow_sks() == 8;
            if !(identity || getcap || setenv || nulldkey || keybag || mskb_std || loadkeybag || sweep) {
                return Err(EINVAL);
            }
            let mut buf = KVec::with_capacity(n, GFP_KERNEL)?;
            if iov.copy_from_iter_vec(&mut buf, GFP_KERNEL)? != n {
                return Err(EFAULT);
            }
            if identity {
                me.sks_submit_identity(&buf)?;
            } else if getcap {
                me.sks_submit(&buf)?;
            } else if setenv {
                me.sks_submit_setenv(&buf)?;
            } else if nulldkey {
                me.sks_submit_nulldkey(&buf)?;
            } else if mskb_std {
                me.sks_submit_mskb_std(&buf)?;
            } else if loadkeybag {
                me.sks_submit_loadkeybag(&buf)?;
            } else if sweep {
                me.sks_submit_sweep(&buf)?;
            } else {
                me.sks_submit_keybag(&buf)?;
            }
            Ok(n)
        }
    }

    fn register_sks_dev(data: &Arc<SepData>) -> Result {
        let reg = KBox::pin_init(
            try_pin_init!(SksDev {
                reg <- MiscDeviceRegistration::register(MiscDeviceOptions { name: c_str!("sep_sks") }),
                data: data.clone(),
            }),
            GFP_KERNEL,
        )?;
        // Jamais libéré (cf. `SksDev`) : `open` s'appuie dessus.
        core::mem::forget(reg);
        Ok(())
    }

    // --- /dev/sep_x2 (allow_sks=35, X2-A) -------------------------------------------------------------------
    // write : UNE trame 0x22 entière, jouée jusqu'à sa réponse (`SepData::x2a_write`).
    // read  : le résultat de cette trame (`X2aRec`), suivi du blob (oc) ou du chiffré (oe) ; UNE fois, puis effacé. EAGAIN
    //         s'il n'y a rien. `od` ne rend que son verdict : le clair reste dans le noyau.
    // Un seul ouvreur, CAP_SYS_ADMIN exigé en plus des droits du fichier (0600 root). La fermeture clôt la phase.
    // allow_sks=36 (X2-B), même fichier : write = le numéro du pas (`x2b_gate::encode_cmd`), read = son `X2bRec` (codes seuls).
    // allow_sks=37 (X2-C) : de même avec `x2c_gate` ; une passe s'ouvre par un write sans résultat et se clôt par un second.
    struct X2File;

    #[pin_data]
    struct X2Dev {
        #[pin]
        reg: MiscDeviceRegistration<X2File>,
        data: Arc<SepData>,
    }

    #[vtable]
    impl MiscDevice for X2File {
        type Ptr = Arc<SepData>;

        fn open(_file: &File, misc: &MiscDeviceRegistration<X2File>) -> Result<Arc<SepData>> {
            // SAFETY: `capable` ne lit que les droits de la tâche courante ; on est en contexte processus.
            if !unsafe { bindings::capable(bindings::CAP_SYS_ADMIN as kernel::ffi::c_int) } {
                return Err(EPERM);
            }
            // SAFETY: le seul `MiscDeviceRegistration<X2File>` enregistré est le champ `reg` d'un `X2Dev` épinglé
            // dans un `KBox` oublié (`core::mem::forget`) : jamais libéré, `container_of` reste valide.
            let x: &X2Dev = unsafe { &*kernel::container_of!(core::ptr::from_ref(misc).cast_mut(), X2Dev, reg) };
            let d = &x.data;
            if d.x2_opened.cmpxchg(0, 1, Full).is_err() {
                return Err(EBUSY);
            }
            dev_info!(d.dev, "/dev/sep_x2 ouvert\n");
            Ok(d.clone())
        }

        fn release(device: Arc<SepData>, _file: &File) {
            if let Some(x) = device.core.lock().x2a.as_mut() {
                x.close();
            }
            if x2b_level() {
                device.x2b_close(&mut device.core.lock());
            }
            if let Some(x) = device.core.lock().x2c.as_mut() {
                x.close();
            }
            device.x2_opened.store(0, Release);
        }

        fn read_iter(kiocb: Kiocb<'_, Arc<SepData>>, iov: &mut IovIterDest<'_>) -> Result<usize> {
            let me = kiocb.file();
            if x2b_level() {
                if iov.len() < X2B_REC_LEN {
                    return Err(EINVAL);
                }
                let rec = me.core.lock().x2b.as_mut().ok_or(EPERM)?.rec.take().ok_or(EAGAIN)?;
                return if iov.copy_to_iter(&rec.encode()) == X2B_REC_LEN { Ok(X2B_REC_LEN) } else { Err(EFAULT) };
            }
            if x2c_level() {
                if iov.len() < X2C_REC_LEN {
                    return Err(EINVAL);
                }
                let mut core = me.core.lock();
                let x = core.x2c.as_mut().ok_or(EPERM)?;
                let rec = x.rec.as_ref().ok_or(EAGAIN)?;
                // X2-D `creer` : la clé enveloppée ou la donnée chiffrée suit le résultat. Vide dans tous les autres cas.
                let out = x.gate.export(rec);
                let n = X2C_REC_LEN + out.len();
                if iov.len() < n {
                    return Err(EINVAL);
                }
                let ok = iov.copy_to_iter(&rec.encode()) == X2C_REC_LEN && iov.copy_to_iter(out) == out.len();
                x.rec = None;
                return if ok { Ok(n) } else { Err(EFAULT) };
            }
            if iov.len() < X2A_REC_MAX {
                return Err(EINVAL);
            }
            let mut core = me.core.lock();
            let x = core.x2a.as_mut().ok_or(EPERM)?;
            let rec = x.rec.take().ok_or(EAGAIN)?;
            let ok = iov.copy_to_iter(&rec.encode()) == X2A_HDR && iov.copy_to_iter(&x.out[..rec.len]) == rec.len;
            wipe(&mut x.out);
            if ok { Ok(X2A_HDR + rec.len) } else { Err(EFAULT) }
        }

        fn write_iter(kiocb: Kiocb<'_, Arc<SepData>>, iov: &mut IovIterSource<'_>) -> Result<usize> {
            let me = kiocb.file();
            let n = iov.len();
            if x2b_level() {
                if n != X2B_CMD_LEN {
                    return Err(EINVAL);
                }
                let mut buf = KVec::with_capacity(n, GFP_KERNEL)?;
                return match iov.copy_from_iter_vec(&mut buf, GFP_KERNEL) {
                    Ok(m) if m == n => me.x2b_write(&buf).map(|()| n),
                    _ => Err(EFAULT),
                };
            }
            if x2c_level() && n == X2D_LOAD_LEN {
                let mut buf = KVec::with_capacity(n, GFP_KERNEL)?;
                let r = match iov.copy_from_iter_vec(&mut buf, GFP_KERNEL) {
                    Ok(m) if m == n => me.x2d_load(&buf),
                    _ => Err(EFAULT),
                };
                wipe(&mut buf);
                return r.map(|()| n);
            }
            if x2c_level() {
                if n != X2C_CMD_LEN {
                    return Err(EINVAL);
                }
                let mut buf = KVec::with_capacity(n, GFP_KERNEL)?;
                return match iov.copy_from_iter_vec(&mut buf, GFP_KERNEL) {
                    Ok(m) if m == n => me.x2c_write(&buf).map(|()| n),
                    _ => Err(EFAULT),
                };
            }
            if n == 0 || n > REFKEY_REQ_MAX {
                return Err(EINVAL);
            }
            let mut buf = KVec::with_capacity(n, GFP_KERNEL)?;
            let r = match iov.copy_from_iter_vec(&mut buf, GFP_KERNEL) {
                Ok(m) if m == n => me.x2a_write(&buf),
                _ => Err(EFAULT),
            };
            wipe(&mut buf);
            r.map(|()| n)
        }
    }

    fn register_x2_dev(data: &Arc<SepData>) -> Result {
        let reg = KBox::pin_init(
            try_pin_init!(X2Dev {
                reg <- MiscDeviceRegistration::register(MiscDeviceOptions { name: c_str!("sep_x2") }),
                data: data.clone(),
            }),
            GFP_KERNEL,
        )?;
        // Jamais libéré (cf. `X2Dev`) : `open` s'appuie dessus.
        core::mem::forget(reg);
        Ok(())
    }

    // --- pilote ---------------------------------------------------------------------------------------------
    pub(crate) struct SepNative {
        data: Arc<SepData>,
    }

    kernel::of_device_table!(
        OF_TABLE,
        <SepNative as platform::Driver>::IdInfo,
        [(of::DeviceId::new(c_str!("j314c,sep-native")), ())]
    );

    fn probe_inner(pdev: &platform::Device<device::Core<'_>>) -> Result<SepNative> {
        let dev = pdev.as_ref();
        let node = dev.of_node().ok_or(ENODEV)?;
        // Nœud `apple,sep` d'origine (porte les manifestes copiés par m1n1) ; doit rester `disabled`.
        let orig = node.parse_phandle(c_str!("j314c,sep-node"), 0).ok_or_else(|| {
            dev_err!(dev, "propriété j314c,sep-node absente (overlay sep_native_ovl ?)\n");
            ENODEV
        })?;
        if !prop_is(&orig, c_str!("compatible"), b"apple,sep\0") || !prop_is(&orig, c_str!("status"), b"disabled\0") {
            dev_err!(dev, "le nœud référencé n'est pas un apple,sep désactivé : refus (risque de 2 clients mailbox)\n");
            return Err(ENODEV);
        }
        let res = node.reserved_mem_region_to_resource_byname(c_str!("sepfw")).inspect_err(|_| {
            dev_err!(dev, "pas de région sepfw (m1n1 n'a pas vu d'alias sep) : rien à faire\n");
        })?;
        let fw = FwRegion { phys: res.start(), size: res.size().try_into()? };
        let lpol: KVec<u8> = orig.get_property(c_str!("local-policy-manifest")).inspect_err(|_| {
            dev_err!(dev, "local-policy-manifest absent\n");
        })?;
        let ibot: KVec<u8> = orig.get_property(c_str!("iboot-manifest")).inspect_err(|_| {
            dev_err!(dev, "iboot-manifest absent\n");
        })?;
        dev_info!(
            dev,
            "trouvé : sepfw phys {:#x} taille {:#x}, local-policy-manifest {:#x} o, iboot-manifest {:#x} o\n",
            fw.phys, fw.size, lpol.len(), ibot.len()
        );

        let shmem = build_shmem(dev, &lpol, &ibot)?;
        dev_info!(dev, "shmem {:#x} o allouée, IOVA {:#x} (magic panique {:?})\n", SHMEM_SIZE, shmem.dma_address(),
                  SHMEM_MAGIC_PANIC);
        let ool = if param_allow_xart() {
            let a = dma::Coherent::<u8>::zeroed_slice(dev, OOL_SIZE, GFP_KERNEL)?;
            let b = dma::Coherent::<u8>::zeroed_slice(dev, OOL_SIZE, GFP_KERNEL)?;
            dev_info!(dev, "OOL 0x13 alloués : A IOVA {:#x}, B IOVA {:#x}\n", a.dma_address(), b.dma_address());
            Some((a, b))
        } else {
            None
        };
        let sbio_ool = if param_allow_sbio() {
            let a = dma::Coherent::<u8>::zeroed_slice(dev, SBIO_OOL_SIZE, GFP_KERNEL)?;
            let b = dma::Coherent::<u8>::zeroed_slice(dev, SBIO_OOL_SIZE, GFP_KERNEL)?;
            dev_info!(dev, "OOL 0x08 alloués : A8 IOVA {:#x}, B8 IOVA {:#x}\n", a.dma_address(), b.dma_address());
            Some((a, b))
        } else {
            None
        };
        let ks_ool = if param_allow_sks() != 0 {
            let alloc = |i: usize| -> Result<(Ool, Ool)> {
                let n = KS_EPS[i].size as usize;
                let a = dma::Coherent::<u8>::zeroed_slice(dev, n, GFP_KERNEL)?;
                let b = dma::Coherent::<u8>::zeroed_slice(dev, n, GFP_KERNEL)?;
                dev_info!(dev, "OOL '{}' alloués : A IOVA {:#x}, B IOVA {:#x}, {:#x} o chacun\n", KS_EPS[i].name_str(), a.dma_address(), b.dma_address(), n);
                Ok((a, b))
            };
            Some([alloc(KS_SKDL)?, alloc(KS_SKS)?, alloc(KS_SCRD)?])
        } else {
            None
        };
        let bsnap = KVec::with_capacity(if ool.is_some() { OOL_SIZE } else { 0 }, GFP_KERNEL)?;
        let relay_buf = KVec::with_capacity(if param_allow_relay() { MAX_REPLY } else { 0 }, GFP_KERNEL)?;
        // File de l'écoute E-ENROLL-START (SPONT_LEN × B8), seulement si allow_sbio_bio=1 ; remplie de zéros ici
        // (aucune allocation dans le work).
        let spont_n = if param_sbio_bio() != 0 { SPONT_LEN * SBIO_OOL_SIZE } else { 0 };
        let mut spont_buf = KVec::with_capacity(spont_n, GFP_KERNEL)?;
        spont_buf.resize(spont_n, 0, GFP_KERNEL)?;
        // J42a : réponse copy_keybag complète (le blob en est extrait sur place).
        let kb_blob = KVec::with_capacity(if j42a_level() { sks_keybag::IMPORT_FRAME_MAX } else { 0 }, GFP_KERNEL)?;
        let x2a = if x2a_level() { Some(KBox::new(X2a::new(), GFP_KERNEL)?) } else { None };
        let x2b = if x2b_level() { Some(X2b::alloc()?) } else { None };
        let x2c = if x2c_level() { Some(X2c::alloc()?) } else { None };

        let data = Arc::pin_init(
            try_pin_init!(SepData {
                dev: ARef::<device::Device>::from(dev),
                shmem,
                ool,
                sbio_ool,
                ks_ool,
                fw,
                ring: Ring::new(),
                opened: Atomic::new(0),
                sbio_opened: Atomic::new(0),
                sks_opened: Atomic::new(0),
                x2_opened: Atomic::new(0),
                core <- new_mutex!(Core::new(bsnap, relay_buf, spont_buf, kb_blob, x2a, x2b, x2c)),
                tx <- new_mutex!(None),
                cv <- new_condvar!(),
                work <- new_work!("SepData::work"),
            }),
            GFP_KERNEL,
        )?;
        let mbox = Mailbox::new_byname(dev, c_str!("mbox"), data.clone()).inspect_err(|e| {
            dev_err!(dev, "mailbox 'mbox' indisponible : {:?}\n", e);
        })?;
        *data.tx.lock() = Some(mbox);
        dev_info!(dev, "mailbox 'mbox' prise (réception active, rien envoyé)\n");

        if param_allow_boot() == 0 {
            dev_info!(dev, "allow_boot=0 : AUCUN envoi au SEP. Fin du probe.\n");
        } else {
            dev_info!(dev, "allow_boot=1 : séquence de boot m1n1 (GET_STATUS/TZ0/GET_STATUS/IMG4+SET_SHMEM)\n");
            // Erreur de boot ≠ échec du probe : une fois un mot envoyé, rien ne doit être libéré.
            match boot(&data) {
                Ok(()) => {
                    data.settle(DISCOVERY_SETTLE_MS);
                    if param_allow_xart() {
                        match data.open_xart().and_then(|()| register_xart_dev(&data)) {
                            Ok(()) => {
                                let save_txt = match save_action(param_allow_save_ack(), param_save_policy(), 0) {
                                    SaveAction::Queue if j40_level() => "AUTORISÉ J40 (xart_save_policy=2 : fenêtre ouverte au verify_secret 0x7c PARAM 0 de notre keybag, avant = arrêt sans ACK ; au plus 8, le 9e = arrêt sans ACK ; persistance PUIS ACK par sepd)",
                                    SaveAction::Queue if ack_epoch() => "AUTORISÉ (xart_save_policy=2 : époque Linux, chaque SAVE journalisé, 0x09 patient 60 s)",
                                    SaveAction::Queue => "AUTORISÉ",
                                    SaveAction::Defer => "refusé (xart_save_policy=1 : un SAVE est DIFFÉRÉ, ni ACK ni Halted, plafond 8)",
                                    SaveAction::Halt | SaveAction::HaltCap => "refusé (un SAVE → Halted)",
                                };
                                dev_info!(dev, "/dev/sep_native prêt (lancer sepd) ; ACK des SAVE : {}\n", save_txt);
                                // J9a/J9b : /dev/sep_sks existe avant l'ouverture de sks ; il n'accepte les requêtes qu'au bon
                                // moment. Échec de création → le fil du probe n'aura aucune requête : rien envoyé à 0x12.
                                if param_allow_sks() >= 2 {
                                    let tool = match param_allow_sks() {
                                        28 => "sks_setenv run --enroll-gate-j37 (J37 : APRÈS les 2 passes capteur, identité + change_lock_state + verify_secret 0x7c PUIS 0x8c ; le noyau fait le scrd ContextCreate entre les deux) ; sbiod run --upto enroll-gate pour le 0x03",
                                        33 => "sepd enroll (J42a : sks_setenv run --enroll-gate-j38 --keybag-out, puis enrôlement et finalisation catacombe)",
                                        37 => "sepd x2c (X2-C : même chaîne que 34, puis les 24 pas sur /dev/sep_x2, DOIGT)",
                                        36 => "sepd x2b (X2-B : même chaîne que 34, puis les 17 pas sur /dev/sep_x2)",
                                        35 => "sepd x2a (X2-A : même chaîne que 34, puis les trames 0x22 sur /dev/sep_x2)",
                                        34 => "sepd serve (J42b : sks_setenv run --native-chain, chaîne de login native uid 1000)",
                                        32 => "sks_setenv run --enroll-gate-j38 (J41 : = J40 jusqu'au 0x03, budget 24) ; sbiod run --upto enroll-j41 (2 passes, init catacombe, 0x03, puis poses d'enrôlement et passes de match uid 1000 — DOIGT)",
                                        31 => "sks_setenv run --enroll-gate-j38 (J40 : = J39, SAVE ACQUITTÉS après le 0x7c PARAM 0, budget 8 ; sepd sur le store d'époque) ; sbiod run --upto enroll-gate-j39 (2 passes, init catacombe, puis le 0x03)",
                                        30 => "sks_setenv run --enroll-gate-j38 (J39 : chaîne EP 0x12 = J38, lancée APRÈS 0x6b/0x2d(-1)/0x6b) ; sbiod run --upto enroll-gate-j39 (2 passes, init catacombe, puis le 0x03)",
                                        29 => "sks_setenv run --enroll-gate-j38 (J38 : comme J37 ; le noyau ajoute VerifyPolicy TouchIdEnrollment + ExternalizeContext avant ET après le 0x8c) ; sbiod run --upto enroll-gate pour le 0x03",
                                        27 => "sks_setenv run --enroll-gate (J36 : APRÈS les 2 passes capteur, identité + change_lock_state + verify_secret 0x8c, passcode de test + credential de test J36) ; sbiod run --upto enroll-gate pour le 0x03",
                                        26 => "sks_setenv run --passcode-probe (J35 : identité + change_lock_state + verify_secret 0x7c, passcode de test épinglé J35PRB = blob1 du create)",
                                        25 => "sks_setenv run --mediakey-file … [--chain-frame ×5] (allow_sks=25 : niveau 24 + variantes match_variant ; cf. pending/mk25_match_variants_go.sh)",
                                        24 => "sks_setenv run --mediakey-file … (allow_sks=24 : catacombe T0, puis getcap/set_env/[0x32 si bit2_steps bit0] T1, puis [0x71 si bit2_steps bit1] T2 via sbiod --upto bit2-match, puis passe de match)",
                                        23 => "sks_setenv run --mediakey-file … (allow_sks=23 : sonde media-key, getcap/set_env/0x32 après 2 passes capteur)",
                                        22 => "sks_setenv run --enroll-import --lkb-file … --fv-file … (J34 : MÊME passe de match que 21, mais la chaîne EP 0x12 DIFFÉRÉE IMPORTE le vrai keybag/escrow macOS 13.5 — load_keybag + fv_unwrap_vek — au lieu de l'identité ; sepd sert l'époque macOS fraîche L5 ; sbiod --upto match-probe)",
                                        21 => "sks_setenv run --unlock (J32 : MÊME chaîne que 20, mais lancée APRÈS les 2 imports catacombe — sbiod --upto match-probe importe la catacombe AVANT l'unlock ; observer lockState uid du match T0/T1)",
                                        20 => "sks_setenv run --unlock (J-match : identité + change_lock_state(cible 0), sans secret — MÊME chaîne que 10/17 ; le match suit sur 0x08 via sbiod --upto match-probe)",
                                        19 => "sks_setenv run --enroll-import --lkb-file … --fv-file … (J29 : REPLAY load_keybag(keybag disque macOS) + fv_unwrap_vek(escrow VEK/KEK), en-tête reconstruit)",
                                        18 => "sks_setenv run --enroll-setpass (J27 : create_keybag(type=0) + change_secret(secret clair) + verify_secret, sur le handle de create)",
                                        11 => "sks_setenv run --unlock-secret [--secret HEX] (J19-A2 : identité + change_secret(S) + change_lock_state)",
                                        10 => "sks_setenv run --unlock (J19-A1 : identité + change_lock_state(cible 0), sans secret)",
                                        9 => "sks_setenv run --identity (J16 : create_keybag + copy_keybag + make_system_keybag)",
                                        8 => "sks_setenv run --sweep (J15 : BALAYAGE create_keybag, compte « albert » fixe, handle_y {0,1,-1}, STOP au 1er PARAM 0)",
                                        6 => "sks_setenv run --mskb --uid … (J11 : make_system_keybag STANDALONE)",
                                        5 => "sks_setenv run --keybag --account … --uid … (J14 : create_keybag puis make_system_keybag)",
                                        4 => "sks_setenv run (J9c : null_d_key en 3e écriture)",
                                        3 => "sks_setenv run",
                                        _ => "sks_getcap run",
                                    };
                                    match register_sks_dev(&data) {
                                        Ok(()) => dev_info!(dev, "/dev/sep_sks prêt (lancer {})\n", tool),
                                        Err(e) => dev_err!(dev, "/dev/sep_sks non créé : {:?} (rien ne sera envoyé à 0x12)\n", e),
                                    }
                                    if x2a_level() {
                                        match register_x2_dev(&data) {
                                            Ok(()) => dev_info!(dev, "/dev/sep_x2 prêt (X2-A, mode {})\n", param_x2a_mode()),
                                            Err(e) => dev_err!(dev, "/dev/sep_x2 non créé : {:?} (aucune trame 0x22 possible)\n", e),
                                        }
                                    }
                                    if x2b_level() {
                                        match register_x2_dev(&data) {
                                            Ok(()) => dev_info!(dev, "/dev/sep_x2 prêt (X2-B, 17 pas)\n"),
                                            Err(e) => dev_err!(dev, "/dev/sep_x2 non créé : {:?} (aucun pas X2-B possible)\n", e),
                                        }
                                    }
                                    if x2c_level() {
                                        match register_x2_dev(&data) {
                                            Ok(()) => dev_info!(dev, "/dev/sep_x2 prêt ({})\n", x2c_mode().map_or("?", X2cMode::label)),
                                            Err(e) => dev_err!(dev, "/dev/sep_x2 non créé : {:?} (aucun pas X2-C possible)\n", e),
                                        }
                                    }
                                }
                                // Le probe (insmod) attend ici la fin de J3 ; sepd sert le xART en parallèle.
                                if param_allow_sbio() {
                                    match data.run_sbio() {
                                        Ok(true) => match register_sbio_dev(&data) {
                                            Ok(()) => {
                                                dev_info!(dev, "/dev/sep_sbio prêt (lancer sbiod)\n");
                                                // J32 (allow_sks=21) : /dev/sep_sbio est créé ; sbiod va jouer les deux passes
                                                // puis les deux imports catacombe. C'est MAINTENANT (et seulement ici) qu'on
                                                // lance la chaîne EP 0x12 identité+unlock DIFFÉRÉE, qui attend d'abord les deux
                                                // imports (T0) avant de déverrouiller (T1) ; la passe de match attend ensuite.
                                                if defer_keystore() {
                                                    data.run_keystore_deferred();
                                                }
                                            }
                                            Err(e) => dev_err!(dev, "/dev/sep_sbio non créé : {:?} (rien de plus envoyé à sbio)\n", e),
                                        },
                                        Ok(false) => {}
                                        Err(e) => dev_err!(dev, "sbio : arrêt {:?} (état {:?})\n", e, data.state()),
                                    }
                                }
                                // J9a/J9b : un lecteur de /dev/sep_sks a toujours un verdict (NON ENVOYÉ si on n'est jamais
                                // arrivé jusqu'à sks) ; sans effet s'il est déjà donné.
                                if param_allow_sks() >= 2 {
                                    let mut c = data.core.lock();
                                    data.sks_getcap_finish(&mut c);
                                    data.sks_setenv_finish(&mut c);
                                    data.sks_nulldkey_finish(&mut c);
                                    data.sks_createkeybag_finish(&mut c);
                                    data.sks_mskb_finish(&mut c);
                                    data.sks_mskb_std_finish(&mut c);
                                    data.sks_sweep_finish(&mut c);
                                    data.sks_change_secret_finish(&mut c);
                                    data.sks_change_lock_state_finish(&mut c);
                                    // J21/J27 : clore verify_secret aussi, sinon un lecteur de /dev/sep_sks resterait
                                    // bloqué (idempotent, gardé par enroll_level/setpass_level).
                                    data.sks_verify_secret_finish(&mut c);
                                    // J29 : clore load_keybag (import) et fv_unwrap_vek (idempotent, gardé par import_level).
                                    data.sks_imp_lkb_finish(&mut c);
                                    data.sks_fv_finish(&mut c);
                                    // allow_sks=23 : clore unwrap_media_key (idempotent, gardé par mediakey_level).
                                    data.sks_media_finish(&mut c);
                                }
                            }
                            Err(e) => dev_err!(dev, "0x13 non servi : {:?} (état {:?})\n", e, data.state()),
                        }
                    }
                }
                Err(e) => dev_err!(dev, "boot interrompu : {:?} (état {:?})\n", e, data.state()),
            }
            data.log_table();
        }
        Ok(SepNative { data })
    }

    impl platform::Driver for SepNative {
        type IdInfo = ();
        type Data<'bound> = SepNative;
        const OF_ID_TABLE: Option<of::IdTable<Self::IdInfo>> = Some(&OF_TABLE);

        fn probe<'bound>(
            pdev: &'bound platform::Device<device::Core<'_>>,
            _info: Option<&'bound Self::IdInfo>,
        ) -> impl PinInit<Self::Data<'bound>, Error> + 'bound {
            // Normalement allow_sks (identité, EP 0x12) et le relais capteur (allow_sbio_relay, EP 0x08) s'excluent :
            // les niveaux 1..8 ont été vérifiés relais coupé. EXCEPTIONS, DEUX modes combinés sur deux EP disjoints,
            // identité d'abord (run_keystore, EP 0x12) PUIS, après le 0x73, le relais capteur (EP 0x08), dans cet ordre :
            //  - J17 « prêt pour l'enrôlement » : allow_sks=9 + allow_sbio_relay=1 + allow_sbio_params=3, SANS doigt
            //    (allow_sbio_bio=0) ;
            //  - J18 « sonde d'enrôlement » : J17 + allow_sbio_bio=1 = après l'init capteur, UN 0x03 commandStartEnroll
            //    (charge fixe 68 o à zéro, hypothèse, cf. bio.rs) puis ÉCOUTE seule avec un doigt. Le pilotage RÉEL de
            //    l'enrôlement (boucle 0x23/0x06/0x65/0x07/0x28/0x08) reste INATTEIGNABLE : 0x06 (_lastImageProcessingParams,
            //    nonce par verrou) et 0x28 (cacheCaptureData) sont des charges INCONNUES (bio.rs) que la porte n'émet
            //    jamais ; allow_sbio_bio=1 n'émet QUE le 0x03 deviné, puis écoute (aucune charge devinée dans une passe).
            // J19 (allow_sks=10/11, déverrouillage natif du keybag), J20-A (allow_sks=12, scrd ContextCreate), J21
            // phase 1 (allow_sks=13, verify_secret après A2), J22 (allow_sks=14, verify_secret après A1 SANS
            // change_secret), J24 (allow_sks=15, kc_wrap keyclass 7 après A1) et J25 (allow_sks=16, round-trip
            // kc_wrap/kc_unwrap après A1) : identité + keystore PUR, JAMAIS combiné au relais capteur ni à allow_sbio_bio.
            // j17/j18 exigent ==9 → pour 10..16 ils restent faux, donc toute activation de allow_sbio_relay /
            // allow_sbio_bio est refusée par les clauses génériques (fail-closed).
            let j17_identity_plus_sensor = param_allow_sks() == 9 && param_allow_relay() && param_sbio_params() == 3;
            let j18_enroll_probe = j17_identity_plus_sensor && param_sbio_bio() == 1;
            // J26 « sonde d'enrôlement sous keybag déverrouillé » : identité + UNLOCK (allow_sks=17, = la chaîne
            // J19-A1) PUIS, après le 0x73, le relais capteur (allow_sbio_relay=1, allow_sbio_params=3) et UN 0x03
            // commandStartEnroll FIDÈLE (bio level 2 : enroll_indata_v2_t avec uid + CredentialSet = sonde marquée).
            // Même garde d'exception que J17/J18, mais le keybag est déverrouillé. allow_sks=17 EXIGE la combinaison J26.
            let j26_identity_plus_sensor = param_allow_sks() == 17 && param_allow_relay() && param_sbio_params() == 3;
            let j26_enroll_probe = j26_identity_plus_sensor && param_sbio_bio() == 2;
            // J36 (allow_sks=27) : relais capteur 2 passes, chaîne EP 0x12 DIFFÉRÉE (identité + unlock + verify_secret 0x8c),
            // puis UN 0x03 (bio level 3). Ni catacombe ni match. SAVE différé (policy 1), jamais acquitté.
            let j36_enroll_gate = matches!(param_allow_sks(), 27 | 28 | 29 | 30 | 31 | 32 | 33)
                && param_allow_relay()
                && param_sbio_params() == 3
                && param_sbio_bio() == 3
                && param_allow_catacomb() == 0
                && param_allow_sbio_match() == 0;
            // J-match (allow_sks=20, TODO.md P0) « unlock natif PUIS passe de match » : identité + UNLOCK (= la chaîne
            // J19-A1, comme 17) PUIS, après le 0x73, le relais capteur (allow_sbio_relay=1, allow_sbio_params=3) MAIS
            // SANS 0x03 (allow_sbio_bio=0). Admis AVEC la porte catacombe + la porte match (contrôlées par le second bloc
            // de gardes ci-dessous : allow_catacomb=1, allow_sbio_match=1). Même garde d'exception que J17/J26 pour le
            // relais, mais bio reste 0. allow_sks=20 EXIGE la combinaison J-match.
            let j20match_identity_plus_sensor = param_allow_sks() == 20 && param_allow_relay() && param_sbio_params() == 3;
            // J32 (allow_sks=21, `docs/hypotheses.md` revue sceptique D2) « import catacombe PUIS unlock natif PUIS match » :
            // EXACTEMENT la combinaison de 20 (relais capteur + catacombe + match, SANS 0x03), mais la chaîne EP 0x12 est
            // DIFFÉRÉE après les deux imports catacombe (run_keystore_deferred). Même garde d'exception que J-match (20).
            let j32_identity_plus_sensor = param_allow_sks() == 21 && param_allow_relay() && param_sbio_params() == 3;
            // J34 (allow_sks=22) : EXACTEMENT la combinaison de 21 (relais + catacombe + match, SANS 0x03, chaîne EP 0x12
            // DIFFÉRÉE), mais la chaîne différée est l'IMPORT du vrai keybag/escrow macOS (load_keybag+fv_unwrap) au lieu
            // de l'identité+unlock. Même garde d'exception que 20/21 pour le relais ; bio reste 0.
            let j34match_identity_plus_sensor = param_allow_sks() == 22 && param_allow_relay() && param_sbio_params() == 3;
            // allow_sks=23 (sonde bit2 media-key, docs/bit2_native_probe_design.md) : clone de 21 (relais capteur +
            // chaîne EP 0x12 différée) mais la chaîne différée est getcap/set_env/0x44/0x32 au lieu de l'identité+unlock,
            // et SANS catacombe ni porte match (allow_catacomb=0 allow_sbio_match=0). Même garde d'exception que
            // 20/21/22 pour le relais ; bio reste 0.
            let j23mediakey_identity_plus_sensor = param_allow_sks() == 23 && param_allow_relay() && param_sbio_params() == 3;
            // allow_sks=24 (bit2 puis match, `pending/mk24_bit2_match_go.sh`) : relais capteur + 2 imports catacombe (T0) +
            // chaîne EP 0x12 différée getcap/set_env/[0x32] (T1) + [UN 0x71] (T2) + passe de match. EXIGE allow_catacomb=1
            // et allow_sbio_match=1 (sans eux la chaîne différée n'est jamais déclenchée). bit2_steps choisit 0x32/0x71.
            let j24bit2_identity_plus_sensor = matches!(param_allow_sks(), 24 | 25 | 34 | 35 | 36 | 37)
                && param_allow_relay()
                && param_sbio_params() == 3
                && param_sbio_bio() == 0
                && param_allow_catacomb() == 1
                && param_allow_sbio_match() == 1;
            if param_bit2_steps() > (BIT2_STEP_MEDIAKEY | BIT2_STEP_BIOLOCKOUT) || (param_bit2_steps() != 0 && !matches!(param_allow_sks(), 24 | 25 | 34 | 35 | 36 | 37)) {
                dev_err!(pdev, "bit2_steps vaut 0..3 et n'est admis qu'avec allow_sks=24 ou 25 : refus\n");
                return Err(EINVAL);
            }
            // allow_sks=25 (mk25) : variantes déclarées par match_variant. Bits inconnus, ou postpone + ForUnlock (forme
            // que le kext ne produit jamais) → refus. Hors niveau 25, match_variant doit valoir 0. Et save_ack=0 est
            // OBLIGATOIRE en 25 : un SAVE xART doit donner un Halt, jamais un ACK (J32 avait fini sur un SAVE master).
            if (param_match_variant() != 0 && !mk25_level())
                || param_match_variant() & !sbio_gate::MV_ALL != 0
                || sbio_gate::MatchVariant::from_bits(param_match_variant()).is_none()
            {
                dev_err!(pdev, "match_variant : bits 0..6 seulement, bit0 et bit2 exclusifs, et admis seulement avec allow_sks=25 : refus\n");
                return Err(EINVAL);
            }
            if param_match_variant() & sbio_gate::MV_TAIL_MACOS != 0 && !ack_epoch() {
                dev_err!(pdev, "match_variant bit6 (fin de passe macOS 0x1f 0x22 [0x0b] 0x70 [0x21]) n'est admis qu'avec xart_save_policy=2 : refus\n");
                return Err(EINVAL);
            }
            // mk28 : match_passes = 1 (défaut, mk27 exact) à MATCH_PASSES_MAX ; > 1 seulement avec allow_sks=25 et
            // xart_save_policy=2 (SAVE acquittés : sans eux aucun verdict, donc aucune 2e passe possible).
            if param_match_passes() == 0
                || param_match_passes() > sbio_gate::MATCH_PASSES_MAX
                || (param_match_passes() > 1 && !(mk25_level() && ack_epoch()))
            {
                dev_err!(pdev, "match_passes vaut 1..{} ; plus de 1 n'est admis qu'avec allow_sks=25 et xart_save_policy=2 : refus\n", sbio_gate::MATCH_PASSES_MAX);
                return Err(EINVAL);
            }
            if param_match_passes() > 1 || param_match_variant() & sbio_gate::MV_TAIL_MACOS != 0 {
                let tail_txt = if param_match_variant() & sbio_gate::MV_TAIL_MACOS != 0 { "macOS (0x1f 0x22 [0x0b] 0x70 [0x21 après TAG 0x03])" } else { "mk27 (0x0b 0x70)" };
                dev_warn!(pdev, "mk28 MULTI-PASSES : match_passes={} ; fin de passe {} ; budget de SAVE vivant 8 + 4 par passe ouverte ; une passe de plus exige lockState uid du match en 0x02xx sans bit de verrouillage biométrique\n",
                          param_match_passes(), tail_txt);
            }
            if param_match_variant() & sbio_gate::MV_PLAY_70 != 0 && !ack_epoch() {
                dev_err!(pdev, "match_variant bit5 (0x70 après le verdict) n'est admis qu'avec xart_save_policy=2 : refus\n");
                return Err(EINVAL);
            }
            // xart_save_policy : 0 partout ; 1 (SAVE différé, jamais d'ACK) seulement en allow_sks=25 avec save_ack=0.
            if !save_policy_ok(param_save_policy(), param_allow_sks(), param_allow_save_ack()) || (param_save_policy() != 0 && !param_allow_xart()) {
                dev_err!(pdev, "xart_save_policy vaut 0, 1 ou 2 ; 1 (SAVE différé) n'est admis qu'avec allow_xart=1 allow_sks=25, 27 ou 28 allow_xart_save_ack=0 ; 2 (SAVE acquittés, époque Linux) qu'avec allow_xart=1 allow_sks=25 allow_xart_save_ack=1 : refus\n");
                return Err(EINVAL);
            }
            if !sks25_save_ack_ok(param_save_policy(), param_allow_sks(), param_allow_save_ack()) {
                dev_err!(pdev, "allow_sks=25 avec allow_xart_save_ack=1 exige xart_save_policy=2 (acquitter, époque Linux) ; sinon allow_xart_save_ack=0 : refus\n");
                return Err(EINVAL);
            }
            // J35 (allow_sks=26) : keystore PUR (relais/bio interdits par la clause générique ci-dessous) ET tout SAVE xART
            // = Halt sans ACK (allow_xart_save_ack=0 obligatoire, xart_save_policy=0) : rien n'est jamais persisté.
            if param_allow_sks() == 26 && (param_allow_save_ack() || param_save_policy() != 0) {
                dev_err!(pdev, "allow_sks=26 (J35) exige allow_xart_save_ack=0 et xart_save_policy=0 (tout SAVE = arrêt sans ACK) : refus\n");
                return Err(EINVAL);
            }
            // J36 (allow_sks=27) : xart_save_policy=1 (SAVE différé : ni ACK, ni réponse, ni Halted, plafond 8) et
            // allow_xart_save_ack=0 OBLIGATOIRES ; le bio level 3 n'existe qu'à ce niveau.
            if (matches!(param_allow_sks(), 27 | 28 | 29 | 30) && (param_allow_save_ack() || param_save_policy() != 1)) || (param_sbio_bio() == 3 && !matches!(param_allow_sks(), 27 | 28 | 29 | 30 | 31 | 32 | 33)) {
                dev_err!(pdev, "allow_sks=27 (J36) exige allow_xart_save_ack=0 et xart_save_policy=1 ; allow_sks=28 (J37), 29 (J38) et 30 (J39) aussi ; allow_sbio_bio=3 n'est admis qu'avec allow_sks=27, 28, 29, 30, 31 ou 32 : refus\n");
                return Err(EINVAL);
            }
            // J40 (allow_sks=31) : SAVE ACQUITTÉS, donc allow_xart_save_ack=1 ET xart_save_policy=2 OBLIGATOIRES (jamais 0/1).
            if !j40_save_params_ok(param_allow_sks(), param_save_policy(), param_allow_save_ack()) {
                dev_err!(pdev, "allow_sks=31 (J40), 32 (J41), 33 (J42a), 34 (J42b), 35 (X2-A), 36 (X2-B) et 37 (X2-C) exigent allow_xart_save_ack=1 et xart_save_policy=2 (SAVE acquittés, store d'époque) : refus\n");
                return Err(EINVAL);
            }
            // X2-A : mode et empreintes cohérents avec le niveau ; à tout autre niveau, les trois paramètres sont nuls.
            let (pin_rk, pin_enc) = x2a_pins();
            if !x2a_params_ok(x2a_level(), param_x2a_mode(), pin_rk, pin_enc) || (x2a_level() && !kbchain_enabled()) {
                dev_err!(pdev, "x2a_mode vaut 1 (creer, sans empreinte) ou 2 (relire, x2a_rk_sha8 et x2a_enc_sha8 exigés), avec allow_sks=35 et la chaîne keybag (match_variant bit4) seulement : refus\n");
                return Err(EINVAL);
            }
            // X2-B : mêmes prérequis que 35 (chaîne keybag) ; l'uid du contexte ACM est fixé par le pilote.
            if x2b_level() && (!kbchain_enabled() || param_scrd_acm_uid() != 0) {
                dev_err!(pdev, "allow_sks=36 (X2-B) exige la chaîne keybag (match_variant bit4) et scrd_acm_uid=0 : refus\n");
                return Err(EINVAL);
            }
            // X2-D : un plan connu, et seulement au niveau 37.
            if x2c_mode().is_none_or(|m| m != X2cMode::Session && !x2c_level()) {
                dev_err!(pdev, "x2d_mode vaut 0, 1 (creer) ou 2 (relire), les deux derniers avec allow_sks=37 seulement : refus\n");
                return Err(EINVAL);
            }
            // X2-C : la passe de service exacte (chaîne keybag, 0x70, fin macOS) et assez de passes pour les images refusées.
            if x2c_level()
                && (!multi_pass() || param_scrd_acm_uid() != 0
                    || param_match_variant() != sbio_gate::MV_KEYBAG_CHAIN | sbio_gate::MV_PLAY_70 | sbio_gate::MV_TAIL_MACOS
                    || param_match_passes() < 2 * u32::from(x2c_gate::X2C_IMAGES_MAX))
            {
                dev_err!(pdev, "allow_sks=37 (X2-C) exige match_variant=112, match_passes d'au moins 8 et scrd_acm_uid=0 : refus\n");
                return Err(EINVAL);
            }
            if param_allow_sks() > 37
                || (matches!(param_allow_sks(), 27 | 28 | 29 | 30 | 31 | 32 | 33) && !j36_enroll_gate)
                || (matches!(param_allow_sks(), 24 | 25 | 34 | 35 | 36 | 37) && !j24bit2_identity_plus_sensor)
                || (param_allow_sks() == 17 && !j26_identity_plus_sensor)
                || (param_allow_sks() == 20 && !j20match_identity_plus_sensor)
                || (param_allow_sks() == 21 && !j32_identity_plus_sensor)
                || (param_allow_sks() == 22 && !j34match_identity_plus_sensor)
                || (param_allow_sks() == 23 && !j23mediakey_identity_plus_sensor)
                || (param_allow_sks() != 0
                    && (!param_allow_sbio()
                        || param_sbio_open() != 1
                        || (param_sbio_bio() != 0 && !j18_enroll_probe && !j26_enroll_probe && !j36_enroll_gate)
                        || (param_allow_relay() && !j36_enroll_gate && !j17_identity_plus_sensor && !j26_identity_plus_sensor && !j20match_identity_plus_sensor && !j32_identity_plus_sensor && !j34match_identity_plus_sensor && !j23mediakey_identity_plus_sensor && !j24bit2_identity_plus_sensor)))
            {
                dev_err!(pdev, "allow_sks vaut 0..37 (37 = X2-C : 34, avec pour seules passes de match les deux de x2c_gate ; 36 = X2-B : 34 jusqu'à la fin de la chaîne keybag, puis les 17 pas de x2b_gate ; 35 = X2-A : 34 jusqu'à la fin de la chaîne keybag, puis les trames 0x22 de x2a_mode ; 34 = J42b : niveau 25 de mk30 sur l'uid natif 1000, keybag et catacombe natifs ; 33 = J42a : comme 32 puis la finalisation (sauvegarde catacombe) au lieu des passes de match, blob keybag remis à /dev/sep_sks ; 32 = J41 : comme 31 puis la porte d'enrôlement après l'ACK du 0x03, budget 24 ; 31 = J40 : comme 30, SAVE acquittés après le 0x7c PARAM 0, budget 8, xart_save_policy=2 + allow_xart_save_ack=1 ; 30 = J39 : comme 29 + init catacombe sbio 0x6b/0x2d(-1)/0x6b avant la chaîne EP 0x12 ; 29 = J38 : comme 28 + VerifyPolicy TouchIdEnrollment et ExternalizeContext autour du 0x8c ; 28 = J37 : comme 27, chaîne 0x7c + scrd ContextCreate TAG 1 + 0x8c ; 27 = J36 enroll gate : +allow_sbio_relay=1 allow_sbio_params=3 allow_sbio_bio=3 allow_catacomb=0 allow_sbio_match=0 xart_save_policy=1 allow_xart_save_ack=0 ; 26 = J35 passcode de test, keystore pur, save_ack=0 ; 24 = bit2 puis match, 25 = 24 + variantes match_variant, save_ack=0 obligatoire : +allow_sbio_relay=1 allow_sbio_params=3 allow_sbio_bio=0 allow_catacomb=1 allow_sbio_match=1) ; allow_sks>=1 exige allow_sbio=1, sbio_open=1, allow_sbio_relay=0 (sauf J17 : +allow_sbio_relay=1 allow_sbio_params=3 ; J18 : +allow_sbio_bio=1 ; J26 allow_sks=17 : +allow_sbio_relay=1 allow_sbio_params=3 allow_sbio_bio=2, sonde d'enrôlement sous keybag déverrouillé ; J-match allow_sks=20 : +allow_sbio_relay=1 allow_sbio_params=3 allow_sbio_bio=0 allow_catacomb=1 allow_sbio_match=1, unlock natif PUIS passe de match ; J32 allow_sks=21 : mêmes exigences que 20, mais catacombe PUIS unlock PUIS match ; J34 allow_sks=22 : mêmes exigences que 21, mais IMPORT du vrai keybag/escrow macOS différé PUIS match ; allow_sks=23 (sonde bit2 media-key) : +allow_sbio_relay=1 allow_sbio_params=3 allow_sbio_bio=0 allow_catacomb=0 allow_sbio_match=0, chaîne EP 0x12 différée 0x44/0x32 SANS catacombe ni match ; J19 allow_sks=10/11, J20-A allow_sks=12, J21 phase 1 allow_sks=13, J22 allow_sks=14, J24 allow_sks=15, J25 allow_sks=16, J27 allow_sks=18, J29 allow_sks=19 : relais/bio TOUJOURS interdits) : refus\n");
                return Err(EINVAL);
            }
            if (param_allow_xart() && param_allow_boot() == 0)
                || (param_allow_save_ack() && !param_allow_xart())
                || (param_allow_sbio() && !param_allow_xart())
                || (param_allow_relay() && !param_allow_sbio())
                || (param_sbio_params() != 0 && !param_allow_relay())
                || sbio_gate::limit(param_sbio_params()).is_none()
                || param_sbio_open() > 1
                || param_sbio_bio() > sbio_gate::BIO_LEVEL_MAX
                || (param_sbio_bio() != 0 && param_sbio_params() != 3)
                || param_allow_catacomb() > 1
                // J31 catacombe : allow_sks=0 (match pur, époque macOS seule), allow_sks=20 (J-match : unlock natif PUIS
                // import + match, TODO.md P0), allow_sks=21 (J32 : import + match ENCADRANT l'unlock différé, revue
                // sceptique D2) OU allow_sks=22 (J34 : IMPORT du vrai keybag/escrow macOS différé PUIS match). Tout autre
                // allow_sks reste interdit avec la catacombe.
                || (param_allow_catacomb() != 0
                    && (param_sbio_params() != 3
                        || !param_allow_relay()
                        || param_sbio_bio() != 0
                        || (param_allow_sks() != 0 && param_allow_sks() != 20 && param_allow_sks() != 21 && param_allow_sks() != 22 && param_allow_sks() != 24 && param_allow_sks() != 25 && param_allow_sks() != 34 && param_allow_sks() != 35 && param_allow_sks() != 36 && param_allow_sks() != 37)))
                || param_allow_sbio_match() > 1
                || (param_allow_sbio_match() != 0 && param_allow_catacomb() == 0)
            {
                dev_err!(
                    pdev,
                    "allow_xart exige allow_boot=1, allow_xart_save_ack et allow_sbio exigent allow_xart=1, allow_sbio_relay exige allow_sbio=1, allow_sbio_params (0 à 3) exige allow_sbio_relay=1, sbio_open vaut 0 ou 1, allow_sbio_bio (0 ou 1) exige allow_sbio_params=3, allow_catacomb (0 ou 1) exige allow_sbio_params=3 allow_sbio_relay=1 allow_sbio_bio=0 allow_sks=0 ou 20 (J-match) ou 21 (J32) ou 22 (J34), allow_sbio_match (0 ou 1) exige allow_catacomb=1 : refus\n"
                );
                return Err(EINVAL);
            }
            if TOUCHED.load(Acquire) != 0 {
                dev_err!(pdev, "le SEP a déjà été touché depuis ce boot : refus (power-cycle requis)\n");
                return Err(EBUSY);
            }
            if BOUND.cmpxchg(0, 1, Full).is_err() {
                dev_err!(pdev, "une instance est déjà liée : refus\n");
                return Err(EBUSY);
            }
            let r = probe_inner(pdev);
            if r.is_err() && TOUCHED.load(Acquire) == 0 {
                BOUND.store(0, Release);
            }
            r
        }
    }

    impl Drop for SepNative {
        fn drop(&mut self) {
            if TOUCHED.load(Acquire) != 0 {
                dev_warn!(
                    self.data.dev,
                    "unbind après envoi au SEP : fuite volontaire de la mailbox, de la shmem et du mapping firmware \
                     (le SEP peut encore faire du DMA) ; power-cycle requis\n"
                );
                // La mailbox reste dans `SepData::tx` et garde son cookie (une référence sur `SepData`) : ce
                // cycle voulu garde la shmem, les OOL et l'état vivants, le callback reste valide (le module ne
                // peut plus être déchargé, cf. mark_touched). /dev/sep_native, s'il existe, reste aussi.
            } else {
                // Rien n'a été envoyé : arrêt normal. Le drop de la mailbox fait `apple_mbox_stop` (plus aucun
                // callback, donc plus aucune mise en file) et rend le cookie (fin du cycle), puis on attend un
                // éventuel work en cours : le module peut être déchargé juste après.
                drop(self.data.tx.lock().take());
                // SAFETY: `self.data` est vivant (on tient une référence), donc son champ `work`, épinglé dans
                // l'`Arc`, est un `work_struct` initialisé par `new_work!` ; `raw_get` ne fait que calculer
                // son adresse.
                let raw = unsafe { Work::raw_get(&self.data.work) };
                // SAFETY: `raw` pointe vers ce `work_struct` valide (cf. ci-dessus) ; `flush_work` peut dormir,
                // on est en contexte processus (unbind / rmmod).
                unsafe { bindings::flush_work(raw) };
                BOUND.store(0, Release);
            }
        }
    }
}
