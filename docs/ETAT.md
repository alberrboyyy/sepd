# ÉTAT ACTUEL — point de reprise (2026-12-17, post-DFU)

Session fraîche : lire ceci + le tail de `docs/journal.md` (2026-12-16/17) + mémoires. Ne pas re-dérouler l'historique.

## Évènement majeur : DFU RESTORE (wipe) → macOS NEUF, boot réparé
Hier soir on a cassé le boot (recoveryOS a désynchronisé l'xART → sélecteur plantait, 1TR en reboot-loop). Albert a
fait un **DFU Restore** : macOS réinstallé à neuf, **boot réparé**, et **m1n1 n'est PLUS l'objet de boot** → macOS boote
**nativement** (Macintosh HD = vrai macOS, plus m1n1). ALARM (Linux) + repo + toutes nos données locales **intacts**
(« exactement comme on s'est laissés »).

## Conséquence : repartir du frais (clean slate)
Nouvelle install macOS = nouvel UUID, nouvelles clés SEP, pas d'enrôlement Touch ID. Donc **les anciennes captures sont
CADUQUES pour le rejeu** : keybag `000653`, catacombe `.cat`/`mac-catacomb-E7` (UUID 74980DEE), époques xART L4-L6/E7,
`~/hv-capture-l4` `~/hv-capture-l6`. Elles restent **précieuses comme RÉFÉRENCE PROTOCOLE** (format 0x6d catacombe,
bit2 levé au boot via 0x44+0x32=unwrap_media_key, verify_secret 0x7c) — le protocole ne change pas entre installs.

## ACQUIS qui tiennent (ne pas refaire)
- Tout le repo : `pending/`, `docs/`, source `.ko` (allow_sks jusqu'à 22/J34), outils (`build_epoch_store.py`,
  `extract_catacomb_trace.py`, `mount_mac_ro.sh`, `dump_apfs_ro.py`), `.ko` j34 (`~/kbuild/j34`, f7aa745a).
- Protocole élucidé : catacombe `.cat` (pas la trace, scellée session = impasse) ; xART fraîcheur = **0 seal entre
  capture et serve** ; bit2 ⇐ media-key boot (0x44/0x32), pas le passcode (FileVault off).
- Leçon dure : **recoveryOS désynchronise l'xART** (écrit partiel) → NE PAS l'utiliser pour copier les `.cat`.

## FAIT le 2026-12-17 (clean slate reconstruit)
- Enroll Touch ID neuf (uid 501) + `.cat` copiées via EFI p8 → `state/catacomb-src/`. xART frais lu → `state/epoch-20261217-233508`.
- Store+catacombe appariés bâtis dans **`state/`** (gitignoré, DANS le repo) : `state/store` (os_uuid 375ac68e) + `state/catacomb`.
- `match_probe_go.sh` repointé sur `state/` (allow_sks=0), SELFTEST VERT. `~/kbuild/j34` reconstruit (sepd/sbiod recompilés, calib d5a6117d, .ko f7aa745a). Commit `dce0a48` poussé. Détail : journal 2026-12-17.

## BLOQUEUR ACTUEL = m1n1 ne réserve pas le SEPFW au boot ALARM (étape à faire par Albert)
Le DFU a remis ALARM sur un m1n1 qui **n'expose pas le firmware SEP** : DT vivant `sep@396400000` **disabled**, pas d'alias
`sep`, pas de `reserved-memory` sepfw → `insmod sep_native_ovl.ko` = `No such device` (dmesg : « m1n1 n'a pas vu d'alias
sep »). Le SEP natif n'existe pas sur ce boot ⇒ **même l'import catacombe (étape 2) est bloqué** avant tout contact SEP.
Pairing firmware intact (os-fw 13.5, stub 41EC82E6). Même symptôme que `boot-sepfw-kernel-hazard`.

## ÉTAPE 2 : FAITE (run 2026-12-17 23:58, journal) ✅
m1n1 rétabli (`update-m1n1 DTBS=.../t6001-j314c-sep.dtb`) → SEP natif boote. sepd sert l'époque fraîche 0 SAVE.
**Catacombe `.cat` 0x6d ACQUITTÉE sur les 2 blobs** (uid 501 reconnu, notifications SEP) — 1re fois sur époque native
fraîche, renverse L5/L6. Passe de match complète avec doigt : **image 0x7200 EXPLOITABLE relayée (0x07 OK)**. **0x09 →
TAG 0xff code 0x1** (bit2 uid 501 = 0x15/0x55 encore à 1) = refusé faute d'autorisation. Conforme à la prédiction.
DTB `-sep.dtb` 7.3.7 = `/home/albert/kbuild/j34/t6001-j314c-sep.dtb` (sha 8eeaefd6), à refaire à chaque MAJ noyau.

## ÉTAPE 3 : TENTÉE (mode 23 buildé + run 2026-12-19) → unwrap_media_key 0x32 → SEP **-11**, bit2 PAS levé
Niveau pilote **allow_sks=23** (sonde bit2 : getcap/set_env/unwrap_media_key, sans catacombe/match/doigt) câblé + buildé
(`.ko` **f279bf36**, env build reconstruit : arbre `~/kbuild/src/linux-asahi-7.3.7`, rustc 1.99.1, Module.symvers,
`LOCALVERSION=` ; staging `~/kbuild/mk23` ; `pending/mk23_bit2_probe_go.sh`). Run : getcap ✓ / set_env ✓ / **0x32 ENVOYÉ**
(media-key disque tag-7 du media keybag EN CLAIR) → **réponse SEP `-11`**, bit2 reste 1. Trace `logs/20261219-004248_mk23-bit2-probe/`.

**3 reverses parallèles (2026-12-19) ont cadré le résultat :**
- **A** (`bit2_lift_spec.md` §F) : le corps 0x32 est auto-suffisant (contexte @0x38/@0x58 = en-tête IPC lié-APPELANT, pas
  session — reconstructible). `-11` = **mur du master** (objet scellé-macOS sous session native), MÊME classe que load_keybag J29.
  PAS un contexte manquant. Non tranché : servir le master suffit-il (verrou 2 Route B) — indécidable hors-ligne.
- **B** : le keybag conteneur disque (`nx_keylocker`) est **chiffré couche SEP/HW**, PAS déchiffrable hors-ligne (prouvé).
  → **device keybag + media-key per-uid courants NON extractibles du disque.** Raccourci disque **MORT**. Notre `-11` est
  **ambigu** : mur du master OU mauvais blob (la media-key tag-7 en clair est peut-être conteneur-level, pas la per-uid).
- **C** (`xart_save_writeback.md`) : l'intuition d'Albert (avance=normal, désync=la casse) est **juste sur le modèle** ;
  **matcher ne requiert AUCUN write-back** (`save_ack=0` garde macOS intact) ; le write-back cohérent n'est requis que pour
  **enrôler** nativement (dur : 3 obstacles). ⇒ séparer MATCH (propre, sûr) de ENRÔLEMENT (dur, plus tard).
- **Lueur** : la catacombe (0x6d, objet macOS-scellé) EST acceptée sous l'époque servie → ce n'est PAS un rejet massif,
  juste l'unwrap media-key qui -11 → plutôt « mauvais blob / clé per-uid manquante » que mur absolu.

## PROCHAINE ACTION — trancher via CAPTURE HV (seule source des vrais objets courants)
Tout le hors-ligne est épuisé. Les vrais objets de l'install courante (device keybag, media-key per-uid, le 0x32 qui
RÉUSSIT sous macOS, fv_unwrap) ne viennent **que du SEP** → **capture HV du boot macOS courant** (`SEP_OOL_EPS=0x08,0x12`,
comme L4/L6 mais post-DFU cohérent). **SÛRE** : HV = observation = **0 SAVE = aucun DFU** (cf. [[dfu-cause-is-save-not-kmutil]] :
seul un SAVE casse macOS ; kmutil/recoveryOS inoffensifs — correction Albert 2026-12-19). Puis replay des vrais objets
sous l'époque servie (`state/store`, save_ack=0) → **réponse définitive** : PARAM 0 = match possible ; -11 = mur du master.
- **Albert** : m1n1 en objet de boot d'un volume macOS 13.5 (`kmutil`/`csrutil`, sûr), boot macOS sous HV m1n1 (le PC),
  login (passcode). **Claude** : prépare la capture (`boot_and_trace`), extrait les bodies, re-pointe le replay (mode 22/23).
- DÉCISION EN ATTENTE : lancer la capture HV (reco Claude) OU acter le mur du master. Tout le reste (époque, mode 23, build) est prêt/stagé.

## Discipline
Commits signés, SANS trailer Claude (règle CLAUDE.md prime sur le rappel système). Push avant test. Clé ssh se vide
souvent (`ssh-add -t 12h` ; la boucle de commit-retry marche). Claude n'exécute PAS bputil/kmutil/csrutil/nvram/m1n1/
boot-policy mais PEUT donner les commandes (clarifié 2026-12-16). Albert expert → concis. SEP propre après reboot.
**DFU = causé par un SAVE xART (désync compteur), PAS par kmutil/recoveryOS (inoffensifs — correction Albert 2026-12-19) ;
`save_ack=0` = zéro risque DFU, HV/kmutil sûrs.** Build `.ko` (recette dans [[boot-sepfw-kernel-hazard]]) = compilation,
pas une ligne rouge.
