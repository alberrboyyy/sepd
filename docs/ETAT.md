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

## PROCHAINE ACTION — ÉTAPE 3 : lever bit2 (gate bio) avant la passe
Reverse `docs/bit2_lift_spec.md` (2026-12-17) : lever bit2 = rejouer **`unwrap_media_key` (TAG 0x32)** avec les **blobs
media-key SCELLÉS de CET install** (non forgeables ; anti-rejeu = l'ÉPOQUE, pas de nonce → rejouables sous époque
cohérente) + probablement **`fv_get_size` (TAG 0x44)** (reconstructible). `load_keybag`/`fv_unwrap_vek` PAS requis pour bit2.
Correction : 0x44 = fv_get_size (sonde taille), PAS l'unwrap ; 0x32 = l'op substantielle. Voie **pur-native EXCLUE** (on ne
peut pas forger la media-key enveloppée). 0x44/0x32 de `~/hv-capture-l6` = PRÉ-DFU, **caducs**.

**FORK (décision) — où prendre les blobs media-key de l'install courant :**
- **(piste 1, hardware-free, 0 risque) extraction APFS RO** : si les blobs 0x32 sont lisibles sur disque (comme l'xART
  `.gl` / les `.cat`), on lève bit2 **sans HV ni kmutil → évite le re-DFU**. Lisibilité = INCONNU → à vérifier (Claude, en cours).
- **(piste 2, sûre et connue) capture HV** du boot macOS courant (`SEP_OOL_EPS=0x08,0x12`) → blobs 0x32/0x44 + époque
  cohérents. Nécessite m1n1 en objet de boot (kmutil/csrutil = Albert, ⚠️ a bootloopé → DFU la dernière fois ; préférer un
  second volume APFS 13.5) + le PC.
- Le run qui tranche (serve époque cohérente + rejeu 0x32/0x44 courants, save_ack=0, observer lockState bit2→0) =
  **classe neuve → `pending/` + go Albert**. Reste UNIQUEMENT l'autorisation bit2 ; tout le reste prouvé/stagé.

## Discipline
Commits signés, SANS trailer Claude (règle CLAUDE.md prime sur le rappel système). Push avant test. Clé ssh se vide aux
reboots (`ssh-add -t 12h`). Claude n'exécute PAS bputil/kmutil/csrutil/nvram/m1n1/boot-policy mais PEUT donner les
commandes (clarifié 2026-12-16). Albert expert → concis. SEP propre après reboot (pas de power-cycle requis pour un run).
