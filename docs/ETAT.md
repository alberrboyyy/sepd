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

## PROCHAINE ACTION (clean slate, enfin sans obstacle de boot)
1. **Albert, dans le macOS neuf** : enrôler Touch ID (crée la catacombe/l'uid). Noter le nouvel account/uid.
2. Capture COHÉRENTE via un **vrai boot macOS** (maintenant natif, facile) : copier `/Library/Catacomb/<NOUVEL-UUID>/*.cat`
   vers l'ESP, **shutdown, 0 reboot/seal après**, reboot ALARM. (Méthode L4 prouvée ; plus de m1n1/recoveryOS dans les pattes.)
3. **Claude** : lire xART (`sudo dump_apfs_ro.py`) + `build_epoch_store` (store + `--catacomb` .cat) MÊME époque →
   re-pointer `pending/match_probe_go.sh` (allow_sks=0) → selftest → run (DOIGT). But : catacombe importée (0x6d ACK) + 0x09.
4. ENSUITE bit2 : nécessite le trace SEP (keybag + 0x44/0x32) = **ré-installer m1n1** pour le HV (Albert, « truc serveur web »).
   D'abord valider l'étape catacombe+époque (1-3), puis décider pour bit2.

## Discipline
Commits signés, SANS trailer Claude (règle CLAUDE.md prime sur le rappel système). Push avant test. Clé ssh se vide aux
reboots (`ssh-add -t 12h`). Claude n'exécute PAS bputil/kmutil/csrutil/nvram/m1n1/boot-policy mais PEUT donner les
commandes (clarifié 2026-12-16). Albert expert → concis. SEP propre après reboot (pas de power-cycle requis pour un run).
