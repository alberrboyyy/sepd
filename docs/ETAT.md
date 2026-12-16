# ÉTAT ACTUEL — point de reprise (2026-12-16, soir)

Note de reprise après session très longue. Pour une session fraîche : lire ceci + le tail de `docs/journal.md`
(entrées 2026-12-16) + les mémoires (`bit2-leve-par-media-key-boot`, `catacombe-epoque-coherence`).

## Objectif immédiat
Premier MATCH Touch ID natif. Il faut, servis sous une MÊME époque xART : la **catacombe** (gabarits) + bit2=0.

## Ce qui est ACQUIS
- `allow_sks=22` (J34) codé/buildé/testé ; `.ko` j34 = `~/kbuild/j34` (sha f7aa745a, superset, expose tous les niveaux + allow_sbio_match).
- Époque **L6** (boot HV 20:04) : `mac-store-L6` (masters ad31e0cb/a7a857ea, os_uuid 7a22cf9c). SERVIE & ACCEPTÉE par le SEP (fraîcheur OK).
- Capture HV L6 cohérente dans `~/hv-capture-l6/` : keybag (000653, 1584o), verify_secret 0x7c (→0xff), fv_unwrap, et les ops bit2.
- **bit2** : dans la trace L6, bit2 uid 501 tombe au BOOT (0x15/0x55 → 0x11) juste après `0x44`(0x1c/0x1d, seq 429/431) + `0x32`=unwrap_media_key(0x1e, seq 433) — PAS le passcode. (Hypothèse forte, non testée nativement.)

## Le MUR actuel (2 runs)
La **catacombe extraite de la TRACE (0x6d)** est REJETÉE par le SEP (`mot 0x6dff08`, Halt), MÊME avec L6 cohérent.
Format d'extraction correct (en-tête LTFC identique au .cat) mais contenu scellé non accepté → la forme on-wire est
probablement scellée à la session du boot capturé, **non rejouable**. ⇒ **route « catacombe depuis la trace » = IMPASSE.**
Seule la catacombe issue des **`.cat` disque**, appariée à SON époque, a jamais marché (L2/L3/L4 → atteignaient 0x09).

## MUR ACTUEL (soir 2026-12-16) — fraîcheur/cohérence xART
`recoveryOS` a été testé pour copier les `.cat` : il MARCHE pour la copie (on a `mac-catacomb-E7`, LTFC 27974 o, bon
format), MAIS il **désynchronise l'xART** (écrit master_2, laisse master_1 → paire incohérente). Résultat : servir L6
OU E7 → `HALTED SAVE xART` AVANT même le catacombe (le SEP veut se recaler). recoveryOS = MAUVAIS outil.
Rappel : L6 était FRAÎCHE à 20:45 (Haltait au catacombe, pas au SAVE) — c'est recoveryOS (22:32) qui l'a cassée.

## PROCHAINE ACTION (plan corrigé)
Il faut une époque xART **FRAÎCHE + COHÉRENTE** appariée à une catacombe `.cat` du MÊME instant. Seul un **vrai boot
macOS COMPLET** scelle xART+catacombe cohérents (méthode L4 prouvée). Donc :
1. **Albert** : obtenir un **vrai macOS natif** (gérer le boot-object m1n1 : repasser Full Security depuis 1TR
   désinstalle m1n1, RÉVERSIBLE — cf. `docs/sources.md` ; ou autre voie de son choix). Booter macOS, copier
   `/Library/Catacomb/74980DEE-…/*.cat` vers l'ESP, **shutdown, AUCUN reboot/seal après**, reboot ALARM.
2. **Claude** : lire l'xART (`sudo tools/dump_apfs_ro.py`) = époque fraîche cohérente ; `build_epoch_store` (store +
   `--catacomb` depuis les `.cat`) → store+catacombe MÊME époque. Re-pointer `match_probe_go.sh` → selftest → run
   (allow_sks=0, DOIGT). But : catacombe `.cat` importée (0x6d ACK) + atteindre 0x09 (code 1 attendu, bit2).
3. ENSUITE (bit2) : rejouer `0x44`+`0x32` (seq 429/431/433 de `~/hv-capture-l6`) — à tester (peut être scellé session
   comme la catacombe-trace ; NE PAS supposer que ça marche avant de l'avoir vu).

Données saines prêtes : `mac-catacomb-E7` (.cat), keybag 000653, ops bit2, `.ko` j34 (f7aa745a). Manque = l'époque fraîche cohérente.

## Gestes physiques = Albert
Power-cycle, recoveryOS, doigt (uid 501), boot/m1n1/kmutil/bputil (Claude peut DONNER les commandes depuis 2026-12-16,
mais ne les EXÉCUTE pas). SEP propre actuellement (dump_apfs_ro RO) → pas de power-cycle requis avant le prochain run.
Ne pas booter macOS normalement sauf pour la copie `.cat` (ça change l'époque, on relit l'xART ensuite).
