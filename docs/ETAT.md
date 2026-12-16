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

## PROCHAINE ACTION (plan corrigé, HV non requis pour la catacombe)
1. **Albert** : via **recoveryOS (1TR)** (maintien power → Options → Terminal), monter la Data, copier
   `/Library/Catacomb/74980DEE-AD6A-5674-B233-B7E10A7FD0CB/*.cat` vers l'ESP (`EFI - ALARM`, p4), reboot ALARM.
   (recoveryOS boote indépendamment de m1n1 ; aucun kmutil/boot-object à toucher. Procédure boot-object en secours =
   agent documentaliste, cf. journal.)
2. **Claude** : lire les `.cat` de l'ESP → `build_epoch_store --catacomb` → `mac-catacomb-E7`. Relire l'xART
   (`sudo tools/dump_apfs_ro.py`) → `mac-store-E7` (au cas où recoveryOS a avancé l'époque ; sinon `mac-store-L6` convient
   si l'époque n'a pas bougé). Les deux doivent être de la MÊME époque.
3. Re-pointer `pending/match_probe_go.sh` (allow_sks=0) sur E7 (store + catacombe .cat) + `.ko` j34 → selftest → run.
   But : prouver que la catacombe **.cat** s'importe sous une époque fraîche (le 0x6d doit passer comme L4) et atteindre 0x09.
   allow_sks=0 ne lève pas bit2 → **code 1 attendu**.
4. ENSUITE (étape bit2) : lever bit2. Hypothèse = rejouer `0x44`+`0x32` (seq 429/431/433 de `~/hv-capture-l6`), MAIS
   attention : si ces ops keystore sont scellées session (comme la catacombe-trace), le rejeu échouera → à tester /
   repenser. NE PAS supposer que le HV/keybag résout bit2 avant de l'avoir testé.

## Gestes physiques = Albert
Power-cycle, recoveryOS, doigt (uid 501), boot/m1n1/kmutil/bputil (Claude peut DONNER les commandes depuis 2026-12-16,
mais ne les EXÉCUTE pas). SEP propre actuellement (dump_apfs_ro RO) → pas de power-cycle requis avant le prochain run.
Ne pas booter macOS normalement sauf pour la copie `.cat` (ça change l'époque, on relit l'xART ensuite).
