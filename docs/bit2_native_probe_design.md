# allow_sks=23 — sonde bit2 native par unwrap_media_key (0x32) — DESIGN

Rédigé 2026-12-18. But : **lever bit2 (lockState uid 501) nativement SANS HV ni kmutil**, en rejouant
`unwrap_media_key` (0x32) avec la media-key enveloppée **lue en clair sur disque** (piste 1, cf.
[[bit2_lift_spec]] §« Piste 1 »). Sonde NON destructive (`allow_xart_save_ack=0`), SANS doigt, SANS match.

## Acquis qui fondent le design (VU)
- Media-key enveloppée = entrée **tag 7, 40 o** du media keybag `nx_mkb_locker` (EN CLAIR sur disque,
  `tools/dump_apfs_keybag.py`, sha256 `a0ef2dcc…`, LOCAL hors repo). C'est le blob que 0x32 désenveloppe.
- Gabarit de corps 0x32 = `~/hv-capture-l4/000431_12_A.bin` (pré-DFU, 148 o = DATA 0x0094 ; **structure** valide,
  bytes caducs). Layout (offsets dans le corps, VU) :
  - `0x00–0x2f` en-tête IPC v2 (version=2 @0x10, compteur @0x14) → **reconstruit par le noyau**, compteur resequencé.
  - `0x30–0x4b` contexte/handle (20 o @0x38, partagé avec le corps 0x44) → **INCONNU statique/lié-session** ; en replay
    natif c'est NOTRE session → à remplir par le noyau (handle) OU rejouer verbatim et observer (le run tranche).
  - `0x50–0x5f` words (`+0x54`=1, `+0x58`=1).
  - `0x60` **longueur 0x28=40**, `0x64–0x8b` **blob media-key 40 o** ← **à substituer par le blob disque courant**.
  - `0x8c` `ffffffff`, `0x90` word classe `0x0e`.
- fv_get_size (0x44) = sonde de taille émise ×2 AVANT 0x32 (corps partage `0x30–0x4b` avec 0x32). Reconstructible ;
  à rejouer si le SEP l'exige avant 0x32 (sinon sauter — à confirmer au run).
- bit2 est observé via les notifications **EP 0x08** `< TAG 0x01 TYPE 0x15/0x55 DATA 0x000001f5` (bit2=1) → doit
  passer à **0x11** (bit2=0) si 0x32 réussit. ⇒ la sonde doit avoir **sbio ouvert** pour voir ces notifs.

## Structure du niveau (calquée sur allow_sks=21, sans catacombe/match)
Prérequis insmod : `allow_boot=1 allow_xart=1 allow_xart_save_ack=0 allow_sbio=1 allow_sbio_relay=1 sbio_open=1
allow_sbio_params=3 allow_sbio_bio=0 allow_catacomb=0 allow_sbio_match=0 allow_sks=23`. sepd sert l'époque
`state/store` (verbatim). **Aucun SAVE attendu** (filet : save_ack=0 → Halt si SAVE).

Séquence :
1. Boot SEP + CNTL + sbio ouvert + 2 passes capteur init (comme 20/21, pour que les notifs lockState EP 0x08 arrivent).
   **PAS de catacombe, PAS de MATCH_SEQUENCE, PAS de doigt.**
2. **T0** : lire/journaliser la notif lockState uid 501 (bit2 initial, attendu 0x15/0x55 = bit2=1).
3. Chaîne différée EP 0x12 (modèle = import niveau 19, phase `fv_unwrap` pour le mécanisme « corps verbatim +
   header reconstruit + handle branché ») :
   a. `get_capabilities` (0x4d) + `set_env` (0x2a) — bring-up keystore standard.
   b. `fv_get_size` (0x44) ×2 — corps reconstruit (gabarit l4 `000427_12_A` 0x30–…, handle branché). [OPTIONNEL :
      si le run montre 0x32 accepté sans, retirer.]
   c. `unwrap_media_key` (0x32) — corps reconstruit = gabarit l4 `000431_12_A` + **blob disque 40 o @0x64** ; header
      reconstruit, compteur resequencé, handle @0x38 branché (ou verbatim si statique). Lire PARAM.
4. **T1** : relire la notif lockState uid 501 (bit2 après 0x32). **VERDICT** : bit2 0x15/0x55 → 0x11 = **LEVÉ** (succès
   piste 1) ; inchangé = 0x32 refusé (lire PARAM + code).

## Plomberie à ajouter (implémentation)
- **sks_setenv** : option `--mediakey-file FILE` (corps 0x32 reconstruit, comme `--fv-file`) et `--fvsize-file FILE`
  (corps 0x44). Le corps est fourni prêt (reconstruit offline, cf. ci-dessous) ; sks_setenv/kernel reconstruisent
  l'en-tête + branchent le handle comme pour `--fv-file`.
- **sep_native.rs** : niveau 23 = clone de 21 où (i) la chaîne différée = getcap/set_env/0x44/0x32 (phases calquées
  sur la phase `fv_unwrap_vek` 0x41 existante — même mécanique verbatim+header+handle, TAG 0x44 puis 0x32), (ii) PAS
  d'import catacombe, PAS de porte match (admis avec allow_catacomb=0 allow_sbio_match=0), (iii) gate de validation
  params : admettre 23. Lire lockState uid 501 à T0 (après init capteur) et T1 (après 0x32), journaliser les deux.
- **Reconstruction offline du corps 0x32** (hardware-free, outil séparé) : prend le gabarit l4 `000431` + le blob
  disque 40 o (`nx_mkb_locker` tag 7) → écrit le corps 148 o avec le blob substitué @0x64. (Le compteur/header seront
  réécrits par le noyau ; le handle @0x38 : rejouer verbatim en v1, le run dira s'il faut le brancher.)

## Filet / discipline
- `save_ack=0` : tout SAVE xART → Halt (époque `state/store` préservée). Sonde = observation, 0 doigt, 0 catacombe.
- **Classe neuve → 1er run = go Albert**, power-cycle = Albert, rebuild .ko (niveau 23) = Albert (build noyau).
- Blob media-key = matériel scellé LOCAL (hors repo, jamais poussé) ; dans le script `pending/` il est lu au runtime
  depuis `~/apfs-keybag-*`, sha épinglé, jamais embarqué.
- Si bit2 ne tombe pas à cause du contexte 20 o @0x38 (lié-session) → fallback capture HV (piste 2).
