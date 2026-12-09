# J31 — Plan de la passe de match (consolidé des 3 reverses + store catacombe prêt)

2026-12-09. Consolide `docs/d2_gating_verdict.md`, `docs/catacombe_0x6c_0x6d.md`, `docs/match_pass_sequence.md`
(écrits ce jour par 3 reverses Opus 4.8, 100 % hors-ligne) + la reconstruction du store catacombe 13.5.
**Aucun hardware touché. Rien construit, rien chargé, rien lancé. Git : commits signés impossibles (clé de
signature ni chargée ni sur disque) — à reprendre quand Albert fait `ssh-add`.**

## 0. Où on en est (rappel)
- Verrou 1 Route B : le SEP natif boote SEPOS et tourne (acquis).
- **Verrou 2 Route B OUVERT (J30, n=1)** : le SEP natif ACCEPTE l'époque xART d'enrôlement macOS 13.5
  servie par Linux (0 SAVE, Running, fetch du locker macOS-only `c1de4b21…`). `docs/handoff_j30_routeb.md`.
- **Enrôlement keystore-directe OUVERT (J24/J25, VU n=2/n=1)** : `kc_wrap` keyclass 7 accepté sur un keybag
  SYSTEM natif **sans passcode ni credential ACM**, round-trip `kc_unwrap` relisable octet-près.
  ⇒ la thèse C « enrôlement natif muré par ACM » est **fausse** (déjà renversée, journal J24).

## 1. Deux routes vers un match au doigt (fork stratégique à arbitrer)

### Route B — réutiliser l'enrôlement macOS
Servir l'époque xART macOS (J30 ✓) **+ importer la catacombe macOS** (0x6d, §3 ci-dessous) → puis la passe
de match (§4). Bloqueurs :
- **D2 (le pivot)** : le SEP applique un blocage bio-après-reboot (bit 2 du `lockState`, posé à chaque boot,
  effacé seulement par validation de code). Pour une époque d'ORIGINE macOS, c'est un **MUR PROBABLE** :
  le jeton qui lève le blocage (`BKOptionMatchAuthTokenToBypassPasscodeBiolockout`, AuthToken 16 o
  SEP-validé) est dérivé d'un code et non forgeable à l'aveugle. `docs/d2_gating_verdict.md`.
- **Cohérence catacombe↔xART** : la catacombe 13.5 (C11, 2026-11-08) correspond-elle exactement au `.gl`
  13.5 lu à J30 ? Même install ; divergence si un enrôlement a eu lieu entre les deux. À co-dater.
- **Le SEP 13.7.8 accepte-t-il une catacombe 13.5 ?** (J30 l'a prouvé pour l'xART ; pas pour la catacombe.)

### Route native — enrôler nous-mêmes
Enrôlement keystore natif (J24/J25 ✓) **avec un vrai gabarit capteur** (session doigt, sbio
`commandStartEnroll` 0x03) à la place des 32 o constants `0x5a`, → catacombe native (export 0x6c / import
0x6d sur NOTRE keybag) → match. Intérêt : le keybag natif **se déverrouille sans passcode (VU n=8)** ⇒ D2
pourrait **ne pas être un mur** (question ouverte : notre unlock efface-t-il aussi le bit 2 ?). Coût : exige
une session doigt pour l'enrôlement (EXPÉRIENCE HUMAINE), et D6 reste à lever pour piloter la capture image.

**Les deux routes convergent sur la passe de match (§4) et butent sur D6 + le doigt vivant. D2 est le
discriminant entre elles.** Recommandation : trancher D2 par le test §5 (le moins cher) AVANT d'investir le
câblage d'une route, puis choisir la route selon le verdict.

## 2. Store catacombe 13.5 — RECONSTRUIT ET VALIDÉ (ce jour, données seules)

Reconstruit octet-près depuis les fragments d'import `0x6d` du disque (lecture seule), recollés par offset
(en-tête `gt_packet` 0x1c, chunk 0x3fe4). Déposé hors repo (ALARM-local, convention `mac-store-K`) :

`/home/albert/mac-catacomb-135/` :
- `catacomb_uid_none.bin` — uid `0xffffffff`, **244 o** (0xf4), 1 fragment
  (source `traces/20261108-025802_c11-doigt-tranchant/sep.log.ool/000417_08_A.bin`).
  sha256 `5965c62142fd02cca09e73d4b21398c76a7183c536f8dcaa27ddb556910a9c22`.
- `catacomb_uid_501.bin` — uid `0x1f5` (501), **37 655 o** (0x9317), 3 fragments
  (`000431/000433/000435_08_A.bin`). sha256 `88a99564db7e93be7163c07f3d325c8f7c98643e73c878f74458c174828f1ecc`.
- `SHA256SUMS`, `provenance.json`.

Validé : magic `LTFC`, `+0x04 = 0x0a`, uid lu à `+0x08` conforme à `daemon::blob_uid`. Ordre d'import =
uid `-1` d'abord, puis uid 501 (`daemon::import_order`). **Aucun secret/corps chiffré interprété** (seuls
magic/uid/longueurs/offsets lus). ⇒ **aucune nouvelle capture requise** pour l'import.

## 3. Câblage import 0x6d côté driver (spec — PAS écrit, classe d'écriture NEUVE)

État actuel (VU code) : `sbio_gate::RELAY_SEQUENCE` = 34 steps = `daemon::INIT_SEQUENCE[1..35]` et s'arrête
au 2e `0x63` de la 2e passe — « rien après : no 0x7c/0x6b/0x79/0x6d ». La sous-séquence d'import est
`INIT_SEQUENCE[35..57]` (`0x7c,0x6b,0x79,0x6d,… , 0x71,0x28,0x7c`) et **n'est jamais émise** (⇒ Halt si tentée).
`sep-proto::daemon` modélise déjà le round-trip (BlobStore, 2× `0x6d`) mais **n'émet rien**.

Extension requise (à écrire, relire, builder, puis go Albert) :
1. Étendre `RELAY_SEQUENCE` à la sous-séquence d'import, **chaque opcode à son rang**, fail-closed (longueur
   exacte, ordre strict, aucune répétition libre), en réutilisant `Step { frag_in: true }` pour le `0x6d`
   (fragmentation AP→SEP déjà prouvée sur `0x5b`, 4 fragments) — opcode `0x6d`, blob = catacombe du store.
2. Côté `sbiod` : charger `/home/albert/mac-catacomb-135`, construire les 2 imports via `daemon::init_plan`,
   les pousser au bon rang ; attendre l'ACK `< 0xfc TYPE 0x6d` puis le `0x54` (topologie) = « catacombe intégrée ».
3. Garde : si un seul fragment/ACK dévie, Halt AVANT la suite (modèle `serve_macos_epoch_go.sh`).
4. Script lanceur `pending/import_catacomb_135_go.sh` (en-tête but/risque/résultat, `--selftest`, sha .ko
   épinglé, store validé contre SHA256SUMS) — **à écrire quand la route est choisie**, 1er run = go Albert,
   power-cycle = Albert.

## 4. Passe de match (VU 13.7.8, `docs/match_pass_sequence.md`)
Succès (EP 0x08) : `0x23 → 0x06 → 0x65(frag) → 0x07 → 0x28 → 0x09(match_info_t)` + ouverture keybag -502 au
succès ; refus = `0x09=0xffffffff`, passe répétée. **Messages « connus » à ajouter à la porte fail-closed**
(sinon stop sur du bénin) : `0x1f, 0x22, 0x0b, 0x70 (SaveBioLockoutRecord), 0x21` + notifs `TAG 0x01/0x03`.
**Piège de version** : piloter selon 13.7.8 (`0x28`), pas 13.5 (`0x1e`) ; garder `0x1e` en « connu » sans l'émettre.

Bloqueurs propres à la passe :
- **D6** : `0x06` (0xa7 o) partiellement VU (`+0x00=0x89`, nonce 16 o par-lock @+0x97) mais origine
  `_lastImageProcessingParams` non lue ⇒ on ne sait pas fabriquer un `0x06` valide nativement. **Bloqueur.**
- `0x65` = image capteur vivante (relais SPI, pas un rejeu) ⇒ **doigt + capteur vivant obligatoires**.
- `0x27/0x25` (commandStartMatch/acmContext) **absents** d'un unlock-par-touch (auto-match) ; leur apparition
  = anomalie. Ne pas les émettre.

## 5. Test qui tranche D2 (le moins cher) — à PRÉPARER, pas à lancer
- **Passif (sans écriture)** : doigt au login juste après boot (état `0x0015`) sous capture → confirme
  l'abstention AP (prédiction : 0 émission `0x09`). Ne prouve PAS le refus SEP. = EXPÉRIENCE HUMAINE macOS.
- **Actif (seul à distinguer « SEP refuse » de « AP s'abstient »)** : injecter **un** `0x09` à l'état `0x0015`
  et lire `match_info_t +0x00` + la notif keybag. = **écriture SBIO EP 0x08, classe NEUVE → `pending/` +
  go Albert + doigt + power-cycle Albert.** C'est ce qui décide Route B vs native.

## 6. Prochaines actions
- [Albert] `ssh-add` la clé de signature → débloquer commits/push (les 4 docs de ce jour + ce plan).
- [Albert] arbitrer le fork §1 (Route B vs native) — ou valider « trancher D2 d'abord par §5 ».
- [agent, sur go] écrire l'extension driver §3 + le pending lanceur de la route choisie ; relire ; builder ;
  montrer à Albert.
- Ouvert non tranchable hors-ligne : cohérence catacombe↔xART (§1), SEP 13.7.8 ⟵ catacombe 13.5 (§1),
  bit 2 effacé par notre unlock sans code (§1 route native / `d2_gating_verdict.md`), D6 (§4).

---
## MàJ 2026-12-09 (soir) — crux unique identifié (3 reverses A/B/C)
Le fork Route B vs native se ramène à UNE question : le SEP enrôle-t-il un gabarit capteur + le lie-t-il à l'uid du keybag natif SANS jeton ACM macOS ? Détail dans `d2_gating_verdict.md` (SYNTHÈSE 2026-12-09) et `messages.md` (EP 0x08 TAG-map + champs 0x06). D2 recadré : le vrai verrou natif = l'absence d'enrôlement lié (gate = bit2=0 ET gabarits>0), pas le bit 2. Prochaine action = EXPÉRIENCE HUMAINE « enrôlement natif token-less » dans `docs/hypotheses.md` (classe écriture sbio neuve → driver à coder + go Albert + doigt + power-cycle).
