# J33 — Conception : franchir le SAVE MASTER xART du match (suite de J32)

> État : **BROUILLON DE DÉCISION**, écrit 2026-12-14 pendant que 6 sous-agents analysent J32.
> Rien n'est lancé. Toute écriture xART acquittée = **go d'Albert** + classe neuve. Ce doc cadre la décision ;
> le script `pending/` ne sera écrit qu'APRÈS consolidation des analyses (ne pas graver L4 à l'aveugle).

## 1. Le fait établi par J32 (voir journal 2026-12-14)

La chaîne native va désormais jusqu'au bord du verdict, **dans l'ordre inverse** (catacombe T0 → unlock T1 → match) :
boot SEPOS → sepd sert l'époque L4 fraîche → init capteur 2 passes → **2 imports `0x6d` catacombe ACQUITTÉS** →
**unlock natif différé OK** (`change_lock_state` → DÉVERROUILLÉ, notif TAG 0x00) → doigt posé, **image 0x7200 lue
propre** (12 tranches 0..11). PUIS, à la réconciliation unlock-après-catacombe, le SEP émet un **SAVE MASTER xART**
(EP 0x13, type 0x01, mot `0x6f21010358011713`) ; `allow_xart_save_ack=0` refuse → **Halt fail-closed**. Le verdict
`0x09` n'est pas atteint. Époque L4 **préservée** (0 SAVE acquitté).

Point de timing décisif (VU) : le SAVE part à `21:44:12`, la lecture réelle du doigt est à `21:44:15`. Le SAVE
**précède** l'évaluation biométrique → il est lié au couple (gabarit chargé + keybag déverrouillé), pas au match.

## 2. La question ouverte que les agents doivent trancher

Avant d'envisager de graver quoi que ce soit, il faut savoir **si acquitter ce SAVE master nous rapproche du
verdict** ou si c'est un cul-de-sac / un artefact de l'ordre inverse. Les 6 analyses (lancées 2026-12-14) :

1. **Contenu du SAVE + contraste ordre 20** (analyste) — que veut persister le SEP ? Le SAVE master existait-il
   déjà en mode `allow_sks=20` (unlock PUIS catacombe), ou est-il NOUVEAU à l'ordre 21 ?
2. **Pourquoi le master SAVE à l'unlock-après-catacombe** (reverseur) — handler qui déclenche le seal ; est-il un
   PRÉALABLE au match ou un effet de bord évitable (ex. ne pas `make_system`, ordre différent) ?
3. **macOS émet-il ce SAVE master au match ?** (lecteur-logs, captures HV 20261206) — réponse OUI = ACK fidèle ;
   NON = divergence de notre ordre inverse.
4. **Le `0x09 code 1` exige-t-il un xART scellé ?** (reverseur) — hypothèse : code 1 (mode 20) et SAVE master
   (mode 21) sont la **même cause** = liaison gabarit↔keybag non scellée. Si vrai, l'ACK est LE levier.
5. **Fidélité octet du relais jusqu'au 0x23** (analyste) — écarter un bug de câblage côté nous.
6. **Connaissance publique du seal xART au match** (documentaliste).

## 3. Les deux scénarios de décision (à remplir après les agents)

- **Scénario A — le SAVE master est un préalable fidèle (agents 2/3/4 convergent « oui »)** : alors l'expérience
  J33 = re-jouer J32 avec **ACK ciblé d'EXACTEMENT ce SAVE master** (et de lui seul), pour laisser le SEP sceller
  la liaison puis rendre le `0x09`. Conséquence assumée : l'état scellé avance → Touch ID macOS + FileVault
  probablement cassés (récupérable DFU + ré-enrôlement ; accepté 2026-11-22). Gain : premier verdict de match natif.
- **Scénario B — le SAVE est un artefact de l'ordre inverse (agents disent « macOS ne save pas ici »)** : alors NE
  PAS graver. Revenir à l'ordre macOS-fidèle (unlock puis catacombe, mode 20) et rattaquer le `code 1` par la piste
  D2/liaison avec le biolockout L4 en main — sans brûler l'époque.

## 4. Garde-fous (toutes options)

- **1 seul SAVE acquitté, ciblé** : jamais `allow_xart_save_ack=1` global. L'ACK doit matcher le mot attendu
  (`0x6f210103…` type 0x01 master) et rien d'autre ; tout SAVE inattendu → Halt (fail-closed) comme aujourd'hui.
- **Filet** : image LUKS ALARM (déjà restaurée), backup perso, DFU + IPSW 13.5/27.2.1 dans `~/mac-dfu`. macOS
  sacrifiable (accepté). Le power-cycle physique reste Albert.
- **Fraîcheur** : L4 reste servable tant qu'aucun boot macOS n'intervient. Si un boot macOS a lieu avant J33,
  refaire capture + store + re-épingler (comme pour J32).
- **1er run de la classe « ACK SAVE master » = go explicite d'Albert + doigt.**

## 5. Prochaine action concrète (à l'ordre)

1. Consolider les 6 rapports d'agents dans `docs/hypotheses.md` (le sceptique tranche A vs B).
2. Si A : écrire `pending/j33_match_ack_savemaster_go.sh` (dérivé de `j32_…`, seul changement = ACK ciblé du
   SAVE master), en-tête but/risque/résultat, selftest, puis **montrer à Albert et attendre go**.
3. Si B : documenter le retour à l'ordre 20 + plan D2/liaison avec biolockout L4.
