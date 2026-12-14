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

## 3. Conclusions des agents (consolidé 2026-12-14, 5/6 rentrés)

- **Le SAVE est FIDÈLE à macOS, pas un artefact** (agent lecteur-logs, captures HV) : macOS émet+ACK des SAVE
  master au login/unlock keybag (famille SEP-xART …0103, = le SAVE J32) ET à chaque match (famille USER-xART …0007).
  Login mot-de-passe seul = 0 SAVE. ⇒ la branche « artefact de l'ordre inverse » est ÉCARTÉE.
- **Le SAVE est hors-chemin du verdict** (reverse `handleMatch`) : le 0x09 ne lit aucun état xART. On ne peut donc
  PAS « débloquer » le verdict côté AP ; toute exigence de scellement est interne SEPOS.
- **Correction factuelle** : aucun run unlock-natif (`allow_sks=20`) n'a jamais atteint 0x09 (tous Haltés sur un
  SAVE court avant sbio). Le `code 1` vient du seul run `allow_sks=0` (match-probe, keybag fermé, 0 SAVE).
- **ACK à 1 mot INSUFFISANT** : ACKer le SAVE SEP-master de J32 passe la réconciliation de login, mais le match
  réclamera ensuite des SAVE master USER (…0007). Un `allow_xart_save_ack=1` doit couvrir une SÉQUENCE → brûle L4.
- **Racine commune `code 1` ↔ SAVE** (liaison gabarit↔keybag non scellée) : PLAUSIBLE, non réfutée, jamais prouvée.

### Décision qui en découle
- **Scénario A (coûteux, go Albert)** = J33 : ACKer la SÉQUENCE de SAVE (SEP-master login PUIS USER-master match)
  pour exercer le chemin match « login-gated » fidèle jusqu'au 0x09. Brûle L4 (Touch ID macOS + FileVault perdus,
  accepté 2026-11-22). Peut retomber sur `code 1` (mur D2/liaison) → L4 brûlée, DFU pour recommencer.
- **Scénario B (pas-coûteux, D'ABORD)** = baseline `allow_sks=0` sur L4 FRAÎCHE (re-run d'un script 8× éprouvé,
  AUCUNE écriture, doigt d'Albert) : confirme si le `code 1` se reproduit sans SAVE, donne une base fraîche propre,
  ne brûle PAS L4. À faire avant A pour ne pas gaspiller l'époque.

## 4. Garde-fous (toutes options)

- **1 seul SAVE acquitté, ciblé** : jamais `allow_xart_save_ack=1` global. L'ACK doit matcher le mot attendu
  (`0x6f210103…` type 0x01 master) et rien d'autre ; tout SAVE inattendu → Halt (fail-closed) comme aujourd'hui.
- **Filet** : image LUKS ALARM (déjà restaurée), backup perso, DFU + IPSW 13.5/27.2.1 dans `~/mac-dfu`. macOS
  sacrifiable (accepté). Le power-cycle physique reste Albert.
- **Fraîcheur** : L4 reste servable tant qu'aucun boot macOS n'intervient. Si un boot macOS a lieu avant J33,
  refaire capture + store + re-épingler (comme pour J32).
- **1er run de la classe « ACK SAVE master » = go explicite d'Albert + doigt.**

## 5. Prochaine action concrète (à l'ordre)

1. **D'ABORD, sans rien brûler** : re-jouer `allow_sks=0` (match-probe) sur l'époque **L4 fraîche** (re-run d'un
   script 8× éprouvé, 0 écriture ; re-pointer les sha L4 avec `analysis/build_epoch_store.py` ; doigt d'Albert).
   But : voir si `code 1` se reproduit sans SAVE sur une époque fraîche = base propre, et isoler le mur du verdict.
2. Revue sceptique formelle dans `docs/hypotheses.md` (trancher « racine commune » + cadrer l'expérience J33).
3. **Seulement si Albert dit go pour brûler L4** : écrire `pending/j33_match_ack_saveseq_go.sh` (dérivé de `j32_…`,
   `allow_xart_save_ack=1` couvrant la SÉQUENCE de SAVE : SEP-master login PUIS USER-master match, PAS un seul mot),
   en-tête but/risque/résultat, selftest, **montrer à Albert et attendre go**. Analyser le payload B13 avant si possible.
