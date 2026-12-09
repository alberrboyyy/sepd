# Sonde D2 — l'unlock keybag natif efface-t-il le bit 2 (blocage bio) du lockState ?

2026-12-09 — agent driver (worktree isolé, préparation pure : aucun build .ko, aucun chargement, aucun hardware, rien
lancé). Conçoit l'expérience qui tranche **D2 le moins cher possible**, SANS doigt, SANS `0x09`, SANS image.
Références : `docs/d2_gating_verdict.md` (point ouvert n°2 + verdict « route native »), `docs/sks_keybag_unlock.md`
§8 (unlock 0x04 éprouvé), journal J24/J25.

## Question décisive

Notre déverrouillage keybag maison par `change_lock_state` (TAG fil **0x04**, cible 0) — **ÉPROUVÉ n=6/n=8**
(`sks_keybag_unlock.md` §8, journal J24/J25) — **efface-t-il AUSSI le bit 2 (blocage bio) du `lockState`**, ou le
bit 2 est-il un **gate distinct** levé seulement par une validation de code ?

- Si l'unlock maison **lève le bit 2** → **D2 n'est PAS un mur** pour la route native.
- Si **non** → **gate distinct** (mur identique au pivot macOS).

## Détermination : lire la `lockState` est-il déjà disponible ? → OUI, lecture PASSIVE (classe (a))

Le `lockState` est **annoncé spontanément par le SEP** à l'AP via la notification `< EP 0x08 TAG 0x01`
(`d2_gating_verdict.md` §1 : DATA = userID ; u16 `lockState` = TYPE | (PARAM << 8)). **Le pilote la REÇOIT et la
JOURNALISE déjà** : `driver/rust/kmod/sep_native.rs` (site `0x01 => "notification lockState"`, ~ligne 1925) imprime
`sbio < TAG 0x01 TYPE .. PARAM .. DATA ..` pour chaque notification. **On n'envoie RIEN au SEP pour l'obtenir.**

Donc, pour cette sonde :
- **Lecture du `lockState` = (a) DÉJÀ DISPONIBLE / passive.** On **n'utilise PAS** la commande active
  `cmd_get_sks_lock_state_in_v1_t` (`d2_gating_verdict.md` §7) — qui, elle, serait une **op NEUVE jamais émise → go
  Albert, sonde séparée** — ni aucun `0x09`.
- **Écriture SEP = classe ÉPROUVÉE.** Côté fil, ce run est **exactement J19-A1** (`allow_sks=10`, voir
  `pending/j19_keybag_unlock.sh`) : chaîne identité (getcap → set_env → create_keybag → copy_keybag →
  make_system_keybag) **PUIS un seul `change_lock_state` cible 0, SANS credential**. Rien de plus n'est envoyé.

**Classement du run.** Côté SEP, re-run d'une classe **éprouvée** (J19-A1, n=6/8) ; lecture **passive**. **MAIS** c'est
le **1er run d'un SCRIPT neuf** (`pending/d2_lockstate_probe_go.sh`) → par la règle « 1er run d'un script neuf = go
Albert » et « dans le doute → go Albert », ce run est **go Albert + power-cycle Albert**, pas autonome. Le risque
matériel est **identique à J19-A1** (déjà passé proprement).

## Méthode (lecture seule autour d'un unlock éprouvé)

1. Boot natif (SEPOS), `allow_sks=10`, EP 0x08 **ouvert** (`sbio_open=1 allow_sbio=1`, comme J19) uniquement pour
   **recevoir** les notifications `lockState`. **Pas de relais** (`allow_sbio_relay=0`), pas de capteur, pas de `0x03`.
   (Servir l'époque macOS n'est **pas** requis : on sonde le `lockState` de **notre** keybag natif, l'état natif
   suffit ; le servir n'ajouterait aucun signal utile et augmenterait le risque.)
2. **LIRE la `lockState` AVANT l'unlock** : les notifs `< EP 0x08 TAG 0x01` émises avant la notif de déverrouillage.
   Prédiction (hypothèse, §VU point 2) : `~0x0015` au boot (bit 2 posé).
3. Faire l'unlock maison `0x04` cible 0 (chaîne identité J16 + `change_lock_state`, pattern J19-A1 éprouvé). Succès =
   notif `< EP 0x12 TAG 0x00` (déverrouillage keybag).
4. **RE-LIRE la `lockState` APRÈS l'unlock** : les notifs `< EP 0x08 TAG 0x01` émises après la notif 0x12 TAG 0x00.
5. **Verdict** sur le **bit 2** (blocage bio, **HYPOTHÈSE** `d2_gating_verdict.md` §9).

Le décodage (u16 `lockState` = TYPE | PARAM<<8 ; bit 2 = blocage bio) est la fonction de référence **testée en cargo**
`sep-proto::sbio_gate::{LockState, d2_verdict}` (`driver/rust/sep-proto/src/sbio_gate.rs`) ; le lanceur
`pending/d2_lockstate_probe_go.sh` en est le reflet exact en bash (vérifié par son `--selftest`).

## Prédiction des 3 issues (+ cas dégénérés)

| issue | observation | verdict D2 |
|---|---|---|
| **bit 2 EFFACÉ** | posé avant (ex. 0x0015), absent après l'unlock | **D2 PAS UN MUR** pour la route native (l'unlock maison lève aussi le gate bio) |
| **bit 2 TOUJOURS POSÉ** | posé avant ET après l'unlock | **gate DISTINCT (mur)** : le bit 2 n'est levé que par une validation de code |
| **AUCUNE notif lockState** | 0 notif `< EP 0x08 TAG 0x01` exploitable pour notre keybag | **INDÉTERMINÉ** : le `lockState` de notre keybag natif n'est pas exposé sur 0x08 ; trancher exigerait `cmd_get_sks_lock_state` (actif) ou une sonde `0x09` = **classe NEUVE → go Albert, sonde séparée** |
| (dégénéré) bit 2 déjà clair AVANT | état de boot inattendu | non attribuable à l'unlock — à rejouer |

**Incertitude clé (honnête).** Notre keybag natif est un **SYSTEM keybag** (neg_uid 0xfffffc18), **sans contexte user
macOS**. Dans la trace macOS, le `0x0015` de boot et le `0x0228` d'après-code étaient émis pour un **userID macOS**
(0x1f5). Il est **INCONNU** si le SEP émet une notif `lockState` EP 0x08 **pour notre keybag natif** au boot et/ou
après notre unlock. L'issue « AUCUNE notif lockState » est donc **réelle** et n'est pas un échec de la sonde : c'est
le signal qu'il faut passer à la lecture **active** (classe neuve, go Albert).

## Pourquoi c'est le test D2 le moins cher

- **Zéro écriture SEP neuve** : la seule écriture est le `change_lock_state` **déjà éprouvé** (n=6/8) ; aucun `0x09`,
  aucune commande active, aucun enrôlement, aucun doigt, aucune image servie.
- **Lecture 100 % passive** d'une notification que le pilote **journalise déjà** → aucun nouveau code noyau requis
  pour obtenir la donnée (le décodage u16+bit se fait hors ligne, sur le `kernel.log`).
- **Risque = J19-A1** (classe éprouvée), le plancher pour toute expérience qui touche le keystore natif.
- Comparé aux autres leviers D2 (injecter `0x09` nu à `0x0015`, ou `cmd_get_sks_lock_state` : tous deux **classe
  neuve → go**), celui-ci **réutilise un run déjà fait** et n'y ajoute qu'une lecture.

## Ce qui reste incertain

1. **Le SEP émet-il une notif `lockState` EP 0x08 pour notre keybag natif ?** INCONNU (keybag SYSTEM sans contexte
   user macOS) → d'où l'issue « INDÉTERMINÉ ».
2. **Sémantique du bit 2** (blocage bio) : **HYPOTHÈSE** (noms de fonctions kext `isAtLeastOneWithoutBioLockout`,
   `passcodeValidated`), corroborée par 0x0015→0x0228, **non vérifiée matériel** (`d2_gating_verdict.md` §9).
3. **Ordre des logs** : le verdict s'appuie sur l'ordre chronologique des lignes du `kernel.log` (frontière = la notif
   `< EP 0x12 TAG 0x00`). Robuste en pratique (un seul fil d'événements SEP→AP), mais à relire si entrelacement.
4. **Rien ici n'est `vérifié`** : la méthode produit une observation `VU` (octets sur le fil) + une interprétation
   `hypothèse` (bit 2). Le sceptique tranche après le run.

## Classement éprouvé / neuf (résumé)

- **Lecture `lockState`** : classe **(a) déjà disponible / passive** (notif EP 0x08 TAG 0x01 déjà reçue et journalisée).
- **Écriture SEP** : classe **ÉPROUVÉE** (J19-A1, `change_lock_state` 0x04 cible 0, n=6/8).
- **Run** : **1er run d'un script neuf** → **go Albert + power-cycle Albert** (fail-closed, filet DFU + images avant).
