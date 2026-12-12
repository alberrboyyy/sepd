# TODO — Touch ID natif (carnet vivant, priorisé) — état 2026-12-12

Priorités : **P0** = bloqueur du moment · **P1** = haute · **P2** = moyenne · **P3** = basse / idée.
Statut : [EN COURS] / [BLOQUEUR] / [À FAIRE] / [RÉSERVE] / [ACQUIS]. Détail → `docs/journal.md` + docs cités.

## P0 — débloquer le verdict de match (sans ça, pas de Touch ID du tout)
- [BLOQUEUR OPÉRATIONNEL, avant tout nouveau run] **Fraîcheur xART CONFIRMÉE (vérifiée, 2026-12-12)** : le compteur
  de fraîcheur vit dans l'état LIVE du SEP, pas dans le `.gl` écrit sur disque — un boot macOS l'avance même quand
  le fichier xART resynchronisé est byte-identique. Conséquence : **aucune capture RO n'est servable après le moindre
  boot macOS intercalaire**, même si elle semble « fraîche » au disque. L2 ET L3 sont désormais tous les deux
  périmés (Halt SAVE dès `fetch_master`, confirmé avec ET sans SKS, donc pas lié à SKS). Seule fenêtre valide :
  capturer (`sudo tools/dump_apfs_ro.py`) **juste avant** le run, zéro boot macOS entre les deux. Bloque tout run sur
  `pending/match_after_unlock_go.sh` ET `pending/j32_match_after_unlock_catacomb_first.sh` tant qu'une époque L4
  fraîche n'est pas (re)construite — étape qui nécessite `sudo`, donc Albert.
- [EN COURS] **Levier unique : unlock natif (`change_lock_state 0x04`, vérifié n=6) PUIS rejouer le `0x09` identique.**
  Tout marche jusqu'au verdict (image traitée, `imageForMatching=1`) ; le `0x09` refuse avec le code SEP `1`
  (reverse `match_code1.md`) — mur interne (D2 bit2 bio-lockout uid 501 et/ou liaison-gabarit), PAS un champ 0x06.
  Intégration = nouveau `allow_sks=20` (= squelette J26 : identité+unlock+capteur, mais import catacombe + match au lieu
  du 0x03). Bug de build = Halt (save_ack=0 → 0 mutation, récupérable). Classe neuve → `pending/` + go + doigt.
  - **Revue sceptique (2026-12-12, `docs/hypotheses.md`)** : le `code 1` n'a été vu **qu'une seule fois** (n=1,
    jamais reproduit) — (a) D2-bit2 et (b) liaison-gabarit sont à ÉGALITÉ d'hypothèse, rien ne les sépare encore.
    2 autres lectures restent ouvertes et aussi compatibles avec ce seul échantillon : (c) un compteur de
    rejet/cooldown SEPOS indépendant (8 runs réussis avant ce `code 1`), (d) un handle de corrélation (`0x06+0x40`)
    mal câblé côté AP (pas une politique SEP). Défaut trouvé dans `match_after_unlock_go.sh` : il fait l'unlock
    AVANT l'import catacombe, donc ne peut JAMAIS observer un changement de `lockState` uid 501 autour de l'unlock
    — un `code 1` obtenu avec ce script NE PROUVE PAS (b).
  - **Nouveau niveau pilote `allow_sks=21` (J32, 2026-12-12)** : inverse l'ordre (catacombe T0 PUIS unlock T1 PUIS
    match), pour lire dans le log déjà existant si le `lockState` 501 change entre T0 et T1. Implémenté, `cargo test`
    OK, `.ko` BUILDÉ et DÉPLOYÉ (sha `1cb675f2...` sous `kbuild/routeb`), `pending/j32_match_after_unlock_catacomb_first.sh`
    prêt, selftest vert. **Bloqué par le point fraîcheur ci-dessus** (attend `mac-store-L4`/`mac-catacomb-L4`).
  - Issue (a) `0x09 → w22=0 + match_info_t` ⇒ c'était D2 → **Touch ID atteignable** (confirmer bon/mauvais doigt, n≥2).
  - Issue (b) `code 1` persiste **ET** `lockState` 501 changé à l'unlock (T0→T1) ⇒ mur = **liaison-gabarit** confirmé.
  - Si ni (a) ni (b) ne se distingue proprement (lockState inchangé, verdict inchangé) ⇒ revoir (c)/(d) avant de conclure.
  - Réserve reverse : **faible proba** de lever le bit2 de 501 (par-uid).

## P1 — produit « usage réel » (après le verdict)
- [À FAIRE] **sepauthd** = courtier d'APPROBATION (fraîche / liée à l'action / non rejouable), `docs/secu_archi.md §8`.
  Démon résident qui tient la session SEP + capteur, expose `approve(contexte, nonce) → {ok, uid, sceau}`.
- [À FAIRE] **pam_sep** (login + sudo) = 1er consommateur. C'est l'objectif « usage réel » n°1 d'Albert.
- [À FAIRE] **module noyau local durable** : packager `sep_native` + overlays en service robuste (reboot / kernel).
  Usage LOCAL seulement (améliorer ce que fait Asahi chez soi) — **NE PAS** publier vers Asahi (ligne rouge projet).

## P2 — consommateurs supplémentaires de sepauthd
- [À FAIRE] **Déblocage clé SSH / KeePass par empreinte** : au lieu de « pas de clé » → prompt empreinte → débloque le
  trousseau. Hook agent/keyring au-dessus de sepauthd.
- [À FAIRE] **Généraliser** : API d'approbation appelable « un peu partout » (toute action sensible → pose fraîche).

## P3 — idées / basse priorité
- [À FAIRE] **Auth SEP depuis une autre machine via SSH** (discuté 2026-12-11) : en SSH sur le Mac, utiliser le SEP à
  travers le tunnel comme facteur. ⚠️ c'est un facteur de **présence** (le capteur est physiquement sur le Mac, ça
  n'authentifie pas un opérateur distant) + lier le verdict au défi de session (anti-rejeu). **Priorité basse.**

## Routes de secours (si le levier P0 échoue en liaison-gabarit)
- [BLOQUEUR] **Enrôlement 100 % natif** : muré au `0x03` (CredentialSet passcode-validé, refusé 3× : change_secret −13,
  import keybag −11, scrd err 94 ; non reversable SEPOS). `docs/sks_keybag_unlock.md` §16, journal J21-J29.
  **(2026-12-12)** Seule piste non essayée (`create_keybag` classe « user » portant le passcode en blob, §9.6(a))
  **RÉFUTÉE par décompilation** (§9.6.1) : le `create_keybag` n'a que 2 blobs génériques, aucun champ passcode ;
  le passcode arrive toujours via `verify_secret`+credential ACM, le chemin déjà bloqué. Mur ACM confirmé une 2e fois,
  aucun contournement identifié. Résiduel incertain (classe neuve, go requis) : `create_keybag` `type=0` (non-system)
  au lieu de `make_system_keybag`, pour voir si `change_secret`/`verify_secret` se comportent différemment hors system.
- [À FAIRE] **Liaison-gabarit native sans 0x03** : piste kc_wrap keyclass 7 token-less (`native-kcwrap-enroll-open`)
  + vrai gabarit capteur (session doigt). À explorer seulement si (b).

## Réserves techniques (non bloquantes)
- [RÉSERVE] Image 0x65 : lue en un transfert, NN 0..11, acceptée + traitée. OK (DMA pas nécessaire, PIO suffit).
- [RÉSERVE] `0x07 +0x02 = assesment = 0` (macOS : 2) — sortie SEP non injectable ; n'empêche pas le 0x09.
- [RÉSERVE] `0x28 → 01` natif vs `0x16` macOS : écart non expliqué, non central.
- [RÉSERVE] handle `0x06 +0x40` = corrélation (valeur AP non nulle suffit, recopiée en 0x07+0x44).
- [ACQUIS] Fraîcheur xART : VÉRIFIÉE (pas réserve) — compteur live SEP, pas lié au `.gl` disque, voir P0 ci-dessus.

## Hygiène / process
- [À FAIRE] **Commits** : la clé `ssh-add` expire sans cesse → commits en retard. Garder la clé chargée en session.
- [ACQUIS] Filet : `allow_xart_save_ack=0` partout (0 SAVE, époque L2 + macOS préservés) ; power-cycle = Albert.
- [ACQUIS] Sous-agents reverse/driver en Opus 4.8 (filtre cyber).
