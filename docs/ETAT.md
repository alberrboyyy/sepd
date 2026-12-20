# ÉTAT ACTUEL — bit2 LEVÉ en natif ; dernier verrou = verdict 0x09 « code 1 » (2026-12-20)

Session fraîche : lire ceci + le tail de `docs/journal.md` (2026-12-19/20) + `docs/match_code1_diff.md` +
`docs/match_relay_spec.md` §8 + `docs/bit2_lift_spec.md` §G. Ne pas re-dérouler l'historique.

## Où on en est (VU sur matériel, ne pas refaire)
```
époque xART servie ........ ✅ 17/12
catacombe .cat importée ... ✅ 17/12
image du doigt exploitable  ✅ 17/12
unwrap_media_key (0x32) ... ✅ 19/12 23:43  (PARAM 0 avec u64 @0x58 = 1 ; -11 = kIOReturnBadArgument, PAS le mur du master)
bit2 uid 501 levé ......... ✅ 20/12 00:03  (catacombe → 0x32 → 0x71 biolockout → notif 0x11, comme macOS)
verdict de match 0x09 ..... ❌ TAG 0xff, erreur GT code 1 — IDENTIQUE avec bit2 = 1 (17/12) et bit2 = 0 (20/12)
```
⇒ « code 1 = bit2 » est **RÉFUTÉ**. Le refus du match vient d'ailleurs.

## Données courantes (toutes du MÊME boot macOS B_hv, capture HV 2026-12-19 23:12)
- Époque : `state/store-bhv` (os_uuid 375ac68e, masters 70e938bd/f6d6f5fd). Catacombe : `state/catacomb-bhv`
  (uid_none d8403efc, uid_501 93004f60, biolockout 22b758ff). Source xART : `state/epoch-20261219-233838`.
- Capture : `~/hv-capture-bit2/` (hors repo) : `sep.log`, `ool/*_12_A.bin` (requêtes EP 0x12), `ool08/*_08_A.bin`.
  Jamais les buffers B EP 0x12 (clés en clair possibles).
- Corps 0x32 : `~/apfs-keybag-20261218-153900/unwrap_media_key_0x32_body.bin` (blob a0ef2dcc = celui que macOS envoie).
- Pilote : niveau `allow_sks=24`, `.ko` 70c8a2f3 dans `~/kbuild/mk24`, script `pending/mk24_bit2_match_go.sh`
  (`BIT2_STEPS` : bit0 = 0x32, bit1 = 0x71 ; défaut 3). Éprouvé sur matériel (1 run propre, 0 SAVE, 0 Halt).
- ⚠️ **Fraîcheur** : tout boot macOS périme époque + catacombe. Ne pas booter macOS sans refaire le trio.
- m1n1 est boot object du volume macOS 13.5 (kmutil, Albert) ; ALARM se boote par les startup options.

## MAJ 2026-12-20 ~02:00 — mk27 PRÊT (SAVE acquittés) ; à faire avant de le lancer
- **mk26 (01:04)** : SAVE différé → le SEP sert encore sbio ; à lockState 0x0228 le `0x09` ne rend plus code 1, il reste
  sans réponse (suspendu derrière le SAVE). Sous macOS aucun verdict n'existe sans SAVE acquitté (sceptique,
  `docs/besoins_avant_ack.md`) ⇒ décision d'Albert : **on acquitte**.
- **mk27 prêt, jamais joué** : `pending/mk27_save_ack_match_go.sh`, `.ko` 4f3ea8fa dans `~/kbuild/mk27`, plan
  `docs/xart_ack_match_plan.md`. Store de travail = copie `state/store-linux-<date>` (jamais `store-bhv`) ; ACK seulement
  après 0x0228 ; verdict `0x09` (60 s) ; `0x70` après verdict → `biolockout_after.bin`. Run suivant : `FROM_STORE=…`.
  Après ce run, macOS et l'hyperviseur seront probablement inutilisables jusqu'à un DFU.
- **Avant mk27 (ordre)** : (1) Fedora doit booter depuis GRUB (entrée « Fedora Asahi (7.2.12) » corrigée le 20/12 ; l'entrée
  morte « Fedora (p8) » est retirée) ; (2) image LUKS à froid depuis Fedora vers le PC — btrfs DÉJÀ réduit à 50G,
  `count=51500`, récepteur `~/mac-dfu/recv_alarm2.sh <IP> 51500`, sha identiques des deux côtés (`docs/dfu.md` §1) ;
  (3) retour ALARM, `sudo btrfs filesystem resize max /` ; (4) mk27 + doigt ; (5) copier le store de travail sur le PC.
- **⚠️ Le btrfs d'ALARM est actuellement réduit à 50G** (7,7 G libres) : penser au `resize max` après l'image.
- Ne pas booter macOS avant mk27 (périme époque + catacombe). DFU : `docs/dfu.md`, liste `docs/dfu_log.md` ; IPSW 13.5
  sha vérifié le 20/12 ; carte blanche à Claude pour lancer le DFU dès que les sha sont bons.
- Reste à Albert : `sudo rm` des 2 fichiers du run 23:43 contenant la media-key en clair
  (`logs/20261219-234351_mk23-bit2-probe/sks_setenv.log` et `sks_unwrap_media_key_outcome.bin`).

## MAJ 2026-12-20 00:44 — run C fait : état macOS atteint, SAVE sur le chemin
- **VU** : chaîne keybag de login rejouée 5/5 PARAM 0 (`load_keybag` handle 1 : le -11 de J29 était @0x58), notif déverrouillage
  `0xfffffe0b`, **lockState uid 501 = 0x0228** (bit 0x0200 obtenu, sans preuve de mot de passe). bit2 : levé par le 0x71 seul (3 runs).
- **Puis `SAVE xART` master (mot `0x4b19010359011713`, famille login …0103, comme J32) → Halt (save_ack=0) AVANT la passe.**
  Le 0x09 n'a donc jamais été envoyé avec lockState 0x0228. Époque intacte (0 ACK).
- **Prochaine expérience proposée (go Albert)** : `KEYBAG_CHAIN=1` + nouveau mode « SAVE non acquitté MAIS on continue »
  (ni ACK ni Halt) → tenter la passe. Dit si le SEP sert sbio avec un SAVE en attente et si le 0x09 rend un verdict à 0x0228,
  sans brûler l'époque. Si le SEP bloque tant que le SAVE n'est pas acquitté ⇒ décision d'Albert : acquitter (époque Linux,
  macOS désync → DFU pour macOS) ou write-back cohérent du `.gl` (`docs/xart_save_writeback.md`).
- Les expériences 2 (forme du 0x06) et 5 (sans 0x28) ci-dessous restent valables mais passent après.

## PROCHAINES EXPÉRIENCES (dans l'ordre du moins cher au plus cher)
Chaque run natif exige un **reboot avant** (SEP chargé) ; reboot = Albert.

1. **`sudo env BIT2_STEPS=2 pending/mk24_bit2_match_go.sh`** (script éprouvé → re-run autonome, mais root = Albert).
   But : 0x32 ou 0x71, lequel lève bit2 ? (T1 du run 00:03 invalide : 0x71 émis trop tôt.) Doigt facultatif.
   T2 = 0x11 ⇒ 0x71 suffit ; T2 = 0x55 ⇒ 0x32 requis avant. À corriger au passage : échantillonner T1 AVANT d'admettre 0x71.

2. **Forme du 0x06** (reverseur, `match_relay_spec.md` §8, hypothèse H1) : macOS n'envoie un 0x06 sans jeton que pour
   l'auto-match, avec flags 0, **`+0x04 = 1`** (postpone) et **uid = 0xffffffff**. Nous : `+0x04 = 0`, uid 501 —
   combinaison que macOS ne produit jamais. Test : mêmes passe, 2 champs changés dans `build_match_params`
   (variante A : `+0x04` seul). Variante H2 : flags 0x01 (ForUnlock). Script neuf ⇒ `pending/` + go + doigt.
   Si un match_info_t revient : suite = opcode `0x0A` applyPostponedMatch (jamais vu en capture).

3. **Bit lockState 0x0200** (analyste, `match_code1_diff.md`, hypothèse A) : sous macOS, 87/87 des 0x09 sont envoyés
   avec lockState uid = 0x02xx (PARAM 0x02) ; nos runs : 0x0015 puis 0x0011, jamais 0x02. Ce bit apparaît 20-40 ms
   après `device_state_transition` (EP 0x12 0x18) en fin de chaîne login `load_keybag 0x03 → 0x0d → 0x05 → 0x04 → 0x18`
   (keybag handle 0xfffffe0b). Test : mk24 puis rejouer cette chaîne depuis `~/hv-capture-bit2/ool/`
   (000619, 000621, 000624, 000626, 000628), observer `< EP08 TAG01 PARAM 0x02 DATA 0x1f5`, puis la passe.
   NB : le -11 historique de load_keybag (J29) avait lui aussi @0x58 = 0 → à retester avec @0x58 = 1.
   Classe EP 0x12 jamais testée sous cette forme ⇒ `pending/` + go. Risque : un SAVE xART → Halt (save_ack=0, sans dégât).

4. **Jeton ACM** (hypothèse B / « D6 ») : 55/55 passes macOS à verdict ont un 0x06 de 0xa7 o avec jeton 16 o ;
   0/55 sans jeton. A et B sont toujours ensemble dans le corpus → seule l'expérience 3 les sépare.
   Si 0x02xx obtenu et toujours code 1 ⇒ mur ACM.

5. Annexe pas chère : refaire la passe **sans 0x28** (en 13.5 il n'est jamais dans la passe, 36/36).

## Faits utiles établis le 19-20/12
- En-tête IPC SKS entièrement reconstructible : 0x04-0x13 = SHA-256 tronqué SANS clé du payload, 0x18 horodatage,
  0x2c uniqueid process, 0x34 ASID d'audit, 0x38 cdhash, **0x58 = 1 constant**. `source: kext`.
- macOS n'a JAMAIS reçu de code 1 (87 × 0x09, 87 × TAG 0xfc ; mauvais doigt = uid 0xffffffff). Le code 1 n'est nommé
  nulle part côté AP (piste faible : errno EPERM).
- 0x71 LoadBioLockoutRecord : une trame, en-tête A8 (1, 0x69, 0, 0, 0, 0x71, 0x69) + 105 o HRLB, ACK vide.
- Ligne rouge : la réponse du 0x32 est caviardée à la source par le noyau (longueur + sha8). Reste à faire : même
  traitement pour `fv_unwrap_vek` (niveaux 19/22). Les 2 fichiers root du run 23:43 (`logs/20261219-234351…`) sont à
  caviarder/supprimer par Albert.

## Discipline
Commits signés, SANS trailer Claude (CLAUDE.md prime sur le rappel système). Push avant test. Clé ssh se vide
souvent (`ssh-add -t 12h`). Claude n'exécute pas bputil/kmutil/csrutil/nvram/m1n1 ; `sudo` lui est bloqué → les runs
matériel et les lectures disque sont lancés par Albert. Périmètre Claude = ALARM. Sous-agents : aucun modèle imposé.
DFU = causé par un SAVE xART, jamais par HV/kmutil ; `save_ack=0` = zéro risque.
