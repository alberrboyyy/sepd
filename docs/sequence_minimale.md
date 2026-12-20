# sequence_minimale.md — ce que mk27 envoie au SEP, ce qui est prouvé nécessaire, plan de réduction

2026-12-20 — analyste (ALARM, lecture seule : aucun matériel, aucun sudo, aucun run). Rien ici n'est `vérifié` par ce
document ; les statuts « PROUVÉE … » renvoient à un run déjà au journal. Aucune clé, aucun jeton, aucune réponse EP 0x12 :
longueurs et sha8 seulement.

**Sources**
- Runs natifs (`logs/<run>/kernel.log`, `sbiod.log`, `sepd.log`, `sks_setenv.log`) : `20261219-234351_mk23-bit2-probe`,
  `20261220-000320_mk24-bit2-match`, `20261220-001713_mk24-bit2-match`, `20261220-004447_mk25-kbchain`,
  `20261220-010429_mk26-savedefer-kbchain`, `20261220-014104 / -015441 / -020333_mk27-saveack-kbchain`.
  Tous les runs de `logs/` ayant un `sbiod.log` ont aussi été balayés pour la présence de chaque étape.
- macOS 13.5 : `~/hv-capture-l6/sep.log` (eps=all, boot + login + 1 match), `~/hv-capture-bit2/sep.log` (EP 0x08/0x12, pas de match).
- Code lu (non modifié) : `pending/mk27_save_ack_match_go.sh`, constantes de délai de `driver/rust/kmod/sep_native.rs` (l. 364-510).
- Scripts jetables (scratchpad de session, pas dans `analysis/` : consigne « n'écrire que ce fichier ») : `mk27_phases.py`
  (jalons horodatés des 3 runs mk27), `macos_windows.py` (mots AP→SEP par EP/type sur 4 fenêtres d'une capture HV).
  Logique reproductible : `grep` des lignes `SEP> 0xNN` / `SEP< 0xNN` de `sbiod.log`, `< seq N` / `> seq N` de `sepd.log`.

**Horloges** : `sbiod.log` et `sepd.log` sont à la milliseconde (epoch) ; `kernel.log` (journalctl) est à la **seconde
entière**. Tout intervalle borné par une ligne noyau est donc à ±1 s. Les champs « horodatage µs » des requêtes EP 0x12
(temps depuis le boot) donnent les écarts internes de la chaîne SKS à la microseconde.

---

## 1. Tout ce que mk27 envoie au SEP, dans l'ordre (VU, run 02:03 ; identique aux runs 01:41 et 01:54)

| # | EP | Ce qui part (AP→SEP) | Source |
|---|---|---|---|
| 1 | 0xff (boot) | `GET_STATUS`, `BOOT_TZ0`, `GET_STATUS`, `BOOT_IMG4` + `SET_SHMEM` (EP 0xfe) | kernel.log L17-L29 |
| 2 | 0x00 CNTL | `SECMODE`, puis taille/adresse A et B de l'EP 0x13 (4 mots) | L48-L57 |
| 3 | 0x13 xART | réponses : fw-boot `0x0e`, OS UUID `0x13`, master SEP (874 o), master USER (1155 o), 14 FETCH locker `0x05` (5 lockers distincts, 9 dans le store), 1 `0x07` → 19 requêtes servies | sepd.log seq 1-19 |
| 4 | 0x13 / 0x00 | ACK de l'annonce `0x1d` de sbio + OOL de l'EP 0x08 (4 mots CNTL) | L77-L88 |
| 5 | 0x08 | `0x73` (poignée) | L150 |
| 6 | SPI capteur | alimentation, réveil `0x78`, identité `0x70` | sbiod.log |
| 7 | 0x08 passe 1 | `0x17 0x15 0x16 0x42 0x18 0x5f` (patch 22158 o rendu, poussé au capteur en SPI) `0x5d 0x5c 0x6a 0x31 0x32 0x01 0x1f 0x31 0x32` **`0x5b`** (64665 o, 4 fragments) `0x63` | sbiod.log |
| 8 | SPI | coupure 40 ms puis rallumage du capteur | sbiod.log |
| 9 | 0x08 passe 2 | **`0x19`** `0x17 0x15 0x16 0x42 0x18 0x5f` (patch **28878 o**) `0x5d 0x5c 0x6a 0x6f 0x31 0x32 0x01 0x1f 0x63 0x63` | sbiod.log |
| 10 | 0x08 | `0x6d` catacombe uid `0xffffffff` (236 o) puis `0x6d` uid 501 (20735 o, 2 fragments) | sbiod.log |
| 11 | 0x00 CNTL | OOL des EP 0x17 `skdl`, 0x12 `sks`, 0x0a `scrd` (12 mots) ; rien d'autre n'est envoyé à 0x17 ni à 0x0a | L415-L444 |
| 12 | 0x12 | `0x4d get_capabilities` (0x64 o), `0x2a set_env` (0x470 o), `0x32 unwrap_media_key` (0x94 o) | L447-L537 |
| 13 | 0x08 | `0x71 LoadBioLockoutRecord` (105 o HRLB) | L543-L547 |
| 14 | 0x12 | chaîne keybag : `0x03 load_keybag` (0x630 o), `0x0d make_system_keybag`, `0x05 unload_keybag`, `0x04 change_lock_state`, `0x18 device_state_transition` | L548-L586 |
| 15 | 0x13 | rafale de login : ACK `0x07`, 2 FETCH `0x05`, **ACK SAVE master SEP (857 o), ACK SAVE locker `0x06` (127 o), ACK SAVE master SEP (857 o)**, ACK `0x07 DATA 0x100` | sepd.log seq 20-26 |
| 16 | SPI | armement `0x40`, lecture de l'image (0x7200 o) | sbiod.log |
| 17 | 0x08 passe de match | `0x23`, `0x06` (151 o sans jeton), `0x65` (image, 2 fragments), `0x07`, `0x28`, **`0x09`** | sbiod.log |
| 18 | 0x13 | ACK SAVE master USER (1138 o) reçu pendant l'attente du `0x09` | sepd.log seq 27 |
| 19 | 0x08 | `0x0b`, puis `0x70` ; ACK d'un 2e SAVE master USER pendant le `0x70` | sepd.log seq 28 |

Détails VU qui comptent pour la réduction :
- La passe 2 **n'est pas une répétition** de la passe 1 : le `0x5f` rend un autre patch (22158 o puis 28878 o), `0x6a`
  rend 0 o en passe 1 et 68 o en passe 2, `0x6f` n'existe qu'en passe 2, `0x5b` n'existe qu'en passe 1.
- L'image est lue sur le capteur **avant** le `0x23` (comme macOS : `0x23` → `0x06` → `0x65` en 16 ms, L6 L2612-L2620).

## 2. Où passe le temps (VU, 3 runs mk27)

| Phase | 01:41 | 01:54 | 02:03 | Nature |
|---|---|---|---|---|
| A. `insmod` → 1er mot xART servi (boot SEPOS + `DISCOVERY_SETTLE_MS`) | ≈ 3,7 s | ≈ 4,1 s | ≈ 3,7 s | **délai fixe 3 s** (±1 s, horloge noyau) |
| B. xART de boot (19 requêtes) | 0,83 s | 0,77 s | 0,77 s | rythme du SEP |
| C. dernier FETCH → début de `sbiod` (`SBIO_QUIET_MS` + `SBIO_LISTEN_MS`) | 8,27 s | 8,23 s | 8,23 s | **délais fixes 2 s + 6 s** |
| D. préflight `sbiod` + réveil/identité capteur | 0,18 s | 0,18 s | 0,19 s | SPI |
| E. passe 1 (dont `0x5b` : 47 / 50 / 49 ms) | 0,40 s | 0,42 s | 0,41 s | SEP + SPI |
| F. coupure capteur + passe 2 | 0,52 s | 0,54 s | 0,52 s | SEP + SPI |
| G. 2 imports catacombe | 9 ms | 11 ms | 15 ms | SEP |
| H. `0x71` remis au noyau → rendu à `sbiod` (SKS, 0x71, chaîne keybag, rafale de login) | 2,07 s | 1,83 s | 1,59 s | **3 × `BIT2_SETTLE_MS` (≤ 0,5 s chacun)** + scrutation 250 ms + ≈ 0,5 s réels |
| I. armement → image prête (doigt) | 0,72 s | 0,09 s | 0,09 s | humain |
| J. lecture image SPI | 65 ms | 62 ms | 55 ms | SPI |
| K. `0x23` → envoi du `0x09` | 49 ms | 45 ms | 370 ms | SEP (02:03 : `0x23` acquitté en 329 ms, SAVE #3 en cours) |
| L. `0x09` → verdict (SAVE USER acquitté au milieu) | 202 ms | 237 ms | 200 ms | SEP |
| M. `0x0b` + `0x70` (après le verdict) | 0,19 s | 0,19 s | 0,19 s | SEP |
| **Total `insmod` → verdict** | **≈ 17 s** | **≈ 16,5 s** | **≈ 16,2 s** | |

- **VU** : sur ≈ 16 s, **≈ 12,5 s sont des temporisations que nous nous imposons** (`DISCOVERY_SETTLE_MS` 3000,
  `SBIO_QUIET_MS` 2000, `SBIO_LISTEN_MS` 6000, `BIT2_SETTLE_MS` 500 × 3), plus ≈ 0,3 s de granularité de scrutation
  (`SBIO_POLL_MS` 250 ; `sks_setenv` réessaie toutes les ≈ 20 ms : 528 essais avant le getcap, 38 avant `load_keybag`).
- **VU** : dans la phase H, les écarts réels (horodatages µs des requêtes EP 0x12, run 02:03) sont : getcap → `0x32`
  ≈ 29 ms ; `0x32` → `load_keybag` **780 ms** (settle T1 + `0x71` + scrutation) ; les 5 trames de
  la chaîne en **109 ms** ; la rafale xART de login en ≈ 0,37 s (`0x07` 48,306 → `0x07 DATA 0x100` 48,672).
  Les « ~2 s entre l'import catacombe et l'ACK du 0x71 » ne sont donc pas le SEP : le `0x71` est acquitté en quelques ms
  (kernel.log L544-L546), mais le noyau ne rend la main à `sbiod` qu'après la chaîne keybag (L602).
- **VU** : `SBIO_LISTEN_MS` attend 6 s **après** avoir déjà reçu `< fc 0x73` (L152 puis L162).
- **INTERPRÉTÉ** : plancher avec les étapes actuelles et des attentes pilotées par événement ≈ **3,5 à 4 s** + le doigt
  (boot SEPOS ≈ 0,4 s d'après L6 : `BOOT_IMG4` → 1re annonce en 0,36 s ; B 0,8 ; D-G 1,1 ; H ≈ 0,5 ; K-L 0,25 à 0,6).
- Référence macOS (L6) : `0x73` → fin des 2 imports catacombe = **0,55 s** (nous : 1,1 s) ; `0x23` → verdict = 0,31 s.

## 3. Classement de chaque étape

Légende : **N** = PROUVÉE NÉCESSAIRE (un run sans elle a échoué) ; **I** = PROUVÉE INUTILE (un run sans elle a donné le
même résultat) ; **?** = JAMAIS TESTÉE SANS. « Structurel » = jamais testé sans, mais l'étape suivante consomme sa sortie.

| Étape | Statut | Preuve (run) / remarque |
|---|---|---|
| Boot SEPOS, OOL 0x13, service xART de boot | structurel | sans xART servi, sbio n'est pas annoncé (annonce `sbio` L74, après les 2 masters) |
| ACK des SAVE xART après `0x0228` | **N** | mk25 00:44 (`save_ack=0`) : Halt avant la passe ; mk26 01:04 (SAVE différé) : `0x09` sans réponse en 6 s. mk27 ×3 : verdict |
| Chaîne keybag (bit lockState `0x0200`) | **N** | 00:03 et 00:17 (lockState `0x0011`, pas de chaîne) : `0x09` → TAG 0xff code 1 ; idem 17/12 à `0x0015`. Avec la chaîne : mk26 plus de code 1, mk27 verdict |
| `0x32 unwrap_media_key` — pour lever bit2 | **I** | 00:17 (`BIT2_STEPS=2`, « 0x32 SAUTÉ », kernel.log L530) : `0x71` → `0x11` quand même ; mk25/mk26/mk27 : T1 = `0x0055` après le `0x32` (il ne lève rien) |
| `0x32 unwrap_media_key` — pour la chaîne keybag et le verdict | **?** | tous les runs à chaîne keybag (mk25, mk26, mk27 ×3) l'ont envoyé. macOS : toujours présent avant `load_keybag` (confondu) |
| `0x4d getcap` / `0x2a set_env` | **?** | présents dans tous les runs EP 0x12 depuis mk23. Journal 00:17 : « non testé : 0x71 sans getcap/set_env ». getcap négocie la version d'en-tête (réponse « theirs 2 ») : probablement structurel pour toute op 0x12 (INTERPRÉTÉ) |
| OOL des EP 0x17 `skdl` et 0x0a `scrd` | **?** | ouverts à chaque run, rien n'y est envoyé. VU : le SEP émet `< EP 0x17 TAG 0x02` après le déverrouillage (L589) |
| `0x73` + échange de clés + patch (`0x17 0x15 0x16 0x42 0x18 0x5f`) | structurel | l'image relayée dépend de la session capteur |
| **2e passe d'init** (`0x19` + re-session + patch n°2 + `0x6f`) | **?** | 0 run avec image après une seule passe : les 15 runs ayant une image ont les 2 passes. `j5d-calib` (22/11) et `serve-import-L 10:32` (11/12) n'ont que la passe 1 mais aucune capture. macOS : 2 passes à chaque boot (L6, bit2) |
| `0x5b setCalibration` (64 Ko) à chaque boot | **?** | 0 run avec image sans `0x5b`. macOS : 1× par boot, en passe 1 seulement |
| Lectures d'init (`0x63` ×3, `0x1f` ×2, 2e paire `0x31/0x32` de la passe 1, `0x01`) | **?** | toujours jouées (le relais noyau impose les 34 étapes dans l'ordre). Gain total < 50 ms |
| Import catacombe uid `0xffffffff` (236 o) | **?** | 0 run avec l'uid 501 seul. Les runs à un seul `0x6d` (11/12 10:46, 16/12 ×2) sont des Halt sur ce 1er import (époque incohérente), pas des tests de suppression |
| Import catacombe uid 501 | structurel | porte le gabarit ; seule source des notifs lockState uid 501 |
| `0x71 LoadBioLockoutRecord` — pour bit2 | **N** (pour bit2) | 17/12 (pas de `0x71`) : lockState resté `0x0015/0x0055` jusqu'au `0x09`. Avec lui : `0x0055` avant, `0x0011` entre la requête et son ACK (00:03, 00:17, mk25, mk26, mk27 ×3) |
| `0x71` — pour le verdict | **?** | jamais de chaîne keybag sans `0x71` avant. On ne sait pas si bit2 = 1 bloque le match une fois `0x0200` posé |
| Ordre `0x71` avant la chaîne keybag | **?** | toujours avant (comme macOS : `0x71` au boot, chaîne au login). Aucun gain attendu à l'inverser |
| `0x0d make_system_keybag`, `0x05 unload_keybag`, `0x04 change_lock_state` | **?** | les 5 trames sont toujours rejouées ensemble (mk25, mk26, mk27 ×3) ; aucune sous-chaîne testée |
| `0x03 load_keybag` + `0x18 device_state_transition` | structurel | `0x18` porte le handle -501 et précède de quelques ms la notif `0x0228` ; `0x03` charge le keybag |
| `0x23`, `0x06`, `0x65`, `0x07` | structurel | forme macOS de la passe ; `0x07` dit « image exploitable » |
| Jeton ACM dans le `0x06` | **I** | mk27 ×3 : verdict avec `0x06` de 151 o, `acmLen` 0 |
| `0x28` dans la passe | **?** | présent dans les 3 verdicts. `MATCH_SKIP_28=1` existe dans le script, jamais lancé. macOS 13.5 : jamais dans la passe (36/36), 1× par boot après le `0x71` |
| `0x0b` après le verdict | **I** (pour le verdict) / **?** (pour la suite) | envoyé après le verdict. macOS : 45/87 seulement |
| `0x70` après le verdict — pour le verdict du même boot | **I** (par construction) | le verdict est journalisé avant l'envoi du `0x70` (3/3) |
| `0x70` — pour le boot suivant | **?** | les runs 01:54 et 02:03 ont servi au `0x71` le HRLB rendu par le `0x70` précédent. Jamais resservi un HRLB antérieur à un `0x09`. VU : un SAVE USER accompagne chaque `0x09` et chaque `0x70` → **INTERPRÉTÉ** : l'ancien HRLB est probablement périmé après un `0x09` |

Bilan : **3 étapes prouvées nécessaires** (ACK des SAVE, chaîne keybag, `0x71` pour bit2), **2 prouvées inutiles**
(jeton ACM ; `0x32` pour bit2 seulement), le reste n'a jamais été retiré. La séquence qui marche n'a été jouée que sous
une seule forme depuis mk25.

## 4. macOS 13.5 (L6 : boot + login + 1er match) vs natif

Comptes AP→SEP par fenêtre (`macos_windows.py`) : W1 boot → `0x71` ; W2 `0x71` → lockState `0x02xx` ; W3 → `> 0x09` ; W4 → +5 s.

**macOS le fait, nous non — et cela ne manque visiblement pas (verdict obtenu 3/3)**
- EP 0x12 avant le `0x71` : `0x22 perform_operation` ×3, `0x0a null_d_key`, `0x32` ×6 (nous : 1), `0x48 fv_get_blob_state` ×8,
  `0x41 fv_unwrap_vek`, `0x47`, `0x10 new_pfk_data` ×2, `0x44 fv_get_size` ×2, `0x06 copy_keybag_uuid`, `0x04`, `0x19`.
- EP 0x12 au login (W2) : `0x21 verify_secret`, `0x41` ×5, `0x45`, `0x1b`, `0x09` ×6, `0x19` ×23… **aucune preuve de mot
  de passe n'est rejouée en natif** et le bit `0x0200` vient quand même (mk25, mk26, mk27 ×3).
- EP 0x08 autour de l'import : `0x7c`, `0x6b` ×4, `0x79` ×4, `0x39`, `0x2b` ×2, `0x54`, `0x33`, `0x36`, `0x6e`, `0x7a` ;
  après le `0x71` : `0x28` (hors passe), `0x7c` ×2, `0x2b` ×4, `0x63` ×2, `TAG 0x26`, `0x7d`, `0x0b`.
- Après le login : `0x70` ×2 (L6 L1060, L1090) avant tout match. Avant la passe : `0x7c 0x36 0x2b 0x2b 0x7d`.
- Après le verdict : `0x1f`, `0x22`, `0x21` (réponse à la notif `TAG 0x03`).
- Autres EP : 0x0a `scrd` (59 mots : ACM), 0x15 `pnon` (22), 0x0e `hdcp` (15), 0x18 `stac` (2), 0x17 `skdl` (3), 0x0c `sse` (3).
- Jeton ACM de 16 o dans le `0x06` (55/55 passes lisibles du corpus).
- xART : macOS acquitte déjà des SAVE **au boot** (W1 : 2 SAVE master, 1 SAVE locker) ; en natif aucun SAVE n'arrive
  avant `0x0228` (3/3).

**Nous le faisons, macOS 13.5 non**
- `0x28` **dans** la passe (forme 13.7.8 ; 13.5 : 0/36).
- `0x06` sans jeton, flags 0, uid 501 (macOS : jamais sans jeton devant un `0x09`).
- Chaîne keybag jouée 1 s après l'import, sans `verify_secret` ni `fv_unwrap_vek` (macOS : ≈ 65 s plus tard, après eux).
- Les temporisations (2 s de calme xART, 6 s d'écoute après `0x73`, 3 × 0,5 s) : macOS n'attend pas.

**Identique** : les 2 passes d'init (mêmes opcodes, mêmes comptes : `0x17 0x15 0x16 0x42 0x18 0x5f 0x5d 0x5c 0x6a 0x01
0x1f` ×2, `0x31/0x32` ×3, `0x5b` ×1, `0x63` ×3, `0x19` ×1, `0x6f` ×1), les 2 `0x6d`, `0x71`, les 5 trames keybag, la rafale
xART de login (`0x07`, `0x05` ×2, SAVE master, SAVE locker, SAVE master, `0x07 DATA 0x100`), le SAVE USER pendant le
`0x09`, `0x0b`, `0x70`.

## 5. Plan d'expériences de réduction (du plus rentable au moins rentable)

Règles de regroupement proposées :
1. Deux suppressions vont dans le même run **seulement si leurs signatures d'échec sont à des endroits différents** du
   journal. Si le run réussit, les deux sont prouvées inutiles d'un coup ; s'il échoue, l'endroit désigne la coupable.
2. Un échec **avant** la notif `0x0228` ne coûte ni doigt, ni SAVE, ni refus compté (fenêtre d'ACK fermée → Halt sans
   ACK, époque intacte ; précédents J32, mk25, mk26). Un échec **au `0x09`** peut coûter un refus compté.
3. Budget de refus : un run de réduction qui rend `uid 0xffffffff` est **suivi d'un run complet de référence** avant
   toute autre réduction (HYPOTHÈSE : un match remet le compteur à zéro ; VU seulement : 1 refus à 01:54 n'a pas empêché
   le match de 02:03). Après 5 refus le lockState passe à `0x0045` et il faut le mot de passe — que la voie native ne
   sait pas prouver : sortie probable = DFU + macOS.

| Rang | Expérience | Gain | Signature d'échec | Coût / risque |
|---|---|---|---|---|
| **R1** | **Temporisations → attentes sur événement** : `SBIO_LISTEN_MS` (sortir dès `< fc 0x73`), `BIT2_SETTLE_MS` ×3 (attendre la notif, pas le délai), `SBIO_QUIET_MS` (sortir dès la fin de la rafale de boot), `DISCOVERY_SETTLE_MS` (ouvrir 0x13 dès l'annonce `xarm`) | **≈ 12 s sur 16** | chacune garde une étape différente : découverte / `0x73` / jalons T0-T3 → l'endroit de l'échec désigne la temporisation. **Regroupables dans un run.** | `.ko` neuf ⇒ 1er run = go. Rien n'est retiré de ce qui est envoyé, seul le moment change. Risque : course intermittente (à confirmer sur n ≥ 3 ; chaque usage normal compte). Les deux premières sont sans risque de protocole (la réponse attendue est déjà arrivée) |
| **R2** | **Sans `0x32`** : `BIT2_STEPS=2` (option déjà dans mk27) | supprime du démon le seul fichier à matière secrète (corps media-key) et la seule réponse EP 0x12 contenant une clé en clair | (a) une trame de la chaîne PARAM ≠ 0 ou pas de `0x0228` → gratuit ; (b) `0x09` TAG 0xff ou `uid 0xffffffff` → 1 refus possible | **zéro code**, mais la combinaison `BIT2_STEPS=2` + chaîne keybag n'a jamais été jouée : vérifier hors matériel que `sks_setenv` enchaîne bien sur les 5 trames quand le noyau ne demande pas le `0x32` (lecture du code : il continue ; `--selftest` à faire) |
| **R3** | **Plusieurs passes dans le même boot** (sbiod : après `0x70`, réarmer et rejouer `0x23…0x09`) : passe A = témoin, passe B = sans `0x28`, passe C = sans `0x0b` | prouve la boucle du démon (1 init, N matchs) et **transforme « 1 reboot par essai » en « 1 doigt par essai »** pour toutes les variantes de passe | passe A sert de témoin dans le même boot → aucune ambiguïté ; un échec de B n'est imputable qu'à sa variante | sbiod neuf ⇒ go. macOS : 87 passes sans ré-init. Inconnu : le SEP accepte-t-il une 2e passe sans jeton dans la même session native |
| R4 | Sous-chaîne keybag : sans `0x05 unload_keybag` ; puis (autre run) sans `0x04` ; puis sans `0x0d` | 1 corps capturé de moins par trame (dépendance du démon à la capture HV) ; ≈ 20-40 ms | PARAM ≠ 0 sur la trame suivante ou pas de `0x0228` → **gratuit** | une trame par run (deux trames retirées = échec ambigu). `0x0d` : attendu nécessaire (INTERPRÉTÉ) |
| R5 | Sans `set_env` (getcap conservé) | 1 corps de 0x470 o en moins | 1re trame de chaîne PARAM ≠ 0 → gratuit | **regroupable avec R4** uniquement si l'on accepte l'ambiguïté « set_env ou trame » ; sinon run séparé |
| R6 | Sans l'import catacombe uid `0xffffffff` | 1 fichier en moins | `0x6d` uid 501 refusé (TAG 0xff) ou notifs `0x15/0x55` absentes → gratuit ; sinon effet possible au `0x09` | **regroupable avec R4 ou R5** (échec à l'import, bien avant la chaîne) |
| R7 | Sans ouvrir les EP 0x17 / 0x0a | simplification mineure | getcap sans réponse → gratuit | faible intérêt ; le SEP parle sur 0x17 après le déverrouillage |
| R8 | **Sans la 2e passe d'init** | ≈ 0,5 s | pas d'image, `0x07` non exploitable, **ou refus au `0x09`** | **RISQUÉ** : la passe 2 charge un autre patch capteur (28878 o) ; une image dégradée peut passer `0x07` et être refusée → refus comptés. Garde-fou : comparer les 12 premiers octets du `0x07` à la référence et ne pas envoyer le `0x09` sinon |
| R9 | **Sans `0x5b`** | 50 ms | idem R8 | **RISQUÉ, gain nul : ne pas faire.** |
| — | `0x70` supprimé | 0 (il est après le verdict) | au boot **suivant** : `0x71` refusé ou bit2 non levé | ne pas faire : il fournit le HRLB du boot suivant |
| — | `0x71` après la chaîne, ou absent | 0 | inconnue | ne pas faire : aucun gain, état jamais vu sous macOS |

Non regroupables : R2 avec R3-passe B (`0x28`) dans un run à une seule passe (deux échecs possibles au `0x09`) ; R8 avec
R9 ; deux trames de R4 ; R1 avec R2 (un échec à la chaîne serait ambigu entre settle T1 et `0x32`).
Regroupables sans ambiguïté : les 4 temporisations de R1 ; R6 avec R4 ou R5 ; les variantes de passe à l'intérieur de R3.

## 6. Séquence minimale probable

| # | Étape | Niveau de preuve |
|---|---|---|
| 1 | Boot SEPOS + service xART de l'époque courante (19 requêtes), sans délai fixe | étapes VÉRIFIÉES (n=3) ; suppression des délais = hypothèse (R1) |
| 2 | `0x73`, passe 1 capteur avec `0x5b` | nécessaire : jamais testé sans ; gardé (risque refus) |
| 3 | Passe 2 capteur (`0x19` …) | nécessaire : jamais testé sans ; gardé (patch n°2 différent, VU) |
| 4 | `0x6d` uid `0xffffffff` + `0x6d` uid 501 | uid 501 structurel ; uid none : jamais testé sans (R6) |
| 5 | EP 0x12 : getcap (+ set_env) | jamais testé sans ; getcap probablement structurel (INTERPRÉTÉ) |
| 6 | ~~`0x32 unwrap_media_key`~~ | **retirable probable** : inutile pour bit2 (PROUVÉ, 00:17) ; pour le verdict = hypothèse (R2) |
| 7 | `0x71` avec le HRLB du `0x70` précédent | nécessaire pour bit2 (PROUVÉ) ; pour le verdict : jamais testé sans |
| 8 | Chaîne keybag `0x03 0x0d 0x05 0x04 0x18` → `0x0228` | chaîne PROUVÉE nécessaire (00:03, 00:17) ; chaque trame : jamais testée seule (R4) |
| 9 | ACK + persistance des 3 SAVE de login, ACK `0x07 DATA 0x100` | PROUVÉ nécessaire (mk25, mk26) |
| 10 | Doigt, image, `0x23 0x06 0x65 0x07` ~~`0x28`~~ `0x09` + ACK du SAVE USER | passe VÉRIFIÉE (n=3, dont 1 refus voulu) ; `0x28` retirable probable (macOS 13.5 : 0/36 ; natif : jamais testé, R3) |
| 11 | `0x70` + ACK du SAVE USER → HRLB du boot suivant ; ~~`0x0b`~~ | `0x70` : gardé (hypothèse : requis au boot suivant) ; `0x0b` : retirable probable (macOS 45/87) |

Durée attendue de cette séquence : ≈ 3,5 à 4 s du chargement du module à la capacité de répondre, puis ≈ 0,3 à 0,6 s par
pose (INTERPRÉTÉ à partir des durées mesurées en §2 ; à mesurer après R1).

## 7. Limites de cette analyse
- Horloge noyau à la seconde : les phases A et le découpage interne de H sont des estimations bornées.
- « Structurel » n'est pas « prouvé » : aucune de ces étapes n'a été retirée.
- Le compteur de refus est opaque (HRLB non interprété) : la règle 3 du §5 repose sur une hypothèse.
- n = 3 runs complets, une seule machine, un seul doigt enrôlé, une seule catacombe.
