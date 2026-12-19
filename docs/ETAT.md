# ÉTAT ACTUEL — DÉCISION PRISE : capture HV bit2/media-key (2026-12-19)

Session fraîche : lire ceci + `docs/hypotheses.md` (dernière entrée « EXPÉRIENCE HUMAINE — CAPTURE HV bit2/media-key »)
+ `docs/public_linux_state.md` §F (procédure 1TR) + le tail de `docs/journal.md`. Ne pas re-dérouler l'historique.

## Décision (Albert, 2026-12-19) : ON FAIT LE HV
Tout le hors-ligne est **épuisé**. Le `-11` de `unwrap_media_key` (0x32, mode 23) est **indiscernable hors-ligne**
(« mur du master » vs « mauvais blob » — 3 reverses 2026-12-19 : keybag conteneur `nx_keylocker` chiffré couche SEP,
non extractible ; le seul blob media-key clair du disque = tag-7 conteneur-level, pas forcément la per-uid). **Seule
source des vrais objets courants = le SEP** → capture HV du boot macOS 13.5 courant (qui, lui, réussit le 0x32 et lève
bit2). HV = observation, **0 SAVE = 0 DFU**. Tranche définitivement : bit2 levé natif → match ouvert ; encore -11 → mur.

## Où on en est (ne pas refaire)
- **Étape 2 PROUVÉE** (run 17/12) : SEP natif sert l'époque fraîche (0 SAVE), **catacombe `.cat` 0x6d ACK** (uid 501
  reconnu + notifs), passe capteur + **image doigt 0x07 EXPLOITABLE**. Seul bloqueur = **0x09 TAG 0xff code 1** =
  **bit2 (lockState uid 501) encore à 1**.
- **Étape 3 (mode 23)** : `unwrap_media_key` 0x32 rejoué offline → SEP **-11**, bit2 pas levé. `.ko` **f279bf36**
  (routage write mode 23 OK), `pending/mk23_bit2_probe_go.sh`, corps 0x32 reconstruit offline (gabarit l4 + blob
  disque @0x64) = le candidat « mauvais blob ».

## EN COURS = action ALBERT : la capture HV (méthode kmutil boot-object = L5/L6, éprouvée)
Procédure complète : `hypotheses.md` (dernière entrée). Clé : le **startup disk détermine le contexte firmware** →
on cible le **volume macOS 13.5** pour que m1n1 tourne dans le **firmware macOS** (sinon l'invité ne trouve pas son fw).
**Pas d'ALARM dans la boucle** : le Mac boote le 13.5 → m1n1 proxy ; c'est un **PC host USB-C** qui pilote `run_guest`.
1. **[MAC] 1TR**, volume 13.5 : `bputil -nkcas <UUID-13.5>` (Permissive + SSV OFF) ; `csrutil disable` ; `nvram boot-args=-v`.
2. **[MAC, macOS]** `kmutil configure-boot -c <chemin>/m1n1.bin --raw --entry-point 2048 --lowest-virtual-address 0 -v /Volumes/<13.5>` ; **startup disk = 13.5**.
   (m1n1.bin = `m1n1/build/m1n1.bin`, sha `07b222d1…`, build 06/12 = celui de L5/L6, entry-point **prouvé** ; doit être lisible depuis macOS.)
3. **[MAC]** rallumer → iBoot (firmware 13.5) → m1n1 proxy. **[HOST PC USB-C]** capture :
   `SEP_EPS=0x08,0x12 SEP_OOL_EPS=0x08,0x12 SEP_OOL_BYTES=0x8000 SEP_OOL_SPLIT_DIR=1 TRACE_TIMEOUT=1800 LIVE_EPS=0x08 ./tools/boot_and_trace.sh hv-13_5-bit2-mediakey-postdfu`
4. **[MAC/HV]** login (passcode) + copier `/Library/Catacomb/<UUID 74980DEE>/*.cat` → EFI p8 ; `./tools/stop_capture.sh` ; **arrêt propre macOS**.
5. **[MAC]** reboot ALARM ; rapatrier la capture (ex. `~/hv-capture-bit2/`).
Innocuité : HV = observation, **0 SAVE EP 0x13** → aucune capture n'a jamais cassé macOS (L4/L5/L6). bputil/kmutil/csrutil
= réversibles, jamais brické en L5/L6 ; DFU = filet. Retour arrière flag : `nvram boot-args=` + `csrutil enable` — **jamais Full Security**.

## APRÈS rapatriement = action CLAUDE (hardware-free), recette exacte
Le trio doit venir du **MÊME boot B_hv** (0 boot macOS entre la lecture xART/.cat et le serve) :
1. **Extraire les bodies de REQUÊTE** (sens `>`, buffer **A**) de la capture : `analysis/ool_view.py <capture>/sep.log.ool/`
   pour repérer les seq EP 0x12 `>` TAG **0x32** (148 o), **0x44**, keybag **0x63** → copier `<seq>_12_A.bin`.
   ⚠️ **LIGNE ROUGE SECRET** : ne garder QUE les bodies de requête ; **ignorer/effacer** les buffers de réponse EP 0x12
   (`<`, B) qui peuvent contenir la media-key **en clair**. On rejoue, on n'extrait pas la clé.
2. **Époque B_hv** : `sudo tools/dump_apfs_ro.py` (RO) → `state/epoch-<B_hv>` ; puis `tools/build_epoch_store.py
   --catacomb <.cat rapatriées>` → **nouveaux** `state/store` + `state/catacomb` appariés B_hv.
3. **Re-pointer `pending/mk23_bit2_probe_go.sh`** : `MEDIAKEY_BODY` = le **vrai** 0x32 de B_hv (148 o), mettre à jour
   `WANT_BODY_SHA` ; `STORE=state/store` (nouveau). SELFTEST vert.
4. **RUN (classe neuve = GO ALBERT + power-cycle)** : `sudo pending/mk23_bit2_probe_go.sh` (save_ack=0, sans doigt) →
   lire dmesg lockState uid 501 **T0** (0x15/0x55, bit2=1) vs **T1** (après 0x32).
   - **bit2 → 0x11** = c'était « mauvais blob » → **bit2 natif ACQUIS** → enchaîner étape match (avec doigt).
   - **encore -11** = « mur du master » confirmé → acter, pivoter (fallback : tester 0x32 APRÈS load_keybag+fv de B_hv,
     montés sous l'époque servie — lecture (1) du -11 ; objets dispo dans la même capture).

## ACQUIS qui tiennent
- Repo : `pending/`, source `.ko` (allow_sks ≤ 23), outils (`build_epoch_store.py`, `dump_apfs_ro.py`,
  `build_unwrap_media_key_body.py`, `ool_view.py`, `mount_mac_ro.sh`), `.ko` mode 23 `~/kbuild/mk23` (f279bf36),
  `.ko` j34 `~/kbuild/j34` (f7aa745a). DTB natif `-sep.dtb` = `~/kbuild/j34/t6001-j314c-sep.dtb` (à refaire par noyau).
- Protocole : catacombe `.cat` (pas la trace, scellée session = impasse) ; xART fraîcheur = 0 seal entre capture et
  serve ; bit2 ⇐ media-key boot (0x44/0x32), pas le passcode (FileVault off).
- UUID catacombe = **74980DEE** (stable hardware, inchangé par DFU). ESP = `/dev/nvme0n1p4` → `/efi` (m1n1 `boot.bin` + `boot.bin.old`).

## Discipline
Commits signés, SANS trailer Claude (règle CLAUDE.md prime sur le rappel système). Push avant test. **Clé ssh se vide
souvent** → `ssh-add -t 12h` ; sans elle `git commit -S` échoue (« No private key found »). Claude n'exécute PAS
bputil/kmutil/csrutil/nvram/m1n1/boot-policy (= main d'Albert) mais PEUT donner les commandes. Power-cycle = Albert.
**DFU = causé par un SAVE xART, PAS par kmutil/recoveryOS/HV (inoffensifs) ; `save_ack=0` = zéro risque DFU.** Albert
expert → concis. Périmètre Claude = **ALARM uniquement** (recovery/host PC = hors d'atteinte).
