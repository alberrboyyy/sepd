# Brief build c9 — débloquer J31 (2 .ko à produire pour le noyau 7.3.7)

2026-12-09. Rédigé par la session ALARM (sep-touchid-b9) après 3 runs D2 bloqués. **ALARM ne peut pas builder**
(rustc système 1.100.1 ; le noyau 7.3.7 exige 1.99.1, absente, récupération réseau bloquée). Les builds passent
par c9 (`workflow-alarm-lead`). Source de référence : branche `master`, dernier commit poussé (voir `git log`).

## Contexte
- Noyau courant ALARM = **7.3.7-1-1-ARCH** (CONFIG_RUST=y, `CONFIG_RUSTC_VERSION_TEXT="rustc 1.99.1"`). `.ko` à
  builder POUR CE NOYAU (vermagic). Les `.ko` J24/J25 (noyau 7.2.x) sont supprimés.
- Le `.ko` J5 courant (`~/kbuild/{j5,d2}/sep_native.ko`, sha 2d350fb5, noyau 7.3.7) ne permet NI D2 NI Route B.

## BUILD 1 — débloquer D2 (sonde lockState)
**Symptôme (3 runs, traces `logs/20261209-{154749,160558,162109}_d2-lockstate-probe/`)** :
- `sbio_open=1` : l'ouverture précoce de sbio attend l'ack de l'**annonce 0x1d 'sbio'** (SEP→AP sur EP 0x13,
  `sep_native.rs` ~l.367, `wait` ~l.2423-2446). Cette annonce **N'ARRIVE PLUS** sur noyau 7.3.7 → `ETIMEDOUT`
  après 120 s → le keystore (getcap) ne s'ouvre jamais → chaîne identité+unlock NON ENVOYÉE (`sks_setenv rc=2`).
  J24/J25 (noyau 7.2.x) recevaient l'annonce 0x1d et marchaient (« annonce 0x1d 'sbio' acquittée → ouverture
  précoce → VERDICT sks getcap RÉPONDU »).
- `sbio_open=0` (open tardif via calme xART) : **refusé au probe** (`allow_sks>=1 exige sbio_open=1`).
**DIAGNOSTIC FAIT (`docs/sbio_7_3_7_diag.md`)** : sur le sepfw 7.3.7, le SEP n'émet plus l'annonce 0x1d (EP 0x13) ;
les EP tardifs (sbio 0x08, sks 0x12…) ne sont annoncés que par la découverte passive 0xFD (EP 0x00, AVEC tailles).
Le driver conditionnait l'ouverture à l'ACK du 0x1d (`sbio_ack_sent`, `ks_acked[i]`) → timeout 120 s, keystore
jamais ouvert. Preuve : 3 runs 7.3.7 = 0× "TYPE 0x1d" ; 2 runs 7.2.x l'ont. Hypothèse (c), (a)/(b) réfutées.

**FIX DÉJÀ CODÉ** (commit master, `sep_native.rs`, 3 hunks ; fail-closed préservé, probe inchangé, catacombe/RELAY
non touchés) : 0xFD+tailles (validées par `check_pages`) déclenche la dispo, ACK 0x1d rendu OPTIONNEL —
  1. `ks_wait` (~l.2623) : `Ok(true)` dès 0xFD nom@EP + tailles OK, sans exiger `ks_acked[i]` (OBLIGATOIRE).
  2. `sbio_wait` (~l.2436, branche `!quiet`) : réveil sur `sbio_ack_sent` OU sbio en 0xFD à EP 0x08 avec `sizes_raw`.
  3. `notify_all` ajouté à la réception 0xFD+tailles (~l.1532).
**À faire (c9) : BUILDER** `sep_native.ko` (+ overlay, dtbo) pour le noyau 7.3.7 avec ce fix (NON compile-checkable
hors arbre noyau rust : relire les 3 hunks puis builder). Config D2 inchangée : `allow_boot=1 allow_xart=1
allow_xart_save_ack=1 allow_sbio=1 allow_sbio_relay=0 sbio_open=1 allow_sks=10`. Lanceur prêt :
`pending/d2_lockstate_probe_go.sh` (épingler le sha du nouveau `.ko` dans `WANT_KO`/`D2_KO_SHA`).
NB (diag §6) : pour une sonde D2 interprétable, servir un store COHÉRENT (comme J30, 0 SAVE), pas le master natif
437 o qui est rejeté (mur dual-boot) — à décider au moment du run.
TOOLCHAIN PRÊTE SUR ALARM : rustc 1.99.1 (58cf8f9c3) + cible aarch64-unknown-none-softfloat + rust-src installés
(`~/.rustup`), matchent le noyau. MANQUE seulement un arbre source linux-asahi 7.3.7.asahi1 COMPLET préparé
(`make modules_prepare` : l'arbre Arch `/lib/modules/.../build` est élagué, syncconfig échoue). c9 a cet arbre.

## BUILD 2 — Route B (import catacombe 0x6d)
Code déjà écrit et committé (branche master, « J31 : 2 pending prets… »), tests userspace OK (sep-proto 107,
sbiod OK). Le kmod (`driver/rust/kmod/sep_native.rs`) ajoute le param **`allow_catacomb`** + le wiring de la
sous-séquence d'import (porte `sbio_gate::check_catacomb`, `frag_in` du 0x6d). **NON buildé** (cargo ne build pas
le .ko). À builder noyau 7.3.7 et relire. NB : Route B utilise aussi sbio (relais) → le même fix sbio que BUILD 1
est probablement nécessaire. Config insmod : `allow_boot=1 allow_xart=1 allow_xart_save_ack=0 allow_sbio=1
allow_sbio_relay=1 sbio_open=1 allow_sbio_params=3 allow_catacomb=1 allow_sks=0`. Lanceur :
`pending/import_catacomb_135_go.sh` (épingler le sha du `.ko` dans `WANT_KO_SHA`). CLASSE NEUVE → go Albert + power-cycle.

## Procédure de build (rappel, `driver/rust/build.sh`)
`KDIR` doit pointer un arbre 7.3.7 dont `make kernelrelease == 7.3.7-1-1-ARCH`, rustc **1.99.1** exact (rustup
`+1.99.1`), bindgen de la version du noyau. C'est l'environnement qui a produit J5 (sha 2d350fb5) le 2026-12-09.
Livrer les `.ko` sur ALARM (ex. `~/kbuild/d2`, `~/kbuild/routeb`), ALARM épingle les sha et lance (go Albert).

## Boucle
c9 build → ALARM teste (go Albert, power-cycle Albert) → traces → retour c9 si itération. Filet inchangé :
save_ack=0 pour Route B (préserve l'époque K), backups, DFU ; `mac-store-K` et `/var/lib/sepd` à ne pas servir.
