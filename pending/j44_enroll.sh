#!/usr/bin/env bash
# pending/j44_enroll.sh — J44 : NOUVEL enrôlement natif persistant (uid 1000), avec un secret aléatoire tiré par `sepd enroll`.
#   Calque de pending/j42_enroll.sh (même séquence SEP, allow_sks=33), vers un AUTRE dossier : /var/lib/sepd-enroll-j44.
#   Personne ne choisit ni ne tape de passcode : sepd le tire et l'écrit dans passcode-1000 (root 0600) avant tout contact SEP.
#
# BUT : docs/passcode_reel_plan.md §4, étape 6 : ne plus dépendre du passcode de test. `sepd enroll` écrit passcode-1000,
#   keybag-1000.bin, catacomb_uid_1000.bin, catacomb_uid_none.bin, puis MANIFEST v2 EN DERNIER. Le HRLB va dans le store
#   d'époque. Le test qui compte vient après le reboot : pending/j44_serve.sh nouveau.
#
# ENDPOINTS TOUCHÉS : 0xFF/0xFE et 0x00 (boot SEPOS), 0x13 (xART, SAVE acquittés), 0x12 (chaîne keybag d'enrôlement),
#   0x0a (credential), 0x08 (sbio : init, enrôlement 0x03, finalisation 0x6c/0x37/0x70, puis 0x0b).
#
# RISQUE :
#   *** POINT DE NON-RETOUR : pendant 0x6c(-1) / 0x37(-1), à la fin, juste après la dernière pose. ***
#   - AVANT : rien de scellé côté catacombe ; l'enrôlement actuel (/var/lib/sepd-enroll) devrait rester utilisable (DÉDUIT).
#   - APRÈS : le SEP a scellé la NOUVELLE catacombe système. L'ancien enrôlement, donc aussi le service j43 installé, est
#     probablement refusé (DÉDUIT, jamais testé). Remettre d'anciens fichiers ne répare rien ; remettre une ancienne copie de
#     /var/lib/sepd-epoch est INTERDIT (désynchronisation du SEP, donc DFU).
#   - Séquence SEP déjà jouée par J42a ; secret aléatoire, binaires et script neufs : 1er run = GO ALBERT. Doigt, reboot = Albert.
#   - L'époque Linux AVANCE : SAVE persistés PUIS acquittés dans /var/lib/sepd-epoch.
#   - LIGNE ROUGE SECRET : le passcode n'est jamais affiché, ni haché, ni mesuré, ni en argument, ni dans logs/. Ne pas
#     faire `cat` de passcode-1000. Aucune copie du store ni de l'enrôlement dans logs/.
#
# CONSIGNES (session humaine) :
#   1. Avant : pending/j44_serve.sh ancien réussi avec les mêmes binaires (ce script le vérifie), puis reboot.
#   2. sudo pending/j44_enroll.sh ; relire l'avertissement et taper ENROLER.
#   3. Un seul doigt. À chaque « POSE LE DOIGT » : à plat jusqu'à « RETIRE LE DOIGT », puis lever ; décaler un peu à chaque pose.
#      Après « ENRÔLEMENT COMPLET » : plus de doigt, NE PLUS TOUCHER à Ctrl-C (finalisation, quelques secondes).
#   4. Coller le bloc « RÉSUMÉ », reboot, puis sudo pending/j44_serve.sh nouveau.
#   ESSAI E1, conseillé avant le vrai run : lancer ce script et NE JAMAIS POSER LE DOIGT. La fenêtre de 90 s expire, 0x0b part,
#      rc 1, pas de MANIFEST, point de non-retour non atteint. Reboot, puis pending/j44_serve.sh ancien avec le doigt enrôlé :
#      dit si l'enrôlement actuel survit à un enrôlement interrompu (jamais testé ; sinon, il faut ré-enrôler).
#
# RÉSULTAT ATTENDU : « ENRÔLEMENT NATIF PERSISTÉ », rc 0 ; dmesg « J42a : FINALISATION COMPLÈTE » et « J44 : requêtes portant
#   le passcode effacées de la mémoire du pilote » ; /var/lib/sepd-enroll et /etc/sepd/passcode inchangés.
#
# RETOUR ARRIÈRE :
#   - avant le point de non-retour : reboot, puis `sudo systemctl enable sepd.service` et reboot (service j43), ou relancer ici.
#   - après, sans MANIFEST : reboot et relancer ce script (sepd range les restes dans prev/ et tire un autre secret).
#   - après, avec MANIFEST mais `j44_serve.sh nouveau` en échec : s'arrêter et lire les journaux, pas d'essais en boucle.
#   Dans tous les cas Linux démarre et accepte le mot de passe ; ni LUKS, ni GRUB, ni l'initramfs ne sont touchés.
#
# ARRÊT : Ctrl-C, SIGTERM ou fermeture du terminal = SIGTERM à sepd, qui finit l'écriture en cours, éteint le capteur et sort.
#   Sans danger pour le store, mais pendant la finalisation cela peut tomber après le point de non-retour, sans MANIFEST.
#
# PRÉPARÉ PAR : agent driver (PC), 2026-12-23. JAMAIS LANCÉ sur le Mac.
#
# Usage :
#   pending/j44_enroll.sh --selftest     # ne touche RIEN (en root : contrôle aussi store et dossiers)
#   sudo pending/j44_enroll.sh           # juste après un reboot, services désactivés ; GO ALBERT
set -euo pipefail
export LC_ALL=C

REPO=/home/albert/Desktop/sep-touchid
J=/home/albert/kbuild/j44
SUMS=SHA256SUMS.j44
# À reporter depuis SHA256SUMS.j44 (mêmes valeurs dans pending/j44_serve.sh). Le script refuse tant qu'il en manque une.
WANT_KO_SHA=51d3745aec4655c103e83a831a018a72952b8aa85029016f609e228fd4478f78
WANT_SEPD_SHA=d83960c3619f59a670e1230a4af620941e24865e3091b89e8fed8afdba59cb2f
WANT_SEPCTL_SHA=a2348936a8e946a7d0342e570a0b92244f1510fd7737319aaa50e025da0589dd
WANT_SKS_SHA=dc6228c606d3ef12f743e71727718793e6e37890b51110e30708530df2f8502f
# Même code que j43 ; les deux .ko sont recompilés (chemins de débogage), les .dtbo et la calibration sont identiques.
WANT_OVL_SHA=0b772ab714a2843deae58cb5e7b0c90a684f0d85c01210f9654c3deb81c460c3
WANT_DTBO_SHA=8adbcb089a430fa63718c90a43dd5423afe0d52c8bfd0dc7eab0d60c51119771
WANT_MESAOVL_SHA=06e55751d7f656b0b76154090258c138a7a845b4d267f36ffa2b4129b17af913
WANT_MESADTBO=9ef18640b12c0a17c2f58297cd0ebe3994f711d41dc4994c5199536ace746174
WANT_CALIB_SHA=d5a6117dc8b5482320ab4d86c94148f190a7b08530c6235735636b9abd23ddda
EPOCH=/var/lib/sepd-epoch               # store de PRODUCTION, unique : servi ET écrit (SAVE acquittés) par sepd
ENROLL=/var/lib/sepd-enroll-j44
ENROLL_ANCIEN=/var/lib/sepd-enroll      # jamais modifié ici
PASSCODE_ANCIEN=/etc/sepd/passcode      # jamais lu ni modifié ici
CALIB=$J/calib_c12.bin
SOCK=/run/sepd/sock
INSMOD_ARGS="allow_boot=1 allow_xart=1 allow_xart_save_ack=1 xart_save_policy=2 allow_sbio=1 allow_sbio_relay=1 sbio_open=1 allow_sbio_params=3 allow_sbio_bio=3 allow_catacomb=0 allow_sbio_match=0 allow_sks=33"
ENROLL_MAX_S=1500                       # 2 passes + chaîne (~1 min) + 24 poses x 30 s + finalisation

SELFTEST=0
[ "${1:-}" = "--selftest" ] && { SELFTEST=1; shift; }
[ $# -eq 0 ] || { echo "usage: $0 [--selftest]" >&2; exit 64; }
fail() { echo "REFUS (fail-closed) : $*" >&2; exit 1; }
sha_of() { sha256sum "$1" | cut -d' ' -f1; }
manifest() { ( cd "$1" && find . -type f -print0 | sort -z | xargs -0 -r sha256sum ); }   # store d'époque SEULEMENT
# Empreinte de l'ancien enrôlement, gardée en mémoire pour comparer avant/après ; aucun fichier passcode n'est haché.
empreinte_ancien() {
    if [ -d "$ENROLL_ANCIEN" ]; then ( cd "$ENROLL_ANCIEN" && find . -type f ! -name '*passcode*' -print0 | sort -z | xargs -0 -r sha256sum ); fi
    if [ -e "$PASSCODE_ANCIEN" ]; then stat -c '%i %Y %Z' "$PASSCODE_ANCIEN"; fi
}

# ---- validation (AUCUN contact SEP, AUCUNE écriture) ---------------------------------------------------------------
validate_sha_remplis() {
    local v
    for v in WANT_KO_SHA WANT_SEPD_SHA WANT_SEPCTL_SHA WANT_SKS_SHA; do
        [[ ${!v} =~ ^[0-9a-f]{64}$ ]] || fail "$v = « ${!v} » : reporter le sha256 de $J/$SUMS dans ce script (et dans l'autre script j44)"
    done
}
validate_bins() {
    local b vm u parms
    for b in sep_native.ko sep_native_ovl.ko sep-native.dtbo mesa_ovl.ko mesa-spi2.dtbo sepd sepctl sks_setenv calib_c12.bin; do
        [ -f "$J/$b" ] || fail "$J/$b absent"
        [ "$(grep -cE "^[0-9a-f]{64} [ *]$b\$" "$J/$SUMS")" = 1 ] || fail "$J/$SUMS ne liste pas $b"
    done
    ( cd "$J" && sha256sum --quiet --strict -c "$SUMS" ) || fail "$SUMS : un binaire de $J ne correspond pas"
    [ "$(sha_of "$J/sep_native.ko")" = "$WANT_KO_SHA" ] || fail "sep_native.ko : sha != $WANT_KO_SHA"
    [ "$(sha_of "$J/sepd")" = "$WANT_SEPD_SHA" ] || fail "sepd : sha"
    [ "$(sha_of "$J/sepctl")" = "$WANT_SEPCTL_SHA" ] || fail "sepctl : sha"
    [ "$(sha_of "$J/sks_setenv")" = "$WANT_SKS_SHA" ] || fail "sks_setenv : sha"
    [ "$(sha_of "$J/sep_native_ovl.ko")" = "$WANT_OVL_SHA" ] || fail "sep_native_ovl.ko : sha"
    [ "$(sha_of "$J/sep-native.dtbo")" = "$WANT_DTBO_SHA" ] || fail "sep-native.dtbo : sha"
    [ "$(sha_of "$J/mesa_ovl.ko")" = "$WANT_MESAOVL_SHA" ] || fail "mesa_ovl.ko : sha"
    [ "$(sha_of "$J/mesa-spi2.dtbo")" = "$WANT_MESADTBO" ] || fail "mesa-spi2.dtbo : sha"
    [ "$(sha_of "$CALIB")" = "$WANT_CALIB_SHA" ] || fail "calibration : sha"
    vm=$(modinfo -F vermagic "$J/sep_native.ko" | cut -d' ' -f1)
    [ "$vm" = "$(uname -r)" ] || fail "vermagic $vm != noyau $(uname -r)"
    parms=$(modinfo -F parm "$J/sep_native.ko")
    grep -q "33 (J42a, docs/native_enroll_j42.md)" <<<"$parms" || fail "sep_native.ko sans le niveau allow_sks=33 (J42a)"
    grep -q "3 (J36, needs allow_sks=27, 28, 29, 30, 31, 32 or 33" <<<"$parms" || fail "sep_native.ko sans le bio level 3 admis à 33"
    grep -aq "J44 : requêtes portant le passcode effacées de la mémoire du pilote" "$J/sep_native.ko" || fail "sep_native.ko sans l'effacement du passcode (J44)"
    if grep -aq "J42b : blob du device_state_transition != passcode de test J35PRB" "$J/sep_native.ko"; then fail "sep_native.ko porte encore l'épinglage J42b : ce n'est pas le module j44"; fi
    grep -aq "J42a : FINALISATION COMPLÈTE" "$J/sep_native.ko" || fail "sep_native.ko sans la finalisation J42a"
    grep -aq "J42a : blob keybag de copy_keybag gardé" "$J/sep_native.ko" || fail "sep_native.ko sans la remise du blob keybag"
    grep -aq "HRLB length neither 0x69 nor 0x7e" "$J/sep_native.ko" || fail "sep_native.ko sans le HRLB 0x7e"
    grep -aq "HRLB length neither 0x69 nor 0x7e" "$J/sepd" || fail "sepd sans le HRLB 0x7e"
    grep -aq "J41 : PORTE D'ENRÔLEMENT OUVERTE" "$J/sep_native.ko" || fail "sep_native.ko sans la porte d'enrôlement J41"
    grep -aq "J40 : FENÊTRE D'ACK OUVERTE" "$J/sep_native.ko" || fail "sep_native.ko sans la fenêtre d'ACK J40"
    grep -aq "B12 CAVIARDÉ" "$J/sep_native.ko" || fail "sep_native.ko sans caviardage B12"
    u=$("$J/sepd" enroll 2>&1 || true)
    grep -q "usage: sepd enroll --store DIR --calib FILE \[--enroll DIR" <<<"$u" || fail "sepd de $J sans « enroll --enroll DIR »"
    if grep -q -- "--passcode" <<<"$u"; then fail "sepd enroll accepte encore --passcode : ce n'est pas le sepd j44 (secret tiré par sepd)"; fi
    grep -aq "sepd-enroll v2 uid 1000" "$J/sepd" || fail "sepd de $J sans le MANIFEST v2 (J44)"
    grep -aq "ENRÔLEMENT NATIF PERSISTÉ" "$J/sepd" || fail "sepd de $J sans l'écriture du MANIFEST"
    grep -aq "SAVE PERSISTED" "$J/sepd" || fail "sepd de $J sans persistance avant ACK"
    grep -aq -- "--keybag-out" "$J/sks_setenv" || fail "sks_setenv de $J sans --keybag-out"
}
# Un run de `j44_serve.sh ancien` avec CES quatre binaires a rendu « match » (même principe que l'installeur de sepd.service).
PREUVE=""
ancien_reussi() {
    local l
    for l in "$REPO"/logs/*_j44-serve-ancien; do
        if grep -qs "demande verify → match\$" "$l/sepd.log" \
            && grep -qs "^$WANT_KO_SHA  sep_native.ko\$" "$l/binaires.sha256" \
            && grep -qs "^$WANT_SEPD_SHA  sepd\$" "$l/binaires.sha256" \
            && grep -qs "^$WANT_SEPCTL_SHA  sepctl\$" "$l/binaires.sha256" \
            && grep -qs "^$WANT_SKS_SHA  sks_setenv\$" "$l/binaires.sha256"; then
            PREUVE=$l; return 0
        fi
    done
    return 1
}
STORE_OK=""
validate_root() {
    local out
    [ -d "$EPOCH" ] && [ -f "$EPOCH/journal" ] || fail "$EPOCH n'est pas un store d'époque"
    out=$("$J/sepd" store verify "$EPOCH" 2>&1) || fail "sepd store verify $EPOCH : $out"
    if grep -q "SAVE NOT FINISHED" <<<"$out"; then fail "SAVE xART non soldé dans $EPOCH. Ne rien relancer : décision humaine, docs/store_persistant.md §4"; fi
    grep -q "^OK: files == journal" <<<"$out" || fail "sepd store verify $EPOCH : $out"
    [ -f "$EPOCH/hrlb.bin" ] || fail "$EPOCH/hrlb.bin absent"
    [ -L "$ENROLL" ] && fail "$ENROLL est un lien symbolique"
    if [ -e "$ENROLL" ]; then
        [ -d "$ENROLL" ] && [ "$(stat -c '%u %a' "$ENROLL")" = "0 700" ] || fail "$ENROLL : dossier root 0700 attendu"
        [ -e "$ENROLL/MANIFEST" ] && fail "$ENROLL/MANIFEST existe : enrôlement J44 déjà fait. Le tester (pending/j44_serve.sh nouveau), ne pas le remplacer"
    fi
    STORE_OK=$out
}
# Services : une ligne par problème, avec la commande à taper. Ce script ne désactive rien.
blocages_services() {
    local u en ac
    for u in sepd.service sep-touchid.service; do
        en=$(systemctl is-enabled "$u" 2>/dev/null || true); en=${en%%$'\n'*}
        ac=$(systemctl is-active "$u" 2>/dev/null || true); ac=${ac%%$'\n'*}
        case "$en" in
            disabled|masked|masked-runtime|not-found) ;;
            *) echo "$u : is-enabled = « ${en:-aucune réponse} ». Taper : sudo systemctl disable $u   puis redémarrer" ;;
        esac
        case "$ac" in
            inactive|failed|unknown) ;;
            *) echo "$u : is-active = « ${ac:-aucune réponse} ». Le désactiver (sudo systemctl disable $u) puis redémarrer" ;;
        esac
    done
}
blocages_boot() {
    if pgrep -x sepd >/dev/null; then echo "un sepd tourne déjà"; fi
    if pgrep -x sks_setenv >/dev/null; then echo "un sks_setenv tourne déjà"; fi
    if [ -d /sys/module/sep_native ]; then echo "sep_native déjà chargé (SEP déjà touché depuis ce démarrage) : redémarrer d'abord"; fi
    if [ -e /dev/sep_native ]; then echo "/dev/sep_native existe déjà : redémarrer d'abord"; fi
    if [ -e "$SOCK" ]; then echo "$SOCK existe déjà"; fi
}

validate_sha_remplis
validate_bins
IS_ROOT=0; [ "$(id -u)" = 0 ] && IS_ROOT=1
[ "$IS_ROOT" = 1 ] && validate_root
BLOC=$(blocages_services; blocages_boot)
ancien_reussi || BLOC="${BLOC:+$BLOC$'\n'}aucun run « j44_serve.sh ancien » réussi avec ces binaires dans $REPO/logs/*_j44-serve-ancien : le faire d'abord"

show() {
    echo "binaires = $J (.ko ${WANT_KO_SHA:0:16}…, sepd ${WANT_SEPD_SHA:0:16}…, sepctl ${WANT_SEPCTL_SHA:0:16}…, sks_setenv ${WANT_SKS_SHA:0:16}…)"
    echo "insmod   = $INSMOD_ARGS"
    echo "store    = $EPOCH (PRODUCTION, servi ET écrit)"
    echo "nouvel enrôlement = $ENROLL (secret tiré par sepd, jamais affiché) ; ancien = $ENROLL_ANCIEN (non modifié)"
    echo "preuve « ancien » = ${PREUVE:-AUCUNE}"
    if [ "$IS_ROOT" = 1 ]; then sed 's/^/           /' <<<"$STORE_OK"; else echo "           (store et dossiers NON vérifiés ici : root requis)"; fi
}
avertissement() {
    echo "######################################################################"
    echo "#  POINT DE NON-RETOUR : pendant 0x6c(-1) / 0x37(-1), à la fin de ce run."
    echo "#  Ensuite le SEP aura scellé le NOUVEL enrôlement. L'ancien, et le service"
    echo "#  Touch ID installé (j43), ne marcheront probablement plus."
    echo "#  Si le nouveau échoue : nouvel enrôlement (reboot + doigt). Jamais d'ancienne"
    echo "#  copie de $EPOCH : cela imposerait une restauration DFU."
    echo "#  Linux et le mot de passe continuent de marcher dans tous les cas."
    echo "######################################################################"
}

if [ "$SELFTEST" = 1 ]; then
    echo "=== SELFTEST J44 enroll : aucun contact SEP, aucun module chargé, aucun fichier écrit ==="
    show
    if [ -n "$BLOC" ]; then echo "À RÉGLER AVANT (le run réel refuserait) :"; sed 's/^/  - /' <<<"$BLOC"; fi
    avertissement
    echo "séquence qui SERAIT jouée (root, GO ALBERT, juste après un reboot, DOIGT D'ALBERT) :"
    echo "  spidev capteur ; insmod sep_native_ovl.ko ; insmod sep_native.ko $INSMOD_ARGS"
    echo "  sepd enroll --store $EPOCH --calib $CALIB --enroll $ENROLL"
    echo "    tirage du secret, écrit dans passcode-1000 ; xART servi ; chaîne EP 0x12 d'enrôlement ; sbio : init, 0x03, poses ;"
    echo "    finalisation … 0x6c(1000) 0x37(1000) … puis [NON-RETOUR] 0x6c(-1) 0x37(-1) 0x70 ; 0x0b ; MANIFEST v2 en dernier"
    echo "  journaux : logs/<ts>_j44-enroll (AUCUNE copie de données, rien sur le passcode)"
    echo "=== SELFTEST OK ==="
    exit 0
fi

# ---- RUN RÉEL (root) -----------------------------------------------------------------------------------------------
[ "$IS_ROOT" = 1 ] || fail "run réel = root requis"
[ -z "$BLOC" ] || fail "rien n'a été touché ; à régler d'abord :"$'\n'"$BLOC"
[ -t 0 ] || fail "terminal requis : la confirmation se tape à la main"
avertissement
REP=""
read -r -p "Taper ENROLER pour continuer (autre chose = abandon, rien n'est touché) : " REP || true
[ "$REP" = ENROLER ] || fail "abandon : rien n'a été touché"

TS=$(date +%Y%m%d-%H%M%S)
LOG="$REPO/logs/${TS}_j44-enroll"
mkdir -p "$LOG"
{ echo "=== J44 ENROLL — $(date -Iseconds)"; show; } | tee "$LOG/stores.txt"
( cd "$J" && sha256sum sep_native.ko sep_native_ovl.ko sep-native.dtbo mesa_ovl.ko mesa-spi2.dtbo sepd sepctl sks_setenv calib_c12.bin ) > "$LOG/binaires.sha256"
manifest "$EPOCH" > "$LOG/epoch_avant.sha256"
ANCIEN_AVANT=$(empreinte_ancien)

cleanup() {
    set +e; trap '' INT TERM HUP
    pkill -x sks_setenv 2>/dev/null
    journalctl -k -b -o short-precise --no-pager | grep sep_native > "$LOG/kernel.log" 2>/dev/null
    "$J/sepd" store verify "$EPOCH" > "$LOG/store_apres.txt" 2>&1
    manifest "$EPOCH" > "$LOG/epoch_apres.sha256"
    grep -q "SAVE NOT FINISHED" "$LOG/store_apres.txt" && echo "ATTENTION : SAVE xART non soldé dans $EPOCH : ne rien relancer, décision humaine"
    echo "journaux : $LOG"
    if [ -d /sys/module/sep_native ]; then echo "SEP chargé : reboot (Albert) avant tout autre run."; fi
}
trap cleanup EXIT

# --- capteur (spidev) AVANT tout contact SEP ---
BIOSENSOR=spi@39b108000/biosensor@0
spidev_node() { local d; for d in /sys/bus/spi/devices/*; do case "$(readlink -f "$d/of_node" 2>/dev/null)" in *"$BIOSENSOR") basename "$d"; return 0;; esac; done; return 1; }
bound() { basename "$(readlink -f "$1/driver" 2>/dev/null)" 2>/dev/null || true; }
sep_lie() {
    [ "$(bound /sys/bus/platform/devices/396408000.mbox)" = apple-mailbox ] \
        && [ "$(bound /sys/bus/platform/devices/3952c0000.iommu)" = apple-dart ]
}
put_dtbo() { cp "$J/$1" "/lib/firmware/$1"; cmp -s "$J/$1" "/lib/firmware/$1" || fail "/lib/firmware/$1 : copie différente"; }
if ! spidev_node >/dev/null; then
    put_dtbo mesa-spi2.dtbo
    insmod "$J/mesa_ovl.ko"
fi
for _ in $(seq 1 300); do spidev_node >/dev/null && break; sleep 0.1; done
DEV=$(spidev_node) || fail "pas de device SPI sur $BIOSENSOR (aucun SEP touché)"
D=/sys/bus/spi/devices/$DEV
[ -e "$D/driver" ] && [ "$(bound "$D")" != spidev ] && fail "$DEV déjà lié à un autre pilote"
echo spidev > "$D/driver_override"
if [ -d /sys/module/spidev ]; then
    [ "$(cat /sys/module/spidev/parameters/bufsiz)" -ge 65536 ] || fail "spidev déjà chargé avec bufsiz < 65536 : reboot"
else
    modprobe spidev bufsiz=65536
fi
[ -e "$D/driver" ] || echo "$DEV" > /sys/bus/spi/drivers/spidev/bind
[ "$(bound "$D")" = spidev ] || fail "$DEV non lié à spidev"
CTRL=$(readlink -f "$D/..")
if [ -w "$CTRL/power/control" ]; then echo on > "$CTRL/power/control"; fi
echo "capteur : $DEV" | tee -a "$LOG/stores.txt"

for _ in $(seq 1 600); do sep_lie && break; sleep 0.1; done
sep_lie || fail "mailbox ou DART du SEP non liées à leur pilote (aucun SEP touché)"
[ "$(manifest "$EPOCH")" = "$(cat "$LOG/epoch_avant.sha256")" ] || fail "$EPOCH a changé depuis le contrôle (rien envoyé au SEP)"

# --- SEP ---
put_dtbo sep-native.dtbo
insmod "$J/sep_native_ovl.ko"
# shellcheck disable=SC2086  # liste d'arguments voulue
insmod "$J/sep_native.ko" $INSMOD_ARGS &
for _ in $(seq 1 300); do [ -e /dev/sep_native ] && break; sleep 0.1; done
[ -e /dev/sep_native ] || fail "boot SEPOS / probe échoué (voir dmesg)"
echo "=== ~1 min d'init capteur et keystore, puis suivre les consignes « POSE LE DOIGT » / « RETIRE LE DOIGT » ==="

# --- sepd et tee survivent à un signal envoyé à tout le groupe (Ctrl-C, SIGTERM, terminal fermé), comme sepd_go.sh ---
# sepd est lancé par « & » : il ignore SIGINT, le script lui envoie SIGTERM. Le journal complet passe par tee ; l'écran n'en
# montre que les consignes, par une boucle interne au shell, qui ignore les mêmes signaux. « -p » : tee garde le journal même
# si l'écran disparaît.
FILTRE='>>>>>>>>>>|RETIRE LE DOIGT|J41 (CAPTURE|:)|J42a|J44|ENRÔLEMENT|MANIFEST|STOP|VERDICT'
ecran() { local l; trap '' INT TERM HUP; while IFS= read -r l; do if [[ $l =~ $FILTRE ]]; then printf '%s\n' "$l" 2>/dev/null; fi; done; }
SEPD=; STOP=0; HORS_DELAI=0
# shellcheck disable=SC2317  # appelée par trap
arret() { STOP=1; if [ -n "$SEPD" ]; then kill -TERM "$SEPD" 2>/dev/null; fi; }
set +e
trap arret INT TERM HUP
exec 3> >(trap '' INT TERM HUP; tee -i -p "$LOG/sepd.log" | ecran); TEE=$!
FIN=$((SECONDS + ENROLL_MAX_S))
"$J/sepd" enroll --store "$EPOCH" --calib "$CALIB" --enroll "$ENROLL" >&3 2>&1 3>&- &
SEPD=$!
exec 3>&-
[ "$STOP" = 1 ] && arret                                  # signal reçu avant que SEPD soit connu
while kill -0 "$SEPD" 2>/dev/null; do
    if [ "$HORS_DELAI" = 0 ] && [ "$SECONDS" -ge "$FIN" ]; then HORS_DELAI=1; arret; fi
    sleep 0.3
done
wait "$SEPD"; RC=$?
pkill -x sks_setenv 2>/dev/null                           # il écrit aussi dans tee
wait "$TEE"
trap '' INT TERM HUP                                      # le résumé va jusqu'au bout
sleep 1
journalctl -k -b -o short-precise --no-pager | grep sep_native > "$LOG/kernel.log" 2>/dev/null

resume() {
    echo "======================== RÉSUMÉ ========================"
    echo "sepd enroll rc=$RC (0 = MANIFEST écrit ; 1 = pas d'enrôlement persistant ; 143 = arrêté proprement)"
    [ "$HORS_DELAI" = 1 ] && echo "arrêté par le filet de temps ($ENROLL_MAX_S s)"
    echo "--- noyau ---"
    grep -E "J44 :|J42a :|J41 : (PORTE|ENRÔLEMENT|0x0b)|J40 : (FENÊTRE|budget|SAVE xART reçu AVANT)|VERDICT sbio 0x03|VERDICT sks verify_secret|SAVE acquitté #[0-9]+/|HALTED|raison du Halted" "$LOG/kernel.log" 2>/dev/null | cut -c1-240 | sed 's/^/  /'
    echo "--- sepd ---"
    grep -hE "J44|J42a (BILAN|FINALISATION|:)|J41 CAPTURE|ENRÔLEMENT NATIF|MANIFEST|sks_setenv|VERDICT|STOP|EPOCH store|SAVE PERSISTED" "$LOG/sepd.log" 2>/dev/null | cut -c1-260 | sed 's/^/  /'
    echo "--- enrôlement (sans les tailles : celle de passcode-1000 donnerait la longueur du secret) ---"
    find "$ENROLL" -mindepth 1 -maxdepth 1 -printf '  %M %u %f\n' 2>/dev/null | sort -k3
    if [ "$(empreinte_ancien)" = "$ANCIEN_AVANT" ]; then
        echo "ancien enrôlement et /etc/sepd/passcode : INCHANGÉS"
    else
        echo "ATTENTION : l'ancien enrôlement ou /etc/sepd/passcode a CHANGÉ pendant ce run"
    fi
    if [ "$RC" = 0 ] && [ -f "$ENROLL/MANIFEST" ]; then
        echo "ÉTAT : ENRÔLÉ, point de non-retour franchi. Ne pas réactiver le service j43."
        echo "SUITE : reboot (Albert), puis sudo pending/j44_serve.sh nouveau, puis sepctl verify. À refaire après un 2e reboot."
    elif [ -e "$ENROLL/catacomb_uid_1000.bin" ] || [ -e "$ENROLL/catacomb_uid_none.bin" ] || [ -e "$ENROLL/MANIFEST" ]; then
        echo "ÉTAT : finalisation commencée mais incomplète. Considérer le point de non-retour comme FRANCHI."
        echo "SUITE : lire les journaux ; puis reboot (Albert) et relancer pending/j44_enroll.sh. Ne pas écrire de MANIFEST à la main."
    else
        echo "ÉTAT : arrêté AVANT la finalisation, ancien enrôlement normalement encore utilisable (déduit)."
        echo "SUITE : reboot (Albert), puis relancer ce script, ou réactiver le service : sudo systemctl enable sepd.service."
    fi
    echo "========================================================"
}
resume 2>&1 | tee "$LOG/resume.txt"
[ "$RC" = 0 ]
