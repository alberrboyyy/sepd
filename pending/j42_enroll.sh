#!/usr/bin/env bash
# pending/j42_enroll.sh — J42a : ENRÔLEMENT NATIF PERSISTANT d'un doigt (uid 1000), par `sepd enroll`.
#   = J41 jusqu'au « complete » (init capteur, init catacombe 0x6b/0x2d(-1)/0x6b, chaîne keystore/ACM J38 sur le keybag
#   natif uid 1000, SAVE acquittés dans /var/lib/sepd-epoch, 0x03, poses), PUIS au lieu des passes de match la
#   finalisation macOS d'un 1er doigt : 0x2b 0x39 0x22 0x54 0x6b 0x79 0x6c(1000) 0x37(1000) 0x33 0x36 0x6c(-1) 0x37(-1) 0x70,
#   puis 0x0b. Doc : docs/native_enroll_j42.md. Binaires : ~/kbuild/j42 (SHA256SUMS.j42). Noyau : allow_sks=33.
#
# BUT : rendre l'enrôlement natif PERSISTANT. `sepd enroll` écrit /var/lib/sepd-enroll (root 0700, fichiers 0600, fsync) :
#   keybag-1000.bin (blob de copy_keybag, écrit par sks_setenv à la fin de la chaîne EP 0x12), catacomb_uid_1000.bin et
#   catacomb_uid_none.bin (chacun écrit AVANT le 0x37 qui le confirme), puis MANIFEST EN DERNIER. Le HRLB du 0x70 va
#   dans le store d'époque (hrlb.bin), comme mk30. Le test qui compte vient après le reboot : pending/sepd_go.sh (J42b).
#
# RISQUE :
#   - J42a SCELLE NOTRE CATACOMBE SYSTÈME dans xART (SAVE pendant 0x6c(-1) / 0x37(-1) / 0x70). Après ce run, le service
#     mk30 (uid 501, catacombe macOS) ne peut plus marcher et AUCUN retour n'est possible (le store d'époque n'avance que
#     vers l'avant) : revenir à mk30 = DFU. Décision d'Albert : bascule complète sur l'uid natif 1000.
#   - Classes JAMAIS jouées sur matériel : les 13 pas de finalisation, la remise du blob keybag à l'userland (seule
#     exception au caviardage EP 0x12), l'écriture des exports. 1er run d'un script neuf => GO ALBERT. Doigt = Albert.
#     Reboot = Albert.
#   - L'époque Linux AVANCE : SAVE persistés PUIS acquittés dans /var/lib/sepd-epoch (budget noyau 24 ; attendu ~8).
#   - Passcode = /etc/sepd/passcode (0600) ; le noyau l'épingle au passcode de TEST J35PRB (tout autre = refus, rien envoyé).
#   - Panne avant le 0x6c(-1) : rien de scellé, relancer après reboot. Panne après : pas de MANIFEST, sepd serve refuse ;
#     relancer ce script après reboot (0x2d NoCatacomb attendu admis même quand xART scelle une catacombe, DÉDUIT).
#   - Aucune copie du store ni de l'enrôlement dans logs/ (seulement des sha256) ; aucun passcode écrit hors /etc/sepd.
#
# CONSIGNES POUR ALBERT (session humaine) :
#   0. Une fois : sudo install -d -m 0755 /etc/sepd && printf 'J35PRB\n' | sudo install -m 0600 /dev/stdin /etc/sepd/passcode
#   1. Juste après un reboot, SANS lancer le service : sudo pending/j42_enroll.sh
#   2. Un seul doigt pour tout le run. À chaque « POSE LE DOIGT » : à plat, jusqu'à « RETIRE LE DOIGT », puis lever.
#      Décaler un peu d'une pose à l'autre. Après « ENRÔLEMENT COMPLET », plus de doigt (finalisation, quelques secondes).
#   3. Coller le bloc « RÉSUMÉ », puis reboot, puis sudo pending/sepd_go.sh (J42b).
#
# RÉSULTAT : sepd « ENRÔLEMENT NATIF PERSISTÉ : /var/lib/sepd-enroll/MANIFEST écrit EN DERNIER » et rc 0 ; dmesg
#   « J42a : EXPORT catacombe uid 1000 », « J42a : EXPORT catacombe SYSTÈME », « J42a : FINALISATION COMPLÈTE »,
#   « J41 : 0x0b — session close ». Lecture : docs/native_enroll_j42.md §7.
#
# Usage :
#   pending/j42_enroll.sh --selftest     # ne touche RIEN (en root : contrôle aussi store, passcode, dossier d'enrôlement)
#   sudo pending/j42_enroll.sh           # juste après un reboot, service non lancé ; GO ALBERT
set -euo pipefail

REPO=/home/albert/Desktop/sep-touchid
J=/home/albert/kbuild/j42
WANT_KO_SHA=34903dd525660f9be8c45119a98d6668bc28203714451bcffbdca65f1c7853cb
WANT_SEPD_SHA=7cb67cba30b17d32d4d6b2f6d2b44db3122b2ec713d714c9f0c9f8cab333a026
WANT_SKS_SHA=a76db7d5eead5824cb87038ecf8850ce8e0d0cdb1ce9925a118cd709f2420b4a
WANT_OVL_SHA=c6e39be2a04028bc8eb5aa2175ae7ce5052c961ee42a6040d378a6d435010309    # = mk30/J41
WANT_DTBO_SHA=8adbcb089a430fa63718c90a43dd5423afe0d52c8bfd0dc7eab0d60c51119771   # = mk30/J41
WANT_CALIB_SHA=d5a6117dc8b5482320ab4d86c94148f190a7b08530c6235735636b9abd23ddda  # = mk30/J41
WANT_MESAOVL_SHA=a3c7863a6d0b8534266d5f218bdedac0d2f54f4e99ad4f1839f1d726777a9bf4 # = mk30/J41
WANT_MESADTBO_SHA=9ef18640b12c0a17c2f58297cd0ebe3994f711d41dc4994c5199536ace746174 # = mk30/J41
EPOCH=/var/lib/sepd-epoch           # store de PRODUCTION : servi ET écrit (SAVE acquittés) par sepd
ENROLL=/var/lib/sepd-enroll
PASSCODE=/etc/sepd/passcode
CALIB=$J/calib_c12.bin
INSMOD_ARGS="allow_boot=1 allow_xart=1 allow_xart_save_ack=1 xart_save_policy=2 allow_sbio=1 allow_sbio_relay=1 sbio_open=1 allow_sbio_params=3 allow_sbio_bio=3 allow_catacomb=0 allow_sbio_match=0 allow_sks=33"
ENROLL_MAX_S=1500                   # 2 passes + chaîne (~1 min) + 24 poses x 30 s + finalisation

SELFTEST=0
[ "${1:-}" = "--selftest" ] && { SELFTEST=1; shift; }
[ $# -eq 0 ] || { echo "usage: $0 [--selftest]"; exit 64; }
fail() { echo "REFUS (fail-closed) : $*" >&2; exit 1; }
sha_of() { sha256sum "$1" | cut -d' ' -f1; }
manifest() { ( cd "$1" && find . -type f -print0 | sort -z | xargs -0 -r sha256sum ); }

# ---- validation (AUCUN contact SEP, AUCUNE écriture) ---------------------------------------------------------------
validate_bins() {
    for b in sep_native.ko sepd sks_setenv sep_native_ovl.ko sep-native.dtbo calib_c12.bin mesa_ovl.ko mesa-spi2.dtbo SHA256SUMS.j42; do
        [ -e "$J/$b" ] || fail "$J/$b absent"
    done
    ( cd "$J" && sha256sum --quiet -c SHA256SUMS.j42 ) || fail "SHA256SUMS.j42 : un binaire de $J ne correspond pas"
    [ "$(sha_of "$J/sep_native.ko")" = "$WANT_KO_SHA" ] || fail "sep_native.ko : sha != $WANT_KO_SHA"
    [ "$(sha_of "$J/sepd")" = "$WANT_SEPD_SHA" ] || fail "sepd : sha != $WANT_SEPD_SHA"
    [ "$(sha_of "$J/sks_setenv")" = "$WANT_SKS_SHA" ] || fail "sks_setenv : sha != $WANT_SKS_SHA"
    [ "$(sha_of "$J/sep_native_ovl.ko")" = "$WANT_OVL_SHA" ] || fail "sep_native_ovl.ko : sha"
    [ "$(sha_of "$J/sep-native.dtbo")" = "$WANT_DTBO_SHA" ] || fail "sep-native.dtbo : sha"
    [ "$(sha_of "$CALIB")" = "$WANT_CALIB_SHA" ] || fail "calibration : sha"
    [ "$(sha_of "$J/mesa_ovl.ko")" = "$WANT_MESAOVL_SHA" ] || fail "mesa_ovl.ko : sha"
    [ "$(sha_of "$J/mesa-spi2.dtbo")" = "$WANT_MESADTBO_SHA" ] || fail "mesa-spi2.dtbo : sha"
    local vm; vm=$(modinfo -F vermagic "$J/sep_native.ko" | cut -d' ' -f1)
    [ "$vm" = "$(uname -r)" ] || fail "vermagic $vm != noyau $(uname -r)"
    modinfo -F parm "$J/sep_native.ko" | grep -q "33 (J42a, docs/native_enroll_j42.md)" || fail "sep_native.ko sans le niveau allow_sks=33 (J42a)"
    modinfo -F parm "$J/sep_native.ko" | grep -q "3 (J36, needs allow_sks=27, 28, 29, 30, 31, 32 or 33" || fail "sep_native.ko sans le bio level 3 admis à 33"
    grep -aq "J42a : FINALISATION COMPLÈTE" "$J/sep_native.ko" || fail "sep_native.ko sans la finalisation J42a"
    grep -aq "J42a : blob keybag de copy_keybag gardé" "$J/sep_native.ko" || fail "sep_native.ko sans la remise du blob keybag"
    grep -aq "HRLB length neither 0x69 nor 0x7e" "$J/sep_native.ko" || fail "sep_native.ko sans le HRLB 0x7e (J42a run n°2)"
    grep -aq "HRLB length neither 0x69 nor 0x7e" "$J/sepd" || fail "sepd de $J sans le HRLB 0x7e (J42a run n°2)"
    grep -aq "J41 : PORTE D'ENRÔLEMENT OUVERTE" "$J/sep_native.ko" || fail "sep_native.ko sans la porte d'enrôlement J41"
    grep -aq "J40 : FENÊTRE D'ACK OUVERTE" "$J/sep_native.ko" || fail "sep_native.ko sans la fenêtre d'ACK J40"
    grep -aq "B12 CAVIARDÉ" "$J/sep_native.ko" || fail "sep_native.ko sans caviardage B12"
    local u; u=$("$J/sepd" enroll 2>&1 || true)
    grep -q "usage: sepd enroll --store DIR --calib FILE" <<<"$u" || fail "sepd de $J sans « enroll »"
    grep -aq "ENRÔLEMENT NATIF PERSISTÉ" "$J/sepd" || fail "sepd de $J sans l'écriture du MANIFEST"
    grep -aq "SAVE PERSISTED" "$J/sepd" || fail "sepd de $J sans persistance avant ACK"
    grep -aq -- "--keybag-out" "$J/sks_setenv" || fail "sks_setenv de $J sans --keybag-out"
    if "$J/sks_setenv" check-j38 --enroll-gate-j38 --passcode-stdin </dev/null >/dev/null 2>&1; then fail "sks_setenv admet --passcode-stdin hors run/check-chain"; fi
}
STORE_OK=""
validate_root() {
    [ -d "$EPOCH" ] && [ -f "$EPOCH/journal" ] || fail "$EPOCH n'est pas un store d'époque"
    local out; out=$("$J/sepd" store verify "$EPOCH" 2>&1) || fail "sepd store verify $EPOCH : $out"
    grep -q "SAVE NOT FINISHED" <<<"$out" && fail "$EPOCH a un SAVE non terminé"
    grep -q "^OK: files == journal" <<<"$out" || fail "sepd store verify $EPOCH : $out"
    [ -f "$EPOCH/hrlb.bin" ] || fail "$EPOCH/hrlb.bin absent"
    [ -f "$PASSCODE" ] || fail "$PASSCODE absent (étape 0 des consignes)"
    [ "$(stat -c '%u %a' "$PASSCODE")" = "0 600" ] || fail "$PASSCODE : root 0600 attendu"
    [ -e "$ENROLL/MANIFEST" ] && fail "$ENROLL/MANIFEST existe : déjà enrôlé (le déplacer à la main pour ré-enrôler)"
    STORE_OK=$out
}
validate_bins
IS_ROOT=0; [ "$(id -u)" = 0 ] && IS_ROOT=1
[ "$IS_ROOT" = 1 ] && validate_root

show() {
    echo "binaires = $J (.ko ${WANT_KO_SHA:0:16}…, sepd ${WANT_SEPD_SHA:0:16}…, sks_setenv ${WANT_SKS_SHA:0:16}… ; overlays/calib = mk30)"
    echo "insmod   = $INSMOD_ARGS"
    echo "store    = $EPOCH (PRODUCTION, servi ET écrit) ; enrôlement = $ENROLL ; passcode = $PASSCODE"
    [ "$IS_ROOT" = 1 ] && sed 's/^/           /' <<<"$STORE_OK" || echo "           (store, passcode, enrôlement NON vérifiés ici : root requis ; le run réel les vérifie)"
}

if [ "$SELFTEST" = 1 ]; then
    echo "=== SELFTEST J42a : aucun contact SEP, aucun module chargé, aucun fichier écrit ==="
    show
    echo
    echo "séquence qui SERAIT jouée (root, GO ALBERT, juste après un reboot, DOIGT D'ALBERT) :"
    echo "  spidev capteur (mesa_ovl) ; insmod sep_native_ovl.ko ; insmod sep_native.ko $INSMOD_ARGS"
    echo "  sepd enroll --store $EPOCH --calib $CALIB   (enrôlement $ENROLL, passcode $PASSCODE)"
    echo "    xART servi (SAVE persistés puis acquittés) ; sks_setenv run --enroll-gate-j38 --uid 1000 --keybag-out $ENROLL/keybag-1000.bin --passcode-stdin"
    echo "    sbio : 0x73, 2 passes, 0x6b 0x2d(-1) 0x6b, [chaîne J38 + fenêtre d'ACK], 0x03 ; poses jusqu'à « complete » ;"
    echo "    finalisation 0x2b 0x39 0x22 0x54 0x6b 0x79 0x6c(1000) [écrit catacomb_uid_1000.bin] 0x37(1000) 0x33 0x36"
    echo "                 0x6c(-1) [écrit catacomb_uid_none.bin] 0x37(-1) 0x70 [hrlb.bin du store] ; 0x0b ; MANIFEST en dernier"
    echo "    calme EP 0x13 5 s (max 40 s), fin"
    echo "  journaux : logs/<ts>_j42-enroll (kernel.log, sepd.log, sha256 du store avant/après ; AUCUNE copie de données)"
    echo "=== SELFTEST OK ==="
    exit 0
fi

# ---- RUN RÉEL (root) --------------------------------------------------------------------------------------------
[ "$IS_ROOT" = 1 ] || fail "run réel = root requis"
[ -e /etc/sep-touchid/disabled ] || fail "/etc/sep-touchid/disabled absent : le service sep-touchid pourrait tenir le SEP"
systemctl is-active --quiet sep-touchid 2>/dev/null && fail "service sep-touchid actif"
pgrep -x sepd >/dev/null && fail "un sepd tourne déjà : reboot sans le relancer"
pgrep -x sks_setenv >/dev/null && fail "un sks_setenv tourne déjà"
lsmod | grep -q "^sep_native " && fail "sep_native déjà chargé (SEP déjà touché depuis ce boot) : reboot d'abord (Albert)"
[ -e /dev/sep_native ] && fail "/dev/sep_native existe déjà"

TS=$(date +%Y%m%d-%H%M%S)
LOG="$REPO/logs/${TS}_j42-enroll"
mkdir -p "$LOG"
{ echo "=== J42a — $(date -Iseconds)"; show; } | tee "$LOG/stores.txt"
( cd "$J" && sha256sum sep_native.ko sepd sks_setenv sep_native_ovl.ko sep-native.dtbo calib_c12.bin mesa_ovl.ko mesa-spi2.dtbo ) > "$LOG/binaires.sha256"
manifest "$EPOCH" > "$LOG/epoch_avant.sha256"

cleanup() {
    set +e
    pkill -x sks_setenv 2>/dev/null
    journalctl -k -b -o short-precise --no-pager | grep sep_native > "$LOG/kernel.log" 2>/dev/null
    "$J/sepd" store verify "$EPOCH" > "$LOG/store_apres.txt" 2>&1
    manifest "$EPOCH" > "$LOG/epoch_apres.sha256"
    echo "journaux : $LOG. SEP chargé : reboot (Albert) avant tout autre run."
}
trap cleanup EXIT

# --- capteur (spidev) AVANT tout contact SEP — comme mk30/J41 ---
BIOSENSOR=spi@39b108000/biosensor@0
spidev_node() { local d; for d in /sys/bus/spi/devices/*; do case "$(readlink -f "$d/of_node" 2>/dev/null)" in *"$BIOSENSOR") basename "$d"; return 0;; esac; done; return 1; }
if ! spidev_node >/dev/null; then
    cp "$J/mesa-spi2.dtbo" /lib/firmware/mesa-spi2.dtbo
    insmod "$J/mesa_ovl.ko"
fi
for i in $(seq 1 300); do spidev_node >/dev/null && break; sleep 0.1; done
DEV=$(spidev_node) || fail "pas de device SPI sur $BIOSENSOR (aucun SEP touché)"
D=/sys/bus/spi/devices/$DEV
[ -e "$D/driver" ] && [ "$(basename "$(readlink -f "$D/driver")")" != spidev ] && fail "$DEV déjà lié à un autre pilote"
echo spidev > "$D/driver_override"
if [ -d /sys/module/spidev ]; then
    [ "$(cat /sys/module/spidev/parameters/bufsiz)" -ge 65536 ] || fail "spidev déjà chargé avec bufsiz < 65536 : reboot"
else
    modprobe spidev bufsiz=65536
fi
[ -e "$D/driver" ] || echo "$DEV" > /sys/bus/spi/drivers/spidev/bind
[ "$(basename "$(readlink -f "$D/driver")")" = spidev ] || fail "$DEV non lié à spidev"
CTRL=$(readlink -f "$D/..")
[ -w "$CTRL/power/control" ] && echo on > "$CTRL/power/control"
echo "capteur : $DEV" | tee -a "$LOG/stores.txt"

bound() { basename "$(readlink -f "$1/driver" 2>/dev/null)" 2>/dev/null || true; }
for i in $(seq 1 600); do
    [ "$(bound /sys/bus/platform/devices/396408000.mbox)" = apple-mailbox ] \
        && [ "$(bound /sys/bus/platform/devices/3952c0000.iommu)" = apple-dart ] && break
    sleep 0.1
done
[ "$(bound /sys/bus/platform/devices/396408000.mbox)" = apple-mailbox ] || fail "mailbox SEP non liée"
[ "$(bound /sys/bus/platform/devices/3952c0000.iommu)" = apple-dart ] || fail "DART SEP non liée"
[ "$(manifest "$EPOCH")" = "$(cat "$LOG/epoch_avant.sha256")" ] || fail "$EPOCH a changé depuis le contrôle (rien envoyé au SEP)"

# --- SEP ---
cp "$J/sep-native.dtbo" /lib/firmware/sep-native.dtbo
insmod "$J/sep_native_ovl.ko"
insmod "$J/sep_native.ko" $INSMOD_ARGS &
for i in $(seq 1 300); do [ -e /dev/sep_native ] && break; sleep 0.1; done
[ -e /dev/sep_native ] || fail "boot SEPOS / probe échoué (voir dmesg)"
echo "=== ~1 min d'init capteur et keystore, puis suis les consignes « POSE LE DOIGT » / « RETIRE LE DOIGT » ==="
set +e
timeout --foreground -s TERM "$ENROLL_MAX_S" "$J/sepd" enroll --store "$EPOCH" --calib "$CALIB" 2>&1 \
    | tee "$LOG/sepd.log" | grep --line-buffered -E ">>>>>>>>>>|RETIRE LE DOIGT|J41 (CAPTURE|:)|J42a|ENRÔLEMENT|MANIFEST|STOP|VERDICT"
RC=${PIPESTATUS[0]}
set -e
sleep 1
journalctl -k -b -o short-precise --no-pager | grep sep_native > "$LOG/kernel.log" 2>/dev/null || true

echo "======================== RÉSUMÉ ========================"
echo "sepd enroll rc=$RC (0 = MANIFEST écrit ; 1 = pas d'enrôlement persistant ; 124 = filet de temps)"
echo "--- noyau ---"
grep -E "J42a :|J41 : (PORTE|ENRÔLEMENT|0x0b)|J40 : (FENÊTRE|budget|SAVE xART reçu AVANT)|VERDICT sbio 0x03|VERDICT sks verify_secret|SAVE acquitté #[0-9]+/|HALTED|raison du Halted" "$LOG/kernel.log" 2>/dev/null | cut -c1-240 | sed 's/^/  /' || true
echo "--- sepd ---"
grep -hE "J42a (BILAN|FINALISATION|:)|J41 CAPTURE|ENRÔLEMENT NATIF|MANIFEST|sks_setenv|VERDICT|STOP|EPOCH store|SAVE PERSISTED" "$LOG/sepd.log" 2>/dev/null | cut -c1-260 | sed 's/^/  /' || true
echo "--- enrôlement ---"
ls -l "$ENROLL" 2>/dev/null | sed 's/^/  /' || true
echo "LECTURE : docs/native_enroll_j42.md §7. Puis reboot (Albert), puis sudo pending/sepd_go.sh (J42b)."
echo "========================================================"
