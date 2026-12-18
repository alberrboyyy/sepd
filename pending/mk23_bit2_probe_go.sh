#!/usr/bin/env bash
# pending/mk23_bit2_probe_go.sh — SONDE bit2 NATIVE (allow_sks=23), NON destructive, SANS doigt.
#
# BUT : lever lockState bit2 (uid 501) nativement SANS HV ni kmutil, en rejouant unwrap_media_key (0x32) avec la
#   media-key enveloppée LUE EN CLAIR SUR DISQUE (media keybag nx_mkb_locker tag 7 ; piste 1, docs/bit2_lift_spec.md).
#   Le corps 0x32 (148 o) est reconstruit offline (gabarit l4 000431 + blob disque 40 o @0x64) par
#   tools/build_unwrap_media_key_body.py. L'en-tête IPC est reconstruit frais par sks_setenv ; le blob est rejoué verbatim.
#
# RISQUE : écriture SEP, CLASSE NEUVE (unwrap_media_key natif jamais joué). MAIS : save_ack=0 (tout SAVE xART => Halt
#   propre, époque préservée) ; AUCUNE catacombe, AUCUN match, AUCUN doigt, AUCUN 0x03 ; la sonde ne fait qu'OBSERVER
#   lockState. Effet attendu sur le scellé : NUL (0 SAVE). 1er run d'une classe neuve = go Albert + power-cycle Albert.
#
# RÉSULTAT À LIRE (dmesg) : lockState uid 501 à T0 (après init capteur, attendu 0x15/0x55 = bit2=1) vs T1 (après le
#   0x32). VERDICT = bit2 tombe (0x15/0x55 -> 0x11) => piste 1 PROUVÉE (bit2 natif sans HV). Sinon : lire le PARAM du
#   0x32 et le code. Le signal est la NOTIF lockState (EP 0x08), PAS le PARAM du 0x32.
#
# Usage :
#   SELFTEST (ne touche RIEN) :            pending/mk23_bit2_probe_go.sh --selftest
#   RÉEL (root, APRÈS go Albert) :          pending/mk23_bit2_probe_go.sh
set -euo pipefail

J5=${J5:-/home/albert/kbuild/mk23}
WANT_KO_SHA=${J5_KO_SHA:-b1fde70c7c0791a059e2bacd1254e753d394ac245333abf04daa6eed08826bcc}
STORE=${STORE:-/home/albert/Desktop/sep-touchid/state/store}
OS_UUID_FILE="$STORE/os_uuid"
WANT_OS_UUID=375ac68e71094f35a7ec8706c6a59c03
CALIB=${CALIB:-$J5/calib_c12.bin}
MEDIAKEY_BODY=${MEDIAKEY_BODY:-/home/albert/apfs-keybag-20261218-153900/unwrap_media_key_0x32_body.bin}
WANT_BODY_SHA=43b15e59388f92845790690fd382c1ff6c8bcaf2f9dbe22b1cd0ad5ae045f49a
BODY_LEN=148
UID_VAL=${UID_VAL:-501}          # compte enrôlé (uid dans l'en-tête IPC getcap/set_env/0x32)
IMPORT_HANDLE=${IMPORT_HANDLE:-0} # handle_y @0x58 (session, LIBRE)
LINUX_SERVICE_UUID=4c494e55580000000000000000000000
REPO=/home/albert/Desktop/sep-touchid

# mode 23 : xART servi + ACK SAVE REFUSÉ + relais capteur (2 passes, pour que les notifs lockState EP 0x08 arrivent)
# + chaîne EP 0x12 différée 0x44/0x32. PAS de catacombe, PAS de match, PAS de 0x03. JAMAIS save_ack=1.
INSMOD_ARGS="allow_boot=1 allow_xart=1 allow_xart_save_ack=0 allow_sbio=1 allow_sbio_relay=1 sbio_open=1 allow_sbio_params=3 allow_catacomb=0 allow_sbio_match=0 allow_sbio_bio=0 allow_sks=23"

SELFTEST=0
[ "${1:-}" = "--selftest" ] && { SELFTEST=1; shift; }
[ $# -eq 0 ] || { echo "usage: $0 [--selftest]"; exit 64; }
fail() { echo "REFUS (fail-closed) : $*" >&2; exit 1; }
sha_of() { sha256sum "$1" | cut -d' ' -f1; }

# ---- validation (AUCUN contact SEP) -----------------------------------------------------------------------------
if [ "$SELFTEST" != 1 ]; then
    [ "$(id -u)" = 0 ] || fail "run réel = root requis"
fi
REAL_STORE=$(readlink -f "$STORE" 2>/dev/null || echo "$STORE")
case "$REAL_STORE" in /var/lib/sepd|/var/lib/sepd/*|*sepd-run*) fail "store xART interdit (service sepd) : $REAL_STORE" ;; esac
[ -d "$STORE" ] || fail "store xART $STORE absent"
validate_store() {
    ls "$STORE"/locker_save_*.bin >/dev/null 2>&1 && fail "le store contient des locker_save_*.bin (incompatible époque macOS verbatim)"
    local n; n=$(ls "$STORE"/*.bin 2>/dev/null | wc -l)
    [ "$n" -eq 11 ] || fail "$n .bin dans le store, 11 attendus (2 masters + 9 lockers)"
    [ -s "$STORE/SHA256SUMS" ] || fail "$STORE/SHA256SUMS absent"
    ( cd "$STORE" && sha256sum -c SHA256SUMS >/dev/null ) || fail "SHA256SUMS store : un fichier ne correspond pas"
    local u; u=$(tr -d '[:space:]' < "$OS_UUID_FILE" | tr 'A-F' 'a-f')
    [ "$u" = "$WANT_OS_UUID" ] || fail "os_uuid = $u, attendu $WANT_OS_UUID"
    { [ "$u" != "$LINUX_SERVICE_UUID" ] && [ "$u" != "0" ]; } || fail "os_uuid = UUID LINUX du service ou zéro"
}
validate_store

# corps 0x32 (local, hors repo) : 148 o + sha épinglé + magie LTFC interdite (ce n'est PAS une catacombe)
[ -f "$MEDIAKEY_BODY" ] || fail "corps unwrap_media_key absent : $MEDIAKEY_BODY (tools/build_unwrap_media_key_body.py)"
[ "$(stat -c %s "$MEDIAKEY_BODY")" = "$BODY_LEN" ] || fail "corps 0x32 : taille != $BODY_LEN"
[ "$(sha_of "$MEDIAKEY_BODY")" = "$WANT_BODY_SHA" ] || fail "corps 0x32 : sha256 != $WANT_BODY_SHA"

# binaires
for b in sep_native.ko sep_native_ovl.ko sep-native.dtbo mesa_ovl.ko mesa-spi2.dtbo sepd sbiod sks_setenv; do
    [ -e "$J5/$b" ] || fail "$J5/$b absent"
done
[ "$(sha_of "$J5/sep_native.ko")" = "$WANT_KO_SHA" ] || fail "$J5/sep_native.ko : sha256 != $WANT_KO_SHA"
modinfo -F parm "$J5/sep_native.ko" | grep -q "^allow_sks:" || fail "$J5/sep_native.ko sans paramètre allow_sks"
modinfo -F parm "$J5/sep_native.ko" | grep -q "^allow_xart_save_ack:" || fail "$J5/sep_native.ko sans allow_xart_save_ack"
VM=$(modinfo -F vermagic "$J5/sep_native.ko" | cut -d' ' -f1)
[ "$VM" = "$(uname -r)" ] || fail "sep_native.ko vermagic $VM != noyau $(uname -r)"
[ -f "$CALIB" ] || fail "calibration $CALIB absente"

LOG="$REPO/logs/$(date +%Y%m%d-%H%M%S)_mk23-bit2-probe"

show() {
    echo "store xART = $STORE (os_uuid $WANT_OS_UUID, 11 .bin) ; servi VERBATIM EP 0x13, AUCUN SAVE attendu"
    echo "corps 0x32 = $MEDIAKEY_BODY ($BODY_LEN o, sha ${WANT_BODY_SHA:0:16}…) ; blob media-key disque @0x64, rejoué verbatim"
    echo "insmod     = $INSMOD_ARGS  (J5=$J5)"
    echo ".ko        = sha $WANT_KO_SHA  vermagic $(modinfo -F vermagic "$J5/sep_native.ko")"
}

if [ "$SELFTEST" = 1 ]; then
    echo "=== SELFTEST mk23 : aucun contact SEP, aucun module chargé, aucun fichier écrit ==="
    show
    echo
    echo "séquence qui SERAIT jouée (root, après go Albert ; AUCUN doigt) :"
    echo "  cp \$J5/mesa-spi2.dtbo /lib/firmware/ ; insmod \$J5/mesa_ovl.ko"
    echo "  cp \$J5/sep-native.dtbo /lib/firmware/ ; insmod \$J5/sep_native_ovl.ko"
    echo "  insmod \$J5/sep_native.ko $INSMOD_ARGS"
    echo "  \$J5/sepd --store $STORE --os-uuid-file $OS_UUID_FILE --dev /dev/sep_native   (époque fraîche, EP 0x13)"
    echo "  \$J5/sks_setenv run --mediakey-file $MEDIAKEY_BODY --uid $UID_VAL --import-handle $IMPORT_HANDLE --dev /dev/sep_sks --out-dir <LOG>   (EAGAIN-attend l'armement différé)"
    echo "  \$J5/sbiod preflight ; \$J5/sbiod run --upto pass2 --calib $CALIB --dev /dev/sep_sbio --log <LOG>   (2 passes init, PAS de match, PAS de doigt)"
    echo "  => kernel déferre la chaîne EP 0x12 jusqu'à LIMIT_PASS2, puis getcap/set_env/unwrap_media_key(0x32)"
    echo "  => LIRE dmesg : lockState uid 501 T0 (avant 0x32, attendu 0x15/0x55=bit2 1) vs T1 (après 0x32)"
    echo "VERDICT = bit2 0x15/0x55 -> 0x11 (LEVÉ, piste 1 prouvée) | inchangé (lire PARAM/code du 0x32)"
    echo "=== SELFTEST OK ==="
    exit 0
fi

# ---- RUN RÉEL (root) --------------------------------------------------------------------------------------------
pgrep -x sepd >/dev/null && fail "un sepd tourne déjà"
pgrep -x sbiod >/dev/null && fail "un sbiod tourne déjà"
mkdir -p "$LOG"
echo "=== SONDE bit2 mk23 (allow_sks=23) — $(date -Iseconds) ==="
show
echo "log : $LOG"

cleanup() { set +e; pkill -x sbiod 2>/dev/null; pkill -x sepd 2>/dev/null; rmmod sep_native 2>/dev/null; rmmod sep_native_ovl 2>/dev/null; rmmod mesa_ovl 2>/dev/null; }
trap cleanup EXIT

# --- bring-up CAPTEUR (spidev) — calqué VERBATIM sur match_probe_go.sh (sinon /dev/spidev absent -> sbiod meurt) ---
BIOSENSOR=spi@39b108000/biosensor@0
WANT_MESADTBO=9ef18640b12c0a17c2f58297cd0ebe3994f711d41dc4994c5199536ace746174
spidev_node() { local d; for d in /sys/bus/spi/devices/*; do case "$(readlink -f "$d/of_node" 2>/dev/null)" in *"$BIOSENSOR") basename "$d"; return 0;; esac; done; return 1; }
if ! spidev_node >/dev/null; then
    [ "$(sha_of "$J5/mesa-spi2.dtbo")" = "$WANT_MESADTBO" ] || fail "$J5/mesa-spi2.dtbo : sha256 != $WANT_MESADTBO"
    cp "$J5/mesa-spi2.dtbo" /lib/firmware/mesa-spi2.dtbo
    insmod "$J5/mesa_ovl.ko"
fi
for i in $(seq 1 300); do spidev_node >/dev/null && break; sleep 0.1; done
DEV=$(spidev_node) || fail "pas de device SPI sur $BIOSENSOR après l'overlay mesa"
D=/sys/bus/spi/devices/$DEV
echo spidev > "$D/driver_override"
if [ -d /sys/module/spidev ]; then
    [ "$(cat /sys/module/spidev/parameters/bufsiz)" -ge 65536 ] || fail "spidev déjà chargé avec bufsiz < 65536 : redémarrer"
else
    modprobe spidev bufsiz=65536
fi
[ -e "$D/driver" ] || echo "$DEV" > /sys/bus/spi/drivers/spidev/bind
[ "$(basename "$(readlink -f "$D/driver")")" = spidev ] || fail "$DEV non lié à spidev"
CTRL=$(readlink -f "$D/..")
[ -w "$CTRL/power/control" ] && echo on > "$CTRL/power/control"
echo "capteur : $DEV (contrôleur $(basename "$CTRL"))"

# --- overlay sep-native + insmod mode 23 ---
cp "$J5/sep-native.dtbo" /lib/firmware/
insmod "$J5/sep_native_ovl.ko"
insmod "$J5/sep_native.ko" $INSMOD_ARGS &
for i in $(seq 1 300); do [ -e /dev/sep_native ] && break; sleep 0.1; done
[ -e /dev/sep_native ] || { journalctl -k -b --no-pager | grep sep_native > "$LOG/kernel.log" 2>/dev/null || true; fail "boot SEPOS/probe échoué (voir $LOG/kernel.log)"; }
echo "[insmod OK] sep_native (allow_sks=23) chargé, /dev/sep_native prêt"

"$J5/sepd" --store "$STORE" --os-uuid-file "$OS_UUID_FILE" --dev /dev/sep_native >"$LOG/sepd.log" 2>&1 &
SEPD_PID=$!
# sks_setenv TÔT : EAGAIN-attend l'armement différé de la chaîne EP 0x12 (getcap/set_env/0x32) après LIMIT_PASS2
"$J5/sks_setenv" run --mediakey-file "$MEDIAKEY_BODY" --uid "$UID_VAL" --import-handle "$IMPORT_HANDLE" --dev /dev/sep_sks --out-dir "$LOG" >"$LOG/sks_setenv.log" 2>&1 &
SKS_PID=$!
# sbiod : 2 passes init capteur -> relay.next atteint LIMIT_PASS2 -> le noyau lance la chaîne EP 0x12 différée
for i in $(seq 1 600); do [ -e /dev/sep_sbio ] && break; sleep 0.1; done
"$J5/sbiod" preflight --log "$LOG/sbiod.log" >"$LOG/sbiod_preflight.out" 2>&1 || true
"$J5/sbiod" run --upto pass2 --calib "$CALIB" --dev /dev/sep_sbio --log "$LOG" >"$LOG/sbiod_run.out" 2>&1 || true
wait "$SKS_PID" 2>/dev/null || true
sleep 2
journalctl -k -b --no-pager | grep sep_native > "$LOG/kernel.log" 2>/dev/null || true

echo "=== lockState uid 501 (EP 0x08, dmesg) — T0 avant / T1 après le 0x32 ==="
dmesg | grep -iE "lockState|TYPE 0x15|TYPE 0x55|TYPE 0x11|TYPE 0x28|unwrap_media|0x32|VERDICT|Halt|SAVE" | tail -40 | tee "$LOG/kernel_lockstate.log"
echo
echo "=== sks_setenv (verdict 0x32) ==="; tail -15 "$LOG/sks_setenv.log" 2>/dev/null
echo "sepd pid $SEPD_PID ; journaux dans $LOG. Power-cycle physique = Albert."
