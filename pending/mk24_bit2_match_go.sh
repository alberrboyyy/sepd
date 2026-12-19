#!/usr/bin/env bash
# pending/mk24_bit2_match_go.sh — bit2 (lockState uid 501) observé à CHAQUE étape PUIS tentative de match, en UN run
#   (sep_native allow_sks=24, .ko ~/kbuild/mk24). AVEC DOIGT.
#
# BUT : départager QUI lève bit2 en natif — unwrap_media_key 0x32 (EP 0x12) ou LoadBioLockoutRecord 0x71 (EP 0x08,
#   24/24 boots macOS : la chute 0x15/0x55 -> 0x11 arrive pendant le 0x71, docs/hv_bit2_capture_analyse.md §2) — puis
#   rejouer la passe de match (verdict 0x09). Séquence (époque B_hv servie, save_ack=0) :
#     1. relais capteur 2 passes + 2 imports 0x6d LoadCatacomb (state/catacomb-bhv)     -> « BIT2 T0 » (attendu 0x15/0x55)
#     2. chaîne EP 0x12 différée : getcap, set_env, [0x32 si BIT2_STEPS bit0, u64 @0x58=1 imposé] -> « BIT2 T1 »
#     3. [0x71 si BIT2_STEPS bit1] blob HRLB state/catacomb-bhv/biolockout.bin (105 o, 1 trame gt) -> « BIT2 T2 »
#     4. passe MATCH_SEQUENCE token-less (0x23/0x06/[DOIGT]/0x65/0x07/0x28/0x09/0x0b)      -> verdict 0x09
#   BIT2_STEPS (paramètre noyau bit2_steps) : 3 = 0x32 + 0x71 (défaut) ; 1 = sans 0x71 ; 2 = sans 0x32 ; 0 = aucun.
#
# RISQUE : écriture SEP. CLASSE NEUVE : 0x71 LoadBioLockoutRecord jamais émis en natif (1er run = GO ALBERT). Le reste
#   est déjà joué sur matériel : catacombe 0x6d + match (17/12), 0x32 @0x58=1 sous store-bhv (19/12 23:43, PARAM 0).
#   save_ack=0 : tout SAVE xART => Halt propre, époque préservée (aucun DFU possible par ce script). Aucun 0x03, aucun
#   keybag/escrow, aucun gigalocker, aucune écriture SKS hors getcap/set_env/0x32. Le 0x71 charge un enregistrement de
#   blocage bio : effet persistant INCONNU côté SEP (rien n'est écrit sur disque par ce script ; macOS le rejoue à chaque
#   boot). Fail-closed partout (porte noyau : HRLB/0x69/version 1, une seule fois, seulement entre la chaîne EP 0x12 et la
#   1re étape de match ; un 0x71 répondu autrement que par l'ACK vide => Halt, pas de match). Doigt = Albert ;
#   power-cycle / reboot entre deux runs = Albert. LIGNE ROUGE SECRET : la réponse du 0x32 (media-key en clair si PARAM 0)
#   n'est NI journalisée NI écrite (le .ko et sks_setenv ne sortent que longueur + sha256/8).
#
# RÉSULTAT À LIRE (bloc « BIT2 » en fin de run, tiré de dmesg) :
#   T0 bit2=1 -> T1 bit2=0            : c'est le 0x32 (media-key) qui lève bit2.
#   T0 bit2=1 -> T1 bit2=1 -> T2 bit2=0 : c'est le 0x71 (ou 0x32+0x71) ; re-run BIT2_STEPS=2 pour isoler le 0x71.
#   T2 bit2=1                         : ni l'un ni l'autre dans cet ordre (lire les PARAM et le 0x09).
#   Puis : 0x09 MATCH ✓ uid 0x1f5 = Touch ID natif ; PAS DE MATCH / code 1 = lire bit2 avant de conclure.
#
# Usage :
#   SELFTEST (ne touche RIEN, n'écrit rien) :  pending/mk24_bit2_match_go.sh --selftest
#   RÉEL (root, APRÈS go Albert, SEP vierge depuis le boot) :
#       sudo pending/mk24_bit2_match_go.sh                   (BIT2_STEPS=3)
#       sudo env BIT2_STEPS=1 pending/mk24_bit2_match_go.sh  (contrôle sans 0x71)
#       sudo env BIT2_STEPS=2 pending/mk24_bit2_match_go.sh  (contrôle sans 0x32)
set -euo pipefail

REPO=/home/albert/Desktop/sep-touchid
J5=${J5:-/home/albert/kbuild/mk24}
WANT_KO_SHA=${J5_KO_SHA:-70c8a2f300f83a4418eecd8684a42c07c964855c00fb6a009bfe932e09e1c361}
BIT2_STEPS=${BIT2_STEPS:-3}
UID_VAL=${UID_VAL:-501}
CPX=${CPX:-}   # vide = sks_setenv lit l'ADT (absent -> 0, comme le run 23:43) ; macOS envoie 2 (hv_bit2 §4)

STORE=$REPO/state/store-bhv                       # époque B_hv (même boot que la catacombe et le biolockout)
OS_UUID_FILE=$STORE/os_uuid
WANT_OS_UUID=375ac68e71094f35a7ec8706c6a59c03
WANT_M1_SHA=70e938bd602470c2342cd3fd956bb74e3f02658fca814aecc969783828a31371
WANT_M2_SHA=f6d6f5fd1b1beb4d8ecbfac77e49cb7576dd8a800059261db8d3a5882d0a8859
STORE_CAT=$REPO/state/catacomb-bhv
WANT_CAT_NONE_SHA=d8403efc09fa5600ff1d97254dfa65e63b8dc6c98b0c6cdf4b48a6a3115d2297
WANT_CAT_501_SHA=93004f60013c6f136fdb3983ddec210048d4325332f9b519ee9110452412f4bd
WANT_BIOLOCKOUT_SHA=22b758ffd7d37d3c658ee3bc1571b4e2671f10ce1abc86c1c37c0c29bcbd2a6f
MEDIAKEY_BODY=/home/albert/apfs-keybag-20261218-153900/unwrap_media_key_0x32_body.bin
WANT_BODY_SHA=43b15e59388f92845790690fd382c1ff6c8bcaf2f9dbe22b1cd0ad5ae045f49a
CALIB=$J5/calib_c12.bin
WANT_CALIB_SHA=d5a6117dc8b5482320ab4d86c94148f190a7b08530c6235735636b9abd23ddda
WANT_MESADTBO=9ef18640b12c0a17c2f58297cd0ebe3994f711d41dc4994c5199536ace746174
LINUX_SERVICE_UUID=4c494e55580000000000000000000000

INSMOD_ARGS="allow_boot=1 allow_xart=1 allow_xart_save_ack=0 allow_sbio=1 allow_sbio_relay=1 sbio_open=1 allow_sbio_params=3 allow_sbio_bio=0 allow_catacomb=1 allow_sbio_match=1 allow_sks=24 bit2_steps=$BIT2_STEPS"

SELFTEST=0
[ "${1:-}" = "--selftest" ] && { SELFTEST=1; shift; }
[ $# -eq 0 ] || { echo "usage: $0 [--selftest]"; exit 64; }
fail() { echo "REFUS (fail-closed) : $*" >&2; exit 1; }
sha_of() { sha256sum "$1" | cut -d' ' -f1; }
hex_at() { od -An -tx1 -j "$2" -N "$3" "$1" | tr -d ' \n'; }

# ---- validation (AUCUN contact SEP) -----------------------------------------------------------------------------
case "$BIT2_STEPS" in 0|1|2|3) ;; *) fail "BIT2_STEPS=$BIT2_STEPS (0..3 attendu)" ;; esac
case " $INSMOD_ARGS " in *" allow_xart_save_ack=0 "*) ;; *) fail "save_ack != 0 dans INSMOD_ARGS" ;; esac
[ -z "$CPX" ] || [[ "$CPX" =~ ^[0-9]+$ ]] || fail "CPX=$CPX non numérique"
[ "$(readlink -f "$STORE")" = "$STORE" ] || fail "store xART $STORE est un lien"
case "$STORE" in /var/lib/sepd|/var/lib/sepd/*|*sepd-run*) fail "store xART interdit (service sepd)" ;; esac

validate_xart() {
    [ -d "$STORE" ] || fail "store xART $STORE absent"
    ls "$STORE"/locker_save_*.bin >/dev/null 2>&1 && fail "le store contient des locker_save_*.bin"
    [ "$(ls "$STORE"/*.bin 2>/dev/null | wc -l)" -eq 11 ] || fail "11 .bin attendus dans $STORE (2 masters + 9 lockers)"
    [ -s "$STORE/SHA256SUMS" ] || fail "$STORE/SHA256SUMS absent"
    ( cd "$STORE" && sha256sum --quiet -c SHA256SUMS ) || fail "SHA256SUMS store : un fichier ne correspond pas"
    [ "$(sha_of "$STORE/master_1.bin")" = "$WANT_M1_SHA" ] || fail "master_1.bin : sha != $WANT_M1_SHA"
    [ "$(sha_of "$STORE/master_2.bin")" = "$WANT_M2_SHA" ] || fail "master_2.bin : sha != $WANT_M2_SHA"
    local u; u=$(tr -d '[:space:]' < "$OS_UUID_FILE" | tr 'A-F' 'a-f')
    [ "$u" = "$WANT_OS_UUID" ] || fail "os_uuid = $u, attendu $WANT_OS_UUID"
    { [ "$u" != "$LINUX_SERVICE_UUID" ] && [ "$u" != "0" ]; } || fail "os_uuid = UUID Linux du service ou zéro"
}
validate_catacomb() {
    [ "$(ls "$STORE_CAT"/*.bin 2>/dev/null | wc -l)" -eq 3 ] || fail "3 .bin attendus dans $STORE_CAT"
    ( cd "$STORE_CAT" && sha256sum --quiet -c SHA256SUMS ) || fail "SHA256SUMS catacombe : un fichier ne correspond pas"
    [ "$(sha_of "$STORE_CAT/catacomb_uid_none.bin")" = "$WANT_CAT_NONE_SHA" ] || fail "catacomb_uid_none.bin : sha"
    [ "$(sha_of "$STORE_CAT/catacomb_uid_501.bin")" = "$WANT_CAT_501_SHA" ] || fail "catacomb_uid_501.bin : sha"
    [ "$(sha_of "$STORE_CAT/biolockout.bin")" = "$WANT_BIOLOCKOUT_SHA" ] || fail "biolockout.bin : sha"
    for f in catacomb_uid_none.bin catacomb_uid_501.bin; do
        [ "$(hex_at "$STORE_CAT/$f" 0 4)" = 4c544643 ] || fail "$f : magic LTFC absent"
    done
    # structure HRLB exigée par la porte noyau (corps jamais lu) : 105 o, magic +0, u32 1 +4
    [ "$(stat -c %s "$STORE_CAT/biolockout.bin")" = 105 ] || fail "biolockout.bin : taille != 105"
    [ "$(hex_at "$STORE_CAT/biolockout.bin" 0 4)" = 48524c42 ] || fail "biolockout.bin : magic HRLB absent"
    [ "$(hex_at "$STORE_CAT/biolockout.bin" 4 4)" = 01000000 ] || fail "biolockout.bin : version (+4) != 1"
}
validate_body() {
    [ -f "$MEDIAKEY_BODY" ] || fail "corps 0x32 absent : $MEDIAKEY_BODY"
    [ "$(stat -c %s "$MEDIAKEY_BODY")" = 148 ] || fail "corps 0x32 : taille != 148"
    [ "$(sha_of "$MEDIAKEY_BODY")" = "$WANT_BODY_SHA" ] || fail "corps 0x32 : sha != $WANT_BODY_SHA"
}
validate_bins() {
    for b in sep_native.ko sep_native_ovl.ko sep-native.dtbo mesa_ovl.ko mesa-spi2.dtbo sepd sbiod sks_setenv calib_c12.bin SHA256SUMS.mk24; do
        [ -e "$J5/$b" ] || fail "$J5/$b absent"
    done
    ( cd "$J5" && sha256sum --quiet -c SHA256SUMS.mk24 ) || fail "SHA256SUMS.mk24 : un binaire de $J5 ne correspond pas"
    [ "$(sha_of "$J5/sep_native.ko")" = "$WANT_KO_SHA" ] || fail "sep_native.ko : sha != $WANT_KO_SHA"
    [ "$(sha_of "$CALIB")" = "$WANT_CALIB_SHA" ] || fail "calibration : sha != $WANT_CALIB_SHA"
    [ "$(sha_of "$J5/mesa-spi2.dtbo")" = "$WANT_MESADTBO" ] || fail "mesa-spi2.dtbo : sha"
    local p; p=$(modinfo -F parm "$J5/sep_native.ko")
    for k in allow_sks allow_xart_save_ack allow_catacomb allow_sbio_match bit2_steps; do
        grep -q "^$k:" <<<"$p" || fail "sep_native.ko sans paramètre $k"
    done
    local vm; vm=$(modinfo -F vermagic "$J5/sep_native.ko" | cut -d' ' -f1)
    [ "$vm" = "$(uname -r)" ] || fail "vermagic $vm != noyau $(uname -r)"
    local u; u=$("$J5/sbiod" 2>&1 || true)
    grep -q "bit2-match" <<<"$u" || fail "sbiod de $J5 ne connaît pas --upto bit2-match"
    # ligne rouge secret : le caviardage de la réponse 0x32 doit être compilé dans le .ko ET dans sks_setenv
    grep -aq -- "--mediakey-file" "$J5/sks_setenv" || fail "sks_setenv de $J5 ne connaît pas --mediakey-file"
    grep -aq "CAVIARDÉE" "$J5/sks_setenv" || fail "sks_setenv de $J5 sans caviardage de la réponse 0x32"
    grep -aq "B12 CAVIARDÉ" "$J5/sep_native.ko" || fail "sep_native.ko sans caviardage de la réponse 0x32"
}
validate_xart; validate_catacomb; validate_body; validate_bins

STEP_TXT="0x32=$([ $((BIT2_STEPS & 1)) = 1 ] && echo OUI || echo non) 0x71=$([ $((BIT2_STEPS & 2)) = 2 ] && echo OUI || echo non)"
BL_ARGS=(); [ $((BIT2_STEPS & 2)) = 2 ] && BL_ARGS=(--biolockout "$STORE_CAT/biolockout.bin")
CPX_ARGS=(); [ -n "$CPX" ] && CPX_ARGS=(--cpx "$CPX")

show() {
    echo "époque xART = $STORE (os_uuid $WANT_OS_UUID, masters ${WANT_M1_SHA:0:8}/${WANT_M2_SHA:0:8}) ; servie VERBATIM, save_ack=0"
    echo "catacombe   = $STORE_CAT (uid_none ${WANT_CAT_NONE_SHA:0:8}, uid_501 ${WANT_CAT_501_SHA:0:8}, biolockout ${WANT_BIOLOCKOUT_SHA:0:8})"
    echo "corps 0x32  = $MEDIAKEY_BODY (148 o, ${WANT_BODY_SHA:0:8}) ; u64 @0x58 = 1 imposé (sks_setenv + porte noyau)"
    echo "étapes      = BIT2_STEPS=$BIT2_STEPS ($STEP_TXT)${CPX:+ ; cpx=$CPX}"
    echo "insmod      = $INSMOD_ARGS"
    echo ".ko         = $J5/sep_native.ko sha ${WANT_KO_SHA:0:16}… vermagic $(modinfo -F vermagic "$J5/sep_native.ko" | cut -d' ' -f1)"
}

if [ "$SELFTEST" = 1 ]; then
    echo "=== SELFTEST mk24 : aucun contact SEP, aucun module chargé, aucun fichier écrit ==="
    show
    echo
    echo "séquence qui SERAIT jouée (root, après GO ALBERT, SEP vierge depuis le boot, DOIGT) :"
    echo "  spidev capteur (mesa_ovl) ; insmod sep_native_ovl.ko ; insmod sep_native.ko $INSMOD_ARGS"
    echo "  sepd --store $STORE --os-uuid-file $OS_UUID_FILE --dev /dev/sep_native"
    echo "  sks_setenv run --mediakey-file $MEDIAKEY_BODY --uid $UID_VAL ${CPX_ARGS[*]} --dev /dev/sep_sks --out-dir <LOG>"
    echo "  sbiod run --upto bit2-match --calib $CALIB --catacomb <LOG>/catacomb-import ${BL_ARGS[*]} --dev /dev/sep_sbio --log <LOG>/sbiod.log"
    echo "  => T0 (après 2x 0x6d) / T1 (après getcap/set_env/[0x32]) / T2 (après [0x71]) puis passe de match (doigt)"
    echo "=== SELFTEST OK ==="
    exit 0
fi

# ---- RUN RÉEL (root) --------------------------------------------------------------------------------------------
[ "$(id -u)" = 0 ] || fail "run réel = root requis"
systemctl is-active --quiet sep-touchid 2>/dev/null && fail "service sep-touchid actif"
pgrep -x sepd >/dev/null && fail "un sepd tourne déjà"
pgrep -x sbiod >/dev/null && fail "un sbiod tourne déjà"
lsmod | grep -q "^sep_native " && fail "sep_native déjà chargé (SEP déjà touché depuis ce boot) : reboot d'abord (Albert)"
[ -e /dev/sep_native ] && fail "/dev/sep_native existe déjà"

LOG="$REPO/logs/$(date +%Y%m%d-%H%M%S)_mk24-bit2-match"
mkdir -p "$LOG"
CAT_IMPORT_DIR="$LOG/catacomb-import"
mkdir -p "$CAT_IMPORT_DIR"
cp "$STORE_CAT/catacomb_uid_none.bin" "$STORE_CAT/catacomb_uid_501.bin" "$CAT_IMPORT_DIR/"
[ "$(sha_of "$CAT_IMPORT_DIR/catacomb_uid_none.bin")" = "$WANT_CAT_NONE_SHA" ] || fail "staging uid_none corrompu"
[ "$(sha_of "$CAT_IMPORT_DIR/catacomb_uid_501.bin")" = "$WANT_CAT_501_SHA" ] || fail "staging uid_501 corrompu"
{ echo "=== mk24 bit2 puis match (allow_sks=24) — $(date -Iseconds)"; show; } | tee "$LOG/stores.txt"
( cd "$J5" && sha256sum * ) > "$LOG/binaires.sha256"
BAK="$STORE.avant-mk24-$(date +%Y%m%d-%H%M%S)"; cp -a "$STORE" "$BAK"; echo "copie du store avant run : $BAK" | tee -a "$LOG/stores.txt"

cleanup() { set +e; pkill -x sbiod 2>/dev/null; pkill -x sks_setenv 2>/dev/null; }
trap cleanup EXIT

# --- capteur (spidev) AVANT tout contact SEP — calqué sur mk23/match_probe ---
BIOSENSOR=spi@39b108000/biosensor@0
spidev_node() { local d; for d in /sys/bus/spi/devices/*; do case "$(readlink -f "$d/of_node" 2>/dev/null)" in *"$BIOSENSOR") basename "$d"; return 0;; esac; done; return 1; }
if ! spidev_node >/dev/null; then
    cp "$J5/mesa-spi2.dtbo" /lib/firmware/mesa-spi2.dtbo
    insmod "$J5/mesa_ovl.ko"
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

# --- SEP ---
cp "$J5/sep-native.dtbo" /lib/firmware/
insmod "$J5/sep_native_ovl.ko"
insmod "$J5/sep_native.ko" $INSMOD_ARGS &
for i in $(seq 1 300); do [ -e /dev/sep_native ] && break; sleep 0.1; done
[ -e /dev/sep_native ] || { journalctl -k -b --no-pager | grep sep_native > "$LOG/kernel.log" 2>/dev/null || true; fail "boot SEPOS/probe échoué (voir $LOG/kernel.log)"; }
"$J5/sepd" --store "$STORE" --os-uuid-file "$OS_UUID_FILE" --dev /dev/sep_native >"$LOG/sepd.log" 2>&1 &
SEPD_PID=$!
# sks_setenv tôt : EAGAIN-attend la chaîne EP 0x12 différée (déclenchée par le noyau après les 2 imports 0x6d)
"$J5/sks_setenv" run --mediakey-file "$MEDIAKEY_BODY" --uid "$UID_VAL" "${CPX_ARGS[@]}" --dev /dev/sep_sks --out-dir "$LOG" >"$LOG/sks_setenv.log" 2>&1 &
SKS_PID=$!
for i in $(seq 1 600); do [ -e /dev/sep_sbio ] && break; sleep 0.1; done
set +e
"$J5/sbiod" preflight --log "$LOG/sbiod.log" >"$LOG/sbiod_preflight.out" 2>&1
PF=$?
if [ "$PF" -ne 0 ]; then
    echo "sbiod preflight rc=$PF (voir $LOG/sbiod_preflight.out)"
else
    echo
    echo "############################################################"
    echo "#  Quand sbiod affiche 'POSE LE DOIGT' : doigt ENRÔLÉ        #"
    echo "#  (uid 501) sur le capteur, ~2 s. Fenêtre 90 s.            #"
    echo "#  (avant : imports, chaîne EP 0x12, 0x71 — sans doigt)     #"
    echo "############################################################"
    "$J5/sbiod" run --upto bit2-match --calib "$CALIB" --catacomb "$CAT_IMPORT_DIR" "${BL_ARGS[@]}" --dev /dev/sep_sbio --log "$LOG/sbiod.log" 2>&1 | tee "$LOG/sbiod_run.out"
    echo "sbiod rc=${PIPESTATUS[0]}"
fi
wait "$SKS_PID" 2>/dev/null; echo "sks_setenv rc=$?"
set -e
sleep 2
journalctl -k -b --no-pager | grep sep_native > "$LOG/kernel.log" 2>/dev/null || true

echo "========================================================"
echo "=== BIT2 (BIT2_STEPS=$BIT2_STEPS : $STEP_TXT) — jalons + notifs lockState uid 501, dans l'ordre ==="
grep -E "BIT2 T[012]|TAG 0x01 TYPE 0x[0-9a-f]+ PARAM 0x00 DATA 0x000001f5|unwrap_media_key (<|>|: SAUTÉ)|VERDICT sks unwrap_media_key|loadBioLockoutRecord|0x71" "$LOG/kernel.log" \
    | sed -E 's/^.*sep_native [^:]*: //' | tee "$LOG/bit2.log"
echo "--- sks_setenv (verdict 0x32 : PARAM, longueur, sha8 seulement) ---"
grep -E "VERDICT|CAVIARD|NON affich|media-key" "$LOG/sks_setenv.log" | sed 's/^/  /' || true
echo "--- sbiod (0x71 + passe de match) ---"
grep -E "bit2|catacombe|0x07|0x09|VERDICT|MATCH|POSE LE DOIGT|STOP" "$LOG/sbiod_run.out" 2>/dev/null | sed 's/^/  /' || true
echo "--- xART (aucun SAVE attendu) / Halt ---"
grep -E "SAVE xART reçu|HALTED|Halted" "$LOG/kernel.log" | sed 's/^/  /' || echo "  aucun SAVE / Halt"
echo "--------------------------------------------------------"
echo "LECTURE : T0 bit2=1 -> T1 bit2=0 => 0x32 ; T1 bit2=1 -> T2 bit2=0 => 0x71 ; T2 bit2=1 => ni l'un ni l'autre."
echo "journaux : $LOG (sepd pid $SEPD_PID). SEP chargé : reboot (Albert) avant tout autre run."
