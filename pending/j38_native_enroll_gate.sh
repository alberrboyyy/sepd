#!/usr/bin/env bash
# pending/j38_native_enroll_gate.sh — J38 : le −1 du 0x8c de J37 vient-il de ce que le contexte ACM n'était pas
#   EXTERNALISÉ ? On rejoue J37 en ajoutant, à leur place macOS, les deux échanges scrd vus autour du 0x8c dans la trace
#   ENR (51 o → 24 o puis 24 o → 0) : VerifyPolicy « TouchIdEnrollment » (cat 3) puis ExternalizeContext (cat 0x13).
#   Doc : docs/native_enroll_gate_j38.md. Binaires : ~/kbuild/j38 (sep_native.ko allow_sks=29, sks_setenv
#   --enroll-gate-j38 ; sbiod = J37 ; sepd, overlays, calibration = mk30).
#
# BUT : UN run. Capteur initialisé (2 passes, comme J36/J37), PUIS chaîne EP 0x12 de J35 (keybag uid 1000, passcode de
#   TEST J35PRB) : verify_secret 0x7c ; SI PARAM 0 : scrd INIT + ContextCreate uid 1000 (TAG 1, = J37) ; SI handle :
#   VerifyPolicy(handle, TouchIdEnrollment, preflight 0, maxUsage 0xffffffff, 0 paramètre) puis ExternalizeContext(handle)
#   ; SI l'Externalize répond info 0 : verify_secret 0x8c (passcode de test + handle, substitué par le noyau) ; SI PARAM 0 :
#   VerifyPolicy puis ExternalizeContext à nouveau, et SI cet Externalize répond info 0 : UN 0x03 (uid 1000, même
#   handle). On lit et on s'arrête. AUCUN doigt, AUCUNE pose, AUCUN enrôlement.
#
# RISQUE : classes déjà jouées (init capteur ; chaîne J35 n=3 ; scrd INIT + ContextCreate TAG 1 n=1 ; 0x8c avec handle
#   n=1 ; SAVE différé n=3) mais NEUVES : scrd VerifyPolicy et ExternalizeContext (requêtes ACM en RAM SEP), et, si le
#   0x8c passe, le 0x03 portant le handle ; 1er run d'un script neuf => GO ALBERT.
#   xART : store de PRODUCTION /var/lib/sepd-epoch JAMAIS servi ni écrit (lecture seule, manifeste sha256 avant/après) ;
#   sepd sert une COPIE ; allow_xart_save_ack=0 + xart_save_policy=1 : chaque SAVE est DIFFÉRÉ, ni ACK ni persistance,
#   9e = arrêt. Pire cas : SEP figé jusqu'au reboot (reboot = Albert). Uid 501 / keybag macOS jamais touchés ; le
#   contexte ACM vit en RAM SEP et disparaît au reboot.
#
# RÉSULTAT : sks_setenv « J38 scrd … » (4 lignes) puis « J38 VERDICT : … », puis si 0x8c PARAM 0 : dmesg/sbiod
#   « VERDICT sbio 0x03 ». Lecture : docs/native_enroll_gate_j38.md §5.
#
# Usage :
#   SELFTEST (ne touche RIEN, n'écrit rien ; en root il vérifie aussi le store en lecture seule) :
#     pending/j38_native_enroll_gate.sh --selftest
#   RUN (root, juste après un reboot, SANS lancer mk30/sepd serve avant) :
#     sudo pending/j38_native_enroll_gate.sh
#   Après le run : reboot (Albert), puis le service comme d'habitude (sudo pending/mk30_serve_go.sh).
set -euo pipefail

REPO=/home/albert/Desktop/sep-touchid
J=/home/albert/kbuild/j38
WANT_KO_SHA=d0f3571802311111b567d3e529fefd34b61d655d062011f622ac78ccebc8201d
WANT_SKS_SHA=643e13f7397fdcc15f42ec3560b8810102f418ce9846dd8717585a60e2e3fc5c
WANT_SBIOD_SHA=2cfdc90b0502245414363ea3a10e807dee453f700407cfe0c13f2db020d69b03   # = J37
WANT_SEPD_SHA=c90577e97a766c67fa15dea51aeb11977667b4697fa96a364aa94764d820ed0b   # = mk30
WANT_OVL_SHA=c6e39be2a04028bc8eb5aa2175ae7ce5052c961ee42a6040d378a6d435010309    # = mk30
WANT_DTBO_SHA=8adbcb089a430fa63718c90a43dd5423afe0d52c8bfd0dc7eab0d60c51119771   # = mk30
WANT_CALIB_SHA=d5a6117dc8b5482320ab4d86c94148f190a7b08530c6235735636b9abd23ddda  # = mk30
WANT_MESAOVL_SHA=a3c7863a6d0b8534266d5f218bdedac0d2f54f4e99ad4f1839f1d726777a9bf4 # = mk30
WANT_MESADTBO_SHA=9ef18640b12c0a17c2f58297cd0ebe3994f711d41dc4994c5199536ace746174 # = mk30
EPOCH=/var/lib/sepd-epoch           # store de PRODUCTION : lu, jamais servi, jamais écrit
UID_VAL=1000                        # keybag natif uid 1000 (= J35/J36), jamais 501 ; = uid du ContextCreate
HANDLE_Y=1                          # = J35
CALIB=$J/calib_c12.bin
SBIOD_MAX_S=420
INSMOD_ARGS="allow_boot=1 allow_xart=1 allow_xart_save_ack=0 xart_save_policy=1 allow_sbio=1 allow_sbio_relay=1 sbio_open=1 allow_sbio_params=3 allow_sbio_bio=3 allow_catacomb=0 allow_sbio_match=0 allow_sks=29"

SELFTEST=0
[ "${1:-}" = "--selftest" ] && { SELFTEST=1; shift; }
[ $# -eq 0 ] || { echo "usage: $0 [--selftest]"; exit 64; }
fail() { echo "REFUS (fail-closed) : $*" >&2; exit 1; }
sha_of() { sha256sum "$1" | cut -d' ' -f1; }
manifest() { ( cd "$1" && find . -type f -print0 | sort -z | xargs -0 -r sha256sum ); }

# ---- validation (AUCUN contact SEP, AUCUNE écriture) ---------------------------------------------------------------
validate_bins() {
    for b in sep_native.ko sks_setenv sbiod sepd sep_native_ovl.ko sep-native.dtbo calib_c12.bin mesa_ovl.ko mesa-spi2.dtbo SHA256SUMS.j38; do
        [ -e "$J/$b" ] || fail "$J/$b absent"
    done
    ( cd "$J" && sha256sum --quiet -c SHA256SUMS.j38 ) || fail "SHA256SUMS.j38 : un binaire de $J ne correspond pas"
    [ "$(sha_of "$J/sep_native.ko")" = "$WANT_KO_SHA" ] || fail "sep_native.ko : sha != $WANT_KO_SHA"
    [ "$(sha_of "$J/sks_setenv")" = "$WANT_SKS_SHA" ] || fail "sks_setenv : sha != $WANT_SKS_SHA"
    [ "$(sha_of "$J/sbiod")" = "$WANT_SBIOD_SHA" ] || fail "sbiod : sha != $WANT_SBIOD_SHA"
    [ "$(sha_of "$J/sepd")" = "$WANT_SEPD_SHA" ] || fail "sepd : sha != $WANT_SEPD_SHA (celui de mk30)"
    [ "$(sha_of "$J/sep_native_ovl.ko")" = "$WANT_OVL_SHA" ] || fail "sep_native_ovl.ko : sha"
    [ "$(sha_of "$J/sep-native.dtbo")" = "$WANT_DTBO_SHA" ] || fail "sep-native.dtbo : sha"
    [ "$(sha_of "$CALIB")" = "$WANT_CALIB_SHA" ] || fail "calibration : sha"
    [ "$(sha_of "$J/mesa_ovl.ko")" = "$WANT_MESAOVL_SHA" ] || fail "mesa_ovl.ko : sha"
    [ "$(sha_of "$J/mesa-spi2.dtbo")" = "$WANT_MESADTBO_SHA" ] || fail "mesa-spi2.dtbo : sha"
    local vm; vm=$(modinfo -F vermagic "$J/sep_native.ko" | cut -d' ' -f1)
    [ "$vm" = "$(uname -r)" ] || fail "vermagic $vm != noyau $(uname -r)"
    modinfo -F parm "$J/sep_native.ko" | grep -q "29 (J38, docs/native_enroll_gate_j38.md)" || fail "sep_native.ko sans le niveau allow_sks=29 (J38)"
    modinfo -F parm "$J/sep_native.ko" | grep -q "3 (J36, needs allow_sks=27, 28 or 29)" || fail "sep_native.ko sans le bio level 3 (J36/J37/J38)"
    grep -aq "29 (J38) aussi" "$J/sep_native.ko" || fail "sep_native.ko sans la garde save_ack=0 / policy 1 du niveau 29"
    grep -aq "scrd J38 op" "$J/sep_native.ko" || fail "sep_native.ko sans les opérations scrd J38"
    grep -aq "B12 CAVIARDÉ" "$J/sep_native.ko" || fail "sep_native.ko sans caviardage B12"
    grep -aq "B0a CAVIARDÉ" "$J/sep_native.ko" || fail "sep_native.ko sans caviardage B0a (handle scrd)"
    # Les 4 trames EP 0x12, les mots scrd (ContextCreate, VerifyPolicy, Externalize) et le 0x03 passent HORS LIGNE les
    # portes du niveau 28/29 / bio level 3 ; les cadres scrd J38 sont montrés sur un handle SYNTHÉTIQUE (a5..).
    J38_CHECK=$("$J/sks_setenv" check-j38 --enroll-gate-j38 --uid "$UID_VAL" --handle-y "$HANDLE_Y" 2>&1) || fail "sks_setenv check-j38 (hors ligne) : $J38_CHECK"
    grep -q "mot 0x00000000000c010a (EP 0x0a, TAG 1" <<<"$J38_CHECK" || fail "mot scrd ContextCreate != enveloppe macOS TAG 1 (0x00000000000c010a)"
    grep -q "VerifyPolicy (noyau, handle SYNTHÉTIQUE a5..) : mot 0x000000000033010a, cadre 51 o 4452435303000001a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5546f7563684964456e726f6c6c6d656e740000ffffffff00000000" <<<"$J38_CHECK" || fail "cadre VerifyPolicy != forme attendue (51 o, mot TAG 1 longueur 0x33)"
    grep -q "ExternalizeContext (noyau, handle SYNTHÉTIQUE a5..) : mot 0x000000000018010a, cadre 24 o 4452435313000001a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5" <<<"$J38_CHECK" || fail "cadre ExternalizeContext != forme attendue (24 o, mot TAG 1 longueur 0x18)"
    if "$J/sks_setenv" check-j38 --enroll-gate-j38 --account albert >/dev/null 2>&1; then fail "sks_setenv accepte --account en mode J38"; fi
    local u; u=$("$J/sbiod" 2>&1 || true)
    grep -q "enroll-gate" <<<"$u" || fail "sbiod de $J ne connaît pas --upto enroll-gate"
    u=$("$J/sepd" --bogus 2>&1 || true)
    grep -q "usage: sepd \[--store DIR\]" <<<"$u" || fail "sepd de $J sans le mode xART simple (--store/--os-uuid-file/--dev)"
}
STORE_OK=""
validate_epoch() {
    [ -d "$EPOCH" ] || fail "$EPOCH absent"
    local out; out=$("$J/sepd" store verify "$EPOCH" 2>&1) || fail "sepd store verify $EPOCH : $out"
    grep -q "SAVE NOT FINISHED" <<<"$out" && fail "$EPOCH a un SAVE non terminé : relancer d'abord le service (mk30) pour le résoudre"
    [ -s "$EPOCH/os_uuid" ] || fail "$EPOCH/os_uuid absent"
    STORE_OK=$out
}
validate_bins
CAN_READ_EPOCH=0; [ "$(id -u)" = 0 ] && CAN_READ_EPOCH=1
[ "$CAN_READ_EPOCH" = 1 ] && validate_epoch

show() {
    echo "binaires = $J (.ko ${WANT_KO_SHA:0:16}…, sks_setenv ${WANT_SKS_SHA:0:16}…, sbiod ${WANT_SBIOD_SHA:0:16}… ; sepd/overlays/calib = mk30)"
    echo "insmod   = $INSMOD_ARGS"
    echo "trames   :"; sed 's/^/           /' <<<"$J38_CHECK"
    if [ "$CAN_READ_EPOCH" = 1 ]; then
        echo "store    = $EPOCH vérifié (lecture seule) :"; sed 's/^/           /' <<<"$STORE_OK"
    else
        echo "store    = $EPOCH NON vérifié ici (root requis, 0700) ; le run réel le vérifie avant tout"
    fi
}

if [ "$SELFTEST" = 1 ]; then
    echo "=== SELFTEST J38 : aucun contact SEP, aucun module chargé, aucun fichier écrit ==="
    show
    echo
    echo "séquence qui SERAIT jouée (root, après GO ALBERT, juste après un reboot, SANS doigt) :"
    echo "  sepd store verify $EPOCH ; manifeste sha256 avant ; cp -a $EPOCH /var/lib/sepd-j38-<ts> (copie servie)"
    echo "  spidev capteur (mesa_ovl) ; insmod sep_native_ovl.ko ; insmod sep_native.ko $INSMOD_ARGS"
    echo "  sepd --store /var/lib/sepd-j38-<ts> --os-uuid-file /var/lib/sepd-j38-<ts>/os_uuid --dev /dev/sep_native"
    echo "  sks_setenv run --enroll-gate-j38 --uid $UID_VAL --handle-y $HANDLE_Y --dev /dev/sep_sks --wait-s 400 --cpx 2   (attend la fin des 2 passes)"
    echo "  sbiod run --upto enroll-gate --calib $CALIB --dev /dev/sep_sbio"
    echo "  => 0x73, 2 passes capteur ; getcap, set_env, create_keybag(J35PRB), copy, make_system, change_lock_state(J35PRB),"
    echo "     verify_secret 0x7c(J35PRB) ; SI PARAM 0 : [SAVE différé, attente <= 2,5 s] scrd INIT (TAG 1) + ContextCreate uid 1000 (TAG 1) ;"
    echo "     SI handle : scrd VerifyPolicy(TouchIdEnrollment) + ExternalizeContext ; SI Externalize info 0 : verify_secret 0x8c(J35PRB + handle) ;"
    echo "     SI PARAM 0 : scrd VerifyPolicy + ExternalizeContext ; SI Externalize info 0 : 0x03(uid 1000, même handle) ; lecture, arrêt"
    echo "  manifeste sha256 de $EPOCH après == avant (sinon ALERTE)"
    echo "=== SELFTEST OK ==="
    exit 0
fi

# ---- RUN RÉEL (root) --------------------------------------------------------------------------------------------
[ "$(id -u)" = 0 ] || fail "run réel = root requis"
[ -e /etc/sep-touchid/disabled ] || fail "/etc/sep-touchid/disabled absent : le service sep-touchid pourrait tenir le SEP"
systemctl is-active --quiet sep-touchid 2>/dev/null && fail "service sep-touchid actif"
pgrep -x sepd >/dev/null && fail "un sepd tourne déjà (mk30 serve ?) : reboot sans le relancer"
pgrep -x sbiod >/dev/null && fail "un sbiod tourne déjà"
pgrep -x sks_setenv >/dev/null && fail "un sks_setenv tourne déjà"
lsmod | grep -q "^sep_native " && fail "sep_native déjà chargé (SEP déjà touché depuis ce boot) : reboot d'abord (Albert)"
[ -e /dev/sep_native ] && fail "/dev/sep_native existe déjà"

TS=$(date +%Y%m%d-%H%M%S)
LOG="$REPO/logs/${TS}_j38-native-enroll-gate"
COPY="/var/lib/sepd-j38-$TS"
[ -e "$COPY" ] && fail "$COPY existe déjà"
mkdir -p "$LOG"
{ echo "=== J38 — $(date -Iseconds)"; show; echo "copie servie = $COPY"; } | tee "$LOG/stores.txt"
( cd "$J" && sha256sum sep_native.ko sks_setenv sbiod sepd sep_native_ovl.ko sep-native.dtbo calib_c12.bin mesa_ovl.ko mesa-spi2.dtbo ) > "$LOG/binaires.sha256"
manifest "$EPOCH" > "$LOG/epoch_avant.sha256"
cp -a "$EPOCH" "$COPY"
chmod 700 "$COPY"
[ "$(manifest "$COPY")" = "$(cat "$LOG/epoch_avant.sha256")" ] || fail "copie $COPY != $EPOCH (rien envoyé au SEP)"
"$J/sepd" store verify "$COPY" > "$LOG/copie_avant.txt" 2>&1 || fail "sepd store verify $COPY (rien envoyé au SEP)"

cleanup() {
    set +e
    pkill -x sbiod 2>/dev/null; pkill -x sks_setenv 2>/dev/null
    journalctl -k -b -o short-precise --no-pager | grep sep_native > "$LOG/kernel.log" 2>/dev/null
    manifest "$EPOCH" > "$LOG/epoch_apres.sha256"
    if cmp -s "$LOG/epoch_avant.sha256" "$LOG/epoch_apres.sha256"; then
        echo "store de production $EPOCH : INCHANGÉ (manifeste sha256 identique)" | tee -a "$LOG/stores.txt"
    else
        echo "ALERTE : store de production $EPOCH MODIFIÉ pendant J38 (voir $LOG/epoch_*.sha256) — NE PAS relancer le service avant analyse" | tee -a "$LOG/stores.txt"
    fi
    if [ -d "$COPY" ]; then
        if [ "$(manifest "$COPY")" = "$(cat "$LOG/epoch_avant.sha256")" ]; then
            rm -rf -- "$COPY" && echo "copie $COPY inchangée (0 SAVE persisté) : supprimée" | tee -a "$LOG/stores.txt"
        else
            echo "copie $COPY MODIFIÉE (inattendu avec save_ack=0) : gardée pour analyse (root 0700)" | tee -a "$LOG/stores.txt"
        fi
    fi
    echo "journaux : $LOG. SEP chargé : reboot (Albert) avant tout autre run, puis service comme d'habitude."
}
trap cleanup EXIT

# --- capteur (spidev) AVANT tout contact SEP — comme mk29/mk30 ---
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

# Mailbox et DART du SEP liées avant l'insmod (sinon probe différé).
bound() { basename "$(readlink -f "$1/driver" 2>/dev/null)" 2>/dev/null || true; }
for i in $(seq 1 600); do
    [ "$(bound /sys/bus/platform/devices/396408000.mbox)" = apple-mailbox ] \
        && [ "$(bound /sys/bus/platform/devices/3952c0000.iommu)" = apple-dart ] && break
    sleep 0.1
done
[ "$(bound /sys/bus/platform/devices/396408000.mbox)" = apple-mailbox ] || fail "mailbox SEP non liée"
[ "$(bound /sys/bus/platform/devices/3952c0000.iommu)" = apple-dart ] || fail "DART SEP non liée"

# --- SEP ---
cp "$J/sep-native.dtbo" /lib/firmware/sep-native.dtbo
insmod "$J/sep_native_ovl.ko"
insmod "$J/sep_native.ko" $INSMOD_ARGS &
for i in $(seq 1 300); do [ -e /dev/sep_native ] && break; sleep 0.1; done
[ -e /dev/sep_native ] || fail "boot SEPOS / probe échoué (voir dmesg)"
"$J/sepd" --store "$COPY" --os-uuid-file "$COPY/os_uuid" --dev /dev/sep_native 2> "$LOG/sepd.log" &
# sks_setenv tôt : EAGAIN-attend la chaîne EP 0x12 DIFFÉRÉE (lancée par le noyau après les 2 passes capteur).
"$J/sks_setenv" run --enroll-gate-j38 --uid "$UID_VAL" --handle-y "$HANDLE_Y" \
    --dev /dev/sep_sks --wait-s 400 --cpx 2 --out-dir "$LOG" > "$LOG/sks_j38.out" 2> "$LOG/sks_j38.log" &
SKS_PID=$!
for i in $(seq 1 600); do [ -e /dev/sep_sbio ] && break; sleep 0.1; done
[ -e /dev/sep_sbio ] || fail "/dev/sep_sbio absent (voir dmesg)"
set +e
"$J/sbiod" preflight --log "$LOG/sbiod.log" > "$LOG/sbiod_preflight.out" 2>&1
PF=$?
SBIOD_RC=-
if [ "$PF" -ne 0 ]; then
    echo "sbiod preflight rc=$PF (voir $LOG/sbiod_preflight.out) : 0x03 jamais envoyé"
else
    timeout --foreground -s TERM "$SBIOD_MAX_S" "$J/sbiod" run --upto enroll-gate --calib "$CALIB" --dev /dev/sep_sbio --log "$LOG/sbiod.log" > "$LOG/sbiod_run.out" 2>&1
    SBIOD_RC=$?
fi
wait "$SKS_PID" 2>/dev/null; SE=$?
set -e
sleep 2
journalctl -k -b --no-pager | grep sep_native > "$LOG/kernel.log" 2>/dev/null || true

echo "========================================================"
echo "sks_setenv rc=$SE (0 = une mesure LUE ; 1 = chaîne incomplète) ; sbiod rc=$SBIOD_RC (0 = réponse au 0x03 LUE ; 1/EPERM = 0x03 non admis ; 124 = filet de temps)"
cat "$LOG/sks_j38.out" 2>/dev/null | grep -E "VERDICT|J38" || true
echo "--- noyau : verify_secret, scrd, 0x03, SAVE ---"
grep -E "VERDICT sks verify_secret|VERDICT scrd|scrd INIT <|scrd ContextCreate|scrd J38|réponse en [0-9]+ ms|VERDICT sbio 0x03|J37 :|J38 :|E-ENROLL-START|SAVE xART DIFFÉRÉ|HALTED|raison du Halted" "$LOG/kernel.log" 2>/dev/null | cut -c1-260 | sed 's/^/  /' || true
echo "--- sbiod ---"
grep -E "SEP< 0x03|ARRÊT|0x03 \(J36\)" "$LOG/sbiod.log" "$LOG/sbiod_run.out" 2>/dev/null | cut -c1-260 | sed 's/^/  /' || true
echo "--- xART (sepd, copie) ---"
grep -hE "SERVED|ABSENT|SAVE|STOP" "$LOG/sepd.log" 2>/dev/null | cut -c15- | sort -u | sed 's/^/  /' || true
echo "LECTURE : docs/native_enroll_gate_j38.md §5 (VERDICT J38 ; 0x03 : ack 0xfc = mur levé, 0xff code = mur)."
echo "========================================================"
