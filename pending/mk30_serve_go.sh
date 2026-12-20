#!/usr/bin/env bash
# pending/mk30_serve_go.sh — mk29 en SERVICE : `sepd serve` (binaires et `.ko` ~/kbuild/mk30 ; sks_setenv, overlays,
#   calibration = ceux de mk29, sha identiques). Doc : docs/sepd_serve.md.
#   Init UNE fois (même séquence SEP que mk29, 02:55) : boot SEPOS, xART servi par sepd depuis le STORE PERSISTANT
#   (/var/lib/sepd-epoch, journal, plus de copie par run), getcap + set_env + chaîne keybag (sks_setenv, inchangé),
#   capteur (2 passes), catacombe uid none + 501, 0x71 (HRLB = hrlb.bin du store) → bit2 / 0x0228. Puis sepd attend
#   sur /run/sepd/sock ; chaque `sepctl verify` = UNE passe mk29 (capteur armé à la demande seulement).
#   Changements par rapport à mk29 :
#     1. Image refusée au 0x07 (+0x02 ≠ 0 ou +0x06/+0x07 ≠ 01 01) : PLUS de 0x09 (mk29 l'envoyait → code 0x191) ;
#        reprise macOS `0x22` (VU 15× en 13.5), résultat `retry`. Le noyau refuse 0x28/0x09 après une telle image.
#     2. match_passes=10000 (mk31 ; mk30 : 20) ; budget de SAVE VIVANT du noyau = 8 + 4 par passe ouverte (VU : 3 au
#        login + 2 par passe), plus de plafond fixe de 48 ; une reprise compte comme passe.
#     3. Compteur de refus PERSISTANT (<store>/failures) : écrit AVANT l'envoi du 0x09 (point de non-retour : en vol = refus), remis à
#        zéro par un match seulement ; 3 refus → `locked` même après reboot ; `sepd reset-failures` = UNE tentative ;
#        à 4, plus rien (jamais de 5e refus).
#     4. Délai sans doigt : `timeout`, capteur arrêté par 0x30, AUCUN mot SEP. Client parti avant le 0x23 : idem.
#
# BUT : 1er run du service. Vérifier : init → « init OK » ; `sepctl verify` → match (code 0) ; plusieurs demandes ;
#   un délai sans doigt → timeout sans mot SEP ; store persistant : `sepd store verify` OK, génération avancée.
#
# RISQUE : ÉCRITURE xART comme mk29 (3 SAVE au login + 2 par passe ; l'époque avance dans /var/lib/sepd-epoch).
#   JAMAIS JOUÉ sur matériel : (a) store persistant (journal, .next, bascule après ACK) ; (b) sepd unifié (xART en fil +
#   sbio dans le même processus) ; (c) la reprise 0x22 après une image refusée et le 0x23 qui suit ; (d) 0x30 sur un
#   capteur armé sans doigt ; (e) plus de 8 passes ; (f) le délai arbitraire (minutes) entre deux passes, et entre une
#   reprise 0x22 et le 0x23 suivant ; (g) le 0x0b de clôture au 3e refus. Fail-closed : toute erreur = `unavailable`
#   jusqu'au reboot, jamais de relance. => 1er run = GO ALBERT. Reboot et doigt = Albert. LIGNE ROUGE SECRET : aucune
#   réponse EP 0x12, aucun contenu de SAVE / HRLB ; match_info_t = uid + sha256/8.
#
# RÉSULTAT ATTENDU : « sepd serve: init OK » puis « socket /run/sepd/sock » ; dans un 2e terminal
#   `sudo ~/kbuild/mk30/sepctl verify; echo $?` → « Touch ID : posez le doigt », doigt, 0. Sans doigt 10 s → 3.
#   Ctrl-C ici arrête le service (le SEP reste chargé : reboot avant tout autre run).
#
# Usage :
#   SELFTEST (ne touche RIEN, n'écrit rien) :  pending/mk30_serve_go.sh --selftest
#   1er RUN (store persistant pas encore créé) :
#     sudo env FROM_STORE=/home/albert/Desktop/sep-touchid/state/store-linux-20261220-025557 pending/mk30_serve_go.sh
#   RUNS SUIVANTS (après reboot ; le store persistant existe) :  sudo pending/mk30_serve_go.sh
set -euo pipefail

REPO=/home/albert/Desktop/sep-touchid
J5=/home/albert/kbuild/mk30
WANT_KO_SHA=73fe65bda9f410f89b3d8da55a01d81afd776ac944e937fbbf7b25b09a6089c0
WANT_SEPD_SHA=c90577e97a766c67fa15dea51aeb11977667b4697fa96a364aa94764d820ed0b
WANT_SEPCTL_SHA=64c2bd00694dc64c4817e2d0c590ca8136883e37ac0a3270b3384dcfae7bae41
WANT_SKS_SHA=a0f68ed56613a2ea5e61d8ebea5e6cfc1b8fba9b94691d772ff28f0677bafc96   # = mk29
EPOCH=/var/lib/sepd-epoch           # store persistant (root 0700) ; HORS du dépôt
FROM_STORE=${FROM_STORE:-}
UID_VAL=501
PASSES=10000                        # = sbio_gate::MATCH_PASSES_MAX (sepd serve le suppose)
MV=112                              # chaîne keybag (16) + 0x70 (32) + fin de passe macOS (64) = mk29
WANT_OS_UUID=375ac68e71094f35a7ec8706c6a59c03
STORE_CAT=$REPO/state/catacomb-bhv
WANT_CAT_NONE_SHA=d8403efc09fa5600ff1d97254dfa65e63b8dc6c98b0c6cdf4b48a6a3115d2297
WANT_CAT_501_SHA=93004f60013c6f136fdb3983ddec210048d4325332f9b519ee9110452412f4bd
CALIB=$J5/calib_c12.bin
WANT_CALIB_SHA=d5a6117dc8b5482320ab4d86c94148f190a7b08530c6235735636b9abd23ddda
WANT_MESADTBO=9ef18640b12c0a17c2f58297cd0ebe3994f711d41dc4994c5199536ace746174
SOCK=/run/sepd/sock
# chaîne keybag de login (capture HV du même boot macOS que l'époque) — identique à mk29
HVCAP=/home/albert/hv-capture-bit2
WANT_SEPLOG_SHA=9d10a785eed7f317b4a86a0d9ead81c1baaa6399a1f221a8b1a7c7f2cd6a9c90
CHAIN_SEQ=(000619 000621 000624 000626 000628)
CHAIN_TAG=(0x03 0x0d 0x05 0x04 0x18)
CHAIN_TY=(0x57 0x58 0x59 0x5a 0x5b)
CHAIN_LEN=(0x630 0x6c 0x64 0x6c 0x7c)
CHAIN_SHA=(d02c3785cccf44f7800e11ef6fd73e79a27085ad48dc29dae573e9188531f320
           80e983f251a7a84d306c77aebdb024594f6ee8dc85633ae336c1f558585b3858
           a5ec37b87c5f86c21b374f065a68a6c8c064124e58fc3c269ea9f6de221555db
           0baddbc614feb682fe737c02056ca057f37683e9bb16e4e16a1c1d308e458ecc
           e63f4f97e87023e06e3626858f101035219ec0f2b1d7b797ed68abc6719df9d2)
CHAIN_NAME=(load_keybag make_system_keybag unload_keybag change_lock_state device_state_transition)

SELFTEST=0
[ "${1:-}" = "--selftest" ] && { SELFTEST=1; shift; }
[ $# -eq 0 ] || { echo "usage: [FROM_STORE=<state/store-linux-…>] $0 [--selftest]"; exit 64; }
fail() { echo "REFUS (fail-closed) : $*" >&2; exit 1; }
sha_of() { sha256sum "$1" | cut -d' ' -f1; }
hex_at() { od -An -tx1 -j "$2" -N "$3" "$1" | tr -d ' \n'; }

INSMOD_ARGS="allow_boot=1 allow_xart=1 allow_xart_save_ack=1 allow_sbio=1 allow_sbio_relay=1 sbio_open=1 allow_sbio_params=3 allow_sbio_bio=0 allow_catacomb=1 allow_sbio_match=1 allow_sks=25 bit2_steps=2 match_variant=$MV xart_save_policy=2 match_passes=$PASSES"

# ---- validation (AUCUN contact SEP, AUCUNE écriture) ---------------------------------------------------------------
validate_bins() {
    for b in sep_native.ko sep_native_ovl.ko sep-native.dtbo mesa_ovl.ko mesa-spi2.dtbo sepd sepctl sks_setenv calib_c12.bin SHA256SUMS.mk30; do
        [ -e "$J5/$b" ] || fail "$J5/$b absent"
    done
    ( cd "$J5" && sha256sum --quiet -c SHA256SUMS.mk30 ) || fail "SHA256SUMS.mk30 : un binaire de $J5 ne correspond pas"
    [ "$(sha_of "$J5/sep_native.ko")" = "$WANT_KO_SHA" ] || fail "sep_native.ko : sha != $WANT_KO_SHA"
    [ "$(sha_of "$J5/sepd")" = "$WANT_SEPD_SHA" ] || fail "sepd : sha != $WANT_SEPD_SHA"
    [ "$(sha_of "$J5/sepctl")" = "$WANT_SEPCTL_SHA" ] || fail "sepctl : sha != $WANT_SEPCTL_SHA"
    [ "$(sha_of "$J5/sks_setenv")" = "$WANT_SKS_SHA" ] || fail "sks_setenv : sha != $WANT_SKS_SHA (celui de mk29)"
    [ "$(sha_of "$CALIB")" = "$WANT_CALIB_SHA" ] || fail "calibration : sha"
    [ "$(sha_of "$J5/mesa-spi2.dtbo")" = "$WANT_MESADTBO" ] || fail "mesa-spi2.dtbo : sha"
    local vm; vm=$(modinfo -F vermagic "$J5/sep_native.ko" | cut -d' ' -f1)
    [ "$vm" = "$(uname -r)" ] || fail "vermagic $vm != noyau $(uname -r)"
    modinfo -F parm "$J5/sep_native.ko" | grep -q "^match_passes:.*2\.\.10000 (mk31" || fail "sep_native.ko : match_passes sans le plafond 10000 / budget vivant (pas un .ko mk31)"
    grep -aq "REPRISE (image refusée)" "$J5/sep_native.ko" || fail "sep_native.ko sans la reprise 0x22 (pas un .ko mk30)"
    grep -aq "B12 CAVIARDÉ" "$J5/sep_native.ko" || fail "sep_native.ko sans caviardage des réponses EP 0x12"
    grep -aq "CAVIARDÉE" "$J5/sks_setenv" || fail "sks_setenv sans caviardage des réponses EP 0x12"
    grep -aq "0x32 retiré, mk29" "$J5/sks_setenv" || fail "sks_setenv : pas celui de mk29"
    local u; u=$("$J5/sepd" serve 2>&1 || true)
    grep -q "usage: sepd serve" <<<"$u" || fail "sepd de $J5 sans « serve »"
    grep -aq "reset-failures" "$J5/sepd" || fail "sepd de $J5 sans reset-failures (compteur de refus persistant)"
}
validate_catacomb() {
    ( cd "$STORE_CAT" && sha256sum --quiet -c SHA256SUMS ) || fail "SHA256SUMS catacombe"
    [ "$(sha_of "$STORE_CAT/catacomb_uid_none.bin")" = "$WANT_CAT_NONE_SHA" ] || fail "catacomb_uid_none.bin : sha"
    [ "$(sha_of "$STORE_CAT/catacomb_uid_501.bin")" = "$WANT_CAT_501_SHA" ] || fail "catacomb_uid_501.bin : sha"
    for f in catacomb_uid_none.bin catacomb_uid_501.bin; do
        [ "$(hex_at "$STORE_CAT/$f" 0 4)" = 4c544643 ] || fail "$f : magic LTFC absent"
    done
}
CHAIN_ARGS=()
validate_chain() {
    [ "$(sha_of "$HVCAP/sep.log")" = "$WANT_SEPLOG_SHA" ] || fail "$HVCAP/sep.log : sha"
    local i f tag ty len data
    for i in 0 1 2 3 4; do
        f=$HVCAP/ool/${CHAIN_SEQ[$i]}_12_A.bin
        [ -f "$f" ] || fail "corps de chaîne absent : $f"
        [ "$(sha_of "$f")" = "${CHAIN_SHA[$i]}" ] || fail "$f : sha"
        tag=${CHAIN_TAG[$i]}; ty=${CHAIN_TY[$i]}; len=${CHAIN_LEN[$i]}
        data=$(printf '0x%04x0000' "$((len))")
        grep -q "> EP=0x12 TAG=$tag TYPE=$ty PARAM=0x00 DATA=$data\$" "$HVCAP/sep.log" || fail "sep.log : requête ${CHAIN_NAME[$i]} absente"
        grep -q "< EP=0x12 TAG=$(printf '0x%02x' $((tag | 0x80))) TYPE=$ty PARAM=0x00 " "$HVCAP/sep.log" || fail "sep.log : réponse macOS ${CHAIN_NAME[$i]} pas PARAM 0"
        CHAIN_ARGS+=(--chain-frame "$f:$len")
    done
    CHAIN_CHECK=$("$J5/sks_setenv" check-chain --uid "$UID_VAL" "${CHAIN_ARGS[@]}" 2>&1) || fail "sks_setenv check-chain (hors ligne) : $CHAIN_CHECK"
}
# Store : 1er run = init depuis FROM_STORE (scellé, lecture seule) ; ensuite = le store persistant, sans FROM_STORE.
EPOCH_MODE=""
validate_store() {
    # dossier vide (ex. sous-volume btrfs créé exprès, hors snapshot de @) = pas encore de store → init
    if [ -e "$EPOCH" ] && [ -n "$(ls -A "$EPOCH" 2>/dev/null)" ]; then
        [ -z "$FROM_STORE" ] || fail "$EPOCH existe déjà : FROM_STORE interdit (le store persistant est la seule époque valable ; $FROM_STORE est périmé)"
        EPOCH_MODE=existant
    else
        [ -n "$FROM_STORE" ] || fail "$EPOCH absent : 1er run = FROM_STORE=$REPO/state/store-linux-<dernier> (voir docs/ETAT.md)"
        local s; s=$(readlink -f "$FROM_STORE")
        case "$s" in "$REPO"/state/store-linux-[0-9]*) ;; *) fail "FROM_STORE doit être un $REPO/state/store-linux-<horodatage>" ;; esac
        grep -q "^scellé : " "$s/PROVENANCE.txt" || fail "FROM_STORE non scellé"
        ( cd "$s" && sha256sum --quiet -c SHA256SUMS ) || fail "SHA256SUMS de $s"
        [ "$(tr -d '[:space:]' < "$s/os_uuid" | tr 'A-F' 'a-f')" = "$WANT_OS_UUID" ] || fail "os_uuid de $s"
        [ -s "$s/biolockout_after.bin" ] || fail "$s sans biolockout_after.bin (HRLB du dernier 0x70)"
        FROM_STORE=$s
        EPOCH_MODE=init
    fi
}
validate_bins; validate_catacomb; validate_store
CHAIN_CHECK=""
validate_chain

show() {
    echo "binaires     = $J5 (.ko ${WANT_KO_SHA:0:16}…, sepd ${WANT_SEPD_SHA:0:16}…, sepctl ${WANT_SEPCTL_SHA:0:16}…, sks_setenv = mk29)"
    if [ "$EPOCH_MODE" = init ]; then
        echo "store        = $EPOCH : CRÉÉ au run réel par « sepd store init $FROM_STORE $EPOCH » (source lue seulement)"
    else
        echo "store        = $EPOCH (persistant, existant ; vérifié par « sepd store verify » au run réel)"
    fi
    echo "catacombe    = $STORE_CAT (uid_none ${WANT_CAT_NONE_SHA:0:8}, uid_501 ${WANT_CAT_501_SHA:0:8}) ; HRLB du 0x71 = <store>/hrlb.bin"
    echo "chaîne C     = $HVCAP/ool : ${CHAIN_SEQ[*]}"
    sed 's/^/               /' <<<"$CHAIN_CHECK"
    echo "insmod       = $INSMOD_ARGS"
    echo "socket       = $SOCK (root:root 0660) ; une demande à la fois ; refus persistants dans <store>/failures"
}

if [ "$SELFTEST" = 1 ]; then
    echo "=== SELFTEST mk30 : aucun contact SEP, aucun module chargé, aucun fichier écrit ==="
    show
    echo
    echo "séquence qui SERAIT jouée (root, après GO ALBERT, SEP vierge depuis le boot) :"
    [ "$EPOCH_MODE" = init ] && echo "  sepd store init $FROM_STORE $EPOCH ; chmod 700"
    echo "  sepd store verify $EPOCH"
    echo "  spidev capteur (mesa_ovl) ; insmod sep_native_ovl.ko ; insmod sep_native.ko $INSMOD_ARGS"
    echo "  sepd serve --store $EPOCH --calib $CALIB --catacomb <LOG>/catacomb-import   (avant-plan, journal <LOG>/sepd.log)"
    echo "  sks_setenv run --uid $UID_VAL ${CHAIN_ARGS[*]} --dev /dev/sep_sks --out-dir <LOG>   (fond, comme mk29)"
    echo "  => init (patch, 2 passes, catacombe, 0x71, chaîne keybag → 0x0228) → $SOCK ; puis sepctl verify à la demande"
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
[ -e "$SOCK" ] && fail "$SOCK existe déjà"

TS=$(date +%Y%m%d-%H%M%S)
LOG="$REPO/logs/${TS}_mk30-serve"
mkdir -p "$LOG"
if [ "$EPOCH_MODE" = init ]; then
    "$J5/sepd" store init "$FROM_STORE" "$EPOCH" | tee "$LOG/store_init.txt" || fail "sepd store init (rien envoyé au SEP)"
    chmod 700 "$EPOCH"
fi
"$J5/sepd" store verify "$EPOCH" | tee "$LOG/store_avant.txt" || fail "sepd store verify $EPOCH (rien envoyé au SEP)"
CAT_IMPORT_DIR="$LOG/catacomb-import"
mkdir -p "$CAT_IMPORT_DIR"
cp "$STORE_CAT/catacomb_uid_none.bin" "$STORE_CAT/catacomb_uid_501.bin" "$CAT_IMPORT_DIR/"
[ "$(sha_of "$CAT_IMPORT_DIR/catacomb_uid_none.bin")" = "$WANT_CAT_NONE_SHA" ] || fail "staging uid_none"
[ "$(sha_of "$CAT_IMPORT_DIR/catacomb_uid_501.bin")" = "$WANT_CAT_501_SHA" ] || fail "staging uid_501"
{ echo "=== mk30 SERVE — $(date -Iseconds)"; show; } | tee "$LOG/stores.txt"
( cd "$J5" && sha256sum * ) > "$LOG/binaires.sha256"

cleanup() { set +e; pkill -x sks_setenv 2>/dev/null; journalctl -k -b -o short-precise --no-pager | grep sep_native > "$LOG/kernel.log" 2>/dev/null; "$J5/sepd" store status "$EPOCH" > "$LOG/store_apres.txt" 2>&1; echo "journaux : $LOG ; store : $EPOCH (sepd store status). SEP chargé : reboot (Albert) avant tout autre run."; }
trap cleanup EXIT
# --- capteur (spidev) AVANT tout contact SEP — comme mk29 ---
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

# --- SEP ---
cp "$J5/sep-native.dtbo" /lib/firmware/
insmod "$J5/sep_native_ovl.ko"
insmod "$J5/sep_native.ko" $INSMOD_ARGS &
for i in $(seq 1 300); do [ -e /dev/sep_native ] && break; sleep 0.1; done
[ -e /dev/sep_native ] || fail "boot SEPOS/probe échoué (voir dmesg)"
# sepd d'abord (sert l'xART dès le 1er mot, comme mk29), puis sks_setenv (EAGAIN-attend sa chaîne EP 0x12).
"$J5/sepd" serve --store "$EPOCH" --calib "$CALIB" --catacomb "$CAT_IMPORT_DIR" > >(tee "$LOG/sepd.log") 2>&1 &
SEPD_PID=$!
"$J5/sks_setenv" run --uid "$UID_VAL" "${CHAIN_ARGS[@]}" --dev /dev/sep_sks --out-dir "$LOG" >"$LOG/sks_setenv.log" 2>&1 &
echo
echo "############################################################"
echo "#  sepd serve tourne (journal : $LOG/sepd.log).        #"
echo "#  Attendre « init OK », puis dans un autre terminal :      #"
echo "#     sudo $J5/sepctl verify; echo \$?          #"
echo "#  (0 match, 1 refus, 2 retry, 3 timeout, 4 indisponible,   #"
echo "#   5 verrouillé, 6 sepd injoignable). Ctrl-C ici = arrêt.  #"
echo "############################################################"
set +e
wait "$SEPD_PID"
echo "sepd serve terminé rc=$?"
