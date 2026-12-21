#!/usr/bin/env bash
# pending/sepd_go.sh — J42b : le service Touch ID NATIF (`sepd serve`, uid 1000), remplace pending/mk30_serve_go.sh.
#   = mk30 (même init capteur, même boucle de service, même socket /run/sepd/sock, mêmes sepctl / PAM / shim) avec NOS
#   données à la place de celles de macOS : catacombes /var/lib/sepd-enroll (0x6d -1 puis 1000), HRLB du store d'époque
#   (0x71), chaîne de login keybag native (load_keybag de keybag-1000.bin, make_system, unload, change_lock_state,
#   device_state_transition avec le passcode de /etc/sepd/passcode), puis passes de match de l'uid 1000.
#   Noyau allow_sks=34 (= 25 de mk30 sur l'uid 1000). Doc : docs/sepd_serve.md §10, docs/native_enroll_j42.md §3.
#
# BINAIRES : ~/kbuild/j43 = build croisé du commit cfea802 (tools/cross_build.sh) + calibration. Même code que j42, qui a
#   réussi J42b sur 2 démarrages, plus l'arrêt propre de sepd et un libellé du noyau. JAMAIS chargés sur le Mac.
#
# BUT : relancer J42b avec j43 (preuve exigée par pending/install_sepd_service.sh). Vérifier : init → « init OK » ; `sepctl verify` → match (code 0) avec le doigt enrôlé.
#
# RISQUE : ÉCRITURE xART comme mk30 (SAVE au login et par passe ; l'époque avance dans /var/lib/sepd-epoch).
#   Séquence SEP déjà VUE sur 2 démarrages avec j42 ; binaires neufs, donc 1er run de j43 = GO ALBERT. Reboot et doigt =
#   Albert. Fail-closed : toute erreur = `unavailable` jusqu'au reboot. Le service mk30 (uid 501) n'existe plus (catacombe macOS jamais servie).
#   LIGNE ROUGE SECRET : aucune réponse EP 0x12, aucun contenu de SAVE / HRLB / catacombe ; passcode jamais journalisé
#   (passé à sks_setenv par son entrée standard).
#
# RÉSULTAT ATTENDU : « sepd serve: init OK » puis « socket /run/sepd/sock » ; dans un 2e terminal
#   `sudo ~/kbuild/j43/sepctl verify; echo $status` (fish ; `$?` en bash) → « Touch ID : posez le doigt », doigt, 0. Sans doigt 10 s → 3.
#   dmesg : « chaîne keybag #4 … » PARAM 0, « LOCKSTATE T3 » (lockState uid du match en 0x02xx), « VERDICT 0x09 … MATCH uid
#   1000 (natif) ». Ctrl-C ici arrête le service (le SEP reste chargé : reboot avant tout autre run).
#
# ARRÊT : Ctrl-C, SIGTERM ou fermeture du terminal, à tout moment : sepd finit l'écriture xART en cours, éteint le capteur,
#   puis sort (docs/sepd_serve.md §11.1). Le script et `tee` l'attendent. À éviter seulement pendant un verify, tant que
#   « fin de passe » n'est pas dans le journal : le HRLB peut rester en retard d'un SAVE, cas jamais testé au boot suivant.
#   Rien ne protège d'un kill -9 ni d'une coupure de courant.
#
# Usage :
#   pending/sepd_go.sh --selftest     # ne touche RIEN (en root : contrôle aussi store, enrôlement, passcode, chaîne)
#   sudo pending/sepd_go.sh           # après un reboot ; 1er run = GO ALBERT
set -euo pipefail

REPO=/home/albert/Desktop/sep-touchid
J=/home/albert/kbuild/j43
WANT_KO_SHA=52680362415c01655b5e10ae63b361e909d66c56f0d36a10ffac818d532a3498
WANT_SEPD_SHA=9b2b66cfc1f7b6cea3bf6e4d325708f1724f70cf7ca5d17127eb16158b0cfa21
WANT_SEPCTL_SHA=0d16146f32861265207c527534714e6c28e670da7e3f61f7cc172cedf207a9e6
WANT_SKS_SHA=c225ed6c75e9eaae91763875bbe105274c21f4d43b320619fbc238ff3ff9de75
WANT_CALIB_SHA=d5a6117dc8b5482320ab4d86c94148f190a7b08530c6235735636b9abd23ddda
WANT_MESADTBO=9ef18640b12c0a17c2f58297cd0ebe3994f711d41dc4994c5199536ace746174
EPOCH=/var/lib/sepd-epoch
ENROLL=/var/lib/sepd-enroll
PASSCODE=/etc/sepd/passcode
CALIB=$J/calib_c12.bin
SOCK=/run/sepd/sock
INSMOD_ARGS="allow_boot=1 allow_xart=1 allow_xart_save_ack=1 allow_sbio=1 allow_sbio_relay=1 sbio_open=1 allow_sbio_params=3 allow_sbio_bio=0 allow_catacomb=1 allow_sbio_match=1 allow_sks=34 bit2_steps=2 match_variant=112 xart_save_policy=2 match_passes=10000"

SELFTEST=0
[ "${1:-}" = "--selftest" ] && { SELFTEST=1; shift; }
[ $# -eq 0 ] || { echo "usage: $0 [--selftest]"; exit 64; }
fail() { echo "REFUS (fail-closed) : $*" >&2; exit 1; }
sha_of() { sha256sum "$1" | cut -d' ' -f1; }

validate_bins() {
    for b in sep_native.ko sep_native_ovl.ko sep-native.dtbo mesa_ovl.ko mesa-spi2.dtbo sepd sepctl sks_setenv calib_c12.bin SHA256SUMS.j43; do
        [ -e "$J/$b" ] || fail "$J/$b absent"
    done
    ( cd "$J" && sha256sum --quiet -c SHA256SUMS.j43 ) || fail "SHA256SUMS.j43 : un binaire de $J ne correspond pas"
    [ "$(sha_of "$J/sep_native.ko")" = "$WANT_KO_SHA" ] || fail "sep_native.ko : sha != $WANT_KO_SHA"
    [ "$(sha_of "$J/sepd")" = "$WANT_SEPD_SHA" ] || fail "sepd : sha"
    [ "$(sha_of "$J/sepctl")" = "$WANT_SEPCTL_SHA" ] || fail "sepctl : sha"
    [ "$(sha_of "$J/sks_setenv")" = "$WANT_SKS_SHA" ] || fail "sks_setenv : sha"
    [ "$(sha_of "$CALIB")" = "$WANT_CALIB_SHA" ] || fail "calibration : sha"
    [ "$(sha_of "$J/mesa-spi2.dtbo")" = "$WANT_MESADTBO" ] || fail "mesa-spi2.dtbo : sha"
    local vm; vm=$(modinfo -F vermagic "$J/sep_native.ko" | cut -d' ' -f1)
    [ "$vm" = "$(uname -r)" ] || fail "vermagic $vm != noyau $(uname -r)"
    modinfo -F parm "$J/sep_native.ko" | grep -q "34 (J42b) = EXACTLY 25" || fail "sep_native.ko sans le niveau allow_sks=34 (J42b)"
    grep -aq "J42b : blob du device_state_transition != passcode de test J35PRB" "$J/sep_native.ko" || fail "sep_native.ko sans l'épinglage du passcode J42b"
    grep -aq "HRLB length neither 0x69 nor 0x7e" "$J/sep_native.ko" || fail "sep_native.ko sans le HRLB 0x7e (J42a run n°2)"
    grep -aq "HRLB length neither 0x69 nor 0x7e" "$J/sepd" || fail "sepd de $J sans le HRLB 0x7e (J42a run n°2)"
    grep -aq "J42b : 2e import catacombe d'un autre uid que 1000" "$J/sep_native.ko" || fail "sep_native.ko sans la porte catacombe J42b"
    local u; u=$("$J/sepd" serve 2>&1 || true)
    grep -q "usage: sepd serve --store DIR --calib FILE \[--enroll DIR" <<<"$u" || fail "sepd de $J sans « serve » natif"
    grep -aq -- "--native-chain" "$J/sks_setenv" || fail "sks_setenv de $J sans --native-chain"
}
STORE_OK=""
validate_root() {
    [ -d "$EPOCH" ] && [ -f "$EPOCH/journal" ] || fail "$EPOCH n'est pas un store d'époque"
    local out; out=$("$J/sepd" store verify "$EPOCH" 2>&1) || fail "sepd store verify $EPOCH : $out"
    grep -q "^OK: files == journal" <<<"$out" || fail "sepd store verify $EPOCH : $out"
    grep -q "SAVE NOT FINISHED" <<<"$out" && fail "$EPOCH a un SAVE non terminé (sepd coupé entre l'ACK et l'écriture). Ne rien relancer : décision à prendre, docs/store_persistant.md (reprise)"
    [ -f "$ENROLL/MANIFEST" ] || fail "$ENROLL/MANIFEST absent : pas d'enrôlement natif (pending/j42_enroll.sh d'abord)"
    [ "$(stat -c '%u %a' "$ENROLL")" = "0 700" ] || fail "$ENROLL : root 0700 attendu"
    [ -f "$PASSCODE" ] && [ "$(stat -c '%u %a' "$PASSCODE")" = "0 600" ] || fail "$PASSCODE : root 0600 attendu"
    # Chaîne de login native hors ligne (5 trames construites et passées à la porte du noyau ; rien d'affiché).
    local c; c=$("$J/sks_setenv" check-chain --native-chain "$ENROLL/keybag-1000.bin" --passcode-stdin --uid 1000 < "$PASSCODE" 2>&1) || fail "sks_setenv check-chain (hors ligne) : $c"
    [ "$(grep -c "porte OK" <<<"$c")" = 5 ] || fail "chaîne native : 5 trames attendues"
    STORE_OK=$out
}
validate_bins
IS_ROOT=0; [ "$(id -u)" = 0 ] && IS_ROOT=1
[ "$IS_ROOT" = 1 ] && validate_root

show() {
    echo "binaires = $J (.ko ${WANT_KO_SHA:0:16}…, sepd ${WANT_SEPD_SHA:0:16}…, sepctl ${WANT_SEPCTL_SHA:0:16}…, sks_setenv ${WANT_SKS_SHA:0:16}…)"
    echo "insmod   = $INSMOD_ARGS"
    echo "store    = $EPOCH ; enrôlement = $ENROLL ; passcode = $PASSCODE"
    [ "$IS_ROOT" = 1 ] && { sed 's/^/           /' <<<"$STORE_OK"; head -2 "$ENROLL/MANIFEST" | sed 's/^/           MANIFEST : /'; } || echo "           (store, enrôlement, passcode NON vérifiés ici : root requis)"
}

if [ "$SELFTEST" = 1 ]; then
    echo "=== SELFTEST J42b : aucun contact SEP, aucun module chargé, aucun fichier écrit ==="
    show
    echo
    echo "séquence qui SERAIT jouée (root, après reboot ; 1er run = GO ALBERT) :"
    echo "  spidev ; insmod sep_native_ovl.ko ; insmod sep_native.ko $INSMOD_ARGS"
    echo "  sepd serve --store $EPOCH --calib $CALIB   (avant-plan)"
    echo "    xART servi ; sks_setenv run --native-chain $ENROLL/keybag-1000.bin --passcode-stdin --uid 1000"
    echo "    sbio : 0x73, 2 passes, 0x6d(-1), 0x6d(1000), 0x71 (hrlb.bin) ; chaîne de login native (5 trames) ; socket $SOCK"
    echo "  puis, 2e terminal : sudo $J/sepctl verify ; echo \$status"
    echo "=== SELFTEST OK ==="
    exit 0
fi

[ "$IS_ROOT" = 1 ] || fail "run réel = root requis"
systemctl is-active --quiet sep-touchid 2>/dev/null && fail "service sep-touchid actif"
pgrep -x sepd >/dev/null && fail "un sepd tourne déjà"
lsmod | grep -q "^sep_native " && fail "sep_native déjà chargé (SEP déjà touché depuis ce boot) : reboot d'abord (Albert)"
[ -e /dev/sep_native ] && fail "/dev/sep_native existe déjà"
[ -e "$SOCK" ] && fail "$SOCK existe déjà"

TS=$(date +%Y%m%d-%H%M%S)
LOG="$REPO/logs/${TS}_j42-serve"
mkdir -p "$LOG"
{ echo "=== J42b SERVE — $(date -Iseconds)"; show; } | tee "$LOG/stores.txt"
( cd "$J" && sha256sum * ) > "$LOG/binaires.sha256"
cleanup() { set +e; trap '' INT TERM HUP; pkill -x sks_setenv 2>/dev/null; journalctl -k -b -o short-precise --no-pager | grep sep_native > "$LOG/kernel.log" 2>/dev/null; "$J/sepd" store status "$EPOCH" > "$LOG/store_apres.txt" 2>&1; echo "journaux : $LOG. SEP chargé : reboot (Albert) avant tout autre run."; }
trap cleanup EXIT

# --- capteur (spidev) AVANT tout contact SEP ---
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

# --- SEP ---
cp "$J/sep-native.dtbo" /lib/firmware/
insmod "$J/sep_native_ovl.ko"
insmod "$J/sep_native.ko" $INSMOD_ARGS &
for i in $(seq 1 300); do [ -e /dev/sep_native ] && break; sleep 0.1; done
[ -e /dev/sep_native ] || fail "boot SEPOS/probe échoué (voir dmesg)"
echo
echo "############################################################"
echo "#  sepd serve (natif uid 1000) : journal $LOG/sepd.log"
echo "#  Attendre « init OK », puis dans un autre terminal :"
echo "#     sudo $J/sepctl verify; echo \$status"
echo "#  (0 match, 1 refus, 2 retry, 3 timeout, 4 indisponible, 5 verrouillé, 6 injoignable)."
echo "#  Ctrl-C = arrêt propre, à tout moment. Après un verify, attendre d'abord la ligne « fin de passe »."
echo "############################################################"
# --- service : sepd et tee survivent à un signal envoyé à tout le groupe (Ctrl-C, SIGTERM, terminal fermé) ---
# sepd traite SIGTERM et SIGHUP lui-même ; lancé par « & », il ignore SIGINT : le script lui envoie SIGTERM à la place.
# tee ignore les trois signaux (SIGINT par -i, car bash le rétablit au moment du exec) et finit quand plus personne
# n'écrit : la fin du journal est gardée.
SEPD=; STOP=0
arret() { STOP=1; if [ -n "$SEPD" ]; then kill -TERM "$SEPD" 2>/dev/null; fi; }
set +e
trap arret INT TERM HUP
exec 3> >(trap '' TERM HUP; exec tee -i "$LOG/sepd.log"); TEE=$!
"$J/sepd" serve --store "$EPOCH" --calib "$CALIB" >&3 2>&1 3>&- &
SEPD=$!
exec 3>&-
[ "$STOP" = 1 ] && arret                                # signal reçu avant que SEPD soit connu
while kill -0 "$SEPD" 2>/dev/null; do wait "$SEPD"; done  # un signal interrompt wait : on y retourne
wait "$SEPD"; RC=$?
pkill -x sks_setenv 2>/dev/null                         # il écrit aussi dans tee
wait "$TEE"
echo "sepd serve terminé rc=$RC (143 = arrêt propre demandé)"
