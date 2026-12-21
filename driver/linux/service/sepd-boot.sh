#!/usr/bin/env bash
# sepd-boot.sh : lance `sepd serve` natif (J42b, uid 1000, allow_sks=34) au boot, pour sepd.service.
#
# BUT : pending/sepd_go.sh sans terminal. Mêmes constantes, mêmes contrôles fail-closed, même ordre (l'installeur
#       compare les constantes des deux scripts). En plus, parce que personne ne regarde :
#         - refus si le store porte un SAVE non soldé (sepd servirait l'ANCIEN contenu sans demander) ;
#         - attente de la mailbox et de la DART du SEP avant insmod (sinon probe différé, SEP démarré sans sepd) ;
#         - contenu des .dtbo relu après copie dans /lib/firmware ;
#         - à l'arrêt, la demande en cours finit avant que sepd reçoive SIGTERM.
# RISQUE : écriture SEP, la même que sepd_go.sh (0x13 SAVE acquittés, 0x12 chaîne de login, 0x08). Script neuf :
#       1er boot = go d'Albert. Toute erreur = Touch ID indisponible jusqu'au reboot ; mot de passe toujours possible.
# RÉSULTAT ATTENDU : `journalctl -u sepd` montre « init OK » puis « socket /run/sepd/sock ».
#
# Usage (root) : sepd-boot.sh boot    utilisé par sepd.service
#                sepd-boot.sh check   contrôles seuls : rien au SEP, aucun module chargé, rien écrit
set -euo pipefail
export LC_ALL=C

J=/usr/local/lib/sepd-serve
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
DISABLED=/etc/sepd/disabled
# Attente maximale de la demande en cours (60 s au plus, et sa fin de passe) ; doit rester < TimeoutStopSec de sepd.service.
ARRET_MAX=75

say() { echo "sepd-boot: $*"; }
fail() { echo "sepd-boot: REFUS (fail-closed) : $*" >&2; exit 1; }
sha_of() { sha256sum "$1" | cut -d' ' -f1; }

validate_bins() {
    local b vm u
    for b in sep_native.ko sep_native_ovl.ko sep-native.dtbo mesa_ovl.ko mesa-spi2.dtbo sepd sepctl sks_setenv calib_c12.bin; do
        [ -e "$J/$b" ] || fail "$J/$b absent"
        grep -qE "^[0-9a-f]{64} [ *]$b\$" "$J/SHA256SUMS" || fail "$J/SHA256SUMS ne liste pas $b"
    done
    ( cd "$J" && sha256sum --quiet --strict -c SHA256SUMS ) || fail "SHA256SUMS : un binaire de $J ne correspond pas"
    [ "$(sha_of "$J/sep_native.ko")" = "$WANT_KO_SHA" ] || fail "sep_native.ko : sha != $WANT_KO_SHA"
    [ "$(sha_of "$J/sepd")" = "$WANT_SEPD_SHA" ] || fail "sepd : sha"
    [ "$(sha_of "$J/sepctl")" = "$WANT_SEPCTL_SHA" ] || fail "sepctl : sha"
    [ "$(sha_of "$J/sks_setenv")" = "$WANT_SKS_SHA" ] || fail "sks_setenv : sha"
    [ "$(sha_of "$CALIB")" = "$WANT_CALIB_SHA" ] || fail "calibration : sha"
    [ "$(sha_of "$J/mesa-spi2.dtbo")" = "$WANT_MESADTBO" ] || fail "mesa-spi2.dtbo : sha"
    vm=$(modinfo -F vermagic "$J/sep_native.ko" | cut -d' ' -f1)
    [ "$vm" = "$(uname -r)" ] || fail "vermagic $vm != noyau $(uname -r)"
    grep -q "34 (J42b) = EXACTLY 25" <<<"$(modinfo -F parm "$J/sep_native.ko")" || fail "sep_native.ko sans le niveau allow_sks=34 (J42b)"
    grep -aq "J42b : blob du device_state_transition != passcode de test J35PRB" "$J/sep_native.ko" || fail "sep_native.ko sans l'épinglage du passcode J42b"
    grep -aq "HRLB length neither 0x69 nor 0x7e" "$J/sep_native.ko" || fail "sep_native.ko sans le HRLB 0x7e"
    grep -aq "HRLB length neither 0x69 nor 0x7e" "$J/sepd" || fail "sepd sans le HRLB 0x7e"
    grep -aq "J42b : 2e import catacombe d'un autre uid que 1000" "$J/sep_native.ko" || fail "sep_native.ko sans la porte catacombe J42b"
    u=$("$J/sepd" serve 2>&1 || true)
    grep -q "usage: sepd serve --store DIR --calib FILE \[--enroll DIR" <<<"$u" || fail "sepd sans « serve » natif"
    grep -aq -- "--native-chain" "$J/sks_setenv" || fail "sks_setenv sans --native-chain"
}

validate_root() {
    local out c
    [ -d "$EPOCH" ] && [ -f "$EPOCH/journal" ] || fail "$EPOCH n'est pas un store d'époque"
    out=$("$J/sepd" store verify "$EPOCH" 2>&1) || fail "sepd store verify $EPOCH : $out"
    grep -q "^OK: files == journal" <<<"$out" || fail "sepd store verify $EPOCH : $out"
    # « verify » rend 0 avec un SAVE ouvert dont le nouveau contenu attend dans .next : le SEP a peut-être déjà avancé.
    if grep -q "^SAVE NOT FINISHED" <<<"$out"; then
        fail "SAVE xART non soldé dans $EPOCH : décision humaine (docs/store_persistant.md §4) : $out"
    fi
    [ -f "$ENROLL/MANIFEST" ] || fail "$ENROLL/MANIFEST absent : pas d'enrôlement natif"
    [ "$(stat -c '%u %a' "$ENROLL")" = "0 700" ] || fail "$ENROLL : root 0700 attendu"
    [ -f "$PASSCODE" ] && [ "$(stat -c '%u %a' "$PASSCODE")" = "0 600" ] || fail "$PASSCODE : root 0600 attendu"
    # Chaîne de login native hors ligne (5 trames construites et passées à la porte du noyau ; rien d'affiché).
    c=$("$J/sks_setenv" check-chain --native-chain "$ENROLL/keybag-1000.bin" --passcode-stdin --uid 1000 < "$PASSCODE" 2>&1) || fail "sks_setenv check-chain (hors ligne) : $c"
    [ "$(grep -c "porte OK" <<<"$c")" = 5 ] || fail "chaîne native : 5 trames attendues"
    say "store : $(tr '\n' ';' <<<"$out")"
    say "MANIFEST : $(head -2 "$ENROLL/MANIFEST" | tr '\n' ';')"
}

validate_boot() {   # rien ne doit avoir touché le SEP depuis ce démarrage
    systemctl is-active --quiet sep-touchid.service 2>/dev/null && fail "service sep-touchid actif"
    pgrep -x sepd >/dev/null && fail "un sepd tourne déjà"
    [ -d /sys/module/sep_native ] && fail "sep_native déjà chargé (SEP déjà touché depuis ce boot) : reboot d'abord"
    [ -e /dev/sep_native ] && fail "/dev/sep_native existe déjà"
    [ -e "$SOCK" ] && fail "$SOCK existe déjà"
    return 0
}

# --- arrêt : sur SIGTERM, sepd finit seul l'écriture xART en cours et éteint le capteur (docs/sepd_serve.md §11.1). Mais
# une passe coupée entre ses SAVE et le 0x70 laisse un HRLB en retard, jamais testé au boot suivant : on coupe donc les
# nouvelles demandes et on laisse finir celle en cours. ------
SEPD=
retire_socket() { rm -f /run/sepd/sock; }   # = $SOCK
demande_en_cours() {   # connexion sur la socket, acceptée (03) ou en file (02) ; 01 = la socket d'écoute elle-même
    awk -v s="$SOCK" '$6 != "01" && $8 == s { n = 1 } END { exit !n }' /proc/net/unix
}
sepd_vivant() { [ -n "$SEPD" ] && kill -0 "$SEPD" 2>/dev/null; }
bilan() {
    retire_socket
    local out; out=$("$J/sepd" store status "$EPOCH" 2>&1) || true
    echo "$out"
    if grep -q "^SAVE NOT FINISHED" <<<"$out"; then
        say "ATTENTION : SAVE xART non soldé dans $EPOCH : le prochain démarrage refusera (décision humaine)"
    fi
    say "SEP chargé : reboot avant tout autre run"
}
arret() {
    trap '' TERM INT HUP
    local rc=0 fin=$((SECONDS + ARRET_MAX))
    if sepd_vivant; then
        say "arrêt demandé : plus de nouvelle demande, fin de celle en cours (au plus $ARRET_MAX s)"
        while sepd_vivant && [ "$SECONDS" -lt "$fin" ]; do
            retire_socket   # à chaque tour : sepd la crée à la fin de son init
            demande_en_cours || break
            sleep 0.2
        done
        if demande_en_cours; then say "ATTENTION : demande encore en cours après $ARRET_MAX s, sepd arrêté quand même"; fi
        kill -TERM "$SEPD" 2>/dev/null || true
        wait "$SEPD" 2>/dev/null || rc=$?
        say "sepd arrêté, rc=$rc (143 = arrêt propre)"
        bilan
    fi
    exit 0
}

spidev_node() {
    local d
    for d in /sys/bus/spi/devices/*; do
        case "$(readlink -f "$d/of_node" 2>/dev/null)" in *"spi@39b108000/biosensor@0") basename "$d"; return 0;; esac
    done
    return 1
}
bound() { basename "$(readlink -f "$1/driver" 2>/dev/null)" 2>/dev/null || true; }
sep_lie() {
    [ "$(bound /sys/bus/platform/devices/396408000.mbox)" = apple-mailbox ] \
        && [ "$(bound /sys/bus/platform/devices/3952c0000.iommu)" = apple-dart ]
}
put_dtbo() {
    cp "$J/$1" "/lib/firmware/$1"
    cmp -s "$J/$1" "/lib/firmware/$1" || fail "/lib/firmware/$1 : copie différente"
}

run_boot() {
    local dev d ctrl rc
    trap arret TERM INT HUP
    # --- capteur (spidev) AVANT tout contact SEP ---
    if ! spidev_node >/dev/null; then
        put_dtbo mesa-spi2.dtbo
        insmod "$J/mesa_ovl.ko"
    fi
    for _ in $(seq 1 300); do spidev_node >/dev/null && break; sleep 0.1; done
    dev=$(spidev_node) || fail "pas de device SPI pour le capteur (aucun SEP touché)"
    d=/sys/bus/spi/devices/$dev
    [ -e "$d/driver" ] && [ "$(bound "$d")" != spidev ] && fail "$dev déjà lié à un autre pilote"
    echo spidev > "$d/driver_override"
    if [ -d /sys/module/spidev ]; then
        [ "$(cat /sys/module/spidev/parameters/bufsiz)" -ge 65536 ] || fail "spidev déjà chargé avec bufsiz < 65536"
    else
        modprobe spidev bufsiz=65536
    fi
    [ -e "$d/driver" ] || echo "$dev" > /sys/bus/spi/drivers/spidev/bind
    [ "$(bound "$d")" = spidev ] || fail "$dev non lié à spidev"
    ctrl=$(readlink -f "$d/..")
    if [ -w "$ctrl/power/control" ]; then echo on > "$ctrl/power/control"; fi

    # --- SEP ---
    for _ in $(seq 1 600); do sep_lie && break; sleep 0.1; done
    sep_lie || fail "mailbox ou DART du SEP non liées à leur pilote (aucun SEP touché)"
    put_dtbo sep-native.dtbo
    insmod "$J/sep_native_ovl.ko"
    # shellcheck disable=SC2086  # liste d'arguments voulue
    insmod "$J/sep_native.ko" $INSMOD_ARGS &
    for _ in $(seq 1 300); do [ -e /dev/sep_native ] && break; sleep 0.1; done
    [ -e /dev/sep_native ] || fail "boot SEPOS/probe échoué (journalctl -k | grep sep_native)"
    "$J/sepd" serve --store "$EPOCH" --calib "$CALIB" &
    SEPD=$!
    rc=0; wait "$SEPD" || rc=$?
    say "sepd serve terminé seul, rc=$rc : Touch ID indisponible jusqu'au reboot"
    bilan
    exit 1
}

[ "$(id -u)" = 0 ] || fail "root requis"
case "${1:-}" in
    check)
        validate_bins; validate_root
        say "check OK (rien envoyé au SEP)" ;;
    boot)
        if [ -e "$DISABLED" ]; then say "$DISABLED présent : rien fait"; exit 0; fi
        if grep -qw "sep_touchid=off" /proc/cmdline; then say "sep_touchid=off : rien fait"; exit 0; fi
        validate_bins; validate_root; validate_boot
        run_boot ;;
    *) echo "usage: $0 boot|check" >&2; exit 64 ;;
esac
