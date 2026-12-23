#!/usr/bin/env bash
# pending/j44_serve.sh — J44 : service Touch ID natif (`sepd serve`, uid 1000) avec les binaires j44, lancé à la main.
#   Calque de pending/sepd_go.sh (même init capteur, mêmes arguments insmod, allow_sks=34, même socket, même arrêt).
#
#   ancien  : binaires j44 + enrôlement ACTUEL (/var/lib/sepd-enroll, MANIFEST v1) + --passcode /etc/sepd/passcode.
#             Prouve le nouveau code sans changer de secret. Preuve exigée ensuite par pending/j44_enroll.sh.
#   nouveau : binaires j44 + enrôlement J44 (/var/lib/sepd-enroll-j44, MANIFEST v2, passcode-1000 tiré par sepd).
#
# BUT : docs/passcode_reel_plan.md §4, étapes 4 (ancien), 7 et 8 (nouveau). Vérifier : « init OK », puis `sepctl verify`
#   rend 0 avec le doigt enrôlé, et autre chose que 0 avec un autre doigt.
#
# ENDPOINTS TOUCHÉS (les mêmes que sepd_go.sh) : 0xFF/0xFE et 0x00 (boot SEPOS), 0x13 (xART, SAVE acquittés), 0x12 (chaîne
#   de login keybag, 5 trames), 0x08 (sbio : init, import des catacombes, match).
#
# RISQUE : ÉCRITURE xART comme sepd_go.sh (SAVE au login et par passe ; l'époque avance dans /var/lib/sepd-epoch, unique,
#   jamais copiée ni restaurée). Séquence SEP déjà vue avec j43 ; binaires et script neufs : 1er run = GO ALBERT, pour
#   « ancien » PUIS pour « nouveau ». Reboot et doigt = Albert. Toute erreur = Touch ID indisponible jusqu'au reboot.
#   Mode « nouveau » : 1er passcode différent de celui de test. Refusé par le SEP = NE PAS relancer en boucle : sepd note
#   passcode-refused dans le dossier d'enrôlement et ce script refuse tant que ce fichier existe.
#   LIGNE ROUGE SECRET : passcode jamais affiché, ni haché, ni en argument, ni dans les journaux ; aucune réponse EP 0x12,
#   aucun contenu de SAVE / HRLB / catacombe.
#
# RÉSULTAT ATTENDU : « sepd serve: init OK » puis « socket /run/sepd/sock » ; 2e terminal
#   `sudo ~/kbuild/j44/sepctl verify; echo $status` (fish ; `$?` en bash) → doigt → 0. dmesg : « VERDICT 0x09 … MATCH uid
#   1000 (natif) » et « J44 : requêtes portant le passcode effacées de la mémoire du pilote ».
#
# RETOUR ARRIÈRE : rien d'installé, rien de changé dans /usr/local/lib/sepd-serve. AVANT pending/j44_enroll.sh :
#   `sudo systemctl enable sepd.service` puis reboot = service j43 d'origine. APRÈS un enrôlement J44, ne pas réactiver le
#   service j43 : son enrôlement est probablement refusé par le SEP (déduit, jamais testé).
#
# ARRÊT : Ctrl-C, SIGTERM ou fermeture du terminal : sepd finit l'écriture xART en cours, éteint le capteur, puis sort. Le
#   script et `tee` l'attendent. À éviter pendant un verify tant que « fin de passe » n'est pas affiché : HRLB en retard
#   d'un SAVE, jamais testé au boot suivant. Rien ne protège d'un kill -9 ni d'une coupure de courant.
#
# PRÉPARÉ PAR : agent driver (PC), 2026-12-23. JAMAIS LANCÉ sur le Mac.
#
# Usage :
#   pending/j44_serve.sh ancien|nouveau --selftest   # ne touche RIEN (en root : contrôle aussi store, enrôlement, chaîne)
#   sudo pending/j44_serve.sh ancien|nouveau         # après un reboot, services désactivés ; 1er run = GO ALBERT
set -euo pipefail
export LC_ALL=C

REPO=/home/albert/Desktop/sep-touchid
J=/home/albert/kbuild/j44
SUMS=SHA256SUMS.j44
# À reporter depuis SHA256SUMS.j44 (mêmes valeurs dans pending/j44_enroll.sh). Le script refuse tant qu'il en manque une.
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
EPOCH=/var/lib/sepd-epoch
ENROLL_ANCIEN=/var/lib/sepd-enroll
ENROLL_NOUVEAU=/var/lib/sepd-enroll-j44
PASSCODE_ANCIEN=/etc/sepd/passcode
CALIB=$J/calib_c12.bin
SOCK=/run/sepd/sock
INSMOD_ARGS="allow_boot=1 allow_xart=1 allow_xart_save_ack=1 allow_sbio=1 allow_sbio_relay=1 sbio_open=1 allow_sbio_params=3 allow_sbio_bio=0 allow_catacomb=1 allow_sbio_match=1 allow_sks=34 bit2_steps=2 match_variant=112 xart_save_policy=2 match_passes=10000"

usage() { echo "usage: $0 ancien|nouveau [--selftest]" >&2; exit 64; }
fail() { echo "REFUS (fail-closed) : $*" >&2; exit 1; }
sha_of() { sha256sum "$1" | cut -d' ' -f1; }

MODE=${1:-}
SELFTEST=0
case "$MODE" in ancien|nouveau) shift ;; *) usage ;; esac
[ "${1:-}" = "--selftest" ] && { SELFTEST=1; shift; }
[ $# -eq 0 ] || usage

SERVE_ARGS=(serve --store "$EPOCH" --calib "$CALIB")
if [ "$MODE" = ancien ]; then
    ENROLL=$ENROLL_ANCIEN; PASSCODE=$PASSCODE_ANCIEN; MANIFEST_HEAD="sepd-enroll v1 uid 1000"
    SERVE_ARGS+=(--enroll "$ENROLL" --passcode "$PASSCODE")
else
    ENROLL=$ENROLL_NOUVEAU; PASSCODE=$ENROLL/passcode-1000; MANIFEST_HEAD="sepd-enroll v2 uid 1000"
    SERVE_ARGS+=(--enroll "$ENROLL")          # sans --passcode : sepd prend passcode-1000 et vérifie son identifiant
fi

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
    grep -q "34 (J42b) = EXACTLY 25" <<<"$parms" || fail "sep_native.ko sans le niveau allow_sks=34 (J42b)"
    grep -aq "J44 : requêtes portant le passcode effacées de la mémoire du pilote" "$J/sep_native.ko" || fail "sep_native.ko sans l'effacement du passcode (J44)"
    if grep -aq "J42b : blob du device_state_transition != passcode de test J35PRB" "$J/sep_native.ko"; then fail "sep_native.ko porte encore l'épinglage J42b : ce n'est pas le module j44"; fi
    grep -aq "HRLB length neither 0x69 nor 0x7e" "$J/sep_native.ko" || fail "sep_native.ko sans le HRLB 0x7e"
    grep -aq "HRLB length neither 0x69 nor 0x7e" "$J/sepd" || fail "sepd sans le HRLB 0x7e"
    grep -aq "J42b : 2e import catacombe d'un autre uid que 1000" "$J/sep_native.ko" || fail "sep_native.ko sans la porte catacombe J42b"
    u=$("$J/sepd" serve 2>&1 || true)
    grep -q "usage: sepd serve --store DIR --calib FILE \[--enroll DIR.*\[--passcode FILE" <<<"$u" || fail "sepd de $J sans « serve » natif"
    grep -aq "sepd-enroll v2 uid 1000" "$J/sepd" || fail "sepd de $J sans le MANIFEST v2 (J44)"
    grep -aq -- "--native-chain" "$J/sks_setenv" || fail "sks_setenv de $J sans --native-chain"
}
prive() { [ ! -L "$1" ] && [ -f "$1" ] && [ "$(stat -c '%u %a' "$1")" = "0 600" ]; }
STORE_OK=""
validate_root() {
    local out c id_p id_m f
    [ -d "$EPOCH" ] && [ -f "$EPOCH/journal" ] || fail "$EPOCH n'est pas un store d'époque"
    out=$("$J/sepd" store verify "$EPOCH" 2>&1) || fail "sepd store verify $EPOCH : $out"
    if grep -q "SAVE NOT FINISHED" <<<"$out"; then fail "SAVE xART non soldé dans $EPOCH. Ne rien relancer : décision humaine, docs/store_persistant.md §4"; fi
    grep -q "^OK: files == journal" <<<"$out" || fail "sepd store verify $EPOCH : $out"
    [ -d "$ENROLL" ] && [ ! -L "$ENROLL" ] || fail "$ENROLL absent ou lien symbolique"
    [ "$(stat -c '%u %a' "$ENROLL")" = "0 700" ] || fail "$ENROLL : root 0700 attendu"
    [ -f "$ENROLL/MANIFEST" ] || fail "$ENROLL/MANIFEST absent : pas d'enrôlement utilisable (mode $MODE)"
    [ "$(head -n 1 "$ENROLL/MANIFEST")" = "$MANIFEST_HEAD" ] || fail "$ENROLL/MANIFEST : « $MANIFEST_HEAD » attendu en mode $MODE"
    [ -e "$ENROLL/passcode-refused" ] && fail "$ENROLL/passcode-refused existe : le SEP a refusé ce passcode. Aucun nouvel essai sans décision humaine"
    prive "$PASSCODE" || fail "$PASSCODE : fichier root 0600 attendu"
    if [ "$MODE" = nouveau ]; then
        # Seuls le nombre de lignes et la 2e ligne (identifiant public) sont lus ; rien de la 1re n'est affiché.
        [ "$(awk 'END { print NR }' "$PASSCODE")" = 2 ] || fail "$PASSCODE : 2 lignes attendues"
        id_p=$(sed -n '2s/^id \([0-9a-f]\{32\}\)$/\1/p' "$PASSCODE")
        id_m=$(sed -n 's/^passcode_id \([0-9a-f]\{32\}\)$/\1/p' "$ENROLL/MANIFEST")
        [ -n "$id_p" ] && [ "$id_p" = "$id_m" ] || fail "identifiant de $PASSCODE absent ou différent du MANIFEST : ce passcode n'est pas celui de cet enrôlement"
    else
        # Une catacombe J44 exportée = le SEP a pu sceller le nouvel état : l'ancien enrôlement n'est plus une preuve.
        for f in MANIFEST catacomb_uid_1000.bin catacomb_uid_none.bin prev/catacomb_uid_1000.bin prev/catacomb_uid_none.bin; do
            [ -e "$ENROLL_NOUVEAU/$f" ] && fail "$ENROLL_NOUVEAU/$f existe : un enrôlement J44 est allé jusqu'à la finalisation, l'ancien est probablement périmé"
        done
    fi
    # Chaîne de login hors ligne (5 trames construites, passées à la porte du noyau). Première ligne seule, par un tube ;
    # la sortie de l'outil n'est jamais recopiée ici.
    c=$(head -n 1 "$PASSCODE" | "$J/sks_setenv" check-chain --native-chain "$ENROLL/keybag-1000.bin" --passcode-stdin --uid 1000 2>&1) \
        || fail "sks_setenv check-chain (hors ligne) en échec ; sortie non affichée"
    [ "$(grep -c "porte OK" <<<"$c")" = 5 ] || fail "chaîne native : 5 trames attendues"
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

show() {
    echo "mode     = $MODE"
    echo "binaires = $J (.ko ${WANT_KO_SHA:0:16}…, sepd ${WANT_SEPD_SHA:0:16}…, sepctl ${WANT_SEPCTL_SHA:0:16}…, sks_setenv ${WANT_SKS_SHA:0:16}…)"
    echo "insmod   = $INSMOD_ARGS"
    echo "store    = $EPOCH ; enrôlement = $ENROLL ; passcode = $PASSCODE (jamais affiché)"
    if [ "$IS_ROOT" = 1 ]; then
        sed 's/^/           /' <<<"$STORE_OK"
        head -n 2 "$ENROLL/MANIFEST" | sed 's/^/           MANIFEST : /'
    else
        echo "           (store, enrôlement, passcode NON vérifiés ici : root requis)"
    fi
}

if [ "$SELFTEST" = 1 ]; then
    echo "=== SELFTEST J44 serve : aucun contact SEP, aucun module chargé, aucun fichier écrit ==="
    show
    if [ -n "$BLOC" ]; then echo "À RÉGLER AVANT (le run réel refuserait) :"; sed 's/^/  - /' <<<"$BLOC"; fi
    echo
    echo "séquence qui SERAIT jouée (root, après reboot ; 1er run de ce mode = GO ALBERT) :"
    echo "  spidev ; insmod sep_native_ovl.ko ; insmod sep_native.ko $INSMOD_ARGS"
    echo "  sepd ${SERVE_ARGS[*]}"
    echo "    xART servi ; chaîne de login native (5 trames) ; sbio : 0x73, 2 passes, 0x6d(-1), 0x6d(1000), 0x71 ; socket $SOCK"
    echo "  puis, 2e terminal : sudo $J/sepctl verify ; echo \$status"
    echo "=== SELFTEST OK ==="
    exit 0
fi

# ---- RUN RÉEL (root) -----------------------------------------------------------------------------------------------
[ "$IS_ROOT" = 1 ] || fail "run réel = root requis"
[ -z "$BLOC" ] || fail "rien n'a été touché ; à régler d'abord :"$'\n'"$BLOC"

TS=$(date +%Y%m%d-%H%M%S)
LOG="$REPO/logs/${TS}_j44-serve-$MODE"      # nom et binaires.sha256 lus par pending/j44_enroll.sh (preuve)
mkdir -p "$LOG"
{ echo "=== J44 SERVE $MODE — $(date -Iseconds)"; show; } | tee "$LOG/stores.txt"
( cd "$J" && sha256sum sep_native.ko sep_native_ovl.ko sep-native.dtbo mesa_ovl.ko mesa-spi2.dtbo sepd sepctl sks_setenv calib_c12.bin ) > "$LOG/binaires.sha256"
cleanup() {
    set +e; trap '' INT TERM HUP
    pkill -x sks_setenv 2>/dev/null
    journalctl -k -b -o short-precise --no-pager | grep sep_native > "$LOG/kernel.log" 2>/dev/null
    "$J/sepd" store status "$EPOCH" > "$LOG/store_apres.txt" 2>&1
    grep -q "SAVE NOT FINISHED" "$LOG/store_apres.txt" && echo "ATTENTION : SAVE xART non soldé dans $EPOCH : ne rien relancer, décision humaine"
    [ -e "$ENROLL/passcode-refused" ] && echo "ATTENTION : passcode refusé par le SEP (passcode-refused présent) : ne pas relancer"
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

# --- SEP ---
for _ in $(seq 1 600); do sep_lie && break; sleep 0.1; done
sep_lie || fail "mailbox ou DART du SEP non liées à leur pilote (aucun SEP touché)"
put_dtbo sep-native.dtbo
insmod "$J/sep_native_ovl.ko"
# shellcheck disable=SC2086  # liste d'arguments voulue
insmod "$J/sep_native.ko" $INSMOD_ARGS &
for _ in $(seq 1 300); do [ -e /dev/sep_native ] && break; sleep 0.1; done
[ -e /dev/sep_native ] || fail "boot SEPOS/probe échoué (voir dmesg)"
echo
echo "############################################################"
echo "#  sepd serve J44, mode $MODE : journal $LOG/sepd.log"
echo "#  Attendre « init OK », puis dans un autre terminal :"
echo "#     sudo $J/sepctl verify; echo \$status"
echo "#  (0 match, 1 refus, 2 retry, 3 timeout, 4 indisponible, 5 verrouillé, 6 injoignable)."
echo "#  Ctrl-C = arrêt propre, à tout moment. Après un verify, attendre d'abord la ligne « fin de passe »."
echo "############################################################"
# --- service : sepd et tee survivent à un signal envoyé à tout le groupe (Ctrl-C, SIGTERM, terminal fermé) ---
# Comme sepd_go.sh : lancé par « & », sepd ignore SIGINT et le script lui envoie SIGTERM ; tee ignore les trois signaux et
# finit quand plus personne n'écrit, donc la fin du journal est gardée.
SEPD=; STOP=0
# shellcheck disable=SC2317  # appelée par trap
arret() { STOP=1; if [ -n "$SEPD" ]; then kill -TERM "$SEPD" 2>/dev/null; fi; }
set +e
trap arret INT TERM HUP
exec 3> >(trap '' TERM HUP; exec tee -i "$LOG/sepd.log"); TEE=$!
"$J/sepd" "${SERVE_ARGS[@]}" >&3 2>&1 3>&- &
SEPD=$!
exec 3>&-
[ "$STOP" = 1 ] && arret                                  # signal reçu avant que SEPD soit connu
while kill -0 "$SEPD" 2>/dev/null; do wait "$SEPD"; done  # un signal interrompt wait : on y retourne
wait "$SEPD"; RC=$?
pkill -x sks_setenv 2>/dev/null                           # il écrit aussi dans tee
wait "$TEE"
echo "sepd serve terminé rc=$RC (143 = arrêt propre demandé)"
if grep -q "demande verify → match\$" "$LOG/sepd.log"; then
    echo "J44 $MODE : au moins un match dans ce run."
    [ "$MODE" = ancien ] && echo "Preuve acquise pour ces binaires. Suite : reboot, puis sudo pending/j44_enroll.sh (GO ALBERT)."
else
    echo "J44 $MODE : AUCUN match dans ce run."
fi
[ "$RC" = 143 ]
