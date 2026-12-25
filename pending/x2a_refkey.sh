#!/usr/bin/env bash
# pending/x2a_refkey.sh — X2-A : clé créée dans le SEP avec une règle OUVERTE, sans doigt (docs/x2_refkey_protocol.md §6, §11).
#   Calque de pending/j44_serve.sh, mode ancien (même init capteur, même enrôlement ACTUEL, même chaîne de login), avec
#   allow_sks=35 et `sepd x2a` au lieu de `sepd serve` : ni socket, ni passe de match.
#
#   creer   : oc, oe, od. Si les trois sont acceptées, range la clé enveloppée et la donnée chiffrée dans /var/lib/sepd-x2.
#   relire  : APRÈS UN REBOOT, od seul sur ces deux fichiers.
#
# BUT : savoir si le SEP accepte l'opération 0x22 sous notre keybag natif, et si la clé survit à un reboot. C'est le
#   préalable de X2-B (règle biométrique), qui n'est PAS ici : la porte du noyau refuse la règle cbio.
#
# ENDPOINTS TOUCHÉS : ceux de sepd_go.sh, soit 0xFF/0xFE et 0x00 (boot SEPOS), 0x13 (xART, SAVE acquittés), 0x08 (sbio :
#   init, import des catacombes, 0x71 ; aucun match), 0x12 (chaîne de login keybag, 5 trames), PLUS 0x12 TAG 0x22 :
#   3 trames (creer) ou 1 (relire).
#
# RISQUE : trame 0x22 = CLASSE D'ÉCRITURE JAMAIS TESTÉE sur ce SEP : 1er run = GO ALBERT, pour « creer » PUIS pour
#   « relire ». Le login fait avancer l'époque xART comme d'habitude (/var/lib/sepd-epoch, unique, jamais copiée ni
#   restaurée). Un SAVE pendant l'essai n'est pas attendu : il serait persisté puis acquitté comme en service, et
#   l'essai s'arrête, NON CONCLUANT.
#   Ces binaires contiennent aussi le code J44, jamais joué au 2026-12-25 : passer d'abord pending/j44_serve.sh ancien
#   évite de découvrir deux nouveautés à la fois.
#   LIGNE ROUGE SECRET : clé enveloppée, donnée chiffrée et passcode jamais affichés ni dans les journaux.
#
# RÉSULTAT ATTENDU : « VERDICT sepd x2a : RÉUSSI », code 0. Code 10 = refus du SEP, c'est un résultat (table du §6) ;
#   11 = NON CONCLUANT ; 143 = arrêt demandé ; autre = arrêté avant la fin. Un essai par démarrage.
#
# RETOUR ARRIÈRE : rien d'installé, l'enrôlement n'est pas modifié. `sudo systemctl enable sepd.service` puis reboot =
#   service d'origine. /var/lib/sepd-x2 peut rester ; pour refaire « creer », le déplacer à la main : rien n'est écrasé.
#
# ARRÊT : Ctrl-C, SIGTERM ou fermeture du terminal : sepd finit l'écriture xART en cours, éteint le capteur, puis sort. À
#   éviter entre « phase ouverte » et le verdict. Rien ne protège d'un kill -9 ni d'une coupure de courant.
#
# PRÉPARÉ PAR : agent (PC), 2026-12-25. JAMAIS LANCÉ sur le Mac.
#
# Usage :
#   pending/x2a_refkey.sh creer|relire --selftest   # ne touche RIEN (en root : contrôle aussi store, enrôlement, fichiers)
#   sudo pending/x2a_refkey.sh creer|relire         # après un reboot, services désactivés ; 1er run = GO ALBERT
set -euo pipefail
export LC_ALL=C

REPO=/home/albert/Desktop/sep-touchid
J=/home/albert/kbuild/x2a
SUMS=SHA256SUMS.x2a
# À reporter depuis SHA256SUMS.x2a après le build du commit. Le script refuse tant qu'il en manque une.
WANT_KO_SHA=da5017d238226a69694c0ea74c4a1a56510c6b00e455434b26f66b5793929162
WANT_SEPD_SHA=fe8568096b1a8e00981efd3b3cf8d980e8f7f1fb993208bf4ee7ae6fe662eb59
WANT_SKS_SHA=7a7cb9eb30b27332c40c2b5b2fc0055d028d2490306917d30dc18c90d274b5de
WANT_OVL_SHA=b08f754e4c27db9eaf5e87e557435dfb3ae4cd7726c5c22b412e1bbd5703a997
WANT_MESAOVL_SHA=c4a36e52659df3731752f593a9197ee4e91d7e76c137af7403ef00ed3d923379
# Identiques à j44.
WANT_DTBO_SHA=8adbcb089a430fa63718c90a43dd5423afe0d52c8bfd0dc7eab0d60c51119771
WANT_MESADTBO=9ef18640b12c0a17c2f58297cd0ebe3994f711d41dc4994c5199536ace746174
WANT_CALIB_SHA=d5a6117dc8b5482320ab4d86c94148f190a7b08530c6235735636b9abd23ddda
EPOCH=/var/lib/sepd-epoch
ENROLL=/var/lib/sepd-enroll                 # enrôlement ACTUEL (MANIFEST v1)
ENROLL_J44=/var/lib/sepd-enroll-j44
PASSCODE=/etc/sepd/passcode
MANIFEST_HEAD="sepd-enroll v1 uid 1000"
X2=/var/lib/sepd-x2                         # même chemin que sepd (x2::DIR)
CALIB=$J/calib_c12.bin
SOCK=/run/sepd/sock
INSMOD_ARGS="allow_boot=1 allow_xart=1 allow_xart_save_ack=1 allow_sbio=1 allow_sbio_relay=1 sbio_open=1 allow_sbio_params=3 allow_sbio_bio=0 allow_catacomb=1 allow_sbio_match=1 allow_sks=35 bit2_steps=2 match_variant=112 xart_save_policy=2 match_passes=10000"

usage() { echo "usage: $0 creer|relire [--selftest]" >&2; exit 64; }
fail() { echo "REFUS (fail-closed) : $*" >&2; exit 1; }
sha_of() { sha256sum "$1" | cut -d' ' -f1; }

MODE=${1:-}
SELFTEST=0
case "$MODE" in creer) INSMOD_ARGS+=" x2a_mode=1" ;; relire) INSMOD_ARGS+=" x2a_mode=2" ;; *) usage ;; esac
shift
[ "${1:-}" = "--selftest" ] && { SELFTEST=1; shift; }
[ $# -eq 0 ] || usage
X2A_ARGS=(x2a "$MODE" --store "$EPOCH" --calib "$CALIB" --enroll "$ENROLL" --passcode "$PASSCODE")

# ---- validation (AUCUN contact SEP, AUCUNE écriture) ---------------------------------------------------------------
validate_sha_remplis() {
    local v
    for v in WANT_KO_SHA WANT_SEPD_SHA WANT_SKS_SHA WANT_OVL_SHA WANT_MESAOVL_SHA; do
        [[ ${!v} =~ ^[0-9a-f]{64}$ ]] || fail "$v = « ${!v} » : reporter le sha256 de $J/$SUMS dans ce script"
    done
}
validate_bins() {
    local b vm u parms
    for b in sep_native.ko sep_native_ovl.ko sep-native.dtbo mesa_ovl.ko mesa-spi2.dtbo sepd sks_setenv calib_c12.bin; do
        [ -f "$J/$b" ] || fail "$J/$b absent"
        [ "$(grep -cE "^[0-9a-f]{64} [ *]$b\$" "$J/$SUMS")" = 1 ] || fail "$J/$SUMS ne liste pas $b"
    done
    ( cd "$J" && sha256sum --quiet --strict -c "$SUMS" ) || fail "$SUMS : un binaire de $J ne correspond pas"
    [ "$(sha_of "$J/sep_native.ko")" = "$WANT_KO_SHA" ] || fail "sep_native.ko : sha != $WANT_KO_SHA"
    [ "$(sha_of "$J/sepd")" = "$WANT_SEPD_SHA" ] || fail "sepd : sha"
    [ "$(sha_of "$J/sks_setenv")" = "$WANT_SKS_SHA" ] || fail "sks_setenv : sha"
    [ "$(sha_of "$J/sep_native_ovl.ko")" = "$WANT_OVL_SHA" ] || fail "sep_native_ovl.ko : sha"
    [ "$(sha_of "$J/sep-native.dtbo")" = "$WANT_DTBO_SHA" ] || fail "sep-native.dtbo : sha"
    [ "$(sha_of "$J/mesa_ovl.ko")" = "$WANT_MESAOVL_SHA" ] || fail "mesa_ovl.ko : sha"
    [ "$(sha_of "$J/mesa-spi2.dtbo")" = "$WANT_MESADTBO" ] || fail "mesa-spi2.dtbo : sha"
    [ "$(sha_of "$CALIB")" = "$WANT_CALIB_SHA" ] || fail "calibration : sha"
    vm=$(modinfo -F vermagic "$J/sep_native.ko" | cut -d' ' -f1)
    [ "$vm" = "$(uname -r)" ] || fail "vermagic $vm != noyau $(uname -r)"
    parms=$(modinfo -F parm "$J/sep_native.ko")
    grep -q "35 (X2-A) = 34 up to the end of the keybag chain" <<<"$parms" || fail "sep_native.ko sans le niveau allow_sks=35 (X2-A)"
    grep -q "^x2a_mode:" <<<"$parms" || fail "sep_native.ko sans x2a_mode"
    grep -aq "J44 : requêtes portant le passcode effacées de la mémoire du pilote" "$J/sep_native.ko" || fail "sep_native.ko sans l'effacement du passcode (J44)"
    grep -aq "HRLB length neither 0x69 nor 0x7e" "$J/sep_native.ko" || fail "sep_native.ko sans le HRLB 0x7e"
    grep -aq "HRLB length neither 0x69 nor 0x7e" "$J/sepd" || fail "sepd sans le HRLB 0x7e"
    u=$("$J/sepd" x2a 2>&1 || true)
    grep -q "usage: sepd x2a creer|relire --store DIR --calib FILE" <<<"$u" || fail "sepd de $J sans « x2a »"
    grep -aq -- "--native-chain" "$J/sks_setenv" || fail "sks_setenv de $J sans --native-chain"
}
prive() { [ ! -L "$1" ] && [ -f "$1" ] && [ "$(stat -c '%u %a' "$1")" = "0 600" ]; }
# Fichiers de l'essai. Contenu jamais affiché ; deux empreintes (8 premiers octets des sha256) vont au noyau en « relire ».
validate_x2() {
    local n f
    [ ! -L "$X2" ] || fail "$X2 : lien symbolique"
    if [ "$MODE" = creer ]; then
        [ -e "$X2" ] || return 0
        [ "$(stat -c '%u %a %F' "$X2")" = "0 700 directory" ] || fail "$X2 : dossier root 0700 attendu"
        [ -z "$(ls -A "$X2")" ] || fail "$X2 n'est pas vide : rien n'est écrasé, le déplacer à la main d'abord"
        return 0
    fi
    [ "$(stat -c '%u %a %F' "$X2" 2>/dev/null)" = "0 700 directory" ] || fail "$X2 absent ou pas root 0700 : jouer « creer » d'abord"
    for f in rk-1000.bin enc-1000.bin MANIFEST; do prive "$X2/$f" || fail "$X2/$f : fichier root 0600 attendu"; done
    [ "$(head -n 1 "$X2/MANIFEST")" = "sepd-x2 v1 uid 1000" ] || fail "$X2/MANIFEST : version inconnue"
    [ "$(sed -n '2s/^keybag //p' "$X2/MANIFEST")" = "$(sha_of "$ENROLL/keybag-1000.bin")" ] || fail "$X2 a été créé avec un autre keybag"
    for f in rk:rk-1000.bin enc:enc-1000.bin; do
        n=$(sha_of "$X2/${f#*:}")
        grep -qxF "$n  ${f#*:}" "$X2/MANIFEST" || fail "$X2/${f#*:} ne correspond pas au MANIFEST"
        INSMOD_ARGS+=" x2a_${f%%:*}_sha8=0x${n:0:16}"
    done
}
STORE_OK=""
validate_root() {
    local out c f
    [ -d "$EPOCH" ] && [ -f "$EPOCH/journal" ] || fail "$EPOCH n'est pas un store d'époque"
    out=$("$J/sepd" store verify "$EPOCH" 2>&1) || fail "sepd store verify $EPOCH : $out"
    if grep -q "SAVE NOT FINISHED" <<<"$out"; then fail "SAVE xART non soldé dans $EPOCH. Ne rien relancer : décision humaine, docs/store_persistant.md §4"; fi
    grep -q "^OK: files == journal" <<<"$out" || fail "sepd store verify $EPOCH : $out"
    [ -d "$ENROLL" ] && [ ! -L "$ENROLL" ] || fail "$ENROLL absent ou lien symbolique"
    [ "$(stat -c '%u %a' "$ENROLL")" = "0 700" ] || fail "$ENROLL : root 0700 attendu"
    [ -f "$ENROLL/MANIFEST" ] || fail "$ENROLL/MANIFEST absent : pas d'enrôlement utilisable"
    [ "$(head -n 1 "$ENROLL/MANIFEST")" = "$MANIFEST_HEAD" ] || fail "$ENROLL/MANIFEST : « $MANIFEST_HEAD » attendu"
    [ -e "$ENROLL/passcode-refused" ] && fail "$ENROLL/passcode-refused existe : le SEP a refusé ce passcode. Aucun nouvel essai sans décision humaine"
    prive "$PASSCODE" || fail "$PASSCODE : fichier root 0600 attendu"
    # Une catacombe J44 exportée = le SEP a pu sceller le nouvel état : l'enrôlement actuel n'est plus une preuve.
    for f in MANIFEST catacomb_uid_1000.bin catacomb_uid_none.bin prev/catacomb_uid_1000.bin prev/catacomb_uid_none.bin; do
        [ -e "$ENROLL_J44/$f" ] && fail "$ENROLL_J44/$f existe : un enrôlement J44 est allé jusqu'à la finalisation, l'actuel est probablement périmé"
    done
    # Chaîne de login hors ligne (5 trames construites, passées à la porte du noyau). Première ligne seule, par un tube ;
    # la sortie de l'outil n'est jamais recopiée ici.
    c=$(head -n 1 "$PASSCODE" | "$J/sks_setenv" check-chain --native-chain "$ENROLL/keybag-1000.bin" --passcode-stdin --uid 1000 2>&1) \
        || fail "sks_setenv check-chain (hors ligne) en échec ; sortie non affichée"
    [ "$(grep -c "porte OK" <<<"$c")" = 5 ] || fail "chaîne native : 5 trames attendues"
    STORE_OK=$out
    validate_x2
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
    echo "binaires = $J (.ko ${WANT_KO_SHA:0:16}…, sepd ${WANT_SEPD_SHA:0:16}…, sks_setenv ${WANT_SKS_SHA:0:16}…)"
    echo "insmod   = ${INSMOD_ARGS%% x2a_rk_sha8=*}"
    if [ "$MODE" = relire ]; then echo "           + x2a_rk_sha8 et x2a_enc_sha8, lus dans $X2/MANIFEST (non affichés)"; fi
    echo "store    = $EPOCH ; enrôlement = $ENROLL ; passcode = $PASSCODE (jamais affiché) ; essai = $X2"
    if [ "$IS_ROOT" = 1 ]; then
        sed 's/^/           /' <<<"$STORE_OK"
        head -n 2 "$ENROLL/MANIFEST" | sed 's/^/           MANIFEST : /'
    else
        echo "           (store, enrôlement, passcode, $X2 NON vérifiés ici : root requis)"
    fi
}

if [ "$SELFTEST" = 1 ]; then
    echo "=== SELFTEST X2-A $MODE : aucun contact SEP, aucun module chargé, aucun fichier écrit ==="
    show
    if [ -n "$BLOC" ]; then echo "À RÉGLER AVANT (le run réel refuserait) :"; sed 's/^/  - /' <<<"$BLOC"; fi
    echo
    echo "séquence qui SERAIT jouée (root, après reboot ; 1er run de ce mode = GO ALBERT) :"
    echo "  spidev ; insmod sep_native_ovl.ko ; insmod sep_native.ko avec les arguments ci-dessus"
    echo "  sepd ${X2A_ARGS[*]}"
    echo "    xART servi ; sbio : 0x73, 2 passes, 0x6d(-1), 0x6d(1000), 0x71 ; chaîne de login native (5 trames) ; 5 s de calme"
    if [ "$MODE" = creer ]; then
        echo "    EP 0x12 TAG 0x22 : oc (TYPE 8), oe (9), od (10) ; puis écriture de $X2 si les trois sont acceptées"
    else
        echo "    EP 0x12 TAG 0x22 : od (TYPE 8) sur les fichiers de $X2"
    fi
    echo "    arrêt propre de sepd"
    echo "=== SELFTEST OK ==="
    exit 0
fi

# ---- RUN RÉEL (root) -----------------------------------------------------------------------------------------------
[ "$IS_ROOT" = 1 ] || fail "run réel = root requis"
[ -z "$BLOC" ] || fail "rien n'a été touché ; à régler d'abord :"$'\n'"$BLOC"

TS=$(date +%Y%m%d-%H%M%S)
LOG="$REPO/logs/${TS}_x2a-$MODE"
mkdir -p "$LOG"
{ echo "=== X2-A $MODE — $(date -Iseconds)"; show; } | tee "$LOG/stores.txt"
( cd "$J" && sha256sum sep_native.ko sep_native_ovl.ko sep-native.dtbo mesa_ovl.ko mesa-spi2.dtbo sepd sks_setenv calib_c12.bin ) > "$LOG/binaires.sha256"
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
echo "#  sepd x2a $MODE : journal $LOG/sepd.log"
echo "#  Rien à toucher, pas de doigt : le script s'arrête seul après le verdict."
echo "############################################################"
# --- sepd et tee survivent à un signal envoyé à tout le groupe (Ctrl-C, SIGTERM, terminal fermé) ---
# Comme sepd_go.sh : lancé par « & », sepd ignore SIGINT et le script lui envoie SIGTERM ; tee ignore les trois signaux et
# finit quand plus personne n'écrit, donc la fin du journal est gardée.
SEPD=; STOP=0
# shellcheck disable=SC2317  # appelée par trap
arret() { STOP=1; if [ -n "$SEPD" ]; then kill -TERM "$SEPD" 2>/dev/null; fi; }
set +e
trap arret INT TERM HUP
exec 3> >(trap '' TERM HUP; exec tee -i "$LOG/sepd.log"); TEE=$!
"$J/sepd" "${X2A_ARGS[@]}" >&3 2>&1 3>&- &
SEPD=$!
exec 3>&-
[ "$STOP" = 1 ] && arret                                  # signal reçu avant que SEPD soit connu
while kill -0 "$SEPD" 2>/dev/null; do wait "$SEPD"; done  # un signal interrompt wait : on y retourne
wait "$SEPD"; RC=$?
pkill -x sks_setenv 2>/dev/null                           # il écrit aussi dans tee
wait "$TEE"
case "$RC" in
    0)   echo "X2-A $MODE : RÉUSSI."
         if [ "$MODE" = creer ]; then echo "Suite : reboot par Albert, puis « relire » (GO ALBERT)."; fi ;;
    10)  echo "X2-A $MODE : REFUS DU SEP. C'est un résultat : table du §6 de docs/x2_refkey_protocol.md. Ne pas relancer." ;;
    11)  echo "X2-A $MODE : NON CONCLUANT. Ne pas relancer avant d'avoir lu $LOG." ;;
    143) echo "X2-A $MODE : arrêt demandé, essai non terminé." ;;
    *)   echo "X2-A $MODE : arrêté avant la fin (rc=$RC) ; raison dans $LOG." ;;
esac
exit "$RC"
