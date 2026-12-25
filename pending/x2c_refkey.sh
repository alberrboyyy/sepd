#!/usr/bin/env bash
# pending/x2c_refkey.sh — X2-C : un VRAI doigt ouvre-t-il une clé à règle biométrique (cbio) ?
#   (docs/x2c_match_context.md §4 et §5, docs/x2_refkey_protocol.md §14). Calque de pending/x2b_refkey.sh (même init capteur, même
#   enrôlement ACTUEL, même chaîne de login), avec allow_sks=37 et `sepd x2c` : pas de socket, DEUX poses de doigt.
#
# BUT : montrer que la clé K_b s'ouvre après un doigt reconnu, et seulement là. D'abord un doigt NON enregistré, qui doit être
#   refusé et ne rien ouvrir ; puis le doigt enregistré, qui doit ouvrir K_b. Un contexte neuf et l'absence de contexte ne doivent
#   rien ouvrir.
#
# CE QU'ALBERT FAIT : lire l'écran et suivre les lignes « DOIGT ». Rien à poser avant la ligne POSE MAINTENANT.
#   1. un doigt que tu n'as PAS enregistré : le poser à la ligne POSE, le garder 1 à 2 secondes, le retirer à la ligne RETIRE ;
#   2. attendre environ 15 secondes sans rien poser ;
#   3. ton doigt enregistré : même geste. 60 secondes au plus pour chaque pose. Image illisible : reposer LE MÊME doigt.
#
# ENDPOINTS TOUCHÉS : ceux de x2b (boot SEPOS, 0x13, 0x08, chaîne de login 0x12), PLUS :
#   0x08 : lectures 0x33 et 0x36 ; deux passes de match de service, dont le 0x06 fait 0xa7 o au lieu de 0x97 (il nomme un contexte).
#          Jamais de 0x03 : rien ne crée, ne modifie ni ne supprime un doigt ;
#   0x12 : 12 trames TAG 0x22, aucun verify_secret en plus du login ;
#   0x0a (scrd) : 9 mots (INIT, 2 ContextCreate, 4 VerifyPolicy, 2 Externalize).
#
# RISQUE : CLASSE JAMAIS JOUÉE (0x06 avec un contexte et matchFlags 0x89, od après un match) : 1er run = GO ALBERT.
#   Chaque passe fait 2 SAVE xART, persistés puis acquittés comme en service, et un HRLB rangé dans le store.
#   La première passe compte UN refus. La seconde le remet à 0. Si l'essai s'arrête entre les deux, le compteur reste à 1 : un
#   déverrouillage réussi par le service habituel le remet à 0. X2-C refuse de démarrer si le compteur n'est pas à 0.
#   Le login fait avancer l'époque xART comme d'habitude (/var/lib/sepd-epoch, unique, jamais copiée ni restaurée).
#   LIGNE ROUGE SECRET : clés, règle, contextes, gabarit, clair et passcode jamais affichés, ni journalisés, ni rendus par le noyau.
#
# RÉSULTAT ATTENDU : « VERDICT sepd x2c : RÉUSSI », code 0. Code 10 = PISTE MORTE ; 12 = doigt reconnu mais clé refusée ;
#   11 = NON CONCLUANT ; 143 = arrêt demandé ; autre = arrêté avant l'envoi. Durée : environ 2 à 4 min après l'init. Un essai par
#   démarrage.
#
# RETOUR ARRIÈRE : rien d'installé, l'enrôlement n'est pas modifié. `sudo systemctl enable sepd.service` puis reboot =
#   service d'origine.
#
# ARRÊT : Ctrl-C, SIGTERM ou fermeture du terminal : sepd finit l'écriture xART en cours, éteint le capteur, puis sort. À
#   éviter entre « phase ouverte » et le verdict. Rien ne protège d'un kill -9 ni d'une coupure de courant.
#
# PRÉPARÉ PAR : agent driver (PC), 2026-12-25. Joué 2 fois par Albert le 2026-12-26 : NON CONCLUANT, arrêt à la pose 1.
#   Depuis : seul l'affichage a changé, mêmes binaires.
#
# Usage :
#   pending/x2c_refkey.sh --selftest   # ne touche RIEN (en root : contrôle aussi store, compteur de refus et enrôlement)
#   sudo pending/x2c_refkey.sh         # après un reboot, services désactivés ; 1er run = GO ALBERT
set -euo pipefail
export LC_ALL=C

REPO=/home/albert/Desktop/sep-touchid
J=/home/albert/kbuild/x2c
SUMS=SHA256SUMS.x2c
# À reporter depuis SHA256SUMS.x2c après le build du commit. Le script refuse tant qu'il en manque une.
WANT_KO_SHA=77981c98a77aa14851c6e852b4832122d8cde7b45cc9051829d3ffc90acd52dc
WANT_SEPD_SHA=e274032e57d79054249a8b1833394458e43107e78adffcdad021fce2ad103ff9
WANT_SKS_SHA=7356f6297846cffd478299ae920181923bf77e74626a8033d1b033020429223c
WANT_OVL_SHA=b862dcb321b53a21964549bb91230041942f17fde920af3b31cd48c65fb6cde4
WANT_MESAOVL_SHA=f6f18151010fa57cfa4482796581ec0cce1ff3aebfefd0e1357268e46986399d
# Identiques à j44.
WANT_DTBO_SHA=8adbcb089a430fa63718c90a43dd5423afe0d52c8bfd0dc7eab0d60c51119771
WANT_MESADTBO=9ef18640b12c0a17c2f58297cd0ebe3994f711d41dc4994c5199536ace746174
WANT_CALIB_SHA=d5a6117dc8b5482320ab4d86c94148f190a7b08530c6235735636b9abd23ddda
EPOCH=/var/lib/sepd-epoch
ENROLL=/var/lib/sepd-enroll                 # enrôlement ACTUEL (MANIFEST v1)
ENROLL_J44=/var/lib/sepd-enroll-j44
PASSCODE=/etc/sepd/passcode
MANIFEST_HEAD="sepd-enroll v1 uid 1000"
CALIB=$J/calib_c12.bin
SOCK=/run/sepd/sock
INSMOD_ARGS="allow_boot=1 allow_xart=1 allow_xart_save_ack=1 allow_sbio=1 allow_sbio_relay=1 sbio_open=1 allow_sbio_params=3 allow_sbio_bio=0 allow_catacomb=1 allow_sbio_match=1 allow_sks=37 bit2_steps=2 match_variant=112 xart_save_policy=2 match_passes=8"

usage() { echo "usage: $0 [--selftest]" >&2; exit 64; }
fail() { echo "REFUS (fail-closed) : $*" >&2; exit 1; }
sha_of() { sha256sum "$1" | cut -d' ' -f1; }

SELFTEST=0
[ "${1:-}" = "--selftest" ] && { SELFTEST=1; shift; }
[ $# -eq 0 ] || usage
X2C_ARGS=(x2c --store "$EPOCH" --calib "$CALIB" --enroll "$ENROLL" --passcode "$PASSCODE")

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
    grep -q "37 (X2-C, section 14) = 34, but the only match passes" <<<"$parms" || fail "sep_native.ko sans le niveau allow_sks=37 (X2-C)"
    grep -aq "J44 : requêtes portant le passcode effacées de la mémoire du pilote" "$J/sep_native.ko" || fail "sep_native.ko sans l'effacement du passcode (J44)"
    grep -aq "HRLB length neither 0x69 nor 0x7e" "$J/sep_native.ko" || fail "sep_native.ko sans le HRLB 0x7e"
    grep -aq "HRLB length neither 0x69 nor 0x7e" "$J/sepd" || fail "sepd sans le HRLB 0x7e"
    u=$("$J/sepd" x2c 2>&1 || true)
    grep -q "usage: sepd x2c --store DIR --calib FILE" <<<"$u" || fail "sepd de $J sans « x2c »"
    grep -aq -- "--native-chain" "$J/sks_setenv" || fail "sks_setenv de $J sans --native-chain"
}
prive() { [ ! -L "$1" ] && [ -f "$1" ] && [ "$(stat -c '%u %a' "$1")" = "0 600" ]; }
STORE_OK=""
validate_root() {
    local out c f
    [ -d "$EPOCH" ] && [ -f "$EPOCH/journal" ] || fail "$EPOCH n'est pas un store d'époque"
    out=$("$J/sepd" store verify "$EPOCH" 2>&1) || fail "sepd store verify $EPOCH : $out"
    if grep -q "SAVE NOT FINISHED" <<<"$out"; then fail "SAVE xART non soldé dans $EPOCH. Ne rien relancer : décision humaine, docs/store_persistant.md §4"; fi
    grep -q "^OK: files == journal" <<<"$out" || fail "sepd store verify $EPOCH : $out"
    # sepd refait ce contrôle : la première passe coûte un refus, le compteur doit partir de 0. Pas de fichier = 0.
    if [ -e "$EPOCH/failures" ]; then
        [ "$(tr -d '\n' < "$EPOCH/failures")" = "refus=0 grant=0" ] || fail "compteur de refus de sepd pas à 0 ($(tr '\n' ' ' < "$EPOCH/failures")) : déverrouiller une fois avec le doigt enregistré par le service habituel, puis redémarrer"
    fi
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
    echo "binaires = $J (.ko ${WANT_KO_SHA:0:16}…, sepd ${WANT_SEPD_SHA:0:16}…, sks_setenv ${WANT_SKS_SHA:0:16}…)"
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
    echo "=== SELFTEST X2-C : aucun contact SEP, aucun module chargé, aucun fichier écrit ==="
    show
    if [ -n "$BLOC" ]; then echo "À RÉGLER AVANT (le run réel refuserait) :"; sed 's/^/  - /' <<<"$BLOC"; fi
    echo
    echo "séquence qui SERAIT jouée (root, après reboot ; 1er run = GO ALBERT) :"
    echo "  spidev ; insmod sep_native_ovl.ko ; insmod sep_native.ko avec les arguments ci-dessus"
    echo "  sepd ${X2C_ARGS[*]}"
    echo "    xART servi ; sbio : 0x73, 2 passes, 0x6d(-1), 0x6d(1000), 0x71 ; chaîne de login native (5 trames) ; 5 s de calme"
    echo "    24 pas, un essai chacun, arrêt au premier résultat inattendu :"
    echo "      sbio 0x33, 0x36 (uid 1000) ; oc, oe, od K_o ; oc, oe K_b ; contexte C1 (scrd ×4)"
    echo "      POSE 1, un doigt NON enregistré : refus attendu ; VerifyPolicy C1 ; od K_b + C1 refusé ; od K_o + C1 accepté"
    echo "      POSE 2, le doigt enregistré : match attendu ; VerifyPolicy C1 ; od K_b + C1 accepté"
    echo "      contexte neuf C2 (scrd ×3) ; od K_b + C2 refusé ; od K_b seul refusé ; od K_b + C1 et od K_o acceptés"
    echo "    arrêt propre de sepd"
    echo "=== SELFTEST OK ==="
    exit 0
fi

# ---- RUN RÉEL (root) -----------------------------------------------------------------------------------------------
[ "$IS_ROOT" = 1 ] || fail "run réel = root requis"
[ -z "$BLOC" ] || fail "rien n'a été touché ; à régler d'abord :"$'\n'"$BLOC"

TS=$(date +%Y%m%d-%H%M%S)
LOG="$REPO/logs/${TS}_x2c"
mkdir -p "$LOG"
{ echo "=== X2-C — $(date -Iseconds)"; show; } | tee "$LOG/stores.txt"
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
echo "#  sepd x2c : journal $LOG/sepd.log"
echo "#  Ne pose RIEN pour l'instant. L'init prend environ une minute."
echo "#  Pose 1 : un doigt que tu n'as PAS enregistré. Le plus simple : un doigt de l'AUTRE main."
echo "#  Pose 2 : ton doigt enregistré."
echo "#  Pose seulement quand une ligne « DOIGT : POSE MAINTENANT » s'affiche, retire à la ligne RETIRE."
echo "#  Le script s'arrête seul après le verdict."
echo "############################################################"
# --- sepd et tee survivent à un signal envoyé à tout le groupe (Ctrl-C, SIGTERM, terminal fermé) ---
# Comme sepd_go.sh : lancé par « & », sepd ignore SIGINT et le script lui envoie SIGTERM ; tee ignore les trois signaux et
# finit quand plus personne n'écrit, donc la fin du journal est gardée.
SEPD=; STOP=0
# shellcheck disable=SC2317  # appelée par trap
arret() { STOP=1; if [ -n "$SEPD" ]; then kill -TERM "$SEPD" 2>/dev/null; fi; }
set +e
trap arret INT TERM HUP
# L'écran ne montre que les consignes de doigt, les pas et le verdict ; tout le reste est dans le journal. `tee -p` continue
# d'écrire le journal si le terminal est fermé.
exec 3> >(trap '' INT TERM HUP; tee -ip "$LOG/sepd.log" | grep --line-buffered -aE 'DOIGT( [12] sur 2)? :|X2-C #|VERDICT|STOP:|init OK|init en ÉCHEC'); TEE=$!
"$J/sepd" "${X2C_ARGS[@]}" >&3 2>&1 3>&- &
SEPD=$!
exec 3>&-
[ "$STOP" = 1 ] && arret                                  # signal reçu avant que SEPD soit connu
while kill -0 "$SEPD" 2>/dev/null; do wait "$SEPD"; done  # un signal interrompt wait : on y retourne
wait "$SEPD"; RC=$?
pkill -x sks_setenv 2>/dev/null                           # il écrit aussi dans tee
wait "$TEE"
case "$RC" in
    0)   echo "X2-C : RÉUSSI. Le vrai doigt ouvre la clé ; le mauvais doigt, un contexte neuf et l'absence de contexte ne l'ouvrent pas." ;;
    10)  echo "X2-C : PISTE MORTE : la clé s'est ouverte sans vrai doigt. Ne pas relancer." ;;
    12)  echo "X2-C : le doigt est reconnu et le contexte satisfait, mais la clé reste refusée. Ne pas relancer avant d'avoir lu $LOG." ;;
    11)  echo "X2-C : NON CONCLUANT. Ne pas relancer avant d'avoir lu $LOG."
         echo "       Si l'essai s'est arrêté après la pose 1, un déverrouillage par le service habituel remet le compteur de refus à 0." ;;
    143) echo "X2-C : arrêt demandé, essai non terminé." ;;
    *)   echo "X2-C : arrêté avant l'envoi (rc=$RC) ; raison dans $LOG." ;;
esac
exit "$RC"
