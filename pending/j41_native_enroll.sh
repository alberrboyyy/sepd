#!/usr/bin/env bash
# pending/j41_native_enroll.sh — J41 : ENRÔLEMENT COMPLET d'un doigt 100 % natif, puis MATCH dans la même session.
#   = J40 à l'identique jusqu'au 0x03 (init capteur, init catacombe 0x6b/0x2d(-1)/0x6b, chaîne keystore/ACM J38 sur le
#   keybag natif uid 1000 au passcode de TEST J35PRB, SAVE acquittés dans /var/lib/sepd-epoch). Puis, si le 0x03 est
#   accepté (ack 0xfc, VU J40) : poses d'enrôlement jusqu'à ce que le SEP dise « complete », puis au plus 3 passes de
#   match de l'uid 1000, puis un 0x0b. Doc : docs/native_enroll_j41.md. Binaires : ~/kbuild/j41 (SHA256SUMS.j41).
#
# BUT : mesurer (1) si le SEP intègre des poses et déclare l'enrôlement complet sous notre keybag natif, (2) si le
#   gabarit ainsi créé est reconnu par une passe de match token-less dans la même session.
#   Par capture : 0x23, 0x06 (forme Enroll VU), 0x65 (image), 0x07, 0x28, [0x08 si image exploitable], 0x22.
#   Par passe de match : 0x23, 0x06 (forme mk30, uid 1000), 0x65, 0x07, [0x28, 0x09, 0x1f], 0x22. Fin : 0x0b.
#   RIEN n'est exporté ni sauvegardé côté AP : ni 0x6c/0x37 (catacombe), ni 0x54, ni 0x27, ni 0x70/0x71. Le gabarit
#   vit dans le SEP jusqu'au reboot, puis disparaît (question de la persistance : docs/native_enroll_j41.md §5).
#
# RISQUE :
#   - Classes JAMAIS jouées sur matériel : 0x06 forme Enroll, 0x08 handleEnrollment, passe de match d'un uid natif.
#     1er run d'un script neuf => GO ALBERT. Doigt = Albert. Reboot = Albert.
#   - L'époque Linux AVANCE (comme J40) : SAVE persistés PUIS acquittés dans /var/lib/sepd-epoch, au plus 24 (le 25e =
#     arrêt sans ACK). Pas de retour arrière : la copie froide logs/<run>/epoch_froid_avant sert à l'ANALYSE seulement.
#   - Effet sur le service mk30 (match uid 501, catacombe macOS) au boot suivant : INCONNU, comme après J40 (le master
#     xART garde l'état laissé ici). J41 n'écrit AUCUNE catacombe et pas de HRLB (pas de 0x37, pas de 0x70) : ce sont
#     les deux écritures qui, d'après ENR, scellent l'état bio dans xART (docs/native_enroll_j41.md §6).
#   - Au plus 2 refus de match (5 verrouillent la biométrie sous macOS) ; au plus 24 captures.
#   - Uid 501 / keybag macOS jamais touchés ; aucune catacombe macOS lue ni servie.
#
# CONSIGNES POUR ALBERT (session humaine) :
#   1. Juste après un reboot, sans lancer mk30 : sudo pending/j41_native_enroll.sh
#   2. Choisir UN doigt et le garder pour tout le run.
#   3. À chaque « POSE LE DOIGT » : poser le doigt à plat sur le capteur, le laisser jusqu'à « RETIRE LE DOIGT »,
#      puis le lever complètement. Décaler un peu le doigt d'une pose à l'autre (centre, bords).
#   4. Après « ENRÔLEMENT COMPLET » : encore 3 poses au plus du MÊME doigt (« MATCH n/3 »).
#   5. À la fin : coller le bloc « RÉSUMÉ », puis reboot.
#
# RÉSULTAT : dmesg « J41 : PORTE D'ENRÔLEMENT OUVERTE », « J41 : 0x08 POSE INTÉGRÉE n°k », « J41 : ENRÔLEMENT COMPLET »,
#   « J41 : VERDICT passe de match k : Match { uid: 1000 } », « J41 : 0x0b — session close ». sbiod : « J41 BILAN ».
#   Lecture : docs/native_enroll_j41.md §8.
#
# Usage :
#   pending/j41_native_enroll.sh --selftest     # ne touche RIEN
#   sudo pending/j41_native_enroll.sh           # juste après un reboot, sans mk30, service désactivé ; go Albert
set -euo pipefail

REPO=/home/albert/Desktop/sep-touchid
J=/home/albert/kbuild/j41
WANT_KO_SHA=2a86ecd7a9b336830d06c65a55e6f4ee10d18bf3570374133365c0e2eba3bf1f
WANT_SKS_SHA=096d3d80573692aee0226f28a8f48c1d081b154646a323e76cbdd537778dbdde    # = J39/J40
WANT_SBIOD_SHA=a881c79d9c15cea03ba902cf886cba19c6ee59a9557d87da173c8a2400aa33dc  # J41 (enroll-j41)
WANT_SEPD_SHA=c90577e97a766c67fa15dea51aeb11977667b4697fa96a364aa94764d820ed0b   # = mk30
WANT_OVL_SHA=c6e39be2a04028bc8eb5aa2175ae7ce5052c961ee42a6040d378a6d435010309    # = mk30
WANT_DTBO_SHA=8adbcb089a430fa63718c90a43dd5423afe0d52c8bfd0dc7eab0d60c51119771   # = mk30
WANT_CALIB_SHA=d5a6117dc8b5482320ab4d86c94148f190a7b08530c6235735636b9abd23ddda  # = mk30
WANT_MESAOVL_SHA=a3c7863a6d0b8534266d5f218bdedac0d2f54f4e99ad4f1839f1d726777a9bf4 # = mk30
WANT_MESADTBO_SHA=9ef18640b12c0a17c2f58297cd0ebe3994f711d41dc4994c5199536ace746174 # = mk30
EPOCH=/var/lib/sepd-epoch           # store de PRODUCTION : SERVI et ÉCRIT (SAVE acquittés) par sepd
UID_VAL=1000                        # keybag natif uid 1000 (= J35-J39), jamais 501 ; = uid du ContextCreate
HANDLE_Y=1                          # = J35
CALIB=$J/calib_c12.bin
SBIOD_MAX_S=1500                    # 2 passes + chaîne (~1 min) + 24 poses x 30 s + 3 passes
LISTEN_S=10                         # écoute après le 0x0b final (SAVE toujours servis/acquittés)
QUIET_S=5                           # calme EP 0x13 exigé avant d'arrêter sepd (comme mk28/mk29)
QUIET_MAX_S=40
INSMOD_ARGS="allow_boot=1 allow_xart=1 allow_xart_save_ack=1 xart_save_policy=2 allow_sbio=1 allow_sbio_relay=1 sbio_open=1 allow_sbio_params=3 allow_sbio_bio=3 allow_catacomb=0 allow_sbio_match=0 allow_sks=32"

SELFTEST=0
[ "${1:-}" = "--selftest" ] && { SELFTEST=1; shift; }
[ $# -eq 0 ] || { echo "usage: $0 [--selftest]"; exit 64; }
fail() { echo "REFUS (fail-closed) : $*" >&2; exit 1; }
sha_of() { sha256sum "$1" | cut -d' ' -f1; }
manifest() { ( cd "$1" && find . -type f -print0 | sort -z | xargs -0 -r sha256sum ); }
gen_of() { sed -n 's/.* generation \([0-9]*\) .*/\1/p' <<<"$1" | head -n 1; }

# ---- validation (AUCUN contact SEP, AUCUNE écriture) ---------------------------------------------------------------
validate_bins() {
    for b in sep_native.ko sks_setenv sbiod sepd sep_native_ovl.ko sep-native.dtbo calib_c12.bin mesa_ovl.ko mesa-spi2.dtbo SHA256SUMS.j41; do
        [ -e "$J/$b" ] || fail "$J/$b absent"
    done
    ( cd "$J" && sha256sum --quiet -c SHA256SUMS.j41 ) || fail "SHA256SUMS.j41 : un binaire de $J ne correspond pas"
    [ "$(sha_of "$J/sep_native.ko")" = "$WANT_KO_SHA" ] || fail "sep_native.ko : sha != $WANT_KO_SHA"
    [ "$(sha_of "$J/sks_setenv")" = "$WANT_SKS_SHA" ] || fail "sks_setenv : sha != $WANT_SKS_SHA (celui de J39/J40)"
    [ "$(sha_of "$J/sbiod")" = "$WANT_SBIOD_SHA" ] || fail "sbiod : sha != $WANT_SBIOD_SHA (J41)"
    [ "$(sha_of "$J/sepd")" = "$WANT_SEPD_SHA" ] || fail "sepd : sha != $WANT_SEPD_SHA (celui de mk30)"
    [ "$(sha_of "$J/sep_native_ovl.ko")" = "$WANT_OVL_SHA" ] || fail "sep_native_ovl.ko : sha"
    [ "$(sha_of "$J/sep-native.dtbo")" = "$WANT_DTBO_SHA" ] || fail "sep-native.dtbo : sha"
    [ "$(sha_of "$CALIB")" = "$WANT_CALIB_SHA" ] || fail "calibration : sha"
    [ "$(sha_of "$J/mesa_ovl.ko")" = "$WANT_MESAOVL_SHA" ] || fail "mesa_ovl.ko : sha"
    [ "$(sha_of "$J/mesa-spi2.dtbo")" = "$WANT_MESADTBO_SHA" ] || fail "mesa-spi2.dtbo : sha"
    local vm; vm=$(modinfo -F vermagic "$J/sep_native.ko" | cut -d' ' -f1)
    [ "$vm" = "$(uname -r)" ] || fail "vermagic $vm != noyau $(uname -r)"
    modinfo -F parm "$J/sep_native.ko" | grep -q "32 (J41, docs/native_enroll_j41.md)" || fail "sep_native.ko sans le niveau allow_sks=32 (J41)"
    modinfo -F parm "$J/sep_native.ko" | grep -q "3 (J36, needs allow_sks=27, 28, 29, 30, 31 or 32" || fail "sep_native.ko sans le bio level 3 admis à 32"
    grep -aq "allow_sks=31 (J40) et 32 (J41) exigent allow_xart_save_ack=1 et xart_save_policy=2" "$J/sep_native.ko" || fail "sep_native.ko sans la garde save_ack=1 / policy 2 du niveau 32"
    grep -aq "J41 : PORTE D'ENRÔLEMENT OUVERTE" "$J/sep_native.ko" || fail "sep_native.ko sans la porte d'enrôlement J41"
    grep -aq "J41_MAX_SAVES = 24" "$J/sep_native.ko" || fail "sep_native.ko sans le budget de SAVE J41"
    grep -aq "J41 : 0x23 REFUSÉ, rien envoyé" "$J/sep_native.ko" || fail "sep_native.ko sans le refus sans Halted du 0x23 J41"
    grep -aq "J40 : FENÊTRE D'ACK OUVERTE" "$J/sep_native.ko" || fail "sep_native.ko sans la fenêtre d'ACK J40"
    grep -aq "J40 : SAVE xART reçu AVANT le verify_secret 0x7c PARAM 0" "$J/sep_native.ko" || fail "sep_native.ko sans l'arrêt sur SAVE précoce J40"
    grep -aq "J40 : budget de SAVE atteint" "$J/sep_native.ko" || fail "sep_native.ko sans le budget J40"
    grep -aq "VERDICT sbio J39 init catacombe" "$J/sep_native.ko" || fail "sep_native.ko sans l'init catacombe J39"
    grep -aq "B12 CAVIARDÉ" "$J/sep_native.ko" || fail "sep_native.ko sans caviardage B12"
    grep -aq "B0a CAVIARDÉ" "$J/sep_native.ko" || fail "sep_native.ko sans caviardage B0a (handle scrd)"
    J38_CHECK=$("$J/sks_setenv" check-j38 --enroll-gate-j38 --uid "$UID_VAL" --handle-y "$HANDLE_Y" 2>&1) || fail "sks_setenv check-j38 (hors ligne) : $J38_CHECK"
    grep -q "mot 0x00000000000c010a (EP 0x0a, TAG 1" <<<"$J38_CHECK" || fail "mot scrd ContextCreate != enveloppe macOS TAG 1"
    if "$J/sks_setenv" check-j38 --enroll-gate-j38 --account albert >/dev/null 2>&1; then fail "sks_setenv accepte --account en mode J38"; fi
    local u; u=$("$J/sbiod" 2>&1 || true)
    grep -q "enroll-j41" <<<"$u" || fail "sbiod de $J ne connaît pas --upto enroll-j41"
    grep -aq "J41 BILAN" "$J/sbiod" || fail "sbiod de $J sans le bilan J41"
    u=$("$J/sepd" --bogus 2>&1 || true)
    grep -q "usage: sepd \[--store DIR\]" <<<"$u" || fail "sepd de $J sans le mode xART simple (--store/--os-uuid-file/--dev)"
    grep -aq "EPOCH store (journal)" "$J/sepd" || fail "sepd de $J sans le store d'époque"
    grep -aq "SAVE PERSISTED" "$J/sepd" || fail "sepd de $J sans persistance avant ACK"
}
STORE_OK=""
validate_epoch() {
    [ -d "$EPOCH" ] || fail "$EPOCH absent"
    [ -f "$EPOCH/journal" ] || fail "$EPOCH sans journal : pas un store d'époque (sepd store init d'abord, via mk30)"
    local out; out=$("$J/sepd" store verify "$EPOCH" 2>&1) || fail "sepd store verify $EPOCH : $out"
    grep -q "SAVE NOT FINISHED" <<<"$out" && fail "$EPOCH a un SAVE non terminé : relancer d'abord le service (mk30) pour le résoudre"
    grep -q "^OK: files == journal" <<<"$out" || fail "sepd store verify $EPOCH sans « OK: files == journal » : $out"
    [ -s "$EPOCH/os_uuid" ] || fail "$EPOCH/os_uuid absent"
    STORE_OK=$out
}
validate_bins
CAN_READ_EPOCH=0; [ "$(id -u)" = 0 ] && CAN_READ_EPOCH=1
[ "$CAN_READ_EPOCH" = 1 ] && validate_epoch

show() {
    echo "binaires = $J (.ko ${WANT_KO_SHA:0:16}… et sbiod = J41 ; sks_setenv = J39/J40 ; sepd/overlays/calib = mk30)"
    echo "insmod   = $INSMOD_ARGS"
    echo "ACK      = fenêtre J40 : fermée jusqu'au verify_secret 0x7c PARAM 0 (avant = arrêt sans ACK) ; au plus 24 SAVE acquittés (25e = arrêt sans ACK) ; persistance AVANT ACK"
    if [ "$CAN_READ_EPOCH" = 1 ]; then
        echo "store    = $EPOCH (PRODUCTION, servi ET écrit) vérifié :"; sed 's/^/           /' <<<"$STORE_OK"
    else
        echo "store    = $EPOCH NON vérifié ici (root requis, 0700) ; le run réel le vérifie avant tout"
    fi
}

if [ "$SELFTEST" = 1 ]; then
    echo "=== SELFTEST J41 : aucun contact SEP, aucun module chargé, aucun fichier écrit ==="
    show
    echo
    echo "séquence qui SERAIT jouée (root, après GO ALBERT, juste après un reboot, DOIGT D'ALBERT) :"
    echo "  sepd store verify $EPOCH (refus si SAVE non terminé) ; manifeste sha256 avant ; copie FROIDE -> <LOG>/epoch_froid_avant (analyse, PAS rollback)"
    echo "  spidev capteur (mesa_ovl) ; insmod sep_native_ovl.ko ; insmod sep_native.ko $INSMOD_ARGS"
    echo "  sepd --store $EPOCH --os-uuid-file $EPOCH/os_uuid --dev /dev/sep_native   (store de PRODUCTION, aucune copie)"
    echo "  sks_setenv run --enroll-gate-j38 --uid $UID_VAL --handle-y $HANDLE_Y --dev /dev/sep_sks --wait-s 400 --cpx 2"
    echo "  sbiod run --upto enroll-j41 --calib $CALIB --dev /dev/sep_sbio   (sortie EN DIRECT : consignes de pose)"
    echo "  => 0x73, 2 passes ; 0x6b, 0x2d(ff ff ff ff), 0x6b ; chaîne J38 : ... verify_secret 0x7c ; SI PARAM 0 : FENÊTRE D'ACK OUVERTE,"
    echo "     SAVE master (~110 ms) persisté PUIS acquitté ; scrd ContextCreate, VerifyPolicy/Externalize, 0x8c, VerifyPolicy/Externalize ;"
    echo "     tous les SAVE acquittés (attente <= 2,5 s) ; UN 0x03 (uid 1000, handle scrd) ; SI ack 0xfc :"
    echo "     poses : 0x23 0x06(Enroll) 0x65 0x07 0x28 [0x08] 0x22, jusqu'à « complete » (24 captures max) ;"
    echo "     puis au plus 3 passes : 0x23 0x06(mk30, uid 1000) 0x65 0x07 [0x28 0x09 0x1f] 0x22 (2 refus max) ; puis 0x0b"
    echo "     jamais 0x27 / 0x6c / 0x37 / 0x54 / 0x70 / 0x71 / 0x6d : rien d'exporté ni sauvegardé côté AP"
    echo "  écoute ${LISTEN_S} s (SAVE servis/acquittés), calme EP 0x13 ${QUIET_S} s (max ${QUIET_MAX_S} s), arrêt de sepd"
    echo "  sepd store verify (génération avant -> après), manifeste après, copie FROIDE -> <LOG>/epoch_froid_apres"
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
LOG="$REPO/logs/${TS}_j41-native-enroll"
mkdir -p "$LOG"
{ echo "=== J41 — $(date -Iseconds)"; show; } | tee "$LOG/stores.txt"
( cd "$J" && sha256sum sep_native.ko sks_setenv sbiod sepd sep_native_ovl.ko sep-native.dtbo calib_c12.bin mesa_ovl.ko mesa-spi2.dtbo ) > "$LOG/binaires.sha256"
GEN_AVANT=$(gen_of "$STORE_OK")
manifest "$EPOCH" > "$LOG/epoch_avant.sha256"
# Copie FROIDE (sepd arrêté, SEP non chargé) pour l'ANALYSE seulement. Ne JAMAIS la resservir : après un ACK elle est
# périmée (époque en retard sur le compteur du SEP). Données scellées de l'appareil : root 0700, jamais versionnées.
cp -a "$EPOCH" "$LOG/epoch_froid_avant"
chmod 700 "$LOG/epoch_froid_avant"
[ "$(manifest "$LOG/epoch_froid_avant")" = "$(cat "$LOG/epoch_avant.sha256")" ] || fail "copie froide != $EPOCH (rien envoyé au SEP)"
echo "génération avant = $GEN_AVANT ; copie froide (ANALYSE, pas rollback) = $LOG/epoch_froid_avant" | tee -a "$LOG/stores.txt"

SEPD_PID=""
# Calme de l'EP 0x13 : sepd.log ne bouge plus pendant QUIET_S s, et sa dernière ligne n'est ni une requête sans réponse
# (« < seq ») ni un SAVE persisté pas encore basculé (« SAVE PERSISTED » sans « switched » après). Puis arrêt de sepd :
# un SAVE émis APRÈS n'est ni acquitté ni persisté, le store reste l'image de la dernière époque acquittée.
stop_sepd() {
    [ -n "$SEPD_PID" ] || return 0
    kill -0 "$SEPD_PID" 2>/dev/null || { SEPD_PID=""; return 0; }
    local quiet=0 last=-1 sz i tl
    for i in $(seq 1 "$QUIET_MAX_S"); do
        sz=$(stat -c %s "$LOG/sepd.log" 2>/dev/null || echo 0)
        tl=$(tail -n 1 "$LOG/sepd.log" 2>/dev/null || true)
        if [ "$sz" = "$last" ] && ! grep -q " < seq \|SAVE PERSISTED" <<<"$tl"; then quiet=$((quiet + 1)); else quiet=0; fi
        last=$sz
        [ "$quiet" -ge "$QUIET_S" ] && break
        kill -0 "$SEPD_PID" 2>/dev/null || break
        sleep 1
    done
    tl=$(tail -n 1 "$LOG/sepd.log" 2>/dev/null || true)
    if grep -q " < seq \|SAVE PERSISTED" <<<"$tl"; then
        echo "!!! sepd arrêté sans calme EP 0x13 après ${QUIET_MAX_S} s (dernière ligne : ${tl:0:160}) : le prochain démarrage résoudra le SAVE ouvert (journal)" | tee -a "$LOG/stores.txt"
    else
        echo "sepd : calme EP 0x13 (${quiet} s) — arrêt" | tee -a "$LOG/stores.txt"
    fi
    kill -TERM "$SEPD_PID" 2>/dev/null; wait "$SEPD_PID" 2>/dev/null
    SEPD_PID=""
}

cleanup() {
    set +e
    pkill -x sbiod 2>/dev/null; pkill -x sks_setenv 2>/dev/null
    stop_sepd
    journalctl -k -b -o short-precise --no-pager | grep sep_native > "$LOG/kernel.log" 2>/dev/null
    local out; out=$("$J/sepd" store verify "$EPOCH" 2>&1); local vrc=$?
    echo "$out" > "$LOG/store_apres.txt"
    manifest "$EPOCH" > "$LOG/epoch_apres.sha256"
    if [ ! -e "$LOG/epoch_froid_apres" ]; then cp -a "$EPOCH" "$LOG/epoch_froid_apres"; chmod 700 "$LOG/epoch_froid_apres"; fi
    local ga; ga=$(gen_of "$out")
    echo "store $EPOCH : génération $GEN_AVANT -> ${ga:-?} ; sepd store verify rc=$vrc ($(grep -E "^OK|^NOT OK|SAVE NOT FINISHED" <<<"$out" | tr '\n' ' '))" | tee -a "$LOG/stores.txt"
    echo "journal du store, lignes ajoutées pendant J41 :" | tee -a "$LOG/stores.txt"
    diff <(cut -c1-400 "$LOG/epoch_froid_avant/journal") <(cut -c1-400 "$EPOCH/journal") | sed -n 's/^> /  /p' | tee -a "$LOG/stores.txt"
    echo "journaux : $LOG. SEP chargé : reboot (Albert) avant tout autre run. Le service (mk30) repartira de ce store AVANCÉ."
}
trap cleanup EXIT

# --- capteur (spidev) AVANT tout contact SEP — comme mk29/mk30/J39 ---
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

# Dernier contrôle du store juste avant le SEP (rien n'a pu l'écrire depuis la copie froide).
[ "$(manifest "$EPOCH")" = "$(cat "$LOG/epoch_avant.sha256")" ] || fail "$EPOCH a changé depuis la copie froide (rien envoyé au SEP)"

# --- SEP ---
cp "$J/sep-native.dtbo" /lib/firmware/sep-native.dtbo
insmod "$J/sep_native_ovl.ko"
insmod "$J/sep_native.ko" $INSMOD_ARGS &
for i in $(seq 1 300); do [ -e /dev/sep_native ] && break; sleep 0.1; done
[ -e /dev/sep_native ] || fail "boot SEPOS / probe échoué (voir dmesg)"
# sepd sur le store de PRODUCTION (store d'époque : intent -> .next -> réponse au noyau (ACK) -> bascule -> acked).
"$J/sepd" --store "$EPOCH" --os-uuid-file "$EPOCH/os_uuid" --dev /dev/sep_native 2> "$LOG/sepd.log" &
SEPD_PID=$!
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
    echo "=== ~1 min d'init capteur et keystore, puis suis les consignes « POSE LE DOIGT » / « RETIRE LE DOIGT » ==="
    timeout --foreground -s TERM "$SBIOD_MAX_S" "$J/sbiod" run --upto enroll-j41 --calib "$CALIB" --dev /dev/sep_sbio --log "$LOG/sbiod.log" 2>&1 \
        | tee "$LOG/sbiod_run.out" | grep --line-buffered -E ">>>>>>>>>>|RETIRE LE DOIGT|J41 (CAPTURE|PASSE|BILAN|:)|SEP< 0x03|VERDICT"
    SBIOD_RC=${PIPESTATUS[0]}
fi
wait "$SKS_PID" 2>/dev/null; SE=$?
echo "écoute ${LISTEN_S} s après la fin de sbiod (SAVE toujours servis et acquittés par sepd)…"
sleep "$LISTEN_S"
stop_sepd
set -e
sleep 1
journalctl -k -b -o short-precise --no-pager | grep sep_native > "$LOG/kernel.log" 2>/dev/null || true

echo "======================== RÉSUMÉ ========================"
echo "sks_setenv rc=$SE (0 = une mesure LUE ; 1 = chaîne incomplète) ; sbiod rc=$SBIOD_RC (0 = enrôlement complet ; 1 = pas complet / arrêt ; 124 = filet de temps)"
grep -E "VERDICT|J38" "$LOG/sks_j38.out" 2>/dev/null || true
echo "--- noyau : fenêtre d'ACK, SAVE, verify_secret, scrd, 0x03, enrôlement, match ---"
grep -E "J41 :|J40 :|J39 :|VERDICT sbio J39|VERDICT sks verify_secret|VERDICT scrd|scrd ContextCreate|SAVE xART REÇU|SAVE acquitté #[0-9]+/|VERDICT sbio 0x03|J37 :|E-ENROLL-START|SAVE xART DIFFÉRÉ|HALTED|raison du Halted|sbio écoute : mot spontané" "$LOG/kernel.log" 2>/dev/null | cut -c1-260 | sed 's/^/  /' || true
echo "--- sbiod ---"
grep -hE "J39 :|SEP< 0x03|J41 (CAPTURE|PASSE|BILAN)|VERDICT|STOP" "$LOG/sbiod_run.out" 2>/dev/null | cut -c1-300 | sed 's/^/  /' || true
echo "--- xART (sepd, store de production) ---"
grep -hE "EPOCH store|SAVE PERSISTED|switched|STOP" "$LOG/sepd.log" 2>/dev/null | cut -c15-260 | sed 's/^/  /' || true
echo "LECTURE : docs/native_enroll_j41.md §8. Reboot (Albert) avant tout autre run ; mk30 repart du store avancé."
echo "========================================================"
