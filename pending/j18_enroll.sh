#!/usr/bin/env bash
# ⚠️ CE RUN (J18) = SONDE D'ENRÔLEMENT, AVEC DOIGT (session humaine). Il part de l'état J17 (identité keybag + capteur
#       initialisé, PRÊT POUR L'ENRÔLEMENT) et ajoute, dans le MÊME boot, l'unique `0x03` commandStartEnroll (J6a) PUIS
#       une écoute de 90 s pendant laquelle Albert pose/retire le doigt (sbiod `--upto enroll-start`).
# ⚠️ CE N'EST PAS UN ENRÔLEMENT COMPLET. Le pilotage réel de l'enrôlement (boucle macOS `0x23 0x06 0x65×2 0x07 0x28 0x08
#       handleEnrollment` ×7, export gabarit 0x6c « LTFC », liaison keybag `copy_keybag_uuid`+`kc_wrap`) est
#       INATTEIGNABLE nativement aujourd'hui : la charge `0x06` (`_lastImageProcessingParams`, nonce par verrou lié au
#       keybag) et la charge `0x28` (`cacheCaptureData`) sont INCONNUES (jamais caractérisées, non reproductibles — cf.
#       `docs/messages.md` §B/§C-bis, §J18 de `docs/sks_native_plan.md`, `driver/rust/sep-proto/src/bio.rs`). La porte
#       noyau ne les émet JAMAIS (fail-closed). De plus, le `0x03` lui-même est ABSENT du fil d'enrôlement macOS réel
#       (§8.1) : c'est une SONDE (charge devinée, 68 o à zéro), pas une étape fidèle.
# BUT (ce que J18 TRANCHE) : (a) avec un keybag utilisateur présent (J17), le SEP répond-il différemment au `0x03` qu'en
#       J6a (qui n'avait pas de keybag) ? (b) pendant l'écoute, un doigt posé provoque-t-il une activité SEP (mot
#       spontané, notification) ou seulement l'IRQ 195 du capteur, SANS que le SEP pilote rien (= l'enrôlement n'est pas
#       armé par le seul 0x03) ? Ces deux réponses orientent l'étape suivante (reverse de ce qui ARME le mode enroll +
#       de la charge 0x06), SANS inventer d'octets.
# ENDPOINTS TOUCHÉS : identiques à J17 (0xFF/0xFE boot, 0x00 CNTL, 0x13 xART/sepd, 0x12 identité getcap..make_system,
#       0x08 : 0x73 + liste blanche params=3 jusqu'à la 2e passe) PLUS, en fin de relais, UN `0x03` (EP 0x08) puis
#       écoute seule (aucun autre envoi : ni 0x06 ni 0x23 ni 0x65 ni 0x08 ni EP 0x12). Paramètres : allow_sks=9 +
#       allow_sbio_relay=1 + allow_sbio_params=3 + allow_sbio_bio=1.
# CLASSE / RISQUE : ÉCRITURE SEP, CLASSE NEUVE (combinaison identité + capteur + sonde enrôlement JAMAIS testée ; 0x03
#       avec un keybag présent + DOIGT) → **1er run = « go » explicite d'Albert REQUIS + SESSION HUMAINE** (doigt).
#       make_system (identité) déclenche vraisemblablement des SAVE xART (persistance, classe gérée par xart_gate) =
#       vraie écriture SEP ; le 0x03 pourrait en déclencher d'autres. ⚠️ Au pire : Touch ID macOS + FileVault cassés
#       (macOS SACRIFIABLE, Albert 2026-11-22 ; DFU + ré-enrôlement), SEP figé/panique jusqu'au reboot (un `reboot`
#       Linux normal remet SEPOS en ROM, VU n=7 ; power-cycle = Albert). Filet : alarm_p5.img + backup perso + DFU.
#       Fail-closed à la 1re incohérence (A12/trame relue ≠ requête → Halted). Capteur éteint (gpio0 196 = 0) en sortie.
#       ⚠️ SERVICE : AVANT ce run : `touch /etc/sep-touchid/disabled` puis `reboot`. APRÈS : vérifier la divergence du
#       store (fin du script), décision d'Albert, `rm /etc/sep-touchid/disabled`, reboot. Refuse si le service est
#       actif, si sepd/sbiod tourne, ou si STORE = /var/lib/sepd.
# PROTOCOLE DOIGT : cf. `docs/hypotheses.md` « EXPÉRIENCE HUMAINE — sonde d'enrôlement J18 ». sbiod affiche des invites
#       horodatées (« POSEZ LE DOIGT » à t+5 s, « RETIREZ » à t+15 s, etc., 9 invites sur 90 s). Albert suit les invites.
# RÉSULTAT ATTENDU :
#   * identité + capteur : comme J17 (keybag system + capteur au repos) ;
#   * sonde : dmesg « sbio E-ENROLL-START : envoi du 0x03 … » puis sbiod « VERDICT : E-ENROLL-START : réponse au 0x03 =
#     … ; écoute : N mot(s) sbio … ; IRQ 195 : M montée(s) … » ; rc 0 si l'écoute est allée à son terme sans Halted.
#   REFUS possibles (à trancher) : identité REFUS (cf. J16/J17) ; relais Halted sur 7.3.7 ; 0x03 provoque un Halted SEP.
# PRÉPARÉ PAR : agent driver (session ALARM), 2026-12-06 (J18, sonde d'enrôlement). JAMAIS LANCÉ.
#
# Usage (root, boot normal SANS le service : /etc/sep-touchid/disabled présent, puis reboot) :
#   [ACCOUNT=albert] [UID_VAL=1000] [HANDLE_Y=1] pending/j18_enroll.sh [STORE]
#   Défauts J15/J16/J17 gagnants : compte « albert » (5..8 o), uid 1000, handle_y 1. PAS de --uuid.
#   STORE = store chaîné d'un seal frais réussi (défaut /var/lib/sepd-run-20261122-230441).
# Binaires attendus ($J18 = /home/albert/kbuild/j18) — recompilés sur ALARM (sep_native.ko : garde J18 levée =
#   allow_sks=9 + allow_sbio_relay=1 + allow_sbio_params=3 + allow_sbio_bio=1 autorisés ensemble ; sks_setenv `run
#   --identity` ; sbiod `run --upto enroll-start` ; mesa_ovl.ko + mesa-spi2.dtbo ; calib_0x5b.bin par `sbiod
#   calib-prepare`), puis REMPLIR les sha256 (REMPLIR_APRES_BUILD_ALARM = ce script REFUSE de tourner) :
set -euo pipefail
J18=${J18:-/home/albert/kbuild/j18}
REPO=$(cd "$(dirname "$0")/.." && pwd)
SERVICE_STORE=/var/lib/sepd
BIOSENSOR=spi@39b108000/biosensor@0
# calibration 0x5b (capturée c12) : fabriquée depuis traces/ si absente, sha256 toujours revérifiée (comme j17).
C12=$REPO/traces/20261108-032454_c12-boot-ho/sep.log.ool
CALIB=$J18/calib_0x5b.bin
CALIB_SHA=d5a6117dc8b5482320ab4d86c94148f190a7b08530c6235735636b9abd23ddda

# --- sha256 des binaires relus (À REMPLIR après le build ALARM ; sinon REFUS) --------------------------------------
WANT_KO=REMPLIR_APRES_BUILD_ALARM          # sep_native.ko (J18 : garde levée, allow_sks=9 + relais + params=3 + allow_sbio_bio=1)
WANT_SKS=REMPLIR_APRES_BUILD_ALARM         # sks_setenv (run --identity)
WANT_SEPD=REMPLIR_APRES_BUILD_ALARM        # sepd (source inchangée depuis J5..J17)
WANT_SBIOD=REMPLIR_APRES_BUILD_ALARM       # sbiod (run --upto enroll-start)
WANT_OVL=REMPLIR_APRES_BUILD_ALARM         # sep_native_ovl.ko
WANT_DTBO=REMPLIR_APRES_BUILD_ALARM        # sep-native.dtbo
WANT_MESA=REMPLIR_APRES_BUILD_ALARM        # mesa_ovl.ko
WANT_MESADTBO=REMPLIR_APRES_BUILD_ALARM    # mesa-spi2.dtbo

# --- valeurs userland (identité) -----------------------------------------------------------------------------------
ACCOUNT=${ACCOUNT:-albert}
UID_VAL=${UID_VAL:-1000}
HANDLE_Y=${HANDLE_Y:-1}
STORE=""
while [ $# -gt 0 ]; do
  case "$1" in
    --account)  ACCOUNT=$2; shift 2 ;;
    --uid)      UID_VAL=$2; shift 2 ;;
    --handle-y) HANDLE_Y=$2; shift 2 ;;
    --*)        echo "argument inconnu : $1"; exit 2 ;;
    *)          [ -z "$STORE" ] && { STORE=$1; shift; } || { echo "argument en trop : $1"; exit 2; } ;;
  esac
done
STORE=${STORE:-/var/lib/sepd-run-20261122-230441}

die() { echo "STOP : $*" >&2; exit 1; }
[ "$(id -u)" = 0 ] || die "à lancer en root"
# Garde « go d'Albert » : les sha256 DOIVENT avoir été remplis après la compilation ALARM.
for v in WANT_KO WANT_SKS WANT_SEPD WANT_SBIOD WANT_OVL WANT_DTBO WANT_MESA WANT_MESADTBO; do
  [ "${!v}" != REMPLIR_APRES_BUILD_ALARM ] \
    || die "recompiler sur ALARM (sep_native.ko garde J18 levée + sks_setenv + sbiod enroll-start + mesa + dtbo) puis remplir $v (sha256). Classe combinée neuve + DOIGT : 1er run = go explicite d'Albert + session humaine."
done
# Nom de compte : non vide, 5..8 octets (trame fixe 0x78).
[ -n "$ACCOUNT" ] || die "ACCOUNT vide"
alen=${#ACCOUNT}
{ [ "$alen" -ge 5 ] && [ "$alen" -le 8 ]; } || die "ACCOUNT='$ACCOUNT' fait $alen octets : doit faire 5..8 (trame 0x78)"
[ -n "$UID_VAL" ] || die "UID_VAL vide : fournir UID_VAL=<u32>"

want() { [ "$(sha256sum "$J18/$1" | cut -d' ' -f1)" = "$2" ] || die "$J18/$1 n'est pas le binaire relu (sha256)"; }
want sep_native.ko     "$WANT_KO"
want sks_setenv        "$WANT_SKS"
want sepd              "$WANT_SEPD"
want sbiod             "$WANT_SBIOD"
want sep_native_ovl.ko "$WANT_OVL"
want sep-native.dtbo   "$WANT_DTBO"
want mesa_ovl.ko       "$WANT_MESA"
want mesa-spi2.dtbo    "$WANT_MESADTBO"
# Le module doit porter les quatre paramètres de J18.
PARM=$(modinfo -F parm "$J18/sep_native.ko")
grep -q "^allow_sks:" <<<"$PARM" || die "$J18/sep_native.ko sans allow_sks"
grep -q "^allow_sbio_relay:" <<<"$PARM" || die "$J18/sep_native.ko sans allow_sbio_relay"
grep -q "^allow_sbio_params:.*3 = " <<<"$PARM" || die "$J18/sep_native.ko sans allow_sbio_params niveau 3"
grep -q "^allow_sbio_bio:" <<<"$PARM" || die "$J18/sep_native.ko sans allow_sbio_bio"
grep -q "^sbio_open:" <<<"$PARM" || die "$J18/sep_native.ko sans sbio_open"
# Outils userland. sks_setenv : `run --identity` garanti par la sha256 épinglée. sbiod : --upto enroll-start visible.
{ "$J18/sbiod" 2>&1 || true; } | grep -q -- "enroll-start" || die "$J18/sbiod sans --upto enroll-start (binaire J5c/J8 ?)"

# --- état fraîch + service désactivé -------------------------------------------------------------------------------
[ -e /etc/sep-touchid/disabled ] || die "/etc/sep-touchid/disabled absent : désactiver le service (touch) puis reboot d'abord"
systemctl is-active --quiet sep-touchid 2>/dev/null && die "service sep-touchid actif : refus"
pgrep -x sepd  >/dev/null && die "un sepd tourne déjà : refus"
pgrep -x sbiod >/dev/null && die "un sbiod tourne déjà : refus"
lsmod | grep -q "^sep_native " && die "sep_native déjà chargé (SEP déjà touché depuis ce boot) : reboot d'abord"
lsmod | grep -qE "^mesa_(probe|statloop|irqwatch) " && die "un module mesa_* tient le capteur : reboot d'abord"
[ -e /dev/sep_native ] && die "/dev/sep_native existe déjà : refus"

# --- STORE chaîné, jamais celui du service -------------------------------------------------------------------------
[ "$(readlink -f "$STORE")" != "$(readlink -f "$SERVICE_STORE")" ] || die "STORE = store du service ($SERVICE_STORE) : refus (utiliser une copie)"
[ -d "$STORE" ] && [ -n "$(ls -A "$STORE")" ] || die "STORE $STORE absent ou vide : ce test exige un store CHAÎNÉ"
ls "$STORE"/master_*.bin      >/dev/null 2>&1 || die "STORE $STORE sans master_*.bin : pas un boot chaîné"
ls "$STORE"/locker_save_*.bin >/dev/null 2>&1 || die "STORE $STORE sans locker_save_*.bin : pas le store d'un seal complet"
[ -s /etc/sepd/os_uuid ] || die "/etc/sepd/os_uuid absent : un store chaîné exige l'UUID du run qui l'a scellé"
same=1
for f in "$STORE"/master_*.bin "$STORE"/locker_save_*.bin; do
  cmp -s "$f" "$SERVICE_STORE/$(basename "$f")" || same=0
done
[ "$same" = 1 ] || echo "ATTENTION : $STORE diffère de $SERVICE_STORE (master/locker) ; continuer = servir un autre état que le service"

# --- calibration capteur : fabriquée si absente, sha256 toujours revérifiée ---------------------------------------
[ -e "$CALIB" ] || "$J18/sbiod" calib-prepare --from "$C12" --out "$CALIB"
[ "$(sha256sum "$CALIB" | cut -d' ' -f1)" = "$CALIB_SHA" ] || die "$CALIB : sha256 ≠ $CALIB_SHA"

# --- mailbox + DART du SEP liées avant l'insmod (sinon probe différé, hors de ce script) --------------------------
bound() { basename "$(readlink -f "$1/driver" 2>/dev/null)" 2>/dev/null || true; }
for i in $(seq 1 600); do
  [ "$(bound /sys/bus/platform/devices/396408000.mbox)" = apple-mailbox ] \
    && [ "$(bound /sys/bus/platform/devices/3952c0000.iommu)" = apple-dart ] && break
  sleep 0.1
done
[ "$(bound /sys/bus/platform/devices/396408000.mbox)" = apple-mailbox ] || die "mailbox SEP (396408000.mbox) non liée"
[ "$(bound /sys/bus/platform/devices/3952c0000.iommu)" = apple-dart ] || die "DART SEP (3952c0000.iommu) non liée"

LOG=$REPO/logs/$(date +%Y%m%d-%H%M%S)_j18-enroll-probe
mkdir -p "$LOG"
exec > >(tee -a "$LOG/run.log") 2>&1
echo "J18 : identité (compte « $ACCOUNT » uid=$UID_VAL handle_y=$HANDLE_Y) PUIS init capteur PUIS sonde 0x03 + écoute 90 s (DOIGT) ; STORE=$STORE"
(cd "$J18" && sha256sum sep_native.ko sks_setenv sepd sbiod sep_native_ovl.ko sep-native.dtbo mesa_ovl.ko mesa-spi2.dtbo) > "$LOG/binaires.sha256"
ls -l "$STORE" > "$LOG/store.txt"; sha256sum "$STORE"/*.bin >> "$LOG/store.txt"
BAK="${STORE%/}.avant-j18-$(date +%Y%m%d-%H%M%S)"; cp -a "$STORE" "$BAK"; echo "copie du store avant run : $BAK" | tee -a "$LOG/store.txt"

# --- 1. capteur côté Linux, AVANT tout mot au SEP (échec ici = rien envoyé au SEP) --------------------------------
spidev_node() {
  for d in /sys/bus/spi/devices/*; do
    case "$(readlink -f "$d/of_node" 2>/dev/null)" in *"$BIOSENSOR") basename "$d"; return 0;; esac
  done; return 1; }
if ! spidev_node >/dev/null; then
  cp "$J18/mesa-spi2.dtbo" /lib/firmware/mesa-spi2.dtbo
  [ "$(sha256sum /lib/firmware/mesa-spi2.dtbo | cut -d' ' -f1)" = "$WANT_MESADTBO" ] || die "/lib/firmware/mesa-spi2.dtbo ≠ binaire relu"
  insmod "$J18/mesa_ovl.ko"
fi
for i in $(seq 1 300); do spidev_node >/dev/null && break; sleep 0.1; done
DEV=$(spidev_node) || die "pas de device SPI sur $BIOSENSOR après l'overlay"
D=/sys/bus/spi/devices/$DEV
[ -e "$D/driver" ] && [ "$(basename "$(readlink -f "$D/driver")")" != spidev ] && die "$DEV lié à $(basename "$(readlink -f "$D/driver")")"
echo spidev > "$D/driver_override"
if lsmod | grep -q "^spidev "; then
  [ "$(cat /sys/module/spidev/parameters/bufsiz)" -ge 65536 ] || die "spidev déjà chargé avec bufsiz < 65536 : redémarrer"
else
  modprobe spidev bufsiz=65536
fi
[ -e "$D/driver" ] || echo "$DEV" > /sys/bus/spi/drivers/spidev/bind
[ "$(basename "$(readlink -f "$D/driver")")" = spidev ] || die "$DEV non lié à spidev"
CTRL=$(readlink -f "$D/..")
[ -w "$CTRL/power/control" ] && echo on > "$CTRL/power/control"
echo "capteur : $DEV, contrôleur $(basename "$CTRL") power/control=$(cat "$CTRL/power/control" 2>/dev/null)"
"$J18/sbiod" preflight --log "$LOG/sbiod.log"

SEPD=; SKS=; INSMOD=
cleanup() {
  [ -n "$SKS" ]  && kill "$SKS"  2>/dev/null || true
  [ -n "$SEPD" ] && kill "$SEPD" 2>/dev/null || true
  "$J18/sbiod" power-off --log "$LOG/sbiod.log" >/dev/null 2>&1 || true
}
trap cleanup EXIT

# --- 2. SEP : boot, xART (sepd), sbio ouvert tôt, identité (sks) PUIS relais capteur + sonde 0x03 -----------------
cp "$J18/sep-native.dtbo" /lib/firmware/sep-native.dtbo
[ "$(sha256sum /lib/firmware/sep-native.dtbo | cut -d' ' -f1)" = "$WANT_DTBO" ] || die "/lib/firmware/sep-native.dtbo ≠ binaire relu"
insmod "$J18/sep_native_ovl.ko"
# insmod reste en fond : le probe boote, ouvre 0x13 (sepd) puis 0x08, crée /dev/sep_sks, exécute l'identité, envoie le
# 0x73, écoute, PUIS crée /dev/sep_sbio (relais + sonde 0x03 à la fin de la 2e passe).
insmod "$J18/sep_native.ko" allow_boot=1 allow_xart=1 allow_xart_save_ack=1 allow_sbio=1 allow_sbio_relay=1 \
    allow_sbio_params=3 allow_sbio_bio=1 sbio_open=1 allow_sks=9 &
INSMOD=$!
for i in $(seq 1 300); do [ -e /dev/sep_native ] && break; sleep 0.1; done
[ -e /dev/sep_native ] || { journalctl -k -b --no-pager | grep sep_native | tail -20; die "/dev/sep_native absent après 30 s"; }
"$J18/sepd" --store "$STORE" --os-uuid-file /etc/sepd/os_uuid --dev /dev/sep_native 2> "$LOG/sepd.log" &
SEPD=$!

# 2a. IDENTITÉ (comme J17) : /dev/sep_sks créé AVANT run_sbio ; sks_setenv écrit getcap..make_system.
for i in $(seq 1 300); do [ -e /dev/sep_sks ] && break; kill -0 "$INSMOD" 2>/dev/null || break; sleep 0.1; done
[ -e /dev/sep_sks ] || { journalctl -k -b --no-pager | grep -E 'sks|keystore|VERDICT|HALTED' | tail -20; die "/dev/sep_sks absent : identité non ouverte"; }
"$J18/sks_setenv" run --identity --account "$ACCOUNT" --uid "$UID_VAL" --handle-y "$HANDLE_Y" \
    --dev /dev/sep_sks --wait-s 300 --cpx 2 --out-dir "$LOG" > "$LOG/sks_identity.out" 2> "$LOG/sks_identity.log" &
SKS=$!

# 2b. CAPTEUR + SONDE : /dev/sep_sbio apparaît APRÈS l'identité + 0x73 + écoute. sbiod relaie l'init complète PUIS
#     émet le 0x03 et écoute 90 s avec le doigt (--upto enroll-start).
for i in $(seq 1 1800); do
  [ -e /dev/sep_sbio ] && break
  kill -0 "$INSMOD" 2>/dev/null || break
  sleep 0.1
done
set +e; wait "$SKS"; SE=$?; SKS=; set -e
echo "sks_setenv rc=$SE (0 = make_system marqué system [PARAM 0] = identité liée)" | tee -a "$LOG/sks_identity.log"
sleep 0.5
if [ ! -e /dev/sep_sbio ]; then
  journalctl -k -b --no-pager | grep -E 'sbio|sks|keystore|VERDICT|HALTED' | tail -40
  die "/dev/sep_sbio absent (identité refusée, sbio MUET, ou Halted) : sonde non lancée ; sepd/identité ci-dessus"
fi
echo ">>> SESSION HUMAINE : SUIVEZ LES INVITES « POSEZ / RETIREZ LE DOIGT » affichées ci-dessous (90 s). <<<"
set +e
"$J18/sbiod" run --dev /dev/sep_sbio --log "$LOG/sbiod.log" --upto enroll-start --calib "$CALIB"
RC=$?
set -e

# --- 3. bilan ------------------------------------------------------------------------------------------------------
sleep 2
journalctl -k -b --no-pager | grep -E "sep_native" > "$LOG/kernel.log" || true
echo "=== identité (0x12) ==="
grep -E "sks getcap|sks setenv|create_keybag|copy_keybag|make_system|keystore|VERDICT sks|découverte : EP 0x12" "$LOG/kernel.log" || true
cat "$LOG/sks_identity.out" || true
echo "=== capteur + sonde (0x08) ==="
grep -E "VERDICT sbio|E-ENROLL-START|HALTED|mot SPONTAN|notification" "$LOG/kernel.log" | tail -20 || true
echo "sbiod rc=$RC (0 = écoute allée à son terme sans Halted)"
echo "=== xART (sepd) ==="
grep -E "locker|SAVE|STOP" "$LOG/sepd.log" | cut -c15- || true

# Divergence éventuelle avec le store du service (un SAVE = attendu si make_system / 0x03 a persisté quelque chose) :
diverged=0
for f in "$STORE"/master_*.bin "$STORE"/locker_save_*.bin; do
  cmp -s "$f" "$BAK/$(basename "$f")" || diverged=1
done
if [ "$diverged" = 1 ]; then
  echo "ATTENTION : $STORE a CHANGÉ pendant ce run (SAVE) ; le store du service ($SERVICE_STORE) est PÉRIMÉ. NE PAS réactiver le service avant décision d'Albert."
else
  echo "store inchangé (0 SAVE) : service réactivable (rm /etc/sep-touchid/disabled ; reboot)."
fi
echo "journaux : $LOG (sepd reste lancé, pid $SEPD ; Ctrl-C pour finir ; power-cycle/reboot = Albert)"
echo "RAPPEL : J18 est une SONDE/OBSERVATION, pas un enrôlement complet (0x06/0x28 inconnus : voir l'en-tête du script)."
wait "$SEPD"
