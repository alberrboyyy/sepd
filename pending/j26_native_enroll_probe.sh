#!/usr/bin/env bash
# ⚠️ CE RUN (J26) = SONDE D'AUTORISATION D'ENRÔLEMENT, SANS DOIGT. Il part de l'état « keybag natif DÉVERROUILLÉ »
#       (chaîne identité J16 + unlock A1 J19, déjà VÉRIFIÉE) PUIS, dans le MÊME boot, ouvre le capteur (init J8/J17) et
#       émet UN SEUL `0x03` commandStartEnroll FIDÈLE sur EP 0x08, LIT sa réponse immédiate (ack 0xfc vs erreur 0xff +
#       code), et S'ARRÊTE. AUCUN doigt, AUCUNE boucle de poses : on ne laisse JAMAIS le SEP en attente de capture.
# ⚠️ CE N'EST PAS UN ENRÔLEMENT. On tranche UNE question : sous NOTRE keybag natif déverrouillé, le SEP accepte-t-il
#       d'ENTRER en mode enrôlement au seul 0x03 (ack 0xfc) ou le refuse-t-il (erreur GT 0xff) ? La boucle réelle
#       (0x23/0x06/0x65/0x07/0x28/0x08 ×7) reste INATTEIGNABLE (0x06 nonce par verrou + 0x28 INCONNUS, bio.rs). On ne
#       les émet JAMAIS (fail-closed).
# TRAME 0x03 (byte-exact VU capture 20261206-012002 fen.04 `003329_08_A.bin`, AUCUN champ DÉDUIT) :
#       enroll_indata_v2_t 0x44 o = { +0x00 usingAuthToken=0 ; +0x04 userID=UID_VAL (adapté à notre keybag) ;
#       +0x08 0 ; +0x0c tokenLength=0x10 ; +0x10 CredentialSet 16 o = SONDE marquée ASCII « J26-PROBE-NOTACM » ;
#       +0x20..0x44 0 }. Le CredentialSet est 100% fabricable côté AP (docs/native_credentialset.md verdict B : 16 o
#       BRUTS opaques, pas de TLV/handle/MAC/DER, aucune clé SEP ne le signe) → notre valeur de sonde est LÉGITIME EN
#       FORME, ce n'est PAS un secret réel (on VEUT voir le refus, pas réussir).
# LECTURE DU VERDICT (noyau + sbiod, lu à OOL +0x10) :
#       * TAG 0xfc = ACCEPTÉ → le SEP entre en mode enrôlement sous notre keybag natif (bascule « enrôlement natif
#         possible ») ;
#       * TAG 0xff = erreur GT → code lu à OOL +0x10 et RAPPORTÉ. Comme la trame est byte-exact VU (aucun champ DÉDUIT),
#         un refus = refus de POLITIQUE (le SEP exige l'état ACM/verify_secret), PAS un refus de FORME (contraste leçon
#         J24 longueur 0x8c/0x90). Comparer le code à la table d'erreurs du kext (famille 0xe00002c2, biometrickit_protocol.md §c).
# ENDPOINTS TOUCHÉS : comme J17/J18 (0xFF/0xFE boot, 0x00 CNTL, 0x13 xART/sepd, 0x12 identité getcap..make_system PUIS
#       change_lock_state A1 UNLOCK, 0x08 : 0x73 + liste blanche params=3 jusqu'à la 2e passe) PLUS, en fin de relais,
#       UN `0x03` FIDÈLE (EP 0x08) puis ARRÊT (aucun autre envoi : ni 0x06 ni 0x23 ni 0x65 ni 0x08 ni EP 0x12).
#       Paramètres : allow_sks=17 + allow_sbio_relay=1 + allow_sbio_params=3 + allow_sbio_bio=2.
# CLASSE / RISQUE : ÉCRITURE SEP, CLASSE NEUVE (combinaison identité+UNLOCK+capteur+0x03 FIDÈLE JAMAIS testée ; 1er 0x03
#       accepté/refusé hors macOS, keybag déverrouillé) → **1er run = « go » explicite d'Albert REQUIS + reboot.**
#       make_system/change_lock_state (identité+unlock) déclenchent vraisemblablement des SAVE xART (persistance, classe
#       gérée par xart_gate) = vraie écriture SEP ; le 0x03 pourrait en déclencher d'autres. ⚠️ Au pire : Touch ID macOS
#       + FileVault cassés (macOS SACRIFIABLE, Albert 2026-11-22 ; DFU + ré-enrôlement), SEP figé/panique jusqu'au reboot
#       (un `reboot` Linux normal remet SEPOS en ROM, VU n=7 ; power-cycle = Albert). Filet AVANT : alarm_p5.img +
#       backup perso + DFU. Fail-closed à la 1re incohérence (A12/trame relue ≠ requête → Halted). Capteur éteint en sortie.
#       PAS de doigt : le SEP n'est JAMAIS laissé en attente de capture (sbiod lit le 0x03 puis s'arrête).
#       ⚠️ SERVICE : AVANT : `touch /etc/sep-touchid/disabled` puis `reboot`. APRÈS : vérifier la divergence du store
#       (fin du script), décision d'Albert, puis `rm /etc/sep-touchid/disabled` + reboot. Refuse si le service est actif,
#       si sepd/sbiod tourne, si le module est chargé, ou si STORE = /var/lib/sepd.
# RÉSULTAT ATTENDU :
#   * identité + unlock : comme J19-A1 (keybag system + DÉVERROUILLÉ) ; capteur : comme J17 (init complète, repos macOS) ;
#   * sonde : dmesg « VERDICT sbio 0x03 (bio level 2) : ACCEPTÉ (ack 0xfc)… » OU « … REFUSÉ (erreur GT 0xff) code=… » ;
#     sbiod « VERDICT : J26 sonde d'enrôlement : réponse au 0x03 FIDÈLE = … ». rc sbiod 0 si un verdict FERME a été lu.
#   REFUS possibles (à trancher) : identité/unlock REFUS (cf. J16/J19) ; relais Halted ; 0x03 provoque un Halted SEP.
# PRÉPARÉ PAR : agent driver (session ALARM, Opus 4.8), 2026-12-07 (J26, sonde d'autorisation d'enrôlement). JAMAIS LANCÉ.
#
# Usage (root, boot normal SANS le service : /etc/sep-touchid/disabled présent, puis reboot) :
#   [ACCOUNT=albert] [UID_VAL=1000] [HANDLE_Y=1] pending/j26_native_enroll_probe.sh [STORE]
#   Défauts J15/J16/J19 gagnants : compte « albert » (5..8 o), uid 1000, handle_y 1. PAS de --uuid.
#   UID_VAL sert DEUX fois : neg_uid du keybag (change_lock_state) ET userID de l'enroll_indata_v2_t (+0x04).
#   STORE = store chaîné d'un seal frais réussi (défaut /var/lib/sepd-run-20261122-230441).
# Binaires attendus ($J26 = /home/albert/kbuild/j26) — buildés sur ALARM (sep_native.ko : allow_sks=17 +
#   allow_sbio_relay=1 + allow_sbio_params=3 + allow_sbio_bio=2 autorisés ensemble ; sks_setenv `run --enroll-probe` ;
#   sbiod `run --upto enroll-probe --uid N` ; sepd/overlays inchangés ; calib_0x5b.bin) ; sha256 ci-dessous (garde « go d'Albert ») :
set -euo pipefail
J26=${J26:-/home/albert/kbuild/j26}
REPO=$(cd "$(dirname "$0")/.." && pwd)
SERVICE_STORE=/var/lib/sepd
BIOSENSOR=spi@39b108000/biosensor@0
CALIB=$J26/calib_0x5b.bin
CALIB_SHA=d5a6117dc8b5482320ab4d86c94148f190a7b08530c6235735636b9abd23ddda

# --- sha256 des binaires relus (remplis après le build ALARM 2026-12-07) --------------------------------------------
WANT_KO=68019b861f153f242c8d21d71ec1538fc49e8bd5823b7353cc15bb64e29161b7      # sep_native.ko (allow_sks=17 + bio level 2)
WANT_SKS=25eeccd7f51d9e3a75ea3785bf56592de0ae3e232d9f78821740cf2e8a3c0147     # sks_setenv (run --enroll-probe)
WANT_SBIOD=ebc000462fa7251b17b8ea21b40be12fbab9700b2dbdfc2039f9d77e046c0c87   # sbiod (run --upto enroll-probe --uid)
WANT_SEPD=6ad1992f12b0d300b37b6b20ba2e9e3c0cc44d4e02bd7b74ce031cc958e37f4a    # sepd (inchangé)
WANT_OVL=c6e39be2a04028bc8eb5aa2175ae7ce5052c961ee42a6040d378a6d435010309     # sep_native_ovl.ko
WANT_DTBO=8adbcb089a430fa63718c90a43dd5423afe0d52c8bfd0dc7eab0d60c51119771    # sep-native.dtbo
WANT_MESA=a3c7863a6d0b8534266d5f218bdedac0d2f54f4e99ad4f1839f1d726777a9bf4    # mesa_ovl.ko
WANT_MESADTBO=9ef18640b12c0a17c2f58297cd0ebe3994f711d41dc4994c5199536ace746174 # mesa-spi2.dtbo

# --- valeurs userland (identité + userID de l'enroll_indata) -------------------------------------------------------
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
# Garde « go d'Albert » : les sha256 DOIVENT correspondre aux binaires buildés sur ALARM.
for v in WANT_KO WANT_SKS WANT_SBIOD WANT_SEPD WANT_OVL WANT_DTBO WANT_MESA WANT_MESADTBO; do
  [ "${!v}" != REMPLIR_APRES_BUILD_ALARM ] \
    || die "recompiler sur ALARM puis remplir $v (sha256). Classe combinée neuve (0x03 FIDÈLE sous keybag déverrouillé) : 1er run = go explicite d'Albert + reboot."
done
# Nom de compte : non vide, 5..8 octets (trame fixe 0x78 de create_keybag).
[ -n "$ACCOUNT" ] || die "ACCOUNT vide"
alen=${#ACCOUNT}
{ [ "$alen" -ge 5 ] && [ "$alen" -le 8 ]; } || die "ACCOUNT='$ACCOUNT' fait $alen octets : doit faire 5..8 (trame 0x78)"
[ -n "$UID_VAL" ] || die "UID_VAL vide : fournir UID_VAL=<u32> (neg_uid du keybag ET userID de l'enroll_indata +0x04)"

want() { [ "$(sha256sum "$J26/$1" | cut -d' ' -f1)" = "$2" ] || die "$J26/$1 n'est pas le binaire relu (sha256)"; }
want sep_native.ko     "$WANT_KO"
want sks_setenv        "$WANT_SKS"
want sbiod             "$WANT_SBIOD"
want sepd              "$WANT_SEPD"
want sep_native_ovl.ko "$WANT_OVL"
want sep-native.dtbo   "$WANT_DTBO"
want mesa_ovl.ko       "$WANT_MESA"
want mesa-spi2.dtbo    "$WANT_MESADTBO"
# Le module doit porter les cinq paramètres de J26 et admettre bio level 2.
PARM=$(modinfo -F parm "$J26/sep_native.ko")
grep -q "^allow_sks:" <<<"$PARM" || die "$J26/sep_native.ko sans allow_sks"
grep -q "^allow_sbio_relay:" <<<"$PARM" || die "$J26/sep_native.ko sans allow_sbio_relay"
grep -q "^allow_sbio_params:.*3 = " <<<"$PARM" || die "$J26/sep_native.ko sans allow_sbio_params niveau 3"
grep -q "^allow_sbio_bio:.*2 (J26" <<<"$PARM" || die "$J26/sep_native.ko sans allow_sbio_bio niveau 2 (J26)"
grep -q "^sbio_open:" <<<"$PARM" || die "$J26/sep_native.ko sans sbio_open"
# Outils userland : sks_setenv `run --enroll-probe` est garanti par la sha256 épinglée (son usage n'énumère pas les
# sous-options) ; sbiod `--upto enroll-probe` est visible dans son usage.
{ "$J26/sbiod" 2>&1 || true; } | grep -q -- "enroll-probe" || die "$J26/sbiod sans --upto enroll-probe"

# --- état frais + service désactivé --------------------------------------------------------------------------------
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

# --- calibration capteur : fabriquée si absente, sha256 toujours revérifiée ----------------------------------------
C12=$REPO/traces/20261108-032454_c12-boot-ho/sep.log.ool
[ -e "$CALIB" ] || "$J26/sbiod" calib-prepare --from "$C12" --out "$CALIB"
[ "$(sha256sum "$CALIB" | cut -d' ' -f1)" = "$CALIB_SHA" ] || die "$CALIB : sha256 ≠ $CALIB_SHA"

# --- mailbox + DART du SEP liées avant l'insmod --------------------------------------------------------------------
bound() { basename "$(readlink -f "$1/driver" 2>/dev/null)" 2>/dev/null || true; }
for i in $(seq 1 600); do
  [ "$(bound /sys/bus/platform/devices/396408000.mbox)" = apple-mailbox ] \
    && [ "$(bound /sys/bus/platform/devices/3952c0000.iommu)" = apple-dart ] && break
  sleep 0.1
done
[ "$(bound /sys/bus/platform/devices/396408000.mbox)" = apple-mailbox ] || die "mailbox SEP (396408000.mbox) non liée"
[ "$(bound /sys/bus/platform/devices/3952c0000.iommu)" = apple-dart ] || die "DART SEP (3952c0000.iommu) non liée"

LOG=$REPO/logs/$(date +%Y%m%d-%H%M%S)_j26-native-enroll-probe
mkdir -p "$LOG"
exec > >(tee -a "$LOG/run.log") 2>&1
echo "J26 : identité+UNLOCK (compte « $ACCOUNT » uid=$UID_VAL handle_y=$HANDLE_Y) PUIS init capteur PUIS 0x03 FIDÈLE (userID=$UID_VAL, CredentialSet SONDE) + lecture ack/refus ; SANS doigt ; STORE=$STORE"
(cd "$J26" && sha256sum sep_native.ko sks_setenv sbiod sepd sep_native_ovl.ko sep-native.dtbo mesa_ovl.ko mesa-spi2.dtbo) > "$LOG/binaires.sha256"
ls -l "$STORE" > "$LOG/store.txt"; sha256sum "$STORE"/*.bin >> "$LOG/store.txt"
BAK="${STORE%/}.avant-j26-$(date +%Y%m%d-%H%M%S)"; cp -a "$STORE" "$BAK"; echo "copie du store avant run : $BAK" | tee -a "$LOG/store.txt"

# --- 1. capteur côté Linux, AVANT tout mot au SEP ------------------------------------------------------------------
spidev_node() {
  for d in /sys/bus/spi/devices/*; do
    case "$(readlink -f "$d/of_node" 2>/dev/null)" in *"$BIOSENSOR") basename "$d"; return 0;; esac
  done; return 1; }
if ! spidev_node >/dev/null; then
  cp "$J26/mesa-spi2.dtbo" /lib/firmware/mesa-spi2.dtbo
  [ "$(sha256sum /lib/firmware/mesa-spi2.dtbo | cut -d' ' -f1)" = "$WANT_MESADTBO" ] || die "/lib/firmware/mesa-spi2.dtbo ≠ binaire relu"
  insmod "$J26/mesa_ovl.ko"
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
echo "capteur : $DEV, contrôleur $(basename "$CTRL")"
"$J26/sbiod" preflight --log "$LOG/sbiod.log"

SEPD=; SKS=; INSMOD=
cleanup() {
  [ -n "$SKS" ]  && kill "$SKS"  2>/dev/null || true
  [ -n "$SEPD" ] && kill "$SEPD" 2>/dev/null || true
  "$J26/sbiod" power-off --log "$LOG/sbiod.log" >/dev/null 2>&1 || true
}
trap cleanup EXIT

# --- 2. SEP : boot, xART (sepd), sbio ouvert tôt, identité+UNLOCK (sks) PUIS relais capteur + sonde 0x03 FIDÈLE -----
cp "$J26/sep-native.dtbo" /lib/firmware/sep-native.dtbo
[ "$(sha256sum /lib/firmware/sep-native.dtbo | cut -d' ' -f1)" = "$WANT_DTBO" ] || die "/lib/firmware/sep-native.dtbo ≠ binaire relu"
insmod "$J26/sep_native_ovl.ko"
# insmod reste en fond : le probe boote, ouvre 0x13 (sepd) puis 0x08, crée /dev/sep_sks, exécute identité+unlock, envoie
# le 0x73, écoute, PUIS crée /dev/sep_sbio (relais + sonde 0x03 FIDÈLE à la fin de la 2e passe).
insmod "$J26/sep_native.ko" allow_boot=1 allow_xart=1 allow_xart_save_ack=1 allow_sbio=1 allow_sbio_relay=1 \
    allow_sbio_params=3 allow_sbio_bio=2 sbio_open=1 allow_sks=17 &
INSMOD=$!
for i in $(seq 1 300); do [ -e /dev/sep_native ] && break; sleep 0.1; done
[ -e /dev/sep_native ] || { journalctl -k -b --no-pager | grep sep_native | tail -20; die "/dev/sep_native absent après 30 s"; }
"$J26/sepd" --store "$STORE" --os-uuid-file /etc/sepd/os_uuid --dev /dev/sep_native 2> "$LOG/sepd.log" &
SEPD=$!

# 2a. IDENTITÉ + UNLOCK : /dev/sep_sks créé AVANT run_sbio ; sks_setenv écrit getcap..make_system puis change_lock_state A1.
for i in $(seq 1 300); do [ -e /dev/sep_sks ] && break; kill -0 "$INSMOD" 2>/dev/null || break; sleep 0.1; done
[ -e /dev/sep_sks ] || { journalctl -k -b --no-pager | grep -E 'sks|keystore|VERDICT|HALTED' | tail -20; die "/dev/sep_sks absent : identité non ouverte"; }
"$J26/sks_setenv" run --enroll-probe --account "$ACCOUNT" --uid "$UID_VAL" --handle-y "$HANDLE_Y" \
    --dev /dev/sep_sks --wait-s 300 --cpx 2 --out-dir "$LOG" > "$LOG/sks_enroll_probe.out" 2> "$LOG/sks_enroll_probe.log" &
SKS=$!

# 2b. CAPTEUR + SONDE : /dev/sep_sbio apparaît APRÈS l'identité+unlock + 0x73 + écoute. sbiod relaie l'init complète
#     PUIS émet le 0x03 FIDÈLE (--uid = userID de l'enroll_indata) et LIT sa réponse, PUIS S'ARRÊTE (pas de doigt).
for i in $(seq 1 1800); do
  [ -e /dev/sep_sbio ] && break
  kill -0 "$INSMOD" 2>/dev/null || break
  sleep 0.1
done
set +e; wait "$SKS"; SE=$?; SKS=; set -e
echo "sks_setenv rc=$SE (0 = keybag DÉVERROUILLÉ [moitié keystore OK])" | tee -a "$LOG/sks_enroll_probe.log"
sleep 0.5
if [ ! -e /dev/sep_sbio ]; then
  journalctl -k -b --no-pager | grep -E 'sbio|sks|keystore|VERDICT|HALTED' | tail -40
  die "/dev/sep_sbio absent (identité/unlock refusé, sbio MUET, ou Halted) : sonde non lancée"
fi
echo ">>> SONDE J26 : sbiod émet UN 0x03 FIDÈLE et LIT sa réponse, SANS doigt, puis s'arrête. <<<"
set +e
"$J26/sbiod" run --dev /dev/sep_sbio --log "$LOG/sbiod.log" --upto enroll-probe --uid "$UID_VAL" --calib "$CALIB"
RC=$?
set -e

# --- 3. bilan ------------------------------------------------------------------------------------------------------
sleep 2
journalctl -k -b --no-pager | grep -E "sep_native" > "$LOG/kernel.log" || true
echo "=== identité + unlock (0x12) ==="
grep -E "sks getcap|sks setenv|create_keybag|copy_keybag|make_system|change_lock_state|DÉVERROUILLÉ|VERDICT sks|keystore" "$LOG/kernel.log" | tail -20 || true
cat "$LOG/sks_enroll_probe.out" || true
echo "=== capteur + sonde 0x03 (0x08) ==="
grep -E "VERDICT sbio 0x03|E-ENROLL-START|HALTED" "$LOG/kernel.log" | tail -20 || true
echo "sbiod rc=$RC (0 = un verdict FERME lu : ack 0xfc OU erreur 0xff + code)"
echo "=== xART (sepd) ==="
grep -E "locker|SAVE|STOP" "$LOG/sepd.log" | cut -c15- || true

# Divergence éventuelle avec le store du service (un SAVE = attendu si identité/unlock/0x03 a persisté quelque chose) :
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
echo "RAPPEL : J26 est une SONDE (lecture de l'ack/refus du 0x03), PAS un enrôlement ; AUCUN doigt."
wait "$SEPD"
