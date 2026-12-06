#!/usr/bin/env bash
# ⚠️ CE RUN (J17) = INTÉGRATION des deux moitiés dans UNE session : voie IDENTITÉ complète (J16, allow_sks=9) PUIS
#       init CAPTEUR complète (J8, allow_sbio_relay=1 allow_sbio_params=3), dans le même boot, dans cet ordre.
# BUT : amener le SEP à l'état « PRÊT POUR L'ENRÔLEMENT » SANS enrôler (aucun doigt) :
#       1) identité : boot chaîné natif + skdl/sks/scrd ouverts (CNTL) + get_capabilities ACCEPTÉ (v2) + set_env
#          ACCEPTÉ + create_keybag (corps gagnant J15) + copy_keybag + make_system_keybag TYPE 0x05 = « marqué system »
#          (J16 vérifié matériel 2026-12-06, tous PARAM 0) ;
#       2) capteur : 0x73 (poignée sbio) puis relais d'init COMPLÈTE = patch 0x5f, paramètres, calibration 0x5b,
#          2e passe macOS (0x19 … 0x63 ×2), STOP au repos final de macOS (J8 / sep-touchid-boot.sh, UPTO=pass2).
#       Le NOYAU sépare les deux : run_sbio exécute d'abord run_keystore (EP 0x12, identité) PUIS, après le 0x73,
#       le relais (EP 0x08, capteur) — deux EP disjoints, aucune concurrence d'état (cf. sep_native.rs, module header J17).
#       AUCUN 0x03 (commandStartEnroll), AUCUN enrôlement, AUCUN match : on s'arrête « capteur au repos ».
# ENDPOINTS TOUCHÉS : 0xFF/0xFE (boot), 0x00 (CNTL : SECMODE + tampons 0x13/0x08/0x17/0x12/0x0a), 0x13 (xART servi
#       par sepd, lockers SANS UUID ; **make_system peut déclencher des SAVE xART — ATTENDU, classe gérée par xart_gate** ;
#       acquittés), 0x12 (getcap + set_env + create + copy + make_system, portes noyau, A12 recontrôlé à chaque op),
#       0x08 (0x73 puis la liste blanche allow_sbio_params=3 : 0x17 0x15 0x16 0x42 0x18 0x5f 0x5d 0x5c 0x6a 0x31 0x32
#       0x01 0x1f 0x5b 0x63, puis 2e passe 0x19 … 0x63 ×2). JAMAIS de 0x03. Paramètres : allow_sks=9 + relais + params=3.
# CLASSE / RISQUE : ÉCRITURE SEP. DEUX classes déjà éprouvées SÉPARÉMENT, JAMAIS COMBINÉES dans un run, et dont
#       l'une (init capteur J8) n'a JAMAIS été rejouée sur le noyau 7.3.7 (vérifiée seulement sur 7.2.12, 2026-11-22) :
#         - identité SKS (EP 0x12) : J16 réussi sur matériel (create+copy+make_system, tous PARAM 0) ;
#         - init capteur (EP 0x08, relais) : J8 vérifié n=2 sur 7.2.12, jamais sur 7.3.7, jamais avec sks actif.
#       INCONNUS à surveiller : (a) l'init capteur se comporte-t-elle pareil sur 7.3.7 ? (b) interférence identité↔relais
#       (compteurs, timing du run_keystore pendant que sbiod attend) — aucune attendue (EP disjoints, relais armé APRÈS
#       l'identité), mais JAMAIS observée ensemble. make_system déclenche vraisemblablement des SAVE xART (persistance),
#       changement d'état non réversible côté SEP → **1er run = « go » explicite d'Albert REQUIS.** Claude ne lance PAS
#       ce script. Fail-closed à la 1re incohérence (A12/trame relue ≠ requête → Halted). Au pire : SAVE xART (store
#       copié AVANT), Touch ID macOS + FileVault cassés (macOS SACRIFIABLE, Albert 2026-11-22 ; DFU + ré-enrôlement),
#       SEP figé/panique jusqu'au reboot (un `reboot` Linux normal remet SEPOS en ROM, VU n=7 ; power-cycle = Albert).
#       Filet : alarm_p5.img + backup perso + DFU. Capteur éteint (gpio0 196 = 0) dans tous les chemins (trap).
#       ⚠️ SERVICE : AVANT ce run : `touch /etc/sep-touchid/disabled` puis `reboot` (le service ne démarre pas).
#       APRÈS : vérifier que le store du service n'a pas divergé (fin du script), `rm /etc/sep-touchid/disabled`, reboot.
#       Ce script REFUSE de tourner si le service est actif, si sepd/sbiod tourne, ou si STORE = /var/lib/sepd.
# RÉSULTAT ATTENDU :
#   * identité : dmesg « 'sks' ouvert », getcap « RÉPONDU (… theirs 2 → v2 …) », set_env « ACCEPTÉ », puis
#     « VERDICT sks create_keybag : handle=0x… (PARAM 0) », « copy_keybag : copié (PARAM 0) »,
#     « make_system_keybag : marqué system (PARAM 0) » ; sks_setenv rc 0 ;
#   * capteur : « VERDICT sbio : VIVANT » puis sbiod « VERDICT : 2e passe terminée, capteur au repos final de macOS » ;
#     sbiod rc 0 ;
#   * sepd : J9a/J9b (4 lockers sans UUID) + éventuels SAVE xART APRÈS make_system (persistance, attendu).
#   REFUS possibles (à trancher) : identité REFUS (cf. J16) ; relais Halted sur 7.3.7 (régression ABI capteur) ;
#   /dev/sep_sbio absent (sbio MUET ou Halted après l'identité).
# PRÉPARÉ PAR : agent driver (session ALARM), 2026-12-06 (J17, identité + capteur en un run). JAMAIS LANCÉ.
#       1er run = « go » d'Albert : classe combinée jamais testée + init capteur jamais rejouée sur 7.3.7.
#
# Usage (root, boot normal SANS le service : /etc/sep-touchid/disabled présent, puis reboot) :
#   [ACCOUNT=albert] [UID_VAL=1000] [HANDLE_Y=1] pending/j17_identity_plus_sensor.sh [STORE]
#   Défauts J15/J16 gagnants : compte « albert » (5..8 o), uid 1000, handle_y 1. PAS de --uuid.
#   STORE = store chaîné d'un seal frais réussi (défaut /var/lib/sepd-run-20261122-230441).
# Binaires attendus ($J17 = /home/albert/kbuild/j18, dossier de build de cette session) — recompilés sur ALARM (sep_native.ko :
#   garde J17 levée = allow_sks=9 + allow_sbio_relay=1 + allow_sbio_params=3 autorisés ensemble ; sks_setenv `run
#   --identity` ; sbiod `run --upto pass2` ; mesa_ovl.ko + mesa-spi2.dtbo pour le capteur ; calib_0x5b.bin fabriqué par
#   `sbiod calib-prepare`), puis REMPLIR les sha256 ci-dessous (REMPLIR_APRES_BUILD_ALARM = ce script REFUSE de tourner) :
set -euo pipefail
J17=${J17:-/home/albert/kbuild/j18}
REPO=$(cd "$(dirname "$0")/.." && pwd)
SERVICE_STORE=/var/lib/sepd
BIOSENSOR=spi@39b108000/biosensor@0
# calibration 0x5b (capturée c12) : fabriquée depuis traces/ si absente, sha256 toujours revérifiée (comme j5c).
C12=$REPO/traces/20261108-032454_c12-boot-ho/sep.log.ool
CALIB=$J17/calib_0x5b.bin
CALIB_SHA=d5a6117dc8b5482320ab4d86c94148f190a7b08530c6235735636b9abd23ddda

# --- sha256 des binaires relus (À REMPLIR après le build ALARM ; sinon REFUS) --------------------------------------
WANT_KO=f186d8550303636a6fa268f817bc0c17c1c53d8cc6f38ea6b3efe646a26033ff          # sep_native.ko (J17 : garde levée, allow_sks=9 + relais + params=3)
WANT_SKS=498270e6eeee5b800d1ca8cbe3ccbb50c6d8935e0d26ad4a61a473611585928e         # sks_setenv (run --identity)
WANT_SEPD=6ad1992f12b0d300b37b6b20ba2e9e3c0cc44d4e02bd7b74ce031cc958e37f4a        # sepd (= J5..J16, source inchangée : 6ad1992f…e37f4a attendu)
WANT_SBIOD=4fa14b86903520531d5cf6391fa35ceac64fee1d71134e235f49938f39937726       # sbiod (run --upto pass2)
WANT_OVL=c6e39be2a04028bc8eb5aa2175ae7ce5052c961ee42a6040d378a6d435010309         # sep_native_ovl.ko
WANT_DTBO=8adbcb089a430fa63718c90a43dd5423afe0d52c8bfd0dc7eab0d60c51119771        # sep-native.dtbo
WANT_MESA=a3c7863a6d0b8534266d5f218bdedac0d2f54f4e99ad4f1839f1d726777a9bf4        # mesa_ovl.ko
WANT_MESADTBO=9ef18640b12c0a17c2f58297cd0ebe3994f711d41dc4994c5199536ace746174    # mesa-spi2.dtbo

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
    || die "recompiler sur ALARM (sep_native.ko garde J17 levée + sks_setenv + sbiod + mesa + dtbo) puis remplir $v (sha256). Classe combinée jamais testée + capteur jamais rejoué sur 7.3.7 : 1er run = go explicite d'Albert."
done
# Nom de compte : non vide, 5..8 octets (trame fixe 0x78).
[ -n "$ACCOUNT" ] || die "ACCOUNT vide"
alen=${#ACCOUNT}
{ [ "$alen" -ge 5 ] && [ "$alen" -le 8 ]; } || die "ACCOUNT='$ACCOUNT' fait $alen octets : doit faire 5..8 (trame 0x78)"
[ -n "$UID_VAL" ] || die "UID_VAL vide : fournir UID_VAL=<u32>"

want() { [ "$(sha256sum "$J17/$1" | cut -d' ' -f1)" = "$2" ] || die "$J17/$1 n'est pas le binaire relu (sha256)"; }
want sep_native.ko     "$WANT_KO"
want sks_setenv        "$WANT_SKS"
want sepd              "$WANT_SEPD"
want sbiod             "$WANT_SBIOD"
want sep_native_ovl.ko "$WANT_OVL"
want sep-native.dtbo   "$WANT_DTBO"
want mesa_ovl.ko       "$WANT_MESA"
want mesa-spi2.dtbo    "$WANT_MESADTBO"
# Le module doit porter les trois paramètres de J17.
PARM=$(modinfo -F parm "$J17/sep_native.ko")
grep -q "^allow_sks:" <<<"$PARM" || die "$J17/sep_native.ko sans allow_sks"
grep -q "^allow_sbio_relay:" <<<"$PARM" || die "$J17/sep_native.ko sans allow_sbio_relay"
grep -q "^allow_sbio_params:.*3 = " <<<"$PARM" || die "$J17/sep_native.ko sans allow_sbio_params niveau 3"
grep -q "^sbio_open:" <<<"$PARM" || die "$J17/sep_native.ko sans sbio_open"
# Outils userland. sks_setenv : le support de `run --identity` est garanti par la sha256 épinglée (WANT_SKS = binaire
# J16/J17 relu ; l'usage ne liste pas les sous-options). sbiod : --upto pass2 est visible dans l'usage (comme j5c).
{ "$J17/sbiod" 2>&1 || true; } | grep -q -- "pass2" || die "$J17/sbiod sans --upto pass2 (binaire J5c/J8 ?)"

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
[ -e "$CALIB" ] || "$J17/sbiod" calib-prepare --from "$C12" --out "$CALIB"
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

LOG=$REPO/logs/$(date +%Y%m%d-%H%M%S)_j17-identity-plus-sensor
mkdir -p "$LOG"
exec > >(tee -a "$LOG/run.log") 2>&1
echo "J17 : identité (compte « $ACCOUNT » uid=$UID_VAL handle_y=$HANDLE_Y) PUIS init capteur complète (UPTO=pass2) ; STORE=$STORE"
(cd "$J17" && sha256sum sep_native.ko sks_setenv sepd sbiod sep_native_ovl.ko sep-native.dtbo mesa_ovl.ko mesa-spi2.dtbo) > "$LOG/binaires.sha256"
ls -l "$STORE" > "$LOG/store.txt"; sha256sum "$STORE"/*.bin >> "$LOG/store.txt"
BAK="${STORE%/}.avant-j17-$(date +%Y%m%d-%H%M%S)"; cp -a "$STORE" "$BAK"; echo "copie du store avant run : $BAK" | tee -a "$LOG/store.txt"

# --- 1. capteur côté Linux, AVANT tout mot au SEP (échec ici = rien envoyé au SEP) --------------------------------
spidev_node() {
  for d in /sys/bus/spi/devices/*; do
    case "$(readlink -f "$d/of_node" 2>/dev/null)" in *"$BIOSENSOR") basename "$d"; return 0;; esac
  done; return 1; }
if ! spidev_node >/dev/null; then
  cp "$J17/mesa-spi2.dtbo" /lib/firmware/mesa-spi2.dtbo
  [ "$(sha256sum /lib/firmware/mesa-spi2.dtbo | cut -d' ' -f1)" = "$WANT_MESADTBO" ] || die "/lib/firmware/mesa-spi2.dtbo ≠ binaire relu"
  insmod "$J17/mesa_ovl.ko"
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
"$J17/sbiod" preflight --log "$LOG/sbiod.log"

SEPD=; SKS=; INSMOD=
cleanup() {
  [ -n "$SKS" ]  && kill "$SKS"  2>/dev/null || true
  [ -n "$SEPD" ] && kill "$SEPD" 2>/dev/null || true
  "$J17/sbiod" power-off --log "$LOG/sbiod.log" >/dev/null 2>&1 || true
}
trap cleanup EXIT

# --- 2. SEP : boot, xART (sepd), sbio ouvert tôt, identité (sks) PUIS relais capteur ------------------------------
cp "$J17/sep-native.dtbo" /lib/firmware/sep-native.dtbo
[ "$(sha256sum /lib/firmware/sep-native.dtbo | cut -d' ' -f1)" = "$WANT_DTBO" ] || die "/lib/firmware/sep-native.dtbo ≠ binaire relu"
insmod "$J17/sep_native_ovl.ko"
# insmod reste en fond : le probe boote, ouvre 0x13 (sepd) puis 0x08, crée /dev/sep_sks, exécute l'identité
# (run_keystore, attend les écritures de sks_setenv), envoie le 0x73, écoute, PUIS crée /dev/sep_sbio (relais).
insmod "$J17/sep_native.ko" allow_boot=1 allow_xart=1 allow_xart_save_ack=1 allow_sbio=1 allow_sbio_relay=1 \
    allow_sbio_params=3 sbio_open=1 allow_sks=9 &
INSMOD=$!
for i in $(seq 1 300); do [ -e /dev/sep_native ] && break; sleep 0.1; done
[ -e /dev/sep_native ] || { journalctl -k -b --no-pager | grep sep_native | tail -20; die "/dev/sep_native absent après 30 s"; }
"$J17/sepd" --store "$STORE" --os-uuid-file /etc/sepd/os_uuid --dev /dev/sep_native 2> "$LOG/sepd.log" &
SEPD=$!

# 2a. IDENTITÉ : /dev/sep_sks est créé AVANT run_sbio ; sks_setenv écrit getcap/set_env/create/copy/make_system
# pendant que le probe est dans run_keystore (avant le 0x73). En fond : il se termine avant que /dev/sep_sbio
# n'apparaisse (le probe ne sort de l'identité que les écritures consommées).
for i in $(seq 1 300); do [ -e /dev/sep_sks ] && break; kill -0 "$INSMOD" 2>/dev/null || break; sleep 0.1; done
[ -e /dev/sep_sks ] || { journalctl -k -b --no-pager | grep -E 'sks|keystore|VERDICT|HALTED' | tail -20; die "/dev/sep_sks absent : identité non ouverte"; }
"$J17/sks_setenv" run --identity --account "$ACCOUNT" --uid "$UID_VAL" --handle-y "$HANDLE_Y" \
    --dev /dev/sep_sks --wait-s 300 --cpx 2 --out-dir "$LOG" > "$LOG/sks_identity.out" 2> "$LOG/sks_identity.log" &
SKS=$!

# 2b. CAPTEUR : /dev/sep_sbio apparaît APRÈS l'identité + 0x73 + écoute (sbio VIVANT). sbiod relaie l'init complète.
for i in $(seq 1 1800); do
  [ -e /dev/sep_sbio ] && break
  kill -0 "$INSMOD" 2>/dev/null || break   # probe fini sans /dev/sep_sbio (MUET, Halted, délai, ou identité refusée)
  sleep 0.1
done
set +e; wait "$SKS"; SE=$?; SKS=; set -e
echo "sks_setenv rc=$SE (0 = make_system marqué system [PARAM 0] = identité liée)" | tee -a "$LOG/sks_identity.log"
sleep 0.5
if [ ! -e /dev/sep_sbio ]; then
  journalctl -k -b --no-pager | grep -E 'sbio|sks|keystore|VERDICT|HALTED' | tail -40
  die "/dev/sep_sbio absent (identité refusée, sbio MUET, ou Halted) : init capteur non lancée ; sepd/identité ci-dessus"
fi
set +e
"$J17/sbiod" run --dev /dev/sep_sbio --log "$LOG/sbiod.log" --upto pass2 --calib "$CALIB"
RC=$?
set -e

# --- 3. bilan ------------------------------------------------------------------------------------------------------
sleep 2
journalctl -k -b --no-pager | grep -E "sep_native" > "$LOG/kernel.log" || true
echo "=== identité (0x12) ==="
grep -E "sks getcap|sks setenv|create_keybag|copy_keybag|make_system|keystore|VERDICT sks|découverte : EP 0x12" "$LOG/kernel.log" || true
cat "$LOG/sks_identity.out" || true
echo "=== capteur (0x08) ==="
grep -E "VERDICT sbio|HALTED" "$LOG/kernel.log" | tail -5 || true
echo "sbiod rc=$RC (0 = 2e passe terminée, capteur au repos final de macOS)"
echo "=== xART (sepd) ==="
grep -E "locker|SAVE|STOP" "$LOG/sepd.log" | cut -c15- || true

# Divergence éventuelle avec le store du service (un SAVE = attendu si make_system persiste l'identité) :
diverged=0
for f in "$STORE"/master_*.bin "$STORE"/locker_save_*.bin; do
  cmp -s "$f" "$BAK/$(basename "$f")" || diverged=1
done
if [ "$diverged" = 1 ]; then
  echo "ATTENTION : $STORE a CHANGÉ pendant ce run (SAVE — attendu si make_system a persisté l'identité) ; le store du service ($SERVICE_STORE) est PÉRIMÉ. NE PAS réactiver le service avant décision d'Albert."
else
  echo "store inchangé (0 SAVE) : service réactivable (rm /etc/sep-touchid/disabled ; reboot)."
fi
echo "journaux : $LOG (sepd reste lancé, pid $SEPD ; Ctrl-C pour finir ; power-cycle/reboot = Albert)"
echo "ÉTAT VISÉ si rc identité=0 ET rc capteur=0 : keybag system + capteur initialisé = PRÊT POUR L'ENRÔLEMENT (sans doigt)."
wait "$SEPD"
