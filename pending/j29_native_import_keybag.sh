#!/usr/bin/env bash
# ⚠️ CE RUN (J29) = SONDE KEYSTORE PURE (EP 0x12), OFFLINE, SANS DOIGT, SANS CAPTEUR. Paramètre : allow_sks=19
#       (`run --enroll-import`). Chaîne de docs/sks_keybag_unlock.md §15.8 :
#         getcap → set_env → load_keybag(REJEU du corps capturé, keystore TAG 0x03, ~0x678 o)
#                         → fv_unwrap_vek(REJEU du corps capturé, keystore op TAG 0x41, ~0x1c0 o)
#         → LIRE le PARAM de chaque réponse.
#       KEYSTORE (EP 0x12) UNIQUEMENT. AUCUN capteur, AUCUN sbio 0x03/commandStartEnroll, AUCUN doigt.
#       (Le 0x03 capteur viendra en J30 SI J29 réussit — PAS maintenant.)
# BUT : PROUVER que NOTRE session SEP native accepte l'IMPORT du keybag/escrow disque macOS (keystore pur). §15.3 (VU,
#       diff byte-exact sur 3 boots) : les corps load_keybag (keybag sérialisé 0x678) et fv_unwrap_vek (DER {options} +
#       2 enreg. VEK/KEK enveloppés) sont CONSTANTS entre boots sauf (a) le handle de session @+0x58 et (b) l'en-tête IPC
#       (cdhash @+0x4, version @+0x14, compteur @+0x18). Donc rejouables au TRANSPORT. Deux INCONNUS tranchés seulement
#       ici, sur matériel (§15.9) : le SEP accepte-t-il ces blobs disque macOS HORS cérémonie userland macOS, et le
#       couplage xART master (notre store natif ≠ celui qui a scellé le keybag).
#       L'outil LIT les corps capturés DANS traces/ AU RUNTIME (aucune copie committée hors traces/), RECONSTRUIT
#       l'en-tête IPC (ts/cdhash/uid/uniqueid frais + condensé v2 RECALCULÉ — jamais inventé), PLUGGE le handle @+0x58
#       (load_keybag : --import-handle, défaut 0 ; fv_unwrap : le handle que load_keybag a rendu, branché par le NOYAU
#       via finalize_fv_unwrap), et rejoue l'escrow VERBATIM. Le passcode n'est PAS un champ vivant (figé dans l'escrow
#       capturé, §15.2) → rien à fournir côté passcode. On LIT le mot BRUT de chaque réponse : le verdict EST le résultat.
# RÉSULTAT ATTENDU (4 enregistrements EP 0x12 : getcap, set_env, load_keybag, fv_unwrap_vek) :
#         * load_keybag (TAG 0x83, TYPE 0x03) : « CHARGÉ handle=… (PARAM 0) » → le SEP accepte le keybag disque macOS en
#           session native ; OU « REFUS (PARAM ≠ 0) » → fv_unwrap_vek SANS OBJET, arrêt propre (le refus EST l'information).
#         * fv_unwrap_vek (TAG 0xc1, TYPE 0x04), SEULEMENT si load_keybag a rendu PARAM 0 :
#              - « DÉSENVELOPPÉ (PARAM 0) » → le SEP accepte l'escrow VEK/KEK macOS en session native (VEK rendu RÉDIGÉ) ;
#                 une NOTIF unlock < TAG 0x00 a pu passer (journalisée) ;
#              - OU « REFUS (PARAM ≠ 0) ».
#         sks_setenv rc = 0 si les verdicts décisifs ont été LUS (load_keybag lu, et fv_unwrap lu OU load_keybag refusé) ;
#         rc ≠ 0 si un mot est incohérent / SILENCE / NON ENVOYÉ (fail-closed). Un PARAM négatif N'EST PAS une incohérence
#         (c'est le verdict qu'on lit : refus = inconnue §15.9 tranchée NON).
# ENDPOINTS TOUCHÉS : 0xFF/0xFE (boot), 0x00 (CNTL), 0x13 (xART : ce run déclenchera PROBABLEMENT un SAVE master xART —
#       sepd sert le store ; ATTENDU, classe gérée par xart_gate, acquittée ; Albert ACCEPTE que le store natif soit jeté,
#       recréable), **0x12 : getcap + set_env + load_keybag(import) + fv_unwrap_vek**, 0x08 (UN seul 0x73, la poignée que
#       la garde du probe exige — AUCUN relais, AUCUN 0x03, AUCUN doigt). AUCUN mot à 0x17 ni 0x0a. allow_sks=19 :
#       identité/keystore PUR ; la garde du probe REFUSE toute combinaison avec allow_sbio_relay / allow_sbio_bio (fail-closed).
# CLASSE / RISQUE : CLASSE NEUVE — **1er import d'un keybag/escrow disque macOS en session SEP native** (load_keybag
#       d'import + fv_unwrap_vek, jamais rejoués nativement). 1er run d'un script neuf ET classe jamais testée →
#       **1er run = « go » explicite d'Albert REQUIS + reboot.** Claude ne lance PAS ce script. Fail-closed à la 1re
#       incohérence (A12 relu ≠ requête → Halted) ; un PARAM négatif de load_keybag/fv_unwrap n'est PAS une incohérence.
#       Au pire : SAVE master xART (copie du store faite AVANT ce run) → Touch ID macOS + FileVault cassés (macOS
#       SACRIFIABLE, Albert 2026-11-22 ; récupérable DFU + ré-enrôlement), ou SEP figé jusqu'au reboot (SEPOS relancé par
#       un reboot Linux normal ; power-cycle physique = Albert). Filet AVANT : alarm_p5.img + backup perso + DFU.
#       ⚠️ L'escrow rejoué (corps load_keybag/fv_unwrap) contient l'escrow RÉEL d'Albert (ses données LOCALES, OK) — traité
#       comme DONNÉES de rejeu, lu de traces/ au runtime, JAMAIS recopié/committé ailleurs.
#       ⚠️ SERVICE : AVANT : `touch /etc/sep-touchid/disabled` puis `reboot`. APRÈS : vérifier que le store du service
#       n'a pas divergé (fin du script) ; si SAVE, NE PAS réactiver le service avant décision d'Albert.
# PRÉPARÉ PAR : agent driver, 2026-12-08 (J29, import-natif keybag/escrow macOS, keystore pure OFFLINE). JAMAIS LANCÉ.
#
# Usage (root, boot normal SANS le service : /etc/sep-touchid/disabled présent, puis reboot) :
#   [UID_VAL=1000] [IMPORT_HANDLE=0] [LKB_FILE=…] [LKB_LEN=0x678] [FV_FILE=…] [FV_LEN=0x1c0] \
#     pending/j29_native_import_keybag.sh [STORE]
#   Défauts : uid 1000, handle d'import 0 (session natif, grandeur INCONNUE §15.9) ; corps capturés = boot « 2nd-finger »
#   (byte-stable, §15.4). Le keybag et l'escrow sont lus de traces/ ; leur sha256 (sur la longueur de trame) est épinglé.
set -euo pipefail
J29=${J29:-/home/albert/kbuild/j29}
REPO=/home/albert/Desktop/sep-touchid
SERVICE_STORE=/var/lib/sepd
WANT_KO=2d350fb5e411cb22f918caa407325308f9c79e27817df8bb4771514b9cf3f456
WANT_TOOL=829302e44bfaf637f39ada8e5cfc05643d80bbdcd6c4ffdce31d470851563288
WANT_SEPD=6ad1992f12b0d300b37b6b20ba2e9e3c0cc44d4e02bd7b74ce031cc958e37f4a
WANT_OVL=c6e39be2a04028bc8eb5aa2175ae7ce5052c961ee42a6040d378a6d435010309
WANT_DTBO=8adbcb089a430fa63718c90a43dd5423afe0d52c8bfd0dc7eab0d60c51119771

# Corps capturés (lus au RUNTIME) + longueur de trame exacte + sha256 de la trame (padding 0x2000 exclu).
LKB_FILE=${LKB_FILE:-$REPO/traces/20261206-015145_hv-13_7_8-2nd-finger/sep.log.ool/000665_12_A.bin}
LKB_LEN=${LKB_LEN:-1656}   # 0x678 (§15.1 : 0x64 + blob 0x614)
LKB_SHA=8cd41ba329a685a6224d4f9e5d1f274448baf2a9892b72f36c27890e80f561f6
FV_FILE=${FV_FILE:-$REPO/traces/20261206-015145_hv-13_7_8-2nd-finger/sep.log.ool/000274_12_A.bin}
FV_LEN=${FV_LEN:-448}      # 0x1c0 (§15.2 : variante DATA=0x01c00000)
FV_SHA=1f7429a9c74fcba0429fbedfe95379f2ccdd1efa2acb5a42690407348a1d381a

UID_VAL=${UID_VAL:-1000}
IMPORT_HANDLE=${IMPORT_HANDLE:-0}
STORE=""
while [ $# -gt 0 ]; do
  case "$1" in
    --uid)           UID_VAL=$2; shift 2 ;;
    --import-handle) IMPORT_HANDLE=$2; shift 2 ;;
    --lkb-file)      LKB_FILE=$2; shift 2 ;;
    --lkb-len)       LKB_LEN=$2; shift 2 ;;
    --fv-file)       FV_FILE=$2; shift 2 ;;
    --fv-len)        FV_LEN=$2; shift 2 ;;
    --*)             echo "argument inconnu : $1"; exit 2 ;;
    *)               [ -z "$STORE" ] && { STORE=$1; shift; } || { echo "argument en trop : $1"; exit 2; } ;;
  esac
done
STORE=${STORE:-/var/lib/sepd-run-20261122-230441}

[ "$(id -u)" = 0 ] || { echo "à lancer en root"; exit 1; }
[ "$WANT_KO" != REMPLIR_APRES_BUILD_ALARM ] && [ "$WANT_TOOL" != REMPLIR_APRES_BUILD_ALARM ] \
  || { echo "REFUS : recompiler sep_native.ko (allow_sks=19 : load_keybag import + fv_unwrap_vek) + sks_setenv (run --enroll-import) et remplir WANT_KO/WANT_TOOL. 1er import d'un keybag disque macOS en session native : 1er run = go explicite d'Albert + reboot."; exit 1; }
[ -n "$UID_VAL" ] || { echo "UID_VAL vide"; exit 1; }
# Corps capturés : présents, assez longs, et sha256 de la trame EXACTE = celui épinglé (anti-dérive/substitution).
for pair in "LKB:$LKB_FILE:$LKB_LEN:$LKB_SHA" "FV:$FV_FILE:$FV_LEN:$FV_SHA"; do
  name=${pair%%:*}; rest=${pair#*:}; file=${rest%%:*}; rest=${rest#*:}; len=${rest%%:*}; sha=${rest##*:}
  [ -s "$file" ] || { echo "corps $name absent : $file"; exit 1; }
  sz=$(stat -c%s "$file"); [ "$sz" -ge "$len" ] || { echo "corps $name ($file) fait $sz o < longueur de trame $len"; exit 1; }
  got=$(head -c "$len" "$file" | sha256sum | cut -d' ' -f1)
  [ "$got" = "$sha" ] || { echo "corps $name : sha256 de la trame ($len o) = $got ≠ attendu $sha (corps différent ?)"; exit 1; }
done
want() {
  [ "$2" = REMPLIR_APRES_BUILD_ALARM ] && return 0
  [ "$(sha256sum "$J29/$1" | cut -d' ' -f1)" = "$2" ] || { echo "$J29/$1 n'est pas le binaire relu (sha256)"; exit 1; }
}
want sep_native.ko     "$WANT_KO"
want sks_setenv        "$WANT_TOOL"
want sepd              "$WANT_SEPD"
want sep_native_ovl.ko "$WANT_OVL"
want sep-native.dtbo   "$WANT_DTBO"
modinfo -F parm "$J29/sep_native.ko" | grep -q "allow_sks" || { echo "$J29/sep_native.ko sans paramètre allow_sks"; exit 1; }
[ -e /etc/sep-touchid/disabled ] || { echo "/etc/sep-touchid/disabled absent : désactiver le service (touch) puis reboot d'abord"; exit 1; }
if systemctl is-active --quiet sep-touchid 2>/dev/null; then echo "service sep-touchid actif : refus"; exit 1; fi
pgrep -x sepd >/dev/null && { echo "un sepd tourne déjà : refus"; exit 1; }
pgrep -x sbiod >/dev/null && { echo "un sbiod tourne déjà : refus (J29 est keystore PUR, aucun capteur)"; exit 1; }
lsmod | grep -q "^sep_native " && { echo "sep_native déjà chargé (SEP déjà touché depuis ce boot) : reboot d'abord"; exit 1; }
[ -e /dev/sep_native ] && { echo "/dev/sep_native existe déjà : refus"; exit 1; }
[ "${STORE}" != "service" ] || { echo "STORE=service interdit : utiliser une copie chaînée dédiée"; exit 1; }
[ "$(readlink -f "$STORE")" != "$(readlink -f "$SERVICE_STORE")" ] || { echo "STORE = store du service : refus (utiliser une copie)"; exit 1; }
[ -d "$STORE" ] && [ -n "$(ls -A "$STORE")" ] || { echo "STORE $STORE absent ou vide : ce test exige un store CHAÎNÉ"; exit 1; }
ls "$STORE"/master_*.bin >/dev/null 2>&1 || { echo "STORE $STORE sans master_*.bin : pas un boot chaîné"; exit 1; }
ls "$STORE"/locker_save_*.bin >/dev/null 2>&1 || { echo "STORE $STORE sans locker_save_*.bin : pas le store d'un seal complet"; exit 1; }
[ -s /etc/sepd/os_uuid ] || { echo "/etc/sepd/os_uuid absent : un store chaîné exige l'UUID du run qui l'a scellé"; exit 1; }
same=1
for f in "$STORE"/master_*.bin "$STORE"/locker_save_*.bin; do
  cmp -s "$f" "$SERVICE_STORE/$(basename "$f")" || same=0
done
[ "$same" = 1 ] || echo "ATTENTION : $STORE diffère de $SERVICE_STORE (master/locker) ; continuer = servir un autre état que le service"
bound() { basename "$(readlink -f "$1/driver" 2>/dev/null)" 2>/dev/null || true; }
for i in $(seq 1 600); do
  [ "$(bound /sys/bus/platform/devices/396408000.mbox)" = apple-mailbox ] \
    && [ "$(bound /sys/bus/platform/devices/3952c0000.iommu)" = apple-dart ] && break
  sleep 0.1
done
[ "$(bound /sys/bus/platform/devices/396408000.mbox)" = apple-mailbox ] || { echo "mailbox SEP non liée : refus"; exit 1; }
[ "$(bound /sys/bus/platform/devices/3952c0000.iommu)" = apple-dart ] || { echo "DART SEP non liée : refus"; exit 1; }

LOG=/home/albert/Desktop/sep-touchid/logs/$(date +%Y%m%d-%H%M%S)_j29-native-import-keybag
mkdir -p "$LOG"
echo "J29 (allow_sks=19) : load_keybag(REJEU $LKB_FILE, $LKB_LEN o) PUIS fv_unwrap_vek(REJEU $FV_FILE, $FV_LEN o), uid=$UID_VAL handle d'import=$IMPORT_HANDLE. En-tête reconstruit, escrow verbatim, handle fv branché par le noyau. SANS capteur, SANS doigt." | tee "$LOG/userland.txt"
echo "STORE = $STORE (servi tel quel) :" | tee "$LOG/store.txt"; ls -l "$STORE" | tee -a "$LOG/store.txt"
sha256sum "$STORE"/*.bin >> "$LOG/store.txt"
BAK="${STORE%/}.avant-j29-$(date +%Y%m%d-%H%M%S)"; cp -a "$STORE" "$BAK"; echo "copie du store avant run : $BAK" | tee -a "$LOG/store.txt"
(cd "$J29" && sha256sum sep_native.ko sks_setenv sepd sep_native_ovl.ko sep-native.dtbo) > "$LOG/binaires.sha256"
cp "$J29/sep-native.dtbo" /lib/firmware/sep-native.dtbo
insmod "$J29/sep_native_ovl.ko"
# allow_sks=19 (load_keybag import + fv_unwrap_vek). PAS de relais (allow_sbio_relay=0), PAS de bio. allow_sbio=1
# sbio_open=1 : exigés par la garde du probe (UN seul 0x73, aucun 0x03).
insmod "$J29/sep_native.ko" allow_boot=1 allow_xart=1 allow_xart_save_ack=1 allow_sbio=1 allow_sbio_relay=0 \
    sbio_open=1 allow_sks=19 &
for i in $(seq 1 300); do [ -e /dev/sep_native ] && break; sleep 0.1; done
if [ ! -e /dev/sep_native ]; then
    echo "/dev/sep_native absent après 30 s"
    journalctl -k -b --no-pager | grep sep_native > "$LOG/kernel.log" || true
    exit 1
fi
"$J29/sepd" --store "$STORE" --os-uuid-file /etc/sepd/os_uuid --dev /dev/sep_native 2> "$LOG/sepd.log" &
SEPD=$!
set +e
"$J29/sks_setenv" run --enroll-import --uid "$UID_VAL" --import-handle "$IMPORT_HANDLE" \
    --lkb-file "$LKB_FILE" --lkb-len "$LKB_LEN" --fv-file "$FV_FILE" --fv-len "$FV_LEN" \
    --dev /dev/sep_sks --wait-s 300 --cpx 2 --out-dir "$LOG" > "$LOG/sks_import.out" 2> "$LOG/sks_import.log"
SE=$?
set -e
echo "sks_setenv rc=$SE (0 = verdicts load_keybag + fv_unwrap LUS [peu importe le PARAM], 1 = mot incohérent/SILENCE/NON ENVOYÉ, 2 = rien écrit)" | tee -a "$LOG/sks_import.log"
for i in $(seq 1 1800); do
    journalctl -k -b --no-pager | grep -q "sep_native.*table de découverte" && break
    sleep 0.1
done
sleep 2
journalctl -k -b --no-pager | grep -E "sep_native" > "$LOG/kernel.log" || true
echo "journaux : $LOG (sepd reste lancé, pid $SEPD ; reboot pour finir)"
grep -E "load_keybag|fv_unwrap|import|VERDICT|HALTED|CHARGÉ|DÉSENVELOPPÉ|REFUS|unlock" "$LOG/kernel.log" || true
cat "$LOG/sks_import.out" || true
grep -E "locker|SAVE|STOP" "$LOG/sepd.log" | cut -c15- || true
diverged=0
for f in "$STORE"/master_*.bin "$STORE"/locker_save_*.bin; do
  cmp -s "$f" "$BAK/$(basename "$f")" || diverged=1
done
if [ "$diverged" = 1 ]; then
  echo "ATTENTION : $STORE a CHANGÉ pendant ce run (SAVE master xART — ATTENDU si l'import a persisté) ; le store du service ($SERVICE_STORE) est PÉRIMÉ. NE PAS réactiver le service avant décision d'Albert."
else
  echo "store inchangé (0 SAVE) : service réactivable (rm /etc/sep-touchid/disabled ; reboot)."
fi
