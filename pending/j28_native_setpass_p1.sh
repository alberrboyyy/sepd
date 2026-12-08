#!/usr/bin/env bash
# ⚠️ CE RUN (J28-P1) = SONDE KEYSTORE PURE (EP 0x12), OFFLINE, SANS DOIGT, SANS CAPTEUR. Paramètre : allow_sks=18
#       (`run --enroll-setpass`), EXACTEMENT la chaîne J27 (§13.7 : getcap → set_env → create_keybag(type=0) →
#       change_secret → verify_secret, tous SUR LE HANDLE que create_keybag a rendu), à UNE variation près :
#       change_secret est envoyé avec **blob#1 (ancien/actuel secret) NON VIDE** (6 octets arbitraires) via
#       `--old-secret`. generation_option et arg1 restent 0 (comportement J27). AUCUN copy/make_system/change_lock_state,
#       AUCUN 0x08/0x03/0x0a, AUCUN doigt.
# BUT (docs/sks_keybag_unlock.md §14.6, sonde P1) : TRANCHER si `change_secret` (0x07) est « change-only » (cherche un
#       ancien secret) ou si −13 vient d'une POLITIQUE/classe. En J21/J27 blob#1 était TOUJOURS vide, gen_opt=0, arg1=0 →
#       −13. P1 ne varie QU'UNE chose : blob#1 non vide.
#         * Si change_secret RÉPOND AUTREMENT que −13 (p.ex. −5 « mauvais ancien secret ») → le SEP CHERCHE un ancien
#           secret → l'op est « change-only » → init d'un passcode natif IMPOSSIBLE par 0x07 sur un keybag frais.
#         * Si change_secret rend ENCORE −13 → −13 n'est PAS « ancien secret manquant » mais classe/politique → les sondes
#           P2 (--gen-opt) et P3 (--arg1), documentées ci-dessous mais PAS dans ce script, ont un sens au run suivant.
#       On LIT le mot BRUT de change_secret : le verdict EST le résultat. verify_secret n'est émis que si change_secret
#       répond PARAM 0 (comme J27). Rien `vérifié` matériel.
# RÉSULTAT ATTENDU (5 enregistrements EP 0x12 : getcap, set_env, create_keybag, change_secret, verify_secret) :
#         * create_keybag : handle (PARAM 0) ; si REFUS → change_secret sans objet.
#         * change_secret (TAG 0x87, TYPE 0x04) : on LIT le PARAM. −13 (0xf3) OU −5 (0xfb) OU 0 — tous des VERDICTS,
#           PAS des incohérences : AUCUN halt sur un PARAM négatif. La COMPARAISON avec le −13 de J27 (blob#1 vide) est
#           le résultat de P1.
#         * verify_secret (TAG 0xa1, TYPE 0x05) : SEULEMENT si change_secret a rendu PARAM 0.
#         sks_setenv rc = 0 si les verdicts décisifs ont été LUS (change_secret lu, et verify_secret lu OU change_secret
#         refusé donc sans objet) ; rc ≠ 0 si un mot est incohérent / SILENCE / NON ENVOYÉ (fail-closed).
# VARIANTES SUIVANTES (NON dans ce script — scripts séparés, une variable à la fois, cf. §14.6) :
#         P2 : `--gen-opt 1` (puis 2) → chemin « secret GÉNÉRÉ par le SEP » (change_password `generation()`), blob#1 vide.
#         P3 : `--arg1 1` → sous-sélecteur non nul (sens SEPOS INCONNU), chemin direct.
#       Ces deux options existent dans sks_setenv mais ce script-ci NE LES PASSE PAS (il isole P1 = blob#1 non vide).
# ENDPOINTS TOUCHÉS : 0xFF/0xFE (boot), 0x00 (CNTL), 0x13 (xART : SAVE possibles — ATTENDU, acquittés par xart_gate),
#       **0x12 : getcap + set_env + create_keybag + change_secret + verify_secret**, 0x08 (UN seul 0x73, aucune autre
#       écriture, aucun relais, aucun 0x03, aucun doigt). AUCUN mot à 0x17 ni 0x0a. allow_sks=18 : la garde du probe
#       REFUSE toute combinaison avec allow_sbio_relay / allow_sbio_bio (fail-closed).
# CLASSE / RISQUE : MÊME CLASSE que J27 (change_secret en écriture sur un keybag frais type=0, déjà testée bénigne en
#       J27 : −13, pas de SAVE catastrophique observé), mais **SCRIPT NEUF** (blob#1 non vide = une forme jamais envoyée
#       au SEP). 1er run d'un script neuf → **« go » explicite d'Albert REQUIS + reboot.** Claude ne lance PAS ce script.
#       Fail-closed à la 1re incohérence (A12 relu ≠ requête → Halted) ; −13/−5 NE sont PAS des incohérences. PAS de
#       doigt, PAS d'enrôlement. Au pire : SAVE xART (copie du store faite AVANT ce run) → Touch ID macOS + FileVault
#       cassés (macOS SACRIFIABLE, Albert 2026-11-22 ; récupérable DFU + ré-enrôlement), ou SEP figé jusqu'au reboot
#       (SEPOS relancé par un reboot Linux normal ; power-cycle physique = Albert). Filet AVANT : alarm_p5.img + backup
#       perso + DFU.
#       ⚠️ SERVICE : AVANT : `touch /etc/sep-touchid/disabled` puis `reboot`. APRÈS : vérifier que le store du service
#       n'a pas divergé (fin du script) ; si SAVE, NE PAS réactiver le service avant décision d'Albert.
# PRÉPARÉ PAR : agent driver, 2026-12-08 (J28-P1, sonde change_secret blob#1 non vide, keystore pure OFFLINE). JAMAIS LANCÉ.
#
# Usage (root, boot normal SANS le service : /etc/sep-touchid/disabled présent, puis reboot) :
#   [ACCOUNT=albert] [UID_VAL=1000] [HANDLE_Y=1] [OLD_SECRET=<hex 6 o>] [SECRET=<hex 6 o>] [CRED16=<hex 16 o>] \
#     pending/j28_native_setpass_p1.sh [STORE]
#   Défauts : compte « albert », uid 1000, handle_y 1 ; OLD_SECRET = a1a2a3a4a5a6 (6 o arbitraires, marqueur de sonde) ;
#   SECRET (nouveau S, 6 o) et CRED16 (16 o) = défauts de l'outil comme J27.
# Binaires attendus ($J28 = /home/albert/kbuild/j29) — MÊME build que J29 (sep_native.ko porte 18+flags ET 19 ;
#   sks_setenv porte --enroll-setpass [+ --old-secret/--gen-opt/--arg1] ET --enroll-import), sha256 IDENTIQUES à J29 :
set -euo pipefail
J28=${J28:-/home/albert/kbuild/j29}
SERVICE_STORE=/var/lib/sepd
WANT_KO=2d350fb5e411cb22f918caa407325308f9c79e27817df8bb4771514b9cf3f456
WANT_TOOL=829302e44bfaf637f39ada8e5cfc05643d80bbdcd6c4ffdce31d470851563288
WANT_SEPD=6ad1992f12b0d300b37b6b20ba2e9e3c0cc44d4e02bd7b74ce031cc958e37f4a
WANT_OVL=c6e39be2a04028bc8eb5aa2175ae7ce5052c961ee42a6040d378a6d435010309
WANT_DTBO=8adbcb089a430fa63718c90a43dd5423afe0d52c8bfd0dc7eab0d60c51119771

ACCOUNT=${ACCOUNT:-albert}
UID_VAL=${UID_VAL:-1000}
HANDLE_Y=${HANDLE_Y:-1}
OLD_SECRET=${OLD_SECRET:-a1a2a3a4a5a6}   # 6 octets arbitraires (marqueur de sonde P1) ; NON secret Apple
SECRET=${SECRET:-}
CRED16=${CRED16:-}
STORE=""
while [ $# -gt 0 ]; do
  case "$1" in
    --account)    ACCOUNT=$2; shift 2 ;;
    --uid)        UID_VAL=$2; shift 2 ;;
    --handle-y)   HANDLE_Y=$2; shift 2 ;;
    --old-secret) OLD_SECRET=$2; shift 2 ;;
    --secret)     SECRET=$2; shift 2 ;;
    --cred16)     CRED16=$2; shift 2 ;;
    --*)          echo "argument inconnu : $1"; exit 2 ;;
    *)            [ -z "$STORE" ] && { STORE=$1; shift; } || { echo "argument en trop : $1"; exit 2; } ;;
  esac
done
STORE=${STORE:-/var/lib/sepd-run-20261122-230441}

[ "$(id -u)" = 0 ] || { echo "à lancer en root"; exit 1; }
[ "$WANT_KO" != REMPLIR_APRES_BUILD_ALARM ] && [ "$WANT_TOOL" != REMPLIR_APRES_BUILD_ALARM ] \
  || { echo "REFUS : recompiler sep_native.ko + sks_setenv (build J29) et remplir WANT_KO/WANT_TOOL. 1er run d'un script neuf = go explicite d'Albert + reboot."; exit 1; }
# blob#1 (ancien secret) : exactement 6 octets = 12 chiffres hex (contrainte de la sonde P1 ; discriminant vs J27 vide).
echo "$OLD_SECRET" | grep -Eq '^[0-9a-fA-F]{12}$' || { echo "OLD_SECRET='$OLD_SECRET' doit être 6 octets = 12 chiffres hex (sonde P1)"; exit 1; }
[ -n "$ACCOUNT" ] || { echo "ACCOUNT vide"; exit 1; }
alen=${#ACCOUNT}
{ [ "$alen" -ge 5 ] && [ "$alen" -le 8 ]; } || { echo "ACCOUNT='$ACCOUNT' fait $alen octets : doit faire 5..8 (trame 0x78)"; exit 1; }
[ -n "$UID_VAL" ] || { echo "UID_VAL vide"; exit 1; }
want() {
  [ "$2" = REMPLIR_APRES_BUILD_ALARM ] && return 0
  [ "$(sha256sum "$J28/$1" | cut -d' ' -f1)" = "$2" ] || { echo "$J28/$1 n'est pas le binaire relu (sha256)"; exit 1; }
}
want sep_native.ko     "$WANT_KO"
want sks_setenv        "$WANT_TOOL"
want sepd              "$WANT_SEPD"
want sep_native_ovl.ko "$WANT_OVL"
want sep-native.dtbo   "$WANT_DTBO"
modinfo -F parm "$J28/sep_native.ko" | grep -q "allow_sks" || { echo "$J28/sep_native.ko sans paramètre allow_sks"; exit 1; }
[ -e /etc/sep-touchid/disabled ] || { echo "/etc/sep-touchid/disabled absent : désactiver le service (touch) puis reboot d'abord"; exit 1; }
if systemctl is-active --quiet sep-touchid 2>/dev/null; then echo "service sep-touchid actif : refus"; exit 1; fi
pgrep -x sepd >/dev/null && { echo "un sepd tourne déjà : refus"; exit 1; }
pgrep -x sbiod >/dev/null && { echo "un sbiod tourne déjà : refus (J28 est keystore PUR, aucun capteur)"; exit 1; }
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

LOG=/home/albert/Desktop/sep-touchid/logs/$(date +%Y%m%d-%H%M%S)_j28-native-setpass-p1
mkdir -p "$LOG"
echo "J28-P1 (allow_sks=18) : create_keybag(type=0, « $ACCOUNT » uid=$UID_VAL) PUIS change_secret(blob#1 ancien=$OLD_SECRET 6 o NON VIDE, blob#2=S) PUIS verify_secret (si PARAM 0). gen_opt=0 arg1=0. SANS copy/make_system/unlock, SANS capteur." | tee "$LOG/userland.txt"
echo "STORE = $STORE (servi tel quel) :" | tee "$LOG/store.txt"; ls -l "$STORE" | tee -a "$LOG/store.txt"
sha256sum "$STORE"/*.bin >> "$LOG/store.txt"
BAK="${STORE%/}.avant-j28-$(date +%Y%m%d-%H%M%S)"; cp -a "$STORE" "$BAK"; echo "copie du store avant run : $BAK" | tee -a "$LOG/store.txt"
(cd "$J28" && sha256sum sep_native.ko sks_setenv sepd sep_native_ovl.ko sep-native.dtbo) > "$LOG/binaires.sha256"
cp "$J28/sep-native.dtbo" /lib/firmware/sep-native.dtbo
insmod "$J28/sep_native_ovl.ko"
insmod "$J28/sep_native.ko" allow_boot=1 allow_xart=1 allow_xart_save_ack=1 allow_sbio=1 allow_sbio_relay=0 \
    sbio_open=1 allow_sks=18 &
for i in $(seq 1 300); do [ -e /dev/sep_native ] && break; sleep 0.1; done
if [ ! -e /dev/sep_native ]; then
    echo "/dev/sep_native absent après 30 s"
    journalctl -k -b --no-pager | grep sep_native > "$LOG/kernel.log" || true
    exit 1
fi
"$J28/sepd" --store "$STORE" --os-uuid-file /etc/sepd/os_uuid --dev /dev/sep_native 2> "$LOG/sepd.log" &
SEPD=$!
EXTRA=()
[ -n "$SECRET" ] && EXTRA+=(--secret "$SECRET")
[ -n "$CRED16" ] && EXTRA+=(--cred16 "$CRED16")
set +e
"$J28/sks_setenv" run --enroll-setpass --account "$ACCOUNT" --uid "$UID_VAL" --handle-y "$HANDLE_Y" \
    --old-secret "$OLD_SECRET" "${EXTRA[@]}" \
    --dev /dev/sep_sks --wait-s 300 --cpx 2 --out-dir "$LOG" > "$LOG/sks_setpass.out" 2> "$LOG/sks_setpass.log"
SE=$?
set -e
echo "sks_setenv rc=$SE (0 = verdicts change_secret + verify_secret LUS, 1 = mot incohérent/SILENCE/NON ENVOYÉ, 2 = rien écrit)" | tee -a "$LOG/sks_setpass.log"
for i in $(seq 1 1800); do
    journalctl -k -b --no-pager | grep -q "sep_native.*table de découverte" && break
    sleep 0.1
done
sleep 2
journalctl -k -b --no-pager | grep -E "sep_native" > "$LOG/kernel.log" || true
echo "journaux : $LOG (sepd reste lancé, pid $SEPD ; reboot pour finir)"
grep -E "change_secret|verify_secret|create_keybag|VERDICT|HALTED|ancien|blob#1" "$LOG/kernel.log" || true
cat "$LOG/sks_setpass.out" || true
grep -E "locker|SAVE|STOP" "$LOG/sepd.log" | cut -c15- || true
diverged=0
for f in "$STORE"/master_*.bin "$STORE"/locker_save_*.bin; do
  cmp -s "$f" "$BAK/$(basename "$f")" || diverged=1
done
if [ "$diverged" = 1 ]; then
  echo "ATTENTION : $STORE a CHANGÉ pendant ce run (SAVE) ; le store du service ($SERVICE_STORE) est PÉRIMÉ. NE PAS réactiver le service avant décision d'Albert."
else
  echo "store inchangé (0 SAVE) : service réactivable (rm /etc/sep-touchid/disabled ; reboot)."
fi
