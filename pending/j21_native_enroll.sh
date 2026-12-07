#!/usr/bin/env bash
# ⚠️ CE RUN (J21 PHASE 1) = SONDE verify_secret (EP 0x12), OFFLINE, SANS DOIGT. = la chaîne A2 COMPLÈTE (identité +
#       change_secret(S) + change_lock_state unlock) PUIS UN verify_secret(0x21) portant NOTRE jeton 16 o.
#       Paramètre : allow_sks=13 (`run --enroll`).
# BUT : trancher LE seul inconnu de l'enrôlement natif (acm_token.md §18) — le SEP accepte-t-il NOTRE credential/jeton
#       16 o SANS bénédiction ACM ? On rejoue la chaîne A2 (getcap → set_env → create_keybag → copy_keybag →
#       make_system_keybag → change_secret(S) → change_lock_state cible 0 = UNLOCK), PUIS le noyau émet UN verify_secret
#       (> 0x12 TAG 0x21 TYPE 8 DATA 0x008c0000, corps fixe 0x8c écrit par l'espace utilisateur : secret 6 o = S,
#       credential 16 o = NOTRE jeton choisi). PAS de 0x03, PAS de poses, PAS de capteur, PAS de doigt — c'est la PHASE 2.
#       Grille verify_secret VU (acm_token.md §7.3) ; le secret 6 o et le jeton 16 o sont AP-choisis (VU : le kext ne
#       valide ni l'un ni l'autre, acm_token.md §18). Rien `vérifié` matériel.
# RÉSULTAT ATTENDU : comme J19-A2 jusqu'au change_lock_state (« DÉVERROUILLÉ (NOTIF < TAG 0x00) »), PUIS :
#         « sks verify_secret > EP 0x12 TAG 0x21 TYPE 8 … » puis
#              * « VERDICT sks verify_secret : ACCEPTÉ (PARAM 0) » → le jeton 16 o est accepté SANS ACM → l'enrôlement
#                natif (J21 phase 2 : 0x03 + poses du doigt) vaut le coup. sks_setenv rc 0.
#              * OU « … REFUS (PARAM ≠ 0) » → le SEP exige un credential-set ACM (mur §16) : on ne construit pas la phase 2.
#              * OU « … SILENCE / NON ENVOYÉ ».
# ENDPOINTS TOUCHÉS : 0xFF/0xFE (boot), 0x00 (CNTL : SECMODE + tampons, comme J19/J20), 0x13 (xART : store servi par
#       sepd ; make_system / change_secret / change_lock_state / verify_secret peuvent déclencher des SAVE xART
#       [persistance] — ATTENDU, classe gérée par xart_gate, acquittés),
#       **0x12 : getcap + set_env + create_keybag + copy_keybag + make_system_keybag + change_secret + change_lock_state
#       + verify_secret** (portes noyau : A12 recontrôlé à chaque op — constantes / condensé v2 / cdhash ; nom de compte,
#       uid, handle, secret 6 o et credential 16 o LIBRES, non contrôlés en valeur, seulement en forme/longueur),
#       0x08 (UN mot 0x73). AUCUN mot à 0x17 ni à 0x0a. PAS de relais, PAS de 0x03, PAS de doigt. Paramètre : allow_sks=13.
#       J21 phase 1 (13) est identité+keystore PUR : la garde du probe REFUSE toute combinaison avec allow_sbio_relay /
#       allow_sbio_bio (fail-closed).
# CLASSE / RISQUE : = J19-A2 (déjà identité + change_secret + change_lock_state) + UN verify_secret(0x21) en PLUS. La
#       grille verify_secret est VU (§7.3) ; le secret/jeton sont AP-choisis (le kext ne les valide pas, §18) → au pire
#       REFUS (PARAM ≠ 0, bénin) ou SILENCE. Classe NEUVE (1er verify_secret jamais émis vers le SEP) ET 1er run d'un
#       script neuf → **1er run = « go » explicite d'Albert REQUIS + reboot.** Claude ne lance PAS ce script. Fail-closed
#       à la 1re incohérence (A12 relu ≠ requête → Halted). PAS de doigt, PAS d'enrôlement réel (c'est la phase 2). Au pire :
#       SAVE xART (copie du store faite AVANT) via la chaîne identité/secret, Touch ID macOS + FileVault cassés (macOS
#       SACRIFIABLE, Albert 2026-11-22 ; récupérable DFU), SEP figé/panique jusqu'au reboot (SEPOS relancé par un reboot
#       Linux normal, VU n=7 ; power-cycle = Albert). Filet AVANT : alarm_p5.img + backup perso + DFU.
#       ⚠️ SERVICE : AVANT : `touch /etc/sep-touchid/disabled` puis `reboot`. APRÈS : vérifier que le store du service n'a
#       pas divergé (fin du script) ; si SAVE, NE PAS réactiver le service avant décision d'Albert.
# PRÉPARÉ PAR : fork driver (session ALARM), 2026-12-07 (J21 phase 1, sonde verify_secret OFFLINE sans doigt). JAMAIS LANCÉ.
#
# Usage (root, boot normal SANS le service : /etc/sep-touchid/disabled présent, puis reboot) :
#   [ACCOUNT=albert] [UID_VAL=1000] [HANDLE_Y=1] [SECRET=<hex 6 o>] [TOKEN=<hex 16 o>] pending/j21_native_enroll.sh [STORE]
#   Défauts : compte « albert », uid 1000, handle_y 1 ; secret 6 o et jeton 16 o = exemples par défaut de l'outil.
# Binaires attendus ($J21 = /home/albert/kbuild/j21) — recompilés sur ALARM (sep_native.ko allow_sks=13 ; sks_setenv
#   `run --enroll`), sha256 ci-dessous :
set -euo pipefail
J21=${J21:-/home/albert/kbuild/j21}
SERVICE_STORE=/var/lib/sepd
WANT_KO=04bfd305d08243a5305b991efad9c9d76b86570d22e1e49f53dca80a8a961aa6
WANT_TOOL=07ea5fb206f1089872a7d1f54f6f97e3578b3eebf8564eef2beb293918b26762
WANT_SEPD=6ad1992f12b0d300b37b6b20ba2e9e3c0cc44d4e02bd7b74ce031cc958e37f4a
WANT_OVL=c6e39be2a04028bc8eb5aa2175ae7ce5052c961ee42a6040d378a6d435010309
WANT_DTBO=8adbcb089a430fa63718c90a43dd5423afe0d52c8bfd0dc7eab0d60c51119771

# --- Valeurs userland (env ou argument). Défauts J16/J19 gagnants : compte « albert », uid 1000, handle_y 1. ---
ACCOUNT=${ACCOUNT:-albert}
UID_VAL=${UID_VAL:-1000}
HANDLE_Y=${HANDLE_Y:-1}
SECRET=${SECRET:-}
TOKEN=${TOKEN:-}
STORE=""
while [ $# -gt 0 ]; do
  case "$1" in
    --account)  ACCOUNT=$2; shift 2 ;;
    --uid)      UID_VAL=$2; shift 2 ;;
    --handle-y) HANDLE_Y=$2; shift 2 ;;
    --secret)   SECRET=$2; shift 2 ;;
    --token)    TOKEN=$2; shift 2 ;;
    --*)        echo "argument inconnu : $1"; exit 2 ;;
    *)          [ -z "$STORE" ] && { STORE=$1; shift; } || { echo "argument en trop : $1"; exit 2; } ;;
  esac
done
STORE=${STORE:-/var/lib/sepd-run-20261122-230441}

[ "$(id -u)" = 0 ] || { echo "à lancer en root"; exit 1; }
# Garde-fou « go d'Albert » : les sha256 des binaires DOIVENT avoir été remplis après la compilation ALARM.
[ "$WANT_KO" != REMPLIR_APRES_BUILD_ALARM ] && [ "$WANT_TOOL" != REMPLIR_APRES_BUILD_ALARM ] \
  || { echo "REFUS : recompiler sep_native.ko (allow_sks=13 : chaîne A2 + verify_secret) + sks_setenv (run --enroll) sur ALARM, puis remplir WANT_KO/WANT_TOOL (sha256) dans ce script. 1er verify_secret jamais émis : 1er run = go explicite d'Albert + reboot."; exit 1; }
# Nom de compte : non vide, 5..8 octets (contrainte de la trame fixe 0x78 de create_keybag).
[ -n "$ACCOUNT" ] || { echo "ACCOUNT vide"; exit 1; }
alen=${#ACCOUNT}
{ [ "$alen" -ge 5 ] && [ "$alen" -le 8 ]; } || { echo "ACCOUNT='$ACCOUNT' fait $alen octets : doit faire 5..8 (trame 0x78)"; exit 1; }
[ -n "$UID_VAL" ] || { echo "UID_VAL vide : fournir UID_VAL=<u32> (uid du compte, pour neg_uid)"; exit 1; }
want() {  # want FICHIER SHA256 ; saute le contrôle tant que le sha256 reste le marqueur REMPLIR_APRES_BUILD_ALARM
  [ "$2" = REMPLIR_APRES_BUILD_ALARM ] && return 0
  [ "$(sha256sum "$J21/$1" | cut -d' ' -f1)" = "$2" ] || { echo "$J21/$1 n'est pas le binaire relu (sha256)"; exit 1; }
}
want sep_native.ko     "$WANT_KO"
want sks_setenv        "$WANT_TOOL"
want sepd              "$WANT_SEPD"
want sep_native_ovl.ko "$WANT_OVL"
want sep-native.dtbo   "$WANT_DTBO"
modinfo -F parm "$J21/sep_native.ko" | grep -q "allow_sks" || { echo "$J21/sep_native.ko sans paramètre allow_sks"; exit 1; }
# Le service ne doit PAS tenir le SEP pendant ce boot.
[ -e /etc/sep-touchid/disabled ] || { echo "/etc/sep-touchid/disabled absent : désactiver le service (touch) puis reboot d'abord"; exit 1; }
if systemctl is-active --quiet sep-touchid 2>/dev/null; then echo "service sep-touchid actif : refus"; exit 1; fi
pgrep -x sepd >/dev/null && { echo "un sepd tourne déjà : refus"; exit 1; }
lsmod | grep -q "^sep_native " && { echo "sep_native déjà chargé (SEP déjà touché depuis ce boot) : reboot d'abord"; exit 1; }
[ -e /dev/sep_native ] && { echo "/dev/sep_native existe déjà : refus"; exit 1; }
# STORE : chaîné, complet, et jamais celui du service.
[ "$(readlink -f "$STORE")" != "$(readlink -f "$SERVICE_STORE")" ] || { echo "STORE = store du service ($SERVICE_STORE) : refus (utiliser une copie)"; exit 1; }
[ -d "$STORE" ] && [ -n "$(ls -A "$STORE")" ] || { echo "STORE $STORE absent ou vide : ce test exige un store CHAÎNÉ"; exit 1; }
ls "$STORE"/master_*.bin >/dev/null 2>&1 || { echo "STORE $STORE sans master_*.bin : pas un boot chaîné"; exit 1; }
ls "$STORE"/locker_save_*.bin >/dev/null 2>&1 || { echo "STORE $STORE sans locker_save_*.bin : pas le store d'un seal complet"; exit 1; }
[ -s /etc/sepd/os_uuid ] || { echo "/etc/sepd/os_uuid absent : un store chaîné exige l'UUID du run qui l'a scellé"; exit 1; }
# Même contenu servi que le service (sinon un SAVE ici ferait diverger les deux) : avertissement seulement.
same=1
for f in "$STORE"/master_*.bin "$STORE"/locker_save_*.bin; do
  cmp -s "$f" "$SERVICE_STORE/$(basename "$f")" || same=0
done
[ "$same" = 1 ] || echo "ATTENTION : $STORE diffère de $SERVICE_STORE (master/locker) ; continuer = servir un autre état que le service"
# Mailbox et DART du SEP liées avant l'insmod (sinon probe différé), comme le service.
bound() { basename "$(readlink -f "$1/driver" 2>/dev/null)" 2>/dev/null || true; }
for i in $(seq 1 600); do
  [ "$(bound /sys/bus/platform/devices/396408000.mbox)" = apple-mailbox ] \
    && [ "$(bound /sys/bus/platform/devices/3952c0000.iommu)" = apple-dart ] && break
  sleep 0.1
done
[ "$(bound /sys/bus/platform/devices/396408000.mbox)" = apple-mailbox ] || { echo "mailbox SEP non liée : refus"; exit 1; }
[ "$(bound /sys/bus/platform/devices/3952c0000.iommu)" = apple-dart ] || { echo "DART SEP non liée : refus"; exit 1; }

LOG=/home/albert/Desktop/sep-touchid/logs/$(date +%Y%m%d-%H%M%S)_j21-native-enroll
mkdir -p "$LOG"
echo "J21 phase 1 (allow_sks=13) : chaîne A2 (compte « $ACCOUNT » uid=$UID_VAL handle_y=$HANDLE_Y) + change_secret(S) + unlock PUIS verify_secret(0x21, secret 6 o + credential 16 o = notre jeton). SANS doigt." | tee "$LOG/userland.txt"
echo "STORE = $STORE (servi tel quel) :" | tee "$LOG/store.txt"; ls -l "$STORE" | tee -a "$LOG/store.txt"
sha256sum "$STORE"/*.bin >> "$LOG/store.txt"
BAK="${STORE%/}.avant-j21-$(date +%Y%m%d-%H%M%S)"; cp -a "$STORE" "$BAK"; echo "copie du store avant run : $BAK" | tee -a "$LOG/store.txt"
(cd "$J21" && sha256sum sep_native.ko sks_setenv sepd sep_native_ovl.ko sep-native.dtbo) > "$LOG/binaires.sha256"
cp "$J21/sep-native.dtbo" /lib/firmware/sep-native.dtbo
insmod "$J21/sep_native_ovl.ko"
# allow_sks=13 (chaîne A2 + verify_secret). PAS de relais (allow_sbio_relay=0), PAS de bio (pas de doigt).
insmod "$J21/sep_native.ko" allow_boot=1 allow_xart=1 allow_xart_save_ack=1 allow_sbio=1 allow_sbio_relay=0 \
    sbio_open=1 allow_sks=13 &
for i in $(seq 1 300); do [ -e /dev/sep_native ] && break; sleep 0.1; done
if [ ! -e /dev/sep_native ]; then
    echo "/dev/sep_native absent après 30 s"
    journalctl -k -b --no-pager | grep sep_native > "$LOG/kernel.log" || true
    exit 1
fi
"$J21/sepd" --store "$STORE" --os-uuid-file /etc/sepd/os_uuid --dev /dev/sep_native 2> "$LOG/sepd.log" &
SEPD=$!
# sks_setenv run --enroll = chaîne A2 (getcap, set_env, create, copy, make_system, change_secret, change_lock_state)
# puis verify_secret(0x21) portant notre jeton. cpx=2. secret/jeton = défauts de l'outil sauf SECRET/TOKEN fournis.
EXTRA=()
[ -n "$SECRET" ] && EXTRA+=(--secret "$SECRET")
[ -n "$TOKEN" ] && EXTRA+=(--token "$TOKEN")
set +e
"$J21/sks_setenv" run --enroll --account "$ACCOUNT" --uid "$UID_VAL" --handle-y "$HANDLE_Y" "${EXTRA[@]}" \
    --dev /dev/sep_sks --wait-s 300 --cpx 2 --out-dir "$LOG" > "$LOG/sks_enroll.out" 2> "$LOG/sks_enroll.log"
SE=$?
set -e
echo "sks_setenv rc=$SE (0 = verify_secret ACCEPTÉ PARAM 0 = jeton accepté SANS ACM, 1 = REFUS/SILENCE/non déverrouillé, 2 = rien écrit / erreur)" | tee -a "$LOG/sks_enroll.log"
for i in $(seq 1 1800); do
    journalctl -k -b --no-pager | grep -q "sep_native.*table de découverte" && break
    sleep 0.1
done
sleep 2
journalctl -k -b --no-pager | grep -E "sep_native" > "$LOG/kernel.log" || true
echo "journaux : $LOG (sepd reste lancé, pid $SEPD ; reboot pour finir)"
grep -E "sks getcap|sks setenv|create_keybag|copy_keybag|make_system|change_secret|change_lock_state|verify_secret|keystore|VERDICT|HALTED|DÉVERROUILLÉ|ACCEPTÉ|REFUS" "$LOG/kernel.log" || true
cat "$LOG/sks_enroll.out" || true
grep -E "locker|SAVE|STOP" "$LOG/sepd.log" | cut -c15- || true
# Divergence éventuelle avec le store du service (un SAVE pendant ce run = attendu si une op a persisté) :
diverged=0
for f in "$STORE"/master_*.bin "$STORE"/locker_save_*.bin; do
  cmp -s "$f" "$BAK/$(basename "$f")" || diverged=1
done
if [ "$diverged" = 1 ]; then
  echo "ATTENTION : $STORE a CHANGÉ pendant ce run (SAVE — attendu si make_system/change_secret/change_lock_state/verify_secret a persisté) ; le store du service ($SERVICE_STORE) est PÉRIMÉ pour ce SEP."
  echo "            NE PAS réactiver le service avant décision d'Albert."
else
  echo "store inchangé (0 SAVE) : service réactivable (rm /etc/sep-touchid/disabled ; reboot)."
fi
