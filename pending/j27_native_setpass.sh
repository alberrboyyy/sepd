#!/usr/bin/env bash
# ⚠️ CE RUN (J27) = SONDE KEYSTORE PURE (EP 0x12), OFFLINE, SANS DOIGT, SANS CAPTEUR. Paramètre : allow_sks=18
#       (`run --enroll-setpass`). Chaîne MINIMALE de docs/sks_keybag_unlock.md §13.7 :
#       getcap → set_env → create_keybag(type=0) → change_secret(secret CLAIR choisi) → verify_secret(même secret +
#       credential 16 o), change_secret ET verify_secret SUR LE HANDLE que create_keybag a rendu. AUCUN copy_keybag,
#       AUCUN make_system_keybag, AUCUN change_lock_state, AUCUN 0x08/0x03/0x0a, AUCUN doigt.
# BUT : trancher LA question du projet (sks_keybag_unlock.md §13.6) — peut-on POSER nativement un passcode EN CLAIR
#       sur un keybag FRAIS type=0 (avant tout make_system_keybag), tel que :
#         (1) change_secret (0x07) l'ACCEPTE → PARAM 0 (et non −13 = refus de classe comme sur le keybag SYSTEM, §9) ;
#         (2) PUIS verify_secret (0x21) le RECONNAÎT → PARAM 0 (et non −5) et enregistre notre credential 16 o.
#       Le secret 6 o et le credential 16 o sont des valeurs de SONDE marquées (AP-choisies ; le kext ne les valide ni
#       en valeur ni en dérivation, §13.5). Le noyau branche le handle de create dans les deux ops et recalcule le
#       condensé (jamais inventé). On LIT le mot BRUT de create_keybag / change_secret / verify_secret : le verdict EST
#       le résultat. Rien `vérifié` matériel (seul le matériel tranche §13.6/§13.7).
# RÉSULTAT ATTENDU (3 verdicts sur EP 0x12, dans le kernel.log et la sortie sks_setenv) :
#         * create_keybag : « handle=… (PARAM 0) » (keybag type=0 frais alloué). Si REFUS → change_secret/verify_secret
#           sans objet (le script le dit, rc≠0).
#         * change_secret (TAG 0x87, TYPE 0x04) :
#              - « secret posé (PARAM 0) » → le SEP a POSÉ notre passcode clair sur un keybag frais type=0
#                (renverserait §13.6 « penche IMPOSSIBLE ») → verify_secret est émis ;
#              - OU « REFUS (PARAM 0xf3 = −13) » → refus de classe (comme sur SYSTEM, §9) → verify_secret SANS OBJET,
#                arrêt propre (le −13 EST une information utile ; ce n'est PAS un bug). PAS de halt sur −13.
#         * verify_secret (TAG 0xa1, TYPE 0x05), SEULEMENT si change_secret a rendu PARAM 0 :
#              - « ACCEPTÉ (PARAM 0) » → le SEP RECONNAÎT le secret clair et enregistre le credential → bascule
#                « passcode clair natif POSSIBLE » ;
#              - OU « REFUS (PARAM 0xfb = −5) ».
#         sks_setenv rc = 0 si les verdicts décisifs ont été LUS (change_secret lu, et verify_secret lu OU change_secret
#         refusé donc verify_secret sans objet) ; rc ≠ 0 si un mot est incohérent / SILENCE / NON ENVOYÉ (fail-closed).
# ENDPOINTS TOUCHÉS : 0xFF/0xFE (boot), 0x00 (CNTL : SECMODE + tampons, comme J19/J21), 0x13 (xART : store servi par
#       sepd ; create_keybag / change_secret / verify_secret PEUVENT déclencher des SAVE xART [persistance] — ATTENDU,
#       classe gérée par xart_gate, acquittés),
#       **0x12 : getcap + set_env + create_keybag + change_secret + verify_secret** (portes noyau : A12 recontrôlé à
#       chaque op — constantes / condensé v2 / cdhash ; nom de compte, uid, handle, secret 6 o et credential 16 o
#       LIBRES, non contrôlés en valeur, seulement en forme/longueur),
#       0x08 (UN seul mot 0x73, la poignée que la garde du probe exige — AUCUN relais, AUCUN 0x03, AUCUN doigt).
#       AUCUN mot à 0x17 ni à 0x0a. Paramètre : allow_sks=18. J27 (18) est identité+keystore PUR : la garde du probe
#       REFUSE toute combinaison avec allow_sbio_relay / allow_sbio_bio (fail-closed).
# CLASSE / RISQUE : CLASSE NEUVE — c'est le **1er change_secret (0x07) qui POSE réellement un secret sur un keybag
#       FRAIS type=0** (en J19-A2/J21, change_secret était posé sur un keybag SYSTEM et rendait −13 ; ici le keybag
#       n'est PAS marqué system — c'est tout le point §13.7). verify_secret n'est émis que si change_secret réussit.
#       1er run d'un script neuf ET classe jamais testée → **1er run = « go » explicite d'Albert REQUIS + reboot.**
#       Claude ne lance PAS ce script. Fail-closed à la 1re incohérence (A12 relu ≠ requête → Halted) ; −13/−5 NE sont
#       PAS des incohérences (verdicts attendus, lus, pas d'arrêt). PAS de doigt, PAS d'enrôlement réel. Au pire :
#       SAVE xART (copie du store faite AVANT ce run) via create_keybag/change_secret/verify_secret → Touch ID macOS +
#       FileVault cassés (macOS SACRIFIABLE, Albert 2026-11-22 ; récupérable DFU + ré-enrôlement), ou SEP figé/panique
#       jusqu'au reboot (SEPOS relancé par un reboot Linux normal, VU n=7 ; power-cycle physique = Albert).
#       Filet AVANT : alarm_p5.img + backup perso + DFU.
#       ⚠️ SERVICE : AVANT : `touch /etc/sep-touchid/disabled` puis `reboot`. APRÈS : vérifier que le store du service
#       n'a pas divergé (fin du script) ; si SAVE, NE PAS réactiver le service avant décision d'Albert.
# PRÉPARÉ PAR : agent driver, 2026-12-08 (J27, sonde set-passcode keystore pure OFFLINE sans doigt). JAMAIS LANCÉ.
#
# Usage (root, boot normal SANS le service : /etc/sep-touchid/disabled présent, puis reboot) :
#   [ACCOUNT=albert] [UID_VAL=1000] [HANDLE_Y=1] [SECRET=<hex 6 o>] [CRED16=<hex 16 o>] pending/j27_native_setpass.sh [STORE]
#   Défauts : compte « albert », uid 1000, handle_y 1 ; secret 6 o et credential 16 o = valeurs de SONDE marquées par
#   défaut de l'outil (secret « j314S! », credential 16× 0x11).
# Binaires attendus ($J27 = /home/albert/kbuild/j27) — recompilés sur ALARM (sep_native.ko allow_sks=18 ; sks_setenv
#   `run --enroll-setpass`), sha256 ci-dessous (résolus après le build du 2026-12-08) :
set -euo pipefail
J27=${J27:-/home/albert/kbuild/j27}
SERVICE_STORE=/var/lib/sepd
WANT_KO=cf7d94905ea48d8a9c343a084ba3f1b36fa54734a604bfb01e863bff14d30429
WANT_TOOL=7d4790cfeb274f18dad76427ad67ea5b6922126cfc6a9b4460cfe9968271ef3b
WANT_SEPD=6ad1992f12b0d300b37b6b20ba2e9e3c0cc44d4e02bd7b74ce031cc958e37f4a
WANT_OVL=c6e39be2a04028bc8eb5aa2175ae7ce5052c961ee42a6040d378a6d435010309
WANT_DTBO=8adbcb089a430fa63718c90a43dd5423afe0d52c8bfd0dc7eab0d60c51119771

# --- Valeurs userland (env ou argument). Défauts J16/J19 gagnants : compte « albert », uid 1000, handle_y 1. ---
ACCOUNT=${ACCOUNT:-albert}
UID_VAL=${UID_VAL:-1000}
HANDLE_Y=${HANDLE_Y:-1}
SECRET=${SECRET:-}
CRED16=${CRED16:-}
STORE=""
while [ $# -gt 0 ]; do
  case "$1" in
    --account)  ACCOUNT=$2; shift 2 ;;
    --uid)      UID_VAL=$2; shift 2 ;;
    --handle-y) HANDLE_Y=$2; shift 2 ;;
    --secret)   SECRET=$2; shift 2 ;;
    --cred16)   CRED16=$2; shift 2 ;;
    --*)        echo "argument inconnu : $1"; exit 2 ;;
    *)          [ -z "$STORE" ] && { STORE=$1; shift; } || { echo "argument en trop : $1"; exit 2; } ;;
  esac
done
STORE=${STORE:-/var/lib/sepd-run-20261122-230441}

[ "$(id -u)" = 0 ] || { echo "à lancer en root"; exit 1; }
# Garde-fou « go d'Albert » : les sha256 des binaires DOIVENT être ceux du build ALARM (jamais le marqueur à remplir).
[ "$WANT_KO" != REMPLIR_APRES_BUILD_ALARM ] && [ "$WANT_TOOL" != REMPLIR_APRES_BUILD_ALARM ] \
  || { echo "REFUS : recompiler sep_native.ko (allow_sks=18 : create_keybag + change_secret + verify_secret) + sks_setenv (run --enroll-setpass) sur ALARM, puis remplir WANT_KO/WANT_TOOL (sha256) dans ce script. 1er change_secret posant un secret sur un keybag frais : 1er run = go explicite d'Albert + reboot."; exit 1; }
# Nom de compte : non vide, 5..8 octets (contrainte de la trame fixe 0x78 de create_keybag).
[ -n "$ACCOUNT" ] || { echo "ACCOUNT vide"; exit 1; }
alen=${#ACCOUNT}
{ [ "$alen" -ge 5 ] && [ "$alen" -le 8 ]; } || { echo "ACCOUNT='$ACCOUNT' fait $alen octets : doit faire 5..8 (trame 0x78)"; exit 1; }
[ -n "$UID_VAL" ] || { echo "UID_VAL vide : fournir UID_VAL=<u32> (uid du compte, pour l'en-tête d'identité)"; exit 1; }
want() {  # want FICHIER SHA256 ; saute le contrôle tant que le sha256 reste le marqueur REMPLIR_APRES_BUILD_ALARM
  [ "$2" = REMPLIR_APRES_BUILD_ALARM ] && return 0
  [ "$(sha256sum "$J27/$1" | cut -d' ' -f1)" = "$2" ] || { echo "$J27/$1 n'est pas le binaire relu (sha256)"; exit 1; }
}
want sep_native.ko     "$WANT_KO"
want sks_setenv        "$WANT_TOOL"
want sepd              "$WANT_SEPD"
want sep_native_ovl.ko "$WANT_OVL"
want sep-native.dtbo   "$WANT_DTBO"
modinfo -F parm "$J27/sep_native.ko" | grep -q "allow_sks" || { echo "$J27/sep_native.ko sans paramètre allow_sks"; exit 1; }
# Le service ne doit PAS tenir le SEP pendant ce boot.
[ -e /etc/sep-touchid/disabled ] || { echo "/etc/sep-touchid/disabled absent : désactiver le service (touch) puis reboot d'abord"; exit 1; }
if systemctl is-active --quiet sep-touchid 2>/dev/null; then echo "service sep-touchid actif : refus"; exit 1; fi
pgrep -x sepd >/dev/null && { echo "un sepd tourne déjà : refus"; exit 1; }
pgrep -x sbiod >/dev/null && { echo "un sbiod tourne déjà : refus (J27 est keystore PUR, aucun capteur)"; exit 1; }
lsmod | grep -q "^sep_native " && { echo "sep_native déjà chargé (SEP déjà touché depuis ce boot) : reboot d'abord"; exit 1; }
[ -e /dev/sep_native ] && { echo "/dev/sep_native existe déjà : refus"; exit 1; }
# Jamais depuis le service : STORE=service refusé.
[ "${STORE}" != "service" ] || { echo "STORE=service interdit : utiliser une copie chaînée dédiée"; exit 1; }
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

LOG=/home/albert/Desktop/sep-touchid/logs/$(date +%Y%m%d-%H%M%S)_j27-native-setpass
mkdir -p "$LOG"
echo "J27 (allow_sks=18) : create_keybag(type=0, compte « $ACCOUNT » uid=$UID_VAL handle_y=$HANDLE_Y) PUIS change_secret(secret clair 6 o) PUIS verify_secret(secret 6 o + credential 16 o), sur le handle de create. SANS copy/make_system/unlock, SANS capteur, SANS doigt." | tee "$LOG/userland.txt"
echo "STORE = $STORE (servi tel quel) :" | tee "$LOG/store.txt"; ls -l "$STORE" | tee -a "$LOG/store.txt"
sha256sum "$STORE"/*.bin >> "$LOG/store.txt"
BAK="${STORE%/}.avant-j27-$(date +%Y%m%d-%H%M%S)"; cp -a "$STORE" "$BAK"; echo "copie du store avant run : $BAK" | tee -a "$LOG/store.txt"
(cd "$J27" && sha256sum sep_native.ko sks_setenv sepd sep_native_ovl.ko sep-native.dtbo) > "$LOG/binaires.sha256"
cp "$J27/sep-native.dtbo" /lib/firmware/sep-native.dtbo
insmod "$J27/sep_native_ovl.ko"
# allow_sks=18 (create_keybag + change_secret + verify_secret, chaîne minimale §13.7). PAS de relais (allow_sbio_relay=0),
# PAS de bio (pas de doigt). allow_sbio=1 sbio_open=1 : exigés par la garde du probe (UN seul 0x73, aucun 0x03).
insmod "$J27/sep_native.ko" allow_boot=1 allow_xart=1 allow_xart_save_ack=1 allow_sbio=1 allow_sbio_relay=0 \
    sbio_open=1 allow_sks=18 &
for i in $(seq 1 300); do [ -e /dev/sep_native ] && break; sleep 0.1; done
if [ ! -e /dev/sep_native ]; then
    echo "/dev/sep_native absent après 30 s"
    journalctl -k -b --no-pager | grep sep_native > "$LOG/kernel.log" || true
    exit 1
fi
"$J27/sepd" --store "$STORE" --os-uuid-file /etc/sepd/os_uuid --dev /dev/sep_native 2> "$LOG/sepd.log" &
SEPD=$!
# sks_setenv run --enroll-setpass = getcap, set_env, create_keybag(type=0), change_secret(secret clair), verify_secret.
# cpx=2. secret/credential = valeurs de SONDE par défaut de l'outil sauf SECRET (hex 6 o) / CRED16 (hex 16 o) fournis.
EXTRA=()
[ -n "$SECRET" ] && EXTRA+=(--secret "$SECRET")
[ -n "$CRED16" ] && EXTRA+=(--cred16 "$CRED16")
set +e
"$J27/sks_setenv" run --enroll-setpass --account "$ACCOUNT" --uid "$UID_VAL" --handle-y "$HANDLE_Y" "${EXTRA[@]}" \
    --dev /dev/sep_sks --wait-s 300 --cpx 2 --out-dir "$LOG" > "$LOG/sks_setpass.out" 2> "$LOG/sks_setpass.log"
SE=$?
set -e
echo "sks_setenv rc=$SE (0 = verdicts change_secret + verify_secret LUS [peu importe PARAM 0 / −13 / −5], 1 = mot incohérent/SILENCE/NON ENVOYÉ, 2 = rien écrit / erreur)" | tee -a "$LOG/sks_setpass.log"
for i in $(seq 1 1800); do
    journalctl -k -b --no-pager | grep -q "sep_native.*table de découverte" && break
    sleep 0.1
done
sleep 2
journalctl -k -b --no-pager | grep -E "sep_native" > "$LOG/kernel.log" || true
echo "journaux : $LOG (sepd reste lancé, pid $SEPD ; reboot pour finir)"
grep -E "sks getcap|sks setenv|create_keybag|change_secret|verify_secret|keystore|VERDICT|HALTED|ACCEPTÉ|REFUS|posé" "$LOG/kernel.log" || true
cat "$LOG/sks_setpass.out" || true
grep -E "locker|SAVE|STOP" "$LOG/sepd.log" | cut -c15- || true
# Divergence éventuelle avec le store du service (un SAVE pendant ce run = attendu si une op a persisté) :
diverged=0
for f in "$STORE"/master_*.bin "$STORE"/locker_save_*.bin; do
  cmp -s "$f" "$BAK/$(basename "$f")" || diverged=1
done
if [ "$diverged" = 1 ]; then
  echo "ATTENTION : $STORE a CHANGÉ pendant ce run (SAVE — attendu si create_keybag/change_secret/verify_secret a persisté) ; le store du service ($SERVICE_STORE) est PÉRIMÉ pour ce SEP."
  echo "            NE PAS réactiver le service avant décision d'Albert."
else
  echo "store inchangé (0 SAVE) : service réactivable (rm /etc/sep-touchid/disabled ; reboot)."
fi
