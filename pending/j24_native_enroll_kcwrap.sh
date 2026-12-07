#!/usr/bin/env bash
# ⚠️ CE RUN (J24) = SONDE kc_wrap keyclass 7 (EP 0x12), OFFLINE, SANS DOIGT. = la chaîne A1 (identité + change_lock_state
#       unlock, SANS change_secret, comme J22) PUIS UN kc_wrap(0x08) qui scelle 32 o de matière bio CONSTANTE en keyclass 7
#       sur NOTRE keybag natif déverrouillé. Paramètre : allow_sks=15 (`run --enroll-kcwrap`). C'est J22 (allow_sks=14) avec
#       kc_wrap À LA PLACE de verify_secret.
# POURQUOI (reverse fen.04, sks_keybag_unlock.md §10, 2026-12-07) : l'enrôlement Touch ID RÉUSSI de macOS, côté keystore,
#       = kc_wrap/kc_unwrap scellant la clé bio (32 o clair → 40 o enveloppé) dans le keybag UTILISATEUR −502 déverrouillé,
#       keyclass 7 — PAS de forge de jeton (0x1c = 0 occurrence dans toute la capture). Le transport est reproductible
#       (unlock natif §8 VÉRIFIÉ n=6 ; kc_wrap = wrapper mince §10.6). L'UNIQUE inconnu restant (§10.8) : le SEP accepte-t-il
#       un kc_wrap keyclass 7 sur un keybag déverrouillé SANS passcode (notre cas natif) — ou le refuse-t-il (mur ACM) ?
# BUT : trancher ce point et RIEN d'autre. On rejoue la chaîne A1 (getcap → set_env → create_keybag → copy_keybag →
#       make_system_keybag → change_lock_state cible 0 = UNLOCK), PUIS le noyau émet UN kc_wrap (> 0x12 TAG 0x08 TYPE 7
#       DATA 0x00900000, corps fixe 0x90 écrit par l'espace utilisateur : état 0 @0x54, keyclass 7 @0x64, blob#1 {len 0x20,
#       32 o de matière bio CONSTANTE arbitraire @0x6c}, u32 de queue 0 @0x8c).
#       TYPE 7 car PAS de change_secret (comme J22) ; le noyau (KCW_TXN) et le matcher de réponse
#       attendent 7. PAS de 0x03, PAS de poses, PAS de capteur, PAS de doigt. La « clé bio » est 32 o CONSTANTS (PAS un vrai
#       gabarit) : on teste l'ACCEPTATION keyclass 7, pas un enrôlement réel. Rien `vérifié` matériel.
# ✔️ TRAME kc_wrap ENTIÈREMENT VU (sks_keybag_unlock.md §10.9, reverse ciblé binaire+trace 2026-12-07, lève les 2 ex-DÉDUIT) :
#         - champ @0x54 (op/état) = 0 — CONFIRMÉ (comme tout op hors verify_secret).
#         - longueur totale = 0x90 (PAS 0x8c) : les 27 requêtes `> EP=0x12 TAG=0x08` de la capture 20261206-012002 portent
#           TOUTES DATA=0x00900000 ; la matière 32 o (wire 0x6c..0x8c) est suivie d'un u32 de queue @0x8c = 0 (__word, PAS un
#           blob) qui ferme la trame à 0x90. Réf : codec _code_ipc_kc_wrap @0x9976c58, builder __ipc_kc_wrap @0x996e248,
#           trame réelle 003704_12_A.bin. → plus de risque de REFUS « de forme » : un REFUS sera un vrai refus de politique.
# RÉSULTAT ATTENDU : comme J19-A1 jusqu'au change_lock_state (« DÉVERROUILLÉ (NOTIF < TAG 0x00) »), PUIS :
#         « sks kc_wrap > EP 0x12 TAG 0x08 TYPE 7 … » puis l'un de :
#              * « VERDICT sks kc_wrap : ACCEPTÉ (PARAM 0) » → sur un keybag déverrouillé SANS passcode, le SEP SCELLE une clé
#                keyclass 7 → la voie keystore-directe native est OUVERTE (§10) ; la phase 2 (0x03 + poses du doigt + vrai
#                kc_wrap du gabarit) vaut le coup. sks_setenv rc 0.
#              * OU « … REFUS (PARAM ≠ 0) » → le SEP refuse de sceller keyclass 7 sans passcode/credential ACM → mur ACM
#                CONFIRMÉ : attaquer la voie verify_secret/PasscodeValidated (acm_token.md), PAS un forge de jeton ni fv_new_kek.
#                (⚠️ d'ABORD écarter un REFUS de FORME dû à @0x54 / longueur — cf. bloc DÉDUIT ci-dessus.) sks_setenv rc 1.
#              * OU « … SILENCE / NON ENVOYÉ ».
# ENDPOINTS TOUCHÉS : 0xFF/0xFE (boot), 0x00 (CNTL : SECMODE + tampons, comme J19/J22), 0x13 (xART : store servi par
#       sepd ; make_system / change_lock_state / kc_wrap peuvent déclencher des SAVE xART [persistance] — ATTENDU, classe
#       gérée par xart_gate, acquittés),
#       **0x12 : getcap + set_env + create_keybag + copy_keybag + make_system_keybag + change_lock_state + kc_wrap**
#       (PAS de change_secret) (portes noyau : A12 recontrôlé à chaque op — constantes / condensé v2 / cdhash ; keyclass 7 et
#       blob#1 len 0x20 CONTRÔLÉS ; nom de compte, uid, handle et les 32 o de matière bio LIBRES, non contrôlés en valeur),
#       0x08 (UN mot 0x73). AUCUN mot à 0x17 ni à 0x0a. PAS de relais, PAS de 0x03, PAS de doigt. Paramètre : allow_sks=15.
#       J24 (15) est identité+keystore PUR : la garde du probe REFUSE toute combinaison avec allow_sbio_relay /
#       allow_sbio_bio (fail-closed).
# CLASSE / RISQUE : = J19-A1 (déjà VÉRIFIÉ n=6 : identité + change_lock_state unlock) + UN kc_wrap(0x08) en PLUS, SANS
#       change_secret. kc_wrap est un wrapper mince (§10.6 : ne teste rien côté AP) ; les 32 o de matière sont AP-choisis et
#       bruts → au pire REFUS (PARAM ≠ 0, bénin) ou SILENCE. Classe NEUVE (kc_wrap keyclass 7 jamais émis nativement) ET
#       1er run d'un script neuf → **1er run = « go » explicite d'Albert REQUIS + reboot.** Claude ne lance PAS ce script.
#       Fail-closed à la 1re incohérence (A12 relu ≠ requête → Halted). PAS de doigt, PAS d'enrôlement réel. Au pire : SAVE
#       xART (copie du store faite AVANT) via la chaîne identité/unlock, Touch ID macOS + FileVault cassés (macOS SACRIFIABLE,
#       Albert 2026-11-22 ; récupérable DFU), SEP figé/panique jusqu'au reboot (SEPOS relancé par un reboot Linux normal,
#       VU n=7 ; power-cycle = Albert). Filet AVANT : alarm_p5.img + backup perso + DFU.
#       ⚠️ SERVICE : AVANT : `touch /etc/sep-touchid/disabled` puis `reboot`. APRÈS : vérifier que le store du service n'a
#       pas divergé (fin du script) ; si SAVE, NE PAS réactiver le service avant décision d'Albert.
# PRÉPARÉ PAR : c9 (session PC) + fork driver (kmod allow_sks=15 + outil --enroll-kcwrap), 2026-12-07. JAMAIS LANCÉ.
#
# Usage (root, boot normal SANS le service : /etc/sep-touchid/disabled présent, puis reboot) :
#   [ACCOUNT=albert] [UID_VAL=1000] [HANDLE_Y=1] [BIO=<hex 32 o>] pending/j24_native_enroll_kcwrap.sh [STORE]
#   Défauts : compte « albert », uid 1000, handle_y 1 ; matière bio 32 o = constante par défaut de l'outil (0x5A…).
# Binaires attendus ($J24 = /home/albert/kbuild/j24) — buildés sur ALARM (sep_native.ko AVEC le niveau 15 ; sks_setenv AVEC
#   `run --enroll-kcwrap`), sha256 ci-dessous (c'est le garde-fou « go d'Albert ») :
set -euo pipefail
J24=${J24:-/home/albert/kbuild/j24}
SERVICE_STORE=/var/lib/sepd
WANT_KO=46fc948fe5b7fcceef1b60e3765a579394ec87a8cbdd05d458f733f2070baf7a
WANT_TOOL=664d7d788d9843280c4f02c4ee0302b7ae9d6e05b25512a8ca228d5cc2c0fa17
WANT_SEPD=ee31e4202f515179dd51635dbd4fc1a9a6abeab7d2cc87532e218ad9f1ee4c8d
WANT_OVL=4401f828553f7bff20e6714c4a136577897a934dd0d4105a39261eba1f198d14
WANT_DTBO=8adbcb089a430fa63718c90a43dd5423afe0d52c8bfd0dc7eab0d60c51119771

# --- Valeurs userland (env ou argument). Défauts J16/J19 gagnants : compte « albert », uid 1000, handle_y 1. ---
ACCOUNT=${ACCOUNT:-albert}
UID_VAL=${UID_VAL:-1000}
HANDLE_Y=${HANDLE_Y:-1}
BIO=${BIO:-}
STORE=""
while [ $# -gt 0 ]; do
  case "$1" in
    --account)  ACCOUNT=$2; shift 2 ;;
    --uid)      UID_VAL=$2; shift 2 ;;
    --handle-y) HANDLE_Y=$2; shift 2 ;;
    --bio)      BIO=$2; shift 2 ;;
    --*)        echo "argument inconnu : $1"; exit 2 ;;
    *)          [ -z "$STORE" ] && { STORE=$1; shift; } || { echo "argument en trop : $1"; exit 2; } ;;
  esac
done
STORE=${STORE:-/var/lib/sepd-run-20261122-230441}

[ "$(id -u)" = 0 ] || { echo "à lancer en root"; exit 1; }
# Garde-fou « go d'Albert » : les sha256 des binaires DOIVENT avoir été remplis après la compilation ALARM.
[ "$WANT_KO" != REMPLIR_APRES_BUILD_ALARM ] && [ "$WANT_TOOL" != REMPLIR_APRES_BUILD_ALARM ] \
  || { echo "REFUS : recompiler sep_native.ko (niveau allow_sks=15 : chaîne A1 + kc_wrap keyclass 7, SANS change_secret) + sks_setenv (run --enroll-kcwrap) sur ALARM, puis remplir WANT_KO/WANT_TOOL (sha256) dans ce script. kc_wrap keyclass 7 en 7e transaction jamais émis : 1er run = go explicite d'Albert + reboot."; exit 1; }
# Nom de compte : non vide, 5..8 octets (contrainte de la trame fixe 0x78 de create_keybag).
[ -n "$ACCOUNT" ] || { echo "ACCOUNT vide"; exit 1; }
alen=${#ACCOUNT}
{ [ "$alen" -ge 5 ] && [ "$alen" -le 8 ]; } || { echo "ACCOUNT='$ACCOUNT' fait $alen octets : doit faire 5..8 (trame 0x78)"; exit 1; }
[ -n "$UID_VAL" ] || { echo "UID_VAL vide : fournir UID_VAL=<u32> (uid du compte, pour neg_uid)"; exit 1; }
want() {  # want FICHIER SHA256 ; saute le contrôle tant que le sha256 reste le marqueur REMPLIR_APRES_BUILD_ALARM
  [ "$2" = REMPLIR_APRES_BUILD_ALARM ] && return 0
  [ "$(sha256sum "$J24/$1" | cut -d' ' -f1)" = "$2" ] || { echo "$J24/$1 n'est pas le binaire relu (sha256)"; exit 1; }
}
want sep_native.ko     "$WANT_KO"
want sks_setenv        "$WANT_TOOL"
want sepd              "$WANT_SEPD"
want sep_native_ovl.ko "$WANT_OVL"
want sep-native.dtbo   "$WANT_DTBO"
modinfo -F parm "$J24/sep_native.ko" | grep -q "allow_sks" || { echo "$J24/sep_native.ko sans paramètre allow_sks"; exit 1; }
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

LOG=/home/albert/Desktop/sep-touchid/logs/$(date +%Y%m%d-%H%M%S)_j24-native-enroll-kcwrap
mkdir -p "$LOG"
echo "J24 (allow_sks=15) : chaîne A1 (compte « $ACCOUNT » uid=$UID_VAL handle_y=$HANDLE_Y) + change_lock_state unlock SANS change_secret PUIS kc_wrap(0x08, keyclass 7, matière bio 32 o constante). SANS doigt." | tee "$LOG/userland.txt"
echo "STORE = $STORE (servi tel quel) :" | tee "$LOG/store.txt"; ls -l "$STORE" | tee -a "$LOG/store.txt"
sha256sum "$STORE"/*.bin >> "$LOG/store.txt"
BAK="${STORE%/}.avant-j24-$(date +%Y%m%d-%H%M%S)"; cp -a "$STORE" "$BAK"; echo "copie du store avant run : $BAK" | tee -a "$LOG/store.txt"
(cd "$J24" && sha256sum sep_native.ko sks_setenv sepd sep_native_ovl.ko sep-native.dtbo) > "$LOG/binaires.sha256"
cp "$J24/sep-native.dtbo" /lib/firmware/sep-native.dtbo
insmod "$J24/sep_native_ovl.ko"
# allow_sks=15 (chaîne A1 + kc_wrap, SANS change_secret). PAS de relais (allow_sbio_relay=0), PAS de bio (pas de doigt).
insmod "$J24/sep_native.ko" allow_boot=1 allow_xart=1 allow_xart_save_ack=1 allow_sbio=1 allow_sbio_relay=0 \
    sbio_open=1 allow_sks=15 &
for i in $(seq 1 300); do [ -e /dev/sep_native ] && break; sleep 0.1; done
if [ ! -e /dev/sep_native ]; then
    echo "/dev/sep_native absent après 30 s"
    journalctl -k -b --no-pager | grep sep_native > "$LOG/kernel.log" || true
    exit 1
fi
"$J24/sepd" --store "$STORE" --os-uuid-file /etc/sepd/os_uuid --dev /dev/sep_native 2> "$LOG/sepd.log" &
SEPD=$!
# sks_setenv run --enroll-kcwrap = chaîne A1 (getcap, set_env, create, copy, make_system, change_lock_state SANS change_secret)
# puis kc_wrap(0x08, keyclass 7). cpx=2. matière bio = défaut de l'outil sauf BIO fourni.
EXTRA=()
[ -n "$BIO" ] && EXTRA+=(--bio "$BIO")
set +e
"$J24/sks_setenv" run --enroll-kcwrap --account "$ACCOUNT" --uid "$UID_VAL" --handle-y "$HANDLE_Y" "${EXTRA[@]}" \
    --dev /dev/sep_sks --wait-s 300 --cpx 2 --out-dir "$LOG" > "$LOG/sks_kcwrap.out" 2> "$LOG/sks_kcwrap.log"
SE=$?
set -e
echo "sks_setenv rc=$SE (0 = kc_wrap ACCEPTÉ PARAM 0 = keyclass 7 scellé SANS ACM = voie native OUVERTE, 1 = REFUS/SILENCE/non déverrouillé = mur ACM, 2 = rien écrit / erreur)" | tee -a "$LOG/sks_kcwrap.log"
for i in $(seq 1 1800); do
    journalctl -k -b --no-pager | grep -q "sep_native.*table de découverte" && break
    sleep 0.1
done
sleep 2
journalctl -k -b --no-pager | grep -E "sep_native" > "$LOG/kernel.log" || true
echo "journaux : $LOG (sepd reste lancé, pid $SEPD ; reboot pour finir)"
grep -E "sks getcap|sks setenv|create_keybag|copy_keybag|make_system|change_lock_state|kc_wrap|keystore|VERDICT|HALTED|DÉVERROUILLÉ|ACCEPTÉ|REFUS" "$LOG/kernel.log" || true
cat "$LOG/sks_kcwrap.out" || true
grep -E "locker|SAVE|STOP" "$LOG/sepd.log" | cut -c15- || true
# Divergence éventuelle avec le store du service (un SAVE pendant ce run = attendu si une op a persisté) :
diverged=0
for f in "$STORE"/master_*.bin "$STORE"/locker_save_*.bin; do
  cmp -s "$f" "$BAK/$(basename "$f")" || diverged=1
done
if [ "$diverged" = 1 ]; then
  echo "ATTENTION : $STORE a CHANGÉ pendant ce run (SAVE — attendu si make_system/change_lock_state/kc_wrap a persisté) ; le store du service ($SERVICE_STORE) est PÉRIMÉ pour ce SEP."
  echo "            NE PAS réactiver le service avant décision d'Albert."
else
  echo "store inchangé (0 SAVE) : service réactivable (rm /etc/sep-touchid/disabled ; reboot)."
fi
