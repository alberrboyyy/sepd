#!/usr/bin/env bash
# ⚠️ CE RUN (J25) = ROUND-TRIP kc_wrap/kc_unwrap natif (EP 0x12), OFFLINE, SANS DOIGT. = la chaîne J24 (identité + unlock A1
#       SANS change_secret + kc_wrap keyclass 7 de 32 o CONSTANTS) PUIS, SI kc_wrap répond PARAM 0, le NOYAU chaîne UN
#       kc_unwrap(0x45) du blob enveloppé 40 o que kc_wrap vient de rendre, et compare la clé claire 32 o rendue par le SEP
#       aux 32 o d'entrée. Paramètre : allow_sks=16 (`run --enroll-roundtrip`). C'est J24 (allow_sks=15) + kc_unwrap chaîné.
# POURQUOI : J24 a prouvé (VÉRIFIÉ n=1, sks_keybag_unlock.md §11) que le SEP ACCEPTE un kc_wrap keyclass 7 sur NOTRE keybag
#       natif déverrouillé SANS passcode (la voie keystore-directe est ouverte). Reste à prouver que le scellé est RELISABLE :
#       que kc_unwrap rend EXACTEMENT nos 32 o. Le blob 40 o de J24 N'EST PAS réutilisable après reboot (il est enveloppé sous
#       une clé liée au keybag de CE run ; J25 recrée un keybag frais) → l'aller-retour DOIT se faire DANS LA MÊME PASSE :
#       kc_wrap(32 o constante) → kc_unwrap(le blob 40 o que kc_wrap vient de rendre) → vérifier la clé rendue == les 32 o.
# BUT : trancher ce point et RIEN d'autre (et confirmer kc_wrap n=2). On rejoue la chaîne J24 (getcap → set_env →
#       create_keybag → copy_keybag → make_system_keybag → change_lock_state cible 0 = UNLOCK → kc_wrap 0x08 TYPE 7
#       keyclass 7, bio 32 o constante), PUIS le NOYAU émet UN kc_unwrap (> 0x12 TAG 0x45 TYPE 8 DATA 0x00980000, corps 0x98
#       BÂTI PAR LE NOYAU : état 0 @0x54, handle_y @0x58, neg_uid @0x60, keyclass 7 @0x64, blob#1 {len 0x28=40 @0x68, le blob
#       enveloppé 40 o rendu par kc_wrap @0x6c}, u32 de queue 0 @0x94). PAS de change_secret, PAS de 0x03, PAS de capteur,
#       PAS de doigt. La « clé bio » est 32 o CONSTANTS (PAS un vrai gabarit) : on teste l'ALLER-RETOUR, pas un enrôlement réel.
# ✔️ TRAME kc_unwrap ENTIÈREMENT VU (sks_keybag_unlock.md §10.2 + trace 20261206-012002 fen.04, 003710_12_A.bin hexdumpé) :
#         - longueur totale 0x98 (DATA=0x00980000 sur LES 20 kc_unwrap de la capture) ;
#         - état @0x54 = 0, keyclass @0x64 = 7, blob#1 len @0x68 = 0x28 (40 o), u32 de queue @0x94 = 0 — tous lus octet-près.
#         - AUCUN champ DÉDUIT : la grille entière est VU sur le fil (contrairement à kc_wrap où @0x54/longueur l'avaient été).
#         - ALLER-RETOUR PROUVÉ sous macOS (§10.2) : la sortie 40 o de kc_wrap (003705_B) == l'entrée de kc_unwrap (003710_A) ;
#           la sortie 32 o de kc_unwrap (003711_B @+0x5c) == l'entrée 32 o du kc_wrap (003704_A). J25 reproduit cela nativement.
#       Le noyau CHAÎNE le blob 40 o (lu directement en B+0x5c à la réponse kc_wrap, 0x84 o requis) — JAMAIS depuis l'espace
#       utilisateur ; il réutilise les champs d'en-tête/handle de la requête kc_wrap validée et recalcule le condensé v2.
# RÉSULTAT ATTENDU : comme J24 jusqu'au kc_wrap (« VERDICT sks kc_wrap : ACCEPTÉ (PARAM 0) »), PUIS :
#         « sks kc_unwrap > EP 0x12 TAG 0x45 TYPE 8 … » puis l'un de :
#              * « VERDICT sks kc_unwrap : ROUND-TRIP OK (PARAM 0 ; clé claire 32 o rendue == les 32 o d'entrée du kc_wrap) »
#                → le scellé natif keyclass 7 est RELISABLE octet-près (§10.2) : l'aller-retour natif est démontré. sks_setenv rc 0.
#              * OU « … clé ≠ entrée » (PARAM 0 mais clé différente) → sks_setenv rc 1.
#              * OU « … REFUS (PARAM ≠ 0) » → le SEP refuse de désenvelopper le scellé → sks_setenv rc 1.
#              * OU « … SILENCE / NON ENVOYÉ » (kc_wrap n'a pas rendu de blob) → sks_setenv rc 1.
# ENDPOINTS TOUCHÉS : 0xFF/0xFE (boot), 0x00 (CNTL : SECMODE + tampons, comme J24), 0x13 (xART : store servi par sepd ;
#       make_system / change_lock_state / kc_wrap / kc_unwrap peuvent déclencher des SAVE xART [persistance] — ATTENDU, classe
#       gérée par xart_gate, acquittés),
#       **0x12 : getcap + set_env + create_keybag + copy_keybag + make_system_keybag + change_lock_state + kc_wrap + kc_unwrap**
#       (PAS de change_secret) (portes noyau : A12 recontrôlé à chaque op — constantes / condensé v2 / cdhash ; keyclass 7,
#       blob#1 len 0x20 (wrap) / 0x28 (unwrap), queue 0 CONTRÔLÉS ; nom de compte, uid, handle et les 32 o de matière bio LIBRES),
#       0x08 (UN mot 0x73). AUCUN mot à 0x17 ni à 0x0a. PAS de relais, PAS de 0x03, PAS de doigt. Paramètre : allow_sks=16.
#       J25 (16) est identité+keystore PUR : la garde du probe REFUSE toute combinaison avec allow_sbio_relay /
#       allow_sbio_bio (fail-closed).
# CLASSE / RISQUE : = J24 (déjà VÉRIFIÉ n=1 : identité + unlock + kc_wrap keyclass 7 ACCEPTÉ) + UN kc_unwrap(0x45) chaîné EN
#       PLUS, du blob que kc_wrap vient de rendre, SANS change_secret. kc_unwrap est un wrapper mince (§10.6 : ne teste rien
#       côté AP) ; son entrée est la SORTIE du SEP (notre blob), sa sortie attendue = nos 32 o → au pire REFUS (PARAM ≠ 0,
#       bénin), clé ≠ entrée (bénin) ou SILENCE. Classe NEUVE (kc_unwrap jamais émis nativement) ET 1er run d'un script neuf →
#       **1er run = « go » explicite d'Albert REQUIS + reboot.** Claude ne lance PAS ce script.
#       Fail-closed à la 1re incohérence (A12 relu ≠ requête bâtie → Halted). PAS de doigt, PAS d'enrôlement réel. Au pire :
#       SAVE xART (copie du store faite AVANT) via la chaîne identité/unlock/kc_wrap, Touch ID macOS + FileVault cassés (macOS
#       SACRIFIABLE, Albert 2026-11-22 ; récupérable DFU), SEP figé/panique jusqu'au reboot (SEPOS relancé par un reboot Linux
#       normal, VU n=7 ; power-cycle = Albert). Filet AVANT : alarm_p5.img + backup perso + DFU.
#       ⚠️ SERVICE : AVANT : `touch /etc/sep-touchid/disabled` puis `reboot`. APRÈS : vérifier que le store du service n'a
#       pas divergé (fin du script) ; si SAVE, NE PAS réactiver le service avant décision d'Albert.
# PRÉPARÉ PAR : c9 (session PC) + fork driver (kmod allow_sks=16 + outil --enroll-roundtrip), 2026-12-07. JAMAIS LANCÉ.
#
# Usage (root, boot normal SANS le service : /etc/sep-touchid/disabled présent, puis reboot) :
#   [ACCOUNT=albert] [UID_VAL=1000] [HANDLE_Y=1] [BIO=<hex 32 o>] pending/j25_native_enroll_roundtrip.sh [STORE]
#   Défauts : compte « albert », uid 1000, handle_y 1 ; matière bio 32 o = constante par défaut de l'outil (0x5A…).
# Binaires attendus ($J25 = /home/albert/kbuild/j25) — buildés sur ALARM (sep_native.ko AVEC le niveau 16 ; sks_setenv AVEC
#   `run --enroll-roundtrip`), sha256 ci-dessous (c'est le garde-fou « go d'Albert ») :
set -euo pipefail
J25=${J25:-/home/albert/kbuild/j25}
SERVICE_STORE=/var/lib/sepd
WANT_KO=34fc3c31fe5e082381bce751235dd65339112e56a38166d409b70b3045d56f24
WANT_TOOL=7bf6be14992b1390c906e5709cb359ebf540846f9f7ceff1e018640cf8c33516
WANT_SEPD=ee31e4202f515179dd51635dbd4fc1a9a6abeab7d2cc87532e218ad9f1ee4c8d
WANT_OVL=4401f828553f7bff20e6714c4a136577897a934dd0d4105a39261eba1f198d14
WANT_DTBO=8adbcb089a430fa63718c90a43dd5423afe0d52c8bfd0dc7eab0d60c51119771

# --- Valeurs userland (env ou argument). Défauts J16/J19/J24 gagnants : compte « albert », uid 1000, handle_y 1. ---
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
  || { echo "REFUS : recompiler sep_native.ko (niveau allow_sks=16 : chaîne J24 + kc_unwrap chaîné) + sks_setenv (run --enroll-roundtrip) sur ALARM, puis remplir WANT_KO/WANT_TOOL (sha256) dans ce script. kc_unwrap chaîné jamais émis : 1er run = go explicite d'Albert + reboot."; exit 1; }
# Nom de compte : non vide, 5..8 octets (contrainte de la trame fixe 0x78 de create_keybag).
[ -n "$ACCOUNT" ] || { echo "ACCOUNT vide"; exit 1; }
alen=${#ACCOUNT}
{ [ "$alen" -ge 5 ] && [ "$alen" -le 8 ]; } || { echo "ACCOUNT='$ACCOUNT' fait $alen octets : doit faire 5..8 (trame 0x78)"; exit 1; }
[ -n "$UID_VAL" ] || { echo "UID_VAL vide : fournir UID_VAL=<u32> (uid du compte, pour neg_uid)"; exit 1; }
want() {  # want FICHIER SHA256 ; saute le contrôle tant que le sha256 reste le marqueur REMPLIR_APRES_BUILD_ALARM
  [ "$2" = REMPLIR_APRES_BUILD_ALARM ] && return 0
  [ "$(sha256sum "$J25/$1" | cut -d' ' -f1)" = "$2" ] || { echo "$J25/$1 n'est pas le binaire relu (sha256)"; exit 1; }
}
want sep_native.ko     "$WANT_KO"
want sks_setenv        "$WANT_TOOL"
want sepd              "$WANT_SEPD"
want sep_native_ovl.ko "$WANT_OVL"
want sep-native.dtbo   "$WANT_DTBO"
modinfo -F parm "$J25/sep_native.ko" | grep -q "allow_sks" || { echo "$J25/sep_native.ko sans paramètre allow_sks"; exit 1; }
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

LOG=/home/albert/Desktop/sep-touchid/logs/$(date +%Y%m%d-%H%M%S)_j25-native-enroll-roundtrip
mkdir -p "$LOG"
echo "J25 (allow_sks=16) : chaîne J24 (compte « $ACCOUNT » uid=$UID_VAL handle_y=$HANDLE_Y) + kc_wrap(keyclass 7, bio 32 o constante) PUIS kc_unwrap CHAÎNÉ par le noyau. Round-trip. SANS doigt." | tee "$LOG/userland.txt"
echo "STORE = $STORE (servi tel quel) :" | tee "$LOG/store.txt"; ls -l "$STORE" | tee -a "$LOG/store.txt"
sha256sum "$STORE"/*.bin >> "$LOG/store.txt"
BAK="${STORE%/}.avant-j25-$(date +%Y%m%d-%H%M%S)"; cp -a "$STORE" "$BAK"; echo "copie du store avant run : $BAK" | tee -a "$LOG/store.txt"
(cd "$J25" && sha256sum sep_native.ko sks_setenv sepd sep_native_ovl.ko sep-native.dtbo) > "$LOG/binaires.sha256"
cp "$J25/sep-native.dtbo" /lib/firmware/sep-native.dtbo
insmod "$J25/sep_native_ovl.ko"
# allow_sks=16 (chaîne J24 + kc_unwrap chaîné, SANS change_secret). PAS de relais (allow_sbio_relay=0), PAS de bio (pas de doigt).
insmod "$J25/sep_native.ko" allow_boot=1 allow_xart=1 allow_xart_save_ack=1 allow_sbio=1 allow_sbio_relay=0 \
    sbio_open=1 allow_sks=16 &
for i in $(seq 1 300); do [ -e /dev/sep_native ] && break; sleep 0.1; done
if [ ! -e /dev/sep_native ]; then
    echo "/dev/sep_native absent après 30 s"
    journalctl -k -b --no-pager | grep sep_native > "$LOG/kernel.log" || true
    exit 1
fi
"$J25/sepd" --store "$STORE" --os-uuid-file /etc/sepd/os_uuid --dev /dev/sep_native 2> "$LOG/sepd.log" &
SEPD=$!
# sks_setenv run --enroll-roundtrip = chaîne J24 (getcap, set_env, create, copy, make_system, change_lock_state, kc_wrap)
# puis le NOYAU chaîne kc_unwrap(0x45). cpx=2. matière bio = défaut de l'outil sauf BIO fourni.
EXTRA=()
[ -n "$BIO" ] && EXTRA+=(--bio "$BIO")
set +e
"$J25/sks_setenv" run --enroll-roundtrip --account "$ACCOUNT" --uid "$UID_VAL" --handle-y "$HANDLE_Y" "${EXTRA[@]}" \
    --dev /dev/sep_sks --wait-s 300 --cpx 2 --out-dir "$LOG" > "$LOG/sks_roundtrip.out" 2> "$LOG/sks_roundtrip.log"
SE=$?
set -e
echo "sks_setenv rc=$SE (0 = ROUND-TRIP OK : kc_wrap ACCEPTÉ PARAM 0 ET kc_unwrap rend EXACTEMENT les 32 o d'entrée = scellé relisable octet-près ; 1 = kc_wrap refusé OU kc_unwrap clé≠entrée/REFUS/SILENCE ; 2 = rien écrit / erreur)" | tee -a "$LOG/sks_roundtrip.log"
for i in $(seq 1 1800); do
    journalctl -k -b --no-pager | grep -q "sep_native.*table de découverte" && break
    sleep 0.1
done
sleep 2
journalctl -k -b --no-pager | grep -E "sep_native" > "$LOG/kernel.log" || true
echo "journaux : $LOG (sepd reste lancé, pid $SEPD ; reboot pour finir)"
grep -E "sks getcap|sks setenv|create_keybag|copy_keybag|make_system|change_lock_state|kc_wrap|kc_unwrap|keystore|VERDICT|HALTED|DÉVERROUILLÉ|ACCEPTÉ|REFUS|ROUND-TRIP" "$LOG/kernel.log" || true
cat "$LOG/sks_roundtrip.out" || true
grep -E "locker|SAVE|STOP" "$LOG/sepd.log" | cut -c15- || true
# Divergence éventuelle avec le store du service (un SAVE pendant ce run = attendu si une op a persisté) :
diverged=0
for f in "$STORE"/master_*.bin "$STORE"/locker_save_*.bin; do
  cmp -s "$f" "$BAK/$(basename "$f")" || diverged=1
done
if [ "$diverged" = 1 ]; then
  echo "ATTENTION : $STORE a CHANGÉ pendant ce run (SAVE — attendu si make_system/change_lock_state/kc_wrap/kc_unwrap a persisté) ; le store du service ($SERVICE_STORE) est PÉRIMÉ pour ce SEP."
  echo "            NE PAS réactiver le service avant décision d'Albert."
else
  echo "store inchangé (0 SAVE) : service réactivable (rm /etc/sep-touchid/disabled ; reboot)."
fi
