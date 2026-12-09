#!/usr/bin/env bash
# ⚠️ CE RUN (sonde D2 lockState) = LECTURE SEULE du lockState (notif < EP 0x08 TAG 0x01) AUTOUR d'un déverrouillage
#       natif DÉJÀ ÉPROUVÉ. OFFLINE, SANS FileVault, SANS DOIGT, SANS 0x09, SANS image, SANS enrôlement.
#
# QUESTION QUI TRANCHE (docs/d2_gating_verdict.md point ouvert n°2 + verdict « route native », docs/d2_probe_design.md) :
#       notre déverrouillage keybag maison par `change_lock_state` (TAG fil 0x04, cible 0) — ÉPROUVÉ n=6/n=8
#       (sks_keybag_unlock.md §8, J24/J25) — efface-t-il AUSSI le bit 2 (blocage bio) du lockState, ou le bit 2 est-il
#       un gate distinct levé seulement par une validation de code ? Si l'unlock maison lève le bit 2 → D2 n'est PAS un
#       mur pour la route native ; sinon → gate distinct (mur).
#
# MÉTHODE (lecture seule) : ce run EST, côté SEP, EXACTEMENT le run J19-A1 (allow_sks=10, pending/j19_keybag_unlock.sh,
#       ÉPROUVÉ n=6/8) : chaîne identité (getcap → set_env → create_keybag → copy_keybag → make_system_keybag) PUIS UN
#       `change_lock_state` cible 0 (UNLOCK) sur notre keybag natif, SANS credential. RIEN DE PLUS n'est envoyé au SEP.
#       La SEULE chose en plus par rapport à J19-A1 : APRÈS le run, ce script EXTRAIT du kernel.log les notifications
#       lockState `< EP 0x08 TAG 0x01` (que le pilote REÇOIT et JOURNALISE déjà : sep_native.rs « notification
#       lockState », ligne ~1925) émises AVANT et APRÈS la notif de déverrouillage `< EP 0x12 TAG 0x00`, décode le u16
#       lockState (= TYPE | PARAM<<8, VU d2_gating_verdict.md §1) et le bit 2, et rend le verdict D2.
#
# LECTURE lockState = DÉJÀ DISPONIBLE / PASSIVE (détermination (a), honnête) : le lockState arrive en notification
#       SPONTANÉE du SEP sur EP 0x08 TAG 0x01 ; le pilote la reçoit et la journalise DÉJÀ (TYPE/PARAM/DATA bruts). On
#       n'ENVOIE RIEN au SEP pour l'obtenir : on N'UTILISE PAS la commande active `cmd_get_sks_lock_state` (qui, elle,
#       serait une OP NEUVE → go Albert, sonde séparée), ni aucun `0x09`. Le décodage u16+bits est fait ICI (bash) et
#       reflète le décodeur de référence testé en cargo (sep-proto/src/sbio_gate.rs : LockState / d2_verdict).
#
# ENDPOINTS TOUCHÉS : identiques à J19-A1. 0xFF/0xFE (boot SEPOS), 0x00 (CNTL : SECMODE + tampons 0x13/0x08/0x17/0x12/
#       0x0a), 0x13 (xART : store servi par sepd ; make_system/change_lock_state PEUVENT déclencher un SAVE xART —
#       ATTENDU, classe gérée par xart_gate, acquittés), 0x12 (getcap + set_env + create_keybag + copy_keybag +
#       make_system_keybag + change_lock_state, portes noyau, A12 recontrôlé à chaque op), 0x08 (UN mot 0x73 + ÉCOUTE
#       des notifications). AUCUN mot à 0x17/0x0a. PAS de relais (allow_sbio_relay=0), PAS de capteur, PAS de 0x03, PAS
#       de 0x09, PAS DE DOIGT. Paramètre : allow_sks=10.
#
# CLASSE / RISQUE : côté ÉCRITURE SEP, classe = J19-A1 (change_lock_state 0x04 cible 0) = DÉJÀ ÉPROUVÉE sur matériel
#       (n=6/8, journal J24/J25). La lecture du lockState est PASSIVE (classe « lecture », déjà dispo). MAIS c'est le
#       1er run d'un SCRIPT NEUF → par la règle « 1er run d'un script neuf = go Albert » et « dans le doute → go
#       Albert », ce run = **« go » explicite d'Albert REQUIS + power-cycle = Albert**. Claude ne lance PAS ce script.
#       Fail-closed à la 1re incohérence (A12 relu ≠ requête → Halted). Au pire, identique à J19-A1 : SAVE xART (copie
#       du store faite AVANT), Touch ID macOS + FileVault cassés (macOS SACRIFIABLE, Albert 2026-11-22 ; récupérable
#       DFU + ré-enrôlement), SEP figé/panique jusqu'au reboot (SEPOS relancé par un `reboot` Linux normal, VU n=7 ;
#       power-cycle = Albert). Filet AVANT : alarm_p5.img + backup perso + DFU.
#       ⚠️ SERVICE : AVANT ce run : `touch /etc/sep-touchid/disabled` puis `reboot`. APRÈS : vérifier que le store du
#       service n'a pas divergé, `rm /etc/sep-touchid/disabled`, reboot. REFUSE de tourner si le service est actif, si
#       sepd tourne, si le module est déjà chargé, ou si STORE = /var/lib/sepd.
#
# RÉSULTAT ATTENDU — VERDICT À 3 ISSUES (+ cas dégénérés), centré sur le bit 2 (l'analyse tranche, le script classe) :
#       - bit 2 EFFACÉ (posé au boot, absent après l'unlock)  => « D2 PAS UN MUR (route native) ».
#       - bit 2 TOUJOURS POSÉ après l'unlock                   => « D2 GATE DISTINCT (mur) ».
#       - AUCUNE notif lockState sur EP 0x08 après l'unlock    => « INDÉTERMINÉ » : le lockState de NOTRE keybag n'est
#         pas exposé sur 0x08 ; trancher exigerait la commande active cmd_get_sks_lock_state ou une sonde 0x09 (classe
#         NEUVE → go Albert, sonde séparée). C'est l'incertitude clé (notre keybag natif n'a pas de contexte user macOS).
#       Prédiction (hypothèse, d2_gating_verdict.md §VU point 2) : au boot ~0x0015 (bit 2 posé). L'issue sur le bit 2
#       après notre unlock SANS code est, elle, INCONNUE — c'est tout l'objet de la sonde.
#
# PRÉPARÉ PAR : agent driver (worktree isolé), 2026-12-09. JAMAIS LANCÉ. 1er run = « go » d'Albert + power-cycle Albert.
#
# Usage :
#   SELFTEST (ne touche RIEN, aucune écriture, aucun SEP) :   pending/d2_lockstate_probe_go.sh --selftest
#   RÉEL (root, après go d'Albert, boot SANS le service) :    [ACCOUNT=albert] [UID_VAL=1000] [HANDLE_Y=1] \
#                                                              pending/d2_lockstate_probe_go.sh [STORE]
set -euo pipefail

D2=${D2:-/home/albert/kbuild/d2}
REPO=/home/albert/Desktop/sep-touchid
SERVICE_STORE=/var/lib/sepd
# sha ÉPINGLÉS — À REMPLIR après le build ALARM du .ko allow_sks=10 (identité J16 + change_lock_state) et de sks_setenv
# (run --unlock). Tant qu'ils valent REPLIR_APRES_BUILD_ALARM, le run réel REFUSE de démarrer (garde « go d'Albert »).
# sha ÉPINGLÉS le 2026-12-09 — binaires peuplés dans ~/kbuild/d2 (sep_native.ko = le J5 allow_sks=10, SANS
# allow_catacomb, sha 2d350fb5 = celui de J30 ; sks_setenv = release 2026-12-08 avec run --unlock ; overlay/sepd/dtbo = J5).
WANT_KO=${D2_KO_SHA:-2d350fb5e411cb22f918caa407325308f9c79e27817df8bb4771514b9cf3f456}
WANT_TOOL=${D2_TOOL_SHA:-829302e44bfaf637f39ada8e5cfc05643d80bbdcd6c4ffdce31d470851563288}
WANT_SEPD=${D2_SEPD_SHA:-ee31e4202f515179dd51635dbd4fc1a9a6abeab7d2cc87532e218ad9f1ee4c8d}
WANT_OVL=${D2_OVL_SHA:-c6e39be2a04028bc8eb5aa2175ae7ce5052c961ee42a6040d378a6d435010309}
WANT_DTBO=${D2_DTBO_SHA:-8adbcb089a430fa63718c90a43dd5423afe0d52c8bfd0dc7eab0d60c51119771}

ACCOUNT=${ACCOUNT:-albert}
UID_VAL=${UID_VAL:-1000}
HANDLE_Y=${HANDLE_Y:-1}

# --- Décodeur lockState (reflet EXACT de sep-proto/src/sbio_gate.rs : LockState / d2_verdict) ----------------------
# u16 lockState = TYPE | (PARAM << 8) (VU d2_gating_verdict.md §1). bit 2 = blocage bio (HYPOTHÈSE, §9).
ls_state() { echo $(( $1 | ($2 << 8) )); }          # ls_state TYPE PARAM -> u16
ls_bit2()  { echo $(( ($1 >> 2) & 1 )); }           # ls_bit2 STATE -> 0/1 (blocage bio, hypothèse)
# d2_verdict BEFORE_STATE AFTER_STATE : "" si absent. Rend une des 4 étiquettes (identique à l'enum Rust).
d2_verdict() {
  local b="$1" a="$2"
  if [ -z "$a" ]; then echo "NoLockStateSeen"; return; fi
  if [ -z "$b" ]; then echo "NoLockStateSeen"; return; fi
  if [ "$(ls_bit2 "$b")" = 0 ]; then echo "Bit2AlreadyClearBefore"; return; fi
  if [ "$(ls_bit2 "$a")" = 1 ]; then echo "Bit2StillSet"; else echo "Bit2Cleared"; fi
}

# --- SELFTEST : exerce le décodeur sur les valeurs VU (0x0015 boot, 0x0228 après code) et les gardes. RIEN d'autre. --
if [ "${1:-}" = "--selftest" ]; then
  echo "[selftest] décodeur lockState (valeurs VU d2_gating_verdict.md §1/§2) :"
  s15=$(ls_state $((0x15)) $((0x00)));  echo "  TYPE 0x15 PARAM 0x00 -> state=$(printf 0x%04x "$s15") bit2=$(ls_bit2 "$s15") (attendu 0x0015, bit2=1)"
  s228=$(ls_state $((0x28)) $((0x02))); echo "  TYPE 0x28 PARAM 0x02 -> state=$(printf 0x%04x "$s228") bit2=$(ls_bit2 "$s228") (attendu 0x0228, bit2=0)"
  [ "$s15" = $((0x0015)) ] && [ "$(ls_bit2 "$s15")" = 1 ]  || { echo "[selftest] ÉCHEC décodage 0x0015"; exit 1; }
  [ "$s228" = $((0x0228)) ] && [ "$(ls_bit2 "$s228")" = 0 ] || { echo "[selftest] ÉCHEC décodage 0x0228"; exit 1; }
  echo "[selftest] verdict (0x0015 -> 0x0228) = $(d2_verdict "$s15" "$s228") (attendu Bit2Cleared)"
  echo "[selftest] verdict (0x0015 -> 0x0015) = $(d2_verdict "$s15" "$s15") (attendu Bit2StillSet)"
  echo "[selftest] verdict (0x0015 -> absent) = $(d2_verdict "$s15" "")  (attendu NoLockStateSeen)"
  [ "$(d2_verdict "$s15" "$s228")" = Bit2Cleared ] || { echo "[selftest] ÉCHEC verdict Cleared"; exit 1; }
  [ "$(d2_verdict "$s15" "$s15")" = Bit2StillSet ] || { echo "[selftest] ÉCHEC verdict StillSet"; exit 1; }
  [ "$(d2_verdict "$s15" "")" = NoLockStateSeen ] || { echo "[selftest] ÉCHEC verdict NoLockStateSeen"; exit 1; }
  echo "[selftest] OK — AUCUNE écriture, AUCUN SEP touché, AUCUN module chargé."
  exit 0
fi

# ======================= À PARTIR D'ICI : RUN RÉEL (exige le « go » d'Albert) =======================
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

[ "$(id -u)" = 0 ] || { echo "à lancer en root"; exit 1; }
# Garde « go d'Albert » : les sha256 des binaires DOIVENT avoir été remplis après la compilation ALARM.
[ "$WANT_KO" != REMPLIR_APRES_BUILD_ALARM ] && [ "$WANT_TOOL" != REMPLIR_APRES_BUILD_ALARM ] \
  || { echo "REFUS : recompiler sep_native.ko (allow_sks=10 : identité J16 + change_lock_state) + sks_setenv (run --unlock) sur ALARM, puis épingler WANT_KO/WANT_TOOL (sha256). 1er run d'un script neuf = go explicite d'Albert + power-cycle Albert."; exit 1; }
[ -n "$ACCOUNT" ] || { echo "ACCOUNT vide"; exit 1; }
alen=${#ACCOUNT}
{ [ "$alen" -ge 5 ] && [ "$alen" -le 8 ]; } || { echo "ACCOUNT='$ACCOUNT' fait $alen octets : doit faire 5..8 (trame 0x78)"; exit 1; }
[ -n "$UID_VAL" ] || { echo "UID_VAL vide"; exit 1; }
want() { [ "$2" = REMPLIR_APRES_BUILD_ALARM ] && return 0; [ "$(sha256sum "$D2/$1" | cut -d' ' -f1)" = "$2" ] || { echo "$D2/$1 n'est pas le binaire relu (sha256)"; exit 1; }; }
want sep_native.ko     "$WANT_KO"
want sks_setenv        "$WANT_TOOL"
want sepd              "$WANT_SEPD"
want sep_native_ovl.ko "$WANT_OVL"
want sep-native.dtbo   "$WANT_DTBO"
modinfo -F parm "$D2/sep_native.ko" | grep -q "allow_sks" || { echo "$D2/sep_native.ko sans paramètre allow_sks"; exit 1; }
[ -e /etc/sep-touchid/disabled ] || { echo "/etc/sep-touchid/disabled absent : désactiver le service (touch) puis reboot d'abord"; exit 1; }
if systemctl is-active --quiet sep-touchid 2>/dev/null; then echo "service sep-touchid actif : refus"; exit 1; fi
pgrep -x sepd >/dev/null && { echo "un sepd tourne déjà : refus"; exit 1; }
lsmod | grep -q "^sep_native " && { echo "sep_native déjà chargé (SEP déjà touché depuis ce boot) : reboot d'abord"; exit 1; }
[ -e /dev/sep_native ] && { echo "/dev/sep_native existe déjà : refus"; exit 1; }
[ "$(readlink -f "$STORE")" != "$(readlink -f "$SERVICE_STORE")" ] || { echo "STORE = store du service : refus (utiliser une copie)"; exit 1; }
[ -d "$STORE" ] && [ -n "$(ls -A "$STORE")" ] || { echo "STORE $STORE absent ou vide : ce test exige un store CHAÎNÉ"; exit 1; }
ls "$STORE"/master_*.bin >/dev/null 2>&1 || { echo "STORE $STORE sans master_*.bin : pas un boot chaîné"; exit 1; }
ls "$STORE"/locker_save_*.bin >/dev/null 2>&1 || { echo "STORE $STORE sans locker_save_*.bin : pas le store d'un seal complet"; exit 1; }
[ -s /etc/sepd/os_uuid ] || { echo "/etc/sepd/os_uuid absent : un store chaîné exige l'UUID du run qui l'a scellé"; exit 1; }
same=1
for f in "$STORE"/master_*.bin "$STORE"/locker_save_*.bin; do cmp -s "$f" "$SERVICE_STORE/$(basename "$f")" || same=0; done
[ "$same" = 1 ] || echo "ATTENTION : $STORE diffère de $SERVICE_STORE (master/locker) ; continuer = servir un autre état que le service"
bound() { basename "$(readlink -f "$1/driver" 2>/dev/null)" 2>/dev/null || true; }
for i in $(seq 1 600); do
  [ "$(bound /sys/bus/platform/devices/396408000.mbox)" = apple-mailbox ] \
    && [ "$(bound /sys/bus/platform/devices/3952c0000.iommu)" = apple-dart ] && break
  sleep 0.1
done
[ "$(bound /sys/bus/platform/devices/396408000.mbox)" = apple-mailbox ] || { echo "mailbox SEP non liée : refus"; exit 1; }
[ "$(bound /sys/bus/platform/devices/3952c0000.iommu)" = apple-dart ] || { echo "DART SEP non liée : refus"; exit 1; }

LOG=$REPO/logs/$(date +%Y%m%d-%H%M%S)_d2-lockstate-probe
mkdir -p "$LOG"
echo "sonde D2 : identité (compte « $ACCOUNT » uid=$UID_VAL handle_y=$HANDLE_Y) + change_lock_state(cible 0) sur neg_uid, SANS secret ; lecture lockState EP 0x08 TAG 0x01 avant/après" | tee "$LOG/userland.txt"
echo "STORE = $STORE :" | tee "$LOG/store.txt"; ls -l "$STORE" | tee -a "$LOG/store.txt"; sha256sum "$STORE"/*.bin >> "$LOG/store.txt"
BAK="${STORE%/}.avant-d2-$(date +%Y%m%d-%H%M%S)"; cp -a "$STORE" "$BAK"; echo "copie du store avant run : $BAK" | tee -a "$LOG/store.txt"
(cd "$D2" && sha256sum sep_native.ko sks_setenv sepd sep_native_ovl.ko sep-native.dtbo) > "$LOG/binaires.sha256"
cp "$D2/sep-native.dtbo" /lib/firmware/sep-native.dtbo
insmod "$D2/sep_native_ovl.ko"
# allow_sks=10 (J19-A1, ÉPROUVÉ) : identité J16 + change_lock_state cible 0 SANS secret. EP 0x08 ouvert
# (allow_sbio=1) UNIQUEMENT pour recevoir/journaliser les notifications lockState. PAS de relais (allow_sbio_relay=0).
# NOTE BLOCAGE (runs 15:47, 16:06, 16:21 du 2026-12-09, noyau 7.3.7) : sbio_open=1 (early open, déclenché par l'ack de
# l'annonce 0x1d 'sbio' SEP→AP sur EP 0x13) TIMEOUTE car cette annonce N'ARRIVE PAS sur ce noyau/état SEP (J24/J25 en
# 7.2.x l'avaient). Essai sbio_open=0 (open tardif via calme xART) : REFUSÉ au probe (allow_sks>=1 exige sbio_open=1).
# => AUCUN contournement par paramètre avec CE .ko. Débloquer D2 exige une modif driver + rebuild (c9) :
#    soit fiabiliser l'early-open sbio sur 7.3.7 (annonce 0x1d), soit autoriser l'open tardif avec allow_sks.
#    Voir docs/c9_build_brief_j31.md. Le script reste en sbio_open=1 (config valide) pour le .ko corrigé à venir.
insmod "$D2/sep_native.ko" allow_boot=1 allow_xart=1 allow_xart_save_ack=1 allow_sbio=1 allow_sbio_relay=0 \
    sbio_open=1 allow_sks=10 &
for i in $(seq 1 300); do [ -e /dev/sep_native ] && break; sleep 0.1; done
if [ ! -e /dev/sep_native ]; then
    echo "/dev/sep_native absent après 30 s"
    journalctl -k -b --no-pager | grep sep_native > "$LOG/kernel.log" || true
    exit 1
fi
"$D2/sepd" --store "$STORE" --os-uuid-file /etc/sepd/os_uuid --dev /dev/sep_native 2> "$LOG/sepd.log" &
SEPD=$!
# CORRECTIF (run 2026-12-09 15:47 : course perdue) : attendre que l'EP 0x12 (sks) soit DÉCOUVERT avant de lancer
# sks_setenv. Sinon, si des SAVE xART retardent la découverte de l'EP 0x12 de quelques secondes, l'outil se connecte
# trop tôt, voit « EP non ouverts » et abandonne (getcap NON ENVOYÉ, rc=2). On poll le journal jusqu'à 60 s.
echo "attente de la découverte de l'EP 0x12 (sks) avant sks_setenv…"
for i in $(seq 1 600); do journalctl -k -b --no-pager | grep -q "sep_native.*découverte : EP 0x12" && break; sleep 0.1; done
journalctl -k -b --no-pager | grep -q "sep_native.*découverte : EP 0x12" \
  || { echo "REFUS : EP 0x12 (sks) non découvert après 60 s — rien envoyé au SEP."; journalctl -k -b --no-pager | grep -E "sep_native" > "$LOG/kernel.log" || true; kill "$SEPD" 2>/dev/null || true; exit 1; }
sleep 1
set +e
"$D2/sks_setenv" run --unlock --account "$ACCOUNT" --uid "$UID_VAL" --handle-y "$HANDLE_Y" \
    --dev /dev/sep_sks --wait-s 300 --cpx 2 --out-dir "$LOG" > "$LOG/sks_unlock.out" 2> "$LOG/sks_unlock.log"
SE=$?
set -e
echo "sks_setenv rc=$SE (0 = keybag DÉVERROUILLÉ [NOTIF < TAG 0x00])" | tee -a "$LOG/sks_unlock.log"
for i in $(seq 1 1800); do journalctl -k -b --no-pager | grep -q "sep_native.*table de découverte" && break; sleep 0.1; done
sleep 2
journalctl -k -b --no-pager | grep -E "sep_native" > "$LOG/kernel.log" || true
echo "journaux : $LOG (sepd reste lancé, pid $SEPD ; reboot pour finir)"
grep -E "create_keybag|copy_keybag|make_system|change_lock_state|VERDICT|HALTED|DÉVERROUILLÉ|notification lockState" "$LOG/kernel.log" || true

# --- VERDICT D2 : décode les notifs lockState EP 0x08 TAG 0x01 avant/après la notif de déverrouillage 0x12 TAG 0x00 --
# Les lignes du pilote ont la forme :
#   « sbio < TAG 0x01 TYPE 0x15 PARAM 0x00 DATA 0x000001f5 (notification lockState, avant le 0x73) : 0x... »
# et la frontière avant/après = la 1re ligne « sks change_lock_state < NOTIF déverrouillage TAG 0x00 ».
awk '
  /notification lockState/ {
    ty=""; pm="";
    for (i=1;i<=NF;i++){ if($i=="TYPE") ty=$(i+1); if($i=="PARAM") pm=$(i+1); }
    st = strtonum(ty) + strtonum(pm)*256;
    phase = seen_unlock ? "APRES" : "AVANT";
    printf("lockState %s unlock : TYPE %s PARAM %s -> state 0x%04x bit2=%d\n", phase, ty, pm, st, int(st/4)%2);
    if (seen_unlock) after=st; else before=st; have=1;
  }
  /change_lock_state < NOTIF déverrouillage TAG 0x00/ { seen_unlock=1 }
  END {
    if (!have) { print "AUCUNE notif lockState EP 0x08 TAG 0x01 captée."; }
  }
' "$LOG/kernel.log" | tee "$LOG/d2_lockstate.txt"

BEFORE=$(awk '/notification lockState/{ty="";pm="";for(i=1;i<=NF;i++){if($i=="TYPE")ty=$(i+1);if($i=="PARAM")pm=$(i+1)};if(!u)last=strtonum(ty)+strtonum(pm)*256} /change_lock_state < NOTIF déverrouillage TAG 0x00/{u=1} END{if(last!="")print last}' "$LOG/kernel.log")
AFTER=$(awk '/change_lock_state < NOTIF déverrouillage TAG 0x00/{u=1} u&&/notification lockState/{ty="";pm="";for(i=1;i<=NF;i++){if($i=="TYPE")ty=$(i+1);if($i=="PARAM")pm=$(i+1)};last=strtonum(ty)+strtonum(pm)*256} END{if(last!="")print last}' "$LOG/kernel.log")

V=$(d2_verdict "${BEFORE:-}" "${AFTER:-}")
{
  echo "---- VERDICT D2 (bit 2 = blocage bio, HYPOTHÈSE d2_gating_verdict.md §9) ----"
  echo "lockState AVANT unlock : ${BEFORE:+$(printf 0x%04x "$BEFORE") (bit2=$(ls_bit2 "$BEFORE"))}${BEFORE:-ABSENT}"
  echo "lockState APRÈS unlock : ${AFTER:+$(printf 0x%04x "$AFTER") (bit2=$(ls_bit2 "$AFTER"))}${AFTER:-ABSENT}"
  case "$V" in
    Bit2Cleared)            echo "=> bit 2 EFFACÉ par notre unlock maison : D2 N'EST PAS UN MUR pour la route native." ;;
    Bit2StillSet)           echo "=> bit 2 TOUJOURS POSÉ après l'unlock : gate DISTINCT (mur) — levé seulement par une validation de code." ;;
    Bit2AlreadyClearBefore) echo "=> bit 2 déjà effacé AVANT l'unlock (état de boot inattendu) : non attribuable à notre unlock — à rejouer." ;;
    NoLockStateSeen)        echo "=> INDÉTERMINÉ : pas de notif lockState EP 0x08 exploitable pour NOTRE keybag. Trancher = cmd_get_sks_lock_state (actif) ou sonde 0x09 : CLASSE NEUVE → go Albert, sonde séparée." ;;
  esac
  echo "RÉSERVE : sémantique du bit 2 = HYPOTHÈSE (noms de fonctions kext), non vérifiée matériel."
} | tee -a "$LOG/d2_lockstate.txt"

grep -E "locker|SAVE|STOP" "$LOG/sepd.log" | cut -c15- || true
diverged=0
for f in "$STORE"/master_*.bin "$STORE"/locker_save_*.bin; do cmp -s "$f" "$BAK/$(basename "$f")" || diverged=1; done
if [ "$diverged" = 1 ]; then
  echo "ATTENTION : $STORE a CHANGÉ pendant ce run (SAVE — attendu si make_system/change_lock_state a persisté) ; store du service PÉRIMÉ. NE PAS réactiver le service avant décision d'Albert."
else
  echo "store inchangé (0 SAVE) : service réactivable (rm /etc/sep-touchid/disabled ; reboot)."
fi
