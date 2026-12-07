#!/usr/bin/env bash
# ⚠️ CE RUN (J22) = SONDE verify_secret SANS change_secret (EP 0x12), OFFLINE, SANS DOIGT. = la chaîne A1 (identité +
#       change_lock_state unlock, SANS change_secret) PUIS UN verify_secret(0x21) portant NOTRE credential 16 o.
#       Paramètre : allow_sks=14 (`run --enroll-nocs`). C'est J21 (allow_sks=13) MOINS le change_secret.
# POURQUOI (reframe 2026-12-07, deux reverses + vérité-terrain capture 13.7.8) : il n'existe AUCUNE op native pour poser
#       NOTRE propre passcode (change_secret → −13 = politique SEP ; FileVault 0x41 = soudé au volume macOS ; credential ACM
#       PasscodeValidated = chicken-and-egg). ET macOS lui-même ne pose JAMAIS de passcode via le keystore (0 change_secret
#       dans toute la capture) : son keybag user se déverrouille par change_lock_state SANS credential — exactement comme
#       notre chaîne native (unlock VÉRIFIÉ n=6). Donc le change_secret −13 de J21 n'était PAS un mur : c'est une op que
#       macOS ne joue pas, qu'on avait ajoutée nous-mêmes. On la RETIRE. (Détail : docs/native_passcode_fv.md,
#       docs/native_credential_blob.md, docs/sks_keybag_unlock.md §9, journal 2026-12-07.)
# BUT : isoler PROPREMENT l'unique inconnu de l'enrôlement natif (acm_token.md §18.4) — sur le keybag DÉJÀ déverrouillé
#       (sans passcode), le SEP accepte-t-il NOTRE credential 16 o SANS bénédiction ACM ? On rejoue la chaîne A1
#       (getcap → set_env → create_keybag → copy_keybag → make_system_keybag → change_lock_state cible 0 = UNLOCK),
#       PUIS le noyau émet UN verify_secret (> 0x12 TAG 0x21 TYPE 7 DATA 0x008c0000, corps fixe 0x8c écrit par l'espace
#       utilisateur : secret 6 o + credential 16 o = NOTRE credential choisi). ⚠️ TYPE 7 (7e transaction) car PAS de
#       change_secret — vs TYPE 8 en J21 ; le noyau (vs_txn()) et le matcher de réponse attendent 7. PAS de 0x03, PAS de
#       poses, PAS de capteur, PAS de doigt — c'est la PHASE 2. Grilles VU (sks_keybag_unlock.md §7.3 ; credential brut, le
#       kext ne wrappe/valide rien, docs/native_credential_blob.md). Rien `vérifié` matériel.
# RÉSULTAT ATTENDU : comme J19-A1 jusqu'au change_lock_state (« DÉVERROUILLÉ (NOTIF < TAG 0x00) »), PUIS :
#         « sks verify_secret > EP 0x12 TAG 0x21 TYPE 7 … » puis l'un de :
#              * « VERDICT sks verify_secret : ACCEPTÉ (PARAM 0) » → sur un keybag déverrouillé SANS passcode, le SEP
#                accepte NOTRE credential 16 o SANS ACM → la voie d'enrôlement natif (phase 2 : 0x03 + poses du doigt)
#                vaut le coup. sks_setenv rc 0.
#              * OU « … REFUS (PARAM ≠ 0) » — le verdict NE conclut PAS le mur ACM §16 (correction 2026-12-07). Lecture :
#                un −5 = « pas de secret valide » → verify_secret exige un secret posé, qu'on n'a AUCUN moyen natif de
#                poser → mur de fait côté keystore-direct (≠ mur ACM). Un autre PARAM = à analyser.
#              * OU « … SILENCE / NON ENVOYÉ ».
# ENDPOINTS TOUCHÉS : 0xFF/0xFE (boot), 0x00 (CNTL : SECMODE + tampons, comme J19/J21), 0x13 (xART : store servi par
#       sepd ; make_system / change_lock_state / verify_secret peuvent déclencher des SAVE xART [persistance] — ATTENDU,
#       classe gérée par xart_gate, acquittés),
#       **0x12 : getcap + set_env + create_keybag + copy_keybag + make_system_keybag + change_lock_state + verify_secret**
#       (PAS de change_secret) (portes noyau : A12 recontrôlé à chaque op — constantes / condensé v2 / cdhash ; nom de
#       compte, uid, handle, secret 6 o et credential 16 o LIBRES, non contrôlés en valeur, seulement en forme/longueur),
#       0x08 (UN mot 0x73). AUCUN mot à 0x17 ni à 0x0a. PAS de relais, PAS de 0x03, PAS de doigt. Paramètre : allow_sks=14.
#       J22 (14) est identité+keystore PUR : la garde du probe REFUSE toute combinaison avec allow_sbio_relay /
#       allow_sbio_bio (fail-closed).
# CLASSE / RISQUE : = J19-A1 (déjà VÉRIFIÉ n=6 : identité + change_lock_state unlock) + UN verify_secret(0x21) en PLUS,
#       SANS change_secret. La grille verify_secret est VU (§7.3) ; secret/credential sont AP-choisis et bruts (le kext ne
#       les valide pas, native_credential_blob.md) → au pire REFUS (PARAM ≠ 0, bénin) ou SILENCE. Classe NEUVE (verify_secret
#       en 7e transaction, jamais émis ainsi) ET 1er run d'un script neuf → **1er run = « go » explicite d'Albert REQUIS +
#       reboot.** Claude ne lance PAS ce script. Fail-closed à la 1re incohérence (A12 relu ≠ requête → Halted). PAS de doigt,
#       PAS d'enrôlement réel (c'est la phase 2). Au pire : SAVE xART (copie du store faite AVANT) via la chaîne
#       identité/unlock, Touch ID macOS + FileVault cassés (macOS SACRIFIABLE, Albert 2026-11-22 ; récupérable DFU), SEP
#       figé/panique jusqu'au reboot (SEPOS relancé par un reboot Linux normal, VU n=7 ; power-cycle = Albert). Filet AVANT :
#       alarm_p5.img + backup perso + DFU.
#       ⚠️ SERVICE : AVANT : `touch /etc/sep-touchid/disabled` puis `reboot`. APRÈS : vérifier que le store du service n'a
#       pas divergé (fin du script) ; si SAVE, NE PAS réactiver le service avant décision d'Albert.
# PRÉPARÉ PAR : c9 (session PC) + fork driver (kmod allow_sks=14 + outil --enroll-nocs), 2026-12-07. JAMAIS LANCÉ.
#
# Usage (root, boot normal SANS le service : /etc/sep-touchid/disabled présent, puis reboot) :
#   [ACCOUNT=albert] [UID_VAL=1000] [HANDLE_Y=1] [SECRET=<hex 6 o>] [TOKEN=<hex 16 o>] pending/j22_native_enroll_nocs.sh [STORE]
#   Défauts : compte « albert », uid 1000, handle_y 1 ; secret 6 o et credential 16 o = exemples par défaut de l'outil.
# Binaires attendus ($J22 = /home/albert/kbuild/j22) — À RECOMPILER sur ALARM (sep_native.ko AVEC le niveau 14 ; sks_setenv
#   AVEC `run --enroll-nocs`), puis remplir les sha256 ci-dessous (c'est le garde-fou « go d'Albert ») :
set -euo pipefail
J22=${J22:-/home/albert/kbuild/j22}
SERVICE_STORE=/var/lib/sepd
WANT_KO=ca7c05fe6ccaa24218f022468c096fb17c16ecaff7ee3d16e89ad69b20ea813d
WANT_TOOL=c28075021b85d9fb825f002987584b6648994951137e5516fe2a49df69fb085f
WANT_SEPD=ee31e4202f515179dd51635dbd4fc1a9a6abeab7d2cc87532e218ad9f1ee4c8d
WANT_OVL=4401f828553f7bff20e6714c4a136577897a934dd0d4105a39261eba1f198d14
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
  || { echo "REFUS : recompiler sep_native.ko (niveau allow_sks=14 : chaîne A1 + verify_secret, SANS change_secret) + sks_setenv (run --enroll-nocs) sur ALARM, puis remplir WANT_KO/WANT_TOOL (sha256) dans ce script. verify_secret en 7e transaction jamais émis : 1er run = go explicite d'Albert + reboot."; exit 1; }
# Nom de compte : non vide, 5..8 octets (contrainte de la trame fixe 0x78 de create_keybag).
[ -n "$ACCOUNT" ] || { echo "ACCOUNT vide"; exit 1; }
alen=${#ACCOUNT}
{ [ "$alen" -ge 5 ] && [ "$alen" -le 8 ]; } || { echo "ACCOUNT='$ACCOUNT' fait $alen octets : doit faire 5..8 (trame 0x78)"; exit 1; }
[ -n "$UID_VAL" ] || { echo "UID_VAL vide : fournir UID_VAL=<u32> (uid du compte, pour neg_uid)"; exit 1; }
want() {  # want FICHIER SHA256 ; saute le contrôle tant que le sha256 reste le marqueur REMPLIR_APRES_BUILD_ALARM
  [ "$2" = REMPLIR_APRES_BUILD_ALARM ] && return 0
  [ "$(sha256sum "$J22/$1" | cut -d' ' -f1)" = "$2" ] || { echo "$J22/$1 n'est pas le binaire relu (sha256)"; exit 1; }
}
want sep_native.ko     "$WANT_KO"
want sks_setenv        "$WANT_TOOL"
want sepd              "$WANT_SEPD"
want sep_native_ovl.ko "$WANT_OVL"
want sep-native.dtbo   "$WANT_DTBO"
modinfo -F parm "$J22/sep_native.ko" | grep -q "allow_sks" || { echo "$J22/sep_native.ko sans paramètre allow_sks"; exit 1; }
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

LOG=/home/albert/Desktop/sep-touchid/logs/$(date +%Y%m%d-%H%M%S)_j22-native-enroll-nocs
mkdir -p "$LOG"
echo "J22 (allow_sks=14) : chaîne A1 (compte « $ACCOUNT » uid=$UID_VAL handle_y=$HANDLE_Y) + change_lock_state unlock SANS change_secret PUIS verify_secret(0x21, secret 6 o + credential 16 o). SANS doigt." | tee "$LOG/userland.txt"
echo "STORE = $STORE (servi tel quel) :" | tee "$LOG/store.txt"; ls -l "$STORE" | tee -a "$LOG/store.txt"
sha256sum "$STORE"/*.bin >> "$LOG/store.txt"
BAK="${STORE%/}.avant-j22-$(date +%Y%m%d-%H%M%S)"; cp -a "$STORE" "$BAK"; echo "copie du store avant run : $BAK" | tee -a "$LOG/store.txt"
(cd "$J22" && sha256sum sep_native.ko sks_setenv sepd sep_native_ovl.ko sep-native.dtbo) > "$LOG/binaires.sha256"
cp "$J22/sep-native.dtbo" /lib/firmware/sep-native.dtbo
insmod "$J22/sep_native_ovl.ko"
# allow_sks=14 (chaîne A1 + verify_secret, SANS change_secret). PAS de relais (allow_sbio_relay=0), PAS de bio (pas de doigt).
insmod "$J22/sep_native.ko" allow_boot=1 allow_xart=1 allow_xart_save_ack=1 allow_sbio=1 allow_sbio_relay=0 \
    sbio_open=1 allow_sks=14 &
for i in $(seq 1 300); do [ -e /dev/sep_native ] && break; sleep 0.1; done
if [ ! -e /dev/sep_native ]; then
    echo "/dev/sep_native absent après 30 s"
    journalctl -k -b --no-pager | grep sep_native > "$LOG/kernel.log" || true
    exit 1
fi
"$J22/sepd" --store "$STORE" --os-uuid-file /etc/sepd/os_uuid --dev /dev/sep_native 2> "$LOG/sepd.log" &
SEPD=$!
# sks_setenv run --enroll-nocs = chaîne A1 (getcap, set_env, create, copy, make_system, change_lock_state SANS change_secret)
# puis verify_secret(0x21) portant notre credential. cpx=2. secret/credential = défauts de l'outil sauf SECRET/TOKEN fournis.
EXTRA=()
[ -n "$SECRET" ] && EXTRA+=(--secret "$SECRET")
[ -n "$TOKEN" ] && EXTRA+=(--token "$TOKEN")
set +e
"$J22/sks_setenv" run --enroll-nocs --account "$ACCOUNT" --uid "$UID_VAL" --handle-y "$HANDLE_Y" "${EXTRA[@]}" \
    --dev /dev/sep_sks --wait-s 300 --cpx 2 --out-dir "$LOG" > "$LOG/sks_enroll.out" 2> "$LOG/sks_enroll.log"
SE=$?
set -e
echo "sks_setenv rc=$SE (0 = verify_secret ACCEPTÉ PARAM 0 = credential accepté SANS ACM, 1 = REFUS/SILENCE/non déverrouillé, 2 = rien écrit / erreur)" | tee -a "$LOG/sks_enroll.log"
for i in $(seq 1 1800); do
    journalctl -k -b --no-pager | grep -q "sep_native.*table de découverte" && break
    sleep 0.1
done
sleep 2
journalctl -k -b --no-pager | grep -E "sep_native" > "$LOG/kernel.log" || true
echo "journaux : $LOG (sepd reste lancé, pid $SEPD ; reboot pour finir)"
grep -E "sks getcap|sks setenv|create_keybag|copy_keybag|make_system|change_lock_state|verify_secret|keystore|VERDICT|HALTED|DÉVERROUILLÉ|ACCEPTÉ|REFUS" "$LOG/kernel.log" || true
cat "$LOG/sks_enroll.out" || true
grep -E "locker|SAVE|STOP" "$LOG/sepd.log" | cut -c15- || true
# Divergence éventuelle avec le store du service (un SAVE pendant ce run = attendu si une op a persisté) :
diverged=0
for f in "$STORE"/master_*.bin "$STORE"/locker_save_*.bin; do
  cmp -s "$f" "$BAK/$(basename "$f")" || diverged=1
done
if [ "$diverged" = 1 ]; then
  echo "ATTENTION : $STORE a CHANGÉ pendant ce run (SAVE — attendu si make_system/change_lock_state/verify_secret a persisté) ; le store du service ($SERVICE_STORE) est PÉRIMÉ pour ce SEP."
  echo "            NE PAS réactiver le service avant décision d'Albert."
else
  echo "store inchangé (0 SAVE) : service réactivable (rm /etc/sep-touchid/disabled ; reboot)."
fi
