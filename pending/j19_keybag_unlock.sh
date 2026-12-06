#!/usr/bin/env bash
# ⚠️ CE RUN (J19) = DÉVERROUILLAGE NATIF de NOTRE keybag (celui de la chaîne identité J16), OFFLINE, SANS FileVault.
#       Par défaut A1 (allow_sks=10, `run --unlock`) ; A2 (allow_sks=11, `run --unlock-secret`) en VARIANTE commentée.
# BUT : J19 rejoue d'abord la VOIE IDENTITÉ COMPLÈTE de J16 (getcap → set_env → create_keybag → copy_keybag →
#       make_system_keybag, compte « albert »/uid 1000/handle_y 1 par défaut, corps gagnants J15/J16), PUIS tente de
#       DÉVERROUILLER le keybag natif ainsi créé, sans `fv_unwrap_vek` (0x41) (= les blobs FileVault du volume macOS,
#       ABSENTS sous Linux). Deux découpages (docs/sks_native_plan.md §J19, sks_keybag_unlock.md §6/§7) :
#         - A1 (allow_sks=10, DÉFAUT) = UN `change_lock_state` (TAG fil 0x04, TYPE 0x06, cible verrou = 0 = UNLOCK) sur le
#           handle = neg_uid (INTERPRÉTÉ : la trace macOS déverrouillait le handle neg_uid, PAS le handle de create),
#           SANS poser de secret (credential VIDE). Tranche : un keybag natif « sans secret » se déverrouille-t-il par un
#           simple 0x04 cible 0 (succès = NOTIF `< TAG 0x00`), ou un secret est-il requis (réponse appariée PARAM ≠ 0) ?
#         - A2 (allow_sks=11, VARIANTE) = INSÈRE `change_secret` (TAG fil 0x07, TYPE 0x06, discriminant 1 ; blob#1 ancien
#           secret VIDE, blob#2 = NOUVEAU secret S = NOS octets bruts [le kext ne hache pas], blob#3/#4 VIDES par défaut
#           [rôle INCONNU]) AVANT le `change_lock_state`, qui porte alors le credential = S (INTERPRÉTÉ « credential == S
#           brut »). Ne se tente que si A1 montre qu'un secret est requis.
#       Grilles d'octets = `source: kext` (sks_keybag_unlock.md §6.2/§7.2/§7.3, macos/kernel.macho 13.7.8 / AppleSEPKeyStore
#       27.2.1) ; VU = types/ordre des champs + valeurs 0 (état/cible) et 1 (discriminant) ; INTERPRÉTÉ = la SÉRIALISATION
#       FIL de 0x04/0x07 (JAMAIS capturée, reversée statiquement), le handle neg_uid, « credential == S », blob#3/#4 vides.
#       RIEN n'est `vérifié` matériel.
# ENDPOINTS TOUCHÉS : 0xFF/0xFE (boot), 0x00 (CNTL : SECMODE + tampons 0x13/0x08/0x17/0x12/0x0a, comme J16),
#       0x13 (xART : store servi par sepd ; make_system ET change_secret/change_lock_state peuvent déclencher des SAVE
#       xART [persistance] — ATTENDU, classe gérée par xart_gate, acquittés),
#       **0x12 : getcap + set_env + create_keybag + copy_keybag + make_system_keybag + change_lock_state (A1) [ + change_secret
#       (A2) ]** (portes noyau : GetcapGate, SetenvGate, CreatekeybagGate, CopyKeybagGate, MskbAfterCopyGate, puis
#       VarWordGate pour change_secret/change_lock_state ; A12 recontrôlé à chaque op : constantes / condensé v2 / cdhash ;
#       nom de compte, uid, handle, secret S, credential LIBRES, non contrôlés en valeur, seulement en forme/longueur),
#       0x08 (UN mot 0x73). AUCUN mot à 0x17/0x0a. PAS de relais, PAS de capteur, PAS de doigt. Paramètre : allow_sks=10
#       (A1) ou 11 (A2). J19 (10/11) est identité+keystore PUR : la garde du probe REFUSE toute combinaison avec
#       allow_sbio_relay / allow_sbio_bio (fail-closed).
# CLASSE / RISQUE : ÉCRITURE SEP vers SKS (EP 0x12), CLASSE NEUVE (change_lock_state 0x04 ; A2 : + change_secret 0x07),
#       JAMAIS testée sur matériel, et la sérialisation fil 0x04/0x07 est INTERPRÉTÉE (jamais capturée). → **1er run =
#       « go » explicite d'Albert REQUIS + reboot.** Claude ne lance PAS ce script. Fail-closed à la 1re incohérence
#       (A12 relu ≠ requête → Halted). PAS de doigt, pas forcément le mot de passe macOS. Au pire : SAVE xART (copie du
#       store faite AVANT), Touch ID macOS + FileVault cassés (macOS déclaré SACRIFIABLE, Albert 2026-11-22 ; récupérable
#       DFU + ré-enrôlement), SEP figé/panique jusqu'au reboot (SEPOS relancé par un `reboot` Linux normal, VU n=7 ;
#       power-cycle = Albert). Filet AVANT : alarm_p5.img + backup perso + DFU.
#       ⚠️ SERVICE : AVANT ce run : `touch /etc/sep-touchid/disabled` puis `reboot`. APRÈS : vérifier que le store du
#       service n'a pas divergé (fin du script), `rm /etc/sep-touchid/disabled`, reboot. REFUSE de tourner si le service
#       est actif, si sepd tourne, ou si STORE = /var/lib/sepd.
# RÉSULTAT ATTENDU : comme J16 jusqu'à make_system (« VERDICT sks make_system_keybag : marqué system (PARAM 0) »), PUIS :
#         A1 : « sks change_lock_state > … TAG 0x04 TYPE 0x06 … » puis
#              * « VERDICT sks change_lock_state : DÉVERROUILLÉ (NOTIF < TAG 0x00) » (keybag natif déverrouillé sans secret)
#              * OU « … réponse appariée PARAM … (un secret est probablement requis — A1 → tenter A2) »
#              * OU SILENCE.  sks_setenv rc 0 = DÉVERROUILLÉ.
#         A2 : « sks change_secret > … TAG 0x07 … » → « secret posé (PARAM 0) » ou « REFUS », puis change_lock_state
#              (credential = S) → mêmes verdicts qu'A1.
#       Fichiers sks_change_*_request.bin / sks_unlock_outcome.bin dans le log. Puis « VERDICT sbio : VIVANT » comme J16.
#       INCONNUS « politique SEP » (non tranchables hors matériel, docs/sks_native_plan.md §J19.4) : (1) le SEP accepte-t-il
#       un credential BRUT auto-choisi et le compare-t-il tel quel, ou exige-t-il un digest/format ACM ? (2) rôle de
#       blob#3/#4 de change_secret (short name ? contexte ACM/device obligatoire ?). A2 les tranche.
# PRÉPARÉ PAR : agent driver (session ALARM), 2026-12-06 (J19, unlock natif OFFLINE). JAMAIS LANCÉ.
#       1er run = « go » d'Albert : classe d'écriture neuve (change_lock_state ; A2 : + change_secret), fil INTERPRÉTÉ.
#
# Usage (root, boot normal SANS le service : /etc/sep-touchid/disabled présent, puis reboot) :
#   [ACCOUNT=albert] [UID_VAL=1000] [HANDLE_Y=1] pending/j19_keybag_unlock.sh [STORE]        # A1 (défaut, allow_sks=10)
#   A2 : voir la VARIANTE commentée en bas (allow_sks=11 ; + SECRET=<hex> optionnel pour S et CREDENTIAL=<hex> pour 0x04).
#   Défauts identité J16 gagnants : compte « albert » (5..8 o), uid 1000, handle_y 1. Le handle déverrouillé = neg_uid de
#   UID_VAL (INTERPRÉTÉ ; override tool `--unlock-handle`).
# Binaires attendus ($J19 = /home/albert/kbuild/j19) — À RECOMPILER sur ALARM depuis les sources J19 (sep_native.ko
#   allow_sks=10/11 : chaîne identité J16 + change_lock_state [+ change_secret] ; sks_setenv `run --unlock` /
#   `run --unlock-secret`), puis REMPLIR les sha256 ci-dessous :
#   sep_native.ko     REMPLIR_APRES_BUILD_ALARM
#   sks_setenv        REMPLIR_APRES_BUILD_ALARM
#   sepd              REMPLIR_APRES_BUILD_ALARM (source inchangée vs j16 ; remettre son sha256 après build)
#   sep_native_ovl.ko REMPLIR_APRES_BUILD_ALARM (source inchangée vs j15/j16)
#   sep-native.dtbo   REMPLIR_APRES_BUILD_ALARM (source inchangée vs j5..j18)
set -euo pipefail
J19=${J19:-/home/albert/kbuild/j19}
SERVICE_STORE=/var/lib/sepd
WANT_KO=4c8bba80b179fa28c35608021aee6d3d3c9c89654ff443cc026135b5badec104
WANT_TOOL=fb198c63ebbf1ca1d250b8d6e30fce633de6e4163e6a77bdd8505d6a99e5235a
WANT_SEPD=6ad1992f12b0d300b37b6b20ba2e9e3c0cc44d4e02bd7b74ce031cc958e37f4a
WANT_OVL=c6e39be2a04028bc8eb5aa2175ae7ce5052c961ee42a6040d378a6d435010309
WANT_DTBO=8adbcb089a430fa63718c90a43dd5423afe0d52c8bfd0dc7eab0d60c51119771

# --- Valeurs userland (env ou argument). Défauts J16 gagnants : compte « albert », uid 1000, handle_y 1. ---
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

[ "$(id -u)" = 0 ] || { echo "à lancer en root"; exit 1; }
# Garde-fou « go d'Albert » : les sha256 des binaires DOIVENT avoir été remplis après la compilation ALARM.
[ "$WANT_KO" != REMPLIR_APRES_BUILD_ALARM ] && [ "$WANT_TOOL" != REMPLIR_APRES_BUILD_ALARM ] \
  || { echo "REFUS : recompiler sep_native.ko (allow_sks=10/11 : identité J16 + change_lock_state [+ change_secret]) + sks_setenv (run --unlock / --unlock-secret) sur ALARM, puis remplir WANT_KO/WANT_TOOL (sha256) dans ce script. Classe d'écriture NEUVE (change_lock_state ; A2 : + change_secret) + fil INTERPRÉTÉ : 1er run = go explicite d'Albert + reboot."; exit 1; }
# Nom de compte : non vide, 5..8 octets (contrainte de la trame fixe 0x78 de create_keybag).
[ -n "$ACCOUNT" ] || { echo "ACCOUNT vide"; exit 1; }
alen=${#ACCOUNT}
{ [ "$alen" -ge 5 ] && [ "$alen" -le 8 ]; } || { echo "ACCOUNT='$ACCOUNT' fait $alen octets : doit faire 5..8 (trame 0x78)"; exit 1; }
[ -n "$UID_VAL" ] || { echo "UID_VAL vide : fournir UID_VAL=<u32> (uid du compte, pour neg_uid)"; exit 1; }
want() {  # want FICHIER SHA256 ; saute le contrôle tant que le sha256 reste le marqueur REMPLIR_APRES_BUILD_ALARM
  [ "$2" = REMPLIR_APRES_BUILD_ALARM ] && return 0
  [ "$(sha256sum "$J19/$1" | cut -d' ' -f1)" = "$2" ] || { echo "$J19/$1 n'est pas le binaire relu (sha256)"; exit 1; }
}
want sep_native.ko     "$WANT_KO"
want sks_setenv        "$WANT_TOOL"
want sepd              "$WANT_SEPD"
want sep_native_ovl.ko "$WANT_OVL"
want sep-native.dtbo   "$WANT_DTBO"
modinfo -F parm "$J19/sep_native.ko" | grep -q "allow_sks" || { echo "$J19/sep_native.ko sans paramètre allow_sks"; exit 1; }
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

LOG=/home/albert/Desktop/sep-touchid/logs/$(date +%Y%m%d-%H%M%S)_j19-keybag-unlock
mkdir -p "$LOG"
echo "A1 (allow_sks=10) : identité (compte « $ACCOUNT » uid=$UID_VAL handle_y=$HANDLE_Y) puis change_lock_state(cible 0) sur neg_uid, SANS secret" | tee "$LOG/userland.txt"
echo "STORE = $STORE (servi tel quel) :" | tee "$LOG/store.txt"; ls -l "$STORE" | tee -a "$LOG/store.txt"
sha256sum "$STORE"/*.bin >> "$LOG/store.txt"
BAK="${STORE%/}.avant-j19-$(date +%Y%m%d-%H%M%S)"; cp -a "$STORE" "$BAK"; echo "copie du store avant run : $BAK" | tee -a "$LOG/store.txt"
(cd "$J19" && sha256sum sep_native.ko sks_setenv sepd sep_native_ovl.ko sep-native.dtbo) > "$LOG/binaires.sha256"
cp "$J19/sep-native.dtbo" /lib/firmware/sep-native.dtbo
insmod "$J19/sep_native_ovl.ko"
# A1 (DÉFAUT) : allow_sks=10 (identité J16 + change_lock_state cible 0, sans secret). PAS de relais (allow_sbio_relay=0).
insmod "$J19/sep_native.ko" allow_boot=1 allow_xart=1 allow_xart_save_ack=1 allow_sbio=1 allow_sbio_relay=0 \
    sbio_open=1 allow_sks=10 &
for i in $(seq 1 300); do [ -e /dev/sep_native ] && break; sleep 0.1; done
if [ ! -e /dev/sep_native ]; then
    echo "/dev/sep_native absent après 30 s"
    journalctl -k -b --no-pager | grep sep_native > "$LOG/kernel.log" || true
    exit 1
fi
"$J19/sepd" --store "$STORE" --os-uuid-file /etc/sepd/os_uuid --dev /dev/sep_native 2> "$LOG/sepd.log" &
SEPD=$!
# A1 : sks_setenv run --unlock = identité J16 (getcap, set_env, create, copy, make_system) puis UN change_lock_state
# (cible 0 = UNLOCK) sur le handle = neg_uid de UID_VAL, SANS secret posé. cpx=2.
set +e
"$J19/sks_setenv" run --unlock --account "$ACCOUNT" --uid "$UID_VAL" --handle-y "$HANDLE_Y" \
    --dev /dev/sep_sks --wait-s 300 --cpx 2 --out-dir "$LOG" > "$LOG/sks_unlock.out" 2> "$LOG/sks_unlock.log"
SE=$?
set -e
echo "sks_setenv rc=$SE (0 = keybag DÉVERROUILLÉ [NOTIF < TAG 0x00], 1 = non déverrouillé/secret requis, 2 = rien écrit / erreur)" | tee -a "$LOG/sks_unlock.log"
for i in $(seq 1 1800); do
    journalctl -k -b --no-pager | grep -q "sep_native.*table de découverte" && break
    sleep 0.1
done
sleep 2
journalctl -k -b --no-pager | grep -E "sep_native" > "$LOG/kernel.log" || true
echo "journaux : $LOG (sepd reste lancé, pid $SEPD ; reboot pour finir)"
grep -E "sks getcap|sks setenv|create_keybag|copy_keybag|make_system|change_secret|change_lock_state|keystore|VERDICT|HALTED|DÉVERROUILLÉ|découverte : EP 0x12" "$LOG/kernel.log" || true
cat "$LOG/sks_unlock.out" || true
grep -E "locker|SAVE|STOP" "$LOG/sepd.log" | cut -c15- || true
# Divergence éventuelle avec le store du service (un SAVE pendant ce run = attendu si make_system/change_* persiste) :
diverged=0
for f in "$STORE"/master_*.bin "$STORE"/locker_save_*.bin; do
  cmp -s "$f" "$BAK/$(basename "$f")" || diverged=1
done
if [ "$diverged" = 1 ]; then
  echo "ATTENTION : $STORE a CHANGÉ pendant ce run (SAVE — attendu si make_system/change_* a persisté) ; le store du service ($SERVICE_STORE) est PÉRIMÉ pour ce SEP."
  echo "            NE PAS réactiver le service avant décision d'Albert."
else
  echo "store inchangé (0 SAVE) : service réactivable (rm /etc/sep-touchid/disabled ; reboot)."
fi

# =====================================================================================================================
# VARIANTE A2 (allow_sks=11) — à activer SEULEMENT si A1 montre qu'un secret est requis (réponse appariée PARAM ≠ 0).
# Remplacer l'insmod et l'appel sks_setenv ci-dessus par :
#
#   insmod "$J19/sep_native.ko" allow_boot=1 allow_xart=1 allow_xart_save_ack=1 allow_sbio=1 allow_sbio_relay=0 \
#       sbio_open=1 allow_sks=11 &
#   ...
#   # SECRET (hex) = nos octets bruts pour S (change_secret blob#2) ; défaut tool = un EXEMPLE 16 o, signalé.
#   # CREDENTIAL (hex) = le credential présenté au change_lock_state (0x04 blob) ; défaut tool = S (INTERPRÉTÉ « == S »).
#   "$J19/sks_setenv" run --unlock-secret --account "$ACCOUNT" --uid "$UID_VAL" --handle-y "$HANDLE_Y" \
#       ${SECRET:+--secret "$SECRET"} ${CREDENTIAL:+--credential "$CREDENTIAL"} \
#       --dev /dev/sep_sks --wait-s 300 --cpx 2 --out-dir "$LOG"
#
# A2 pose d'abord change_secret(S) puis change_lock_state(credential = S). INCONNUS politique SEP (§J19.4) : (1) le SEP
# accepte-t-il un credential BRUT auto-choisi, comparé tel quel ? (2) rôle de blob#3/#4 (vides ici) ? → A2 tranche.
# =====================================================================================================================
