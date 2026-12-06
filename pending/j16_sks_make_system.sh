#!/usr/bin/env bash
# ⚠️ CE RUN (J16) = la VOIE IDENTITÉ COMPLÈTE EN UN SEUL RUN via --identity (allow_sks=9) :
#       create_keybag → copy_keybag → make_system_keybag, enchaînés, UNE écriture par op (lockstep).
#       Compte « albert », uid 1000, handle_y 1 EN DUR (défauts = les valeurs gagnantes de J15). PAS de sweep.
# BUT : J16 = J9b (boot chaîné natif, lockers sans UUID = sepd par défaut, skdl/sks/scrd ouverts par le CNTL, UN
#       get_capabilities ACCEPTÉ [J9a vérifié matériel : état 0, theirs 2 → v2] puis UN set_env ACCEPTÉ, J9b)
#       + la séquence d'identité HV macOS du 2026-12-06 (traces/20261206-012002_hv-13_7_8-newacct-keybag-enroll),
#       DÉCODÉE octet par octet (J16, ground truth, reverseur + driver) :
#         - `create_keybag` (TAG fil 0x01, TYPE 0x03, 0x78 o, DATA 0x00780000) = corps GAGNANT J15 : en-tête IPC v2 +
#           discriminant 1 + handle_y 1 + **0x60 = 0** + **0x64 = 0xffffffff (-1)** + blob1 {len, « albert »} + blob2
#           vide. Réponse succès TAG 0x81 PARAM 0, handle rendu à OOL B +0x58 (= 1 dans la capture, 001759→001761).
#         - `copy_keybag` (TAG fil 0x02, TYPE 0x04, 0x64 o, DATA 0x00640000) = en-tête v2 + état 0 + handle_y +
#           **handle chargé (0x60) = le handle rendu par create, réinjecté par le NOYAU** (finalize_copykeybag) +
#           recalcul du condensé. VU trace 001763_12_A.bin (état 0 @0x54, handle_y @0x58, handle chargé 1 @0x60). La
#           réponse (001764_12_B, PARAM 0, 0x580 o) porte le KEYBAG SÉRIALISÉ (tags DATA/VERS/TYPE/UUID), PAS un handle
#           → make_system réutilise le handle de CREATE, pas un handle de copy.
#         - `make_system_keybag` (TAG fil 0x0d, **TYPE 0x05** car 5e transaction après copy, 0x6c o, DATA 0x006c0000) =
#           en-tête v2 + état 0 + handle_y + **handle chargé (0x60) = handle de create, réinjecté par le noyau** +
#           neg_uid (0x64 = -uid, 0xfffffe0a pour uid 502 dans la capture ; 1000 → 0xfffffc18 ici) + blob vide. PAS
#           d'uuid. VU trace 001765_12_A.bin : 0x60 = handle chargé (1), 0x64 = neg_uid (PAS inversés). Réponse succès
#           PARAM 0 DATA 0x00580001 (001766_12_B) = « marqué system ».
#       Le corps create est BYTE-IDENTIQUE à J15 (0x60=0 / 0x64=0xffffffff / handle_y réglable). Objectif : obtenir
#       « VERDICT sks make_system_keybag : marqué system (PARAM 0) » = identité d'appareil liée nativement.
# ENDPOINTS TOUCHÉS : 0xFF/0xFE (boot), 0x00 (CNTL : SECMODE + tampons 0x13, 0x08, 0x17, 0x12, 0x0a, comme J9b),
#       0x13 (xART : store servi par sepd, lockers SANS UUID ; **make_system peut déclencher des SAVE xART (persistance
#       de l'identité) — c'est ATTENDU, classe gérée par xart_gate, cf. docs/handler_0x13.md §6 ; acquittés**),
#       **0x12 : getcap + set_env + create_keybag + copy_keybag + make_system_keybag** (portes noyau GetcapGate,
#       SetenvGate, CreatekeybagGate, CopyKeybagGate, MskbAfterCopyGate ; A12 recontrôlé à chaque op : constantes /
#       condensé v2 / cdhash ; nom de compte, uid, handle_y libres, non contrôlés en valeur ; handle chargé réinjecté
#       par le noyau, jamais inventé), 0x08 (UN mot 0x73). AUCUN mot à 0x17/0x0a. Pas de relais. Paramètre : allow_sks=9.
# CLASSE / RISQUE : ÉCRITURE SEP vers SKS (EP 0x12), CLASSE ENCORE JAMAIS ENCHAÎNÉE SUR MATÉRIEL. J15 a RÉUSSI
#       create_keybag seul (keybag d'appareil créé, PARAM 0, handle 1) ; J16 ENCHAÎNE copy + make_system, qui LIENT et
#       PERSISTENT l'identité d'appareil (territoire gigalocker/xART). make_system déclenche vraisemblablement des SAVE
#       xART (persistance), donc un changement d'état non réversible côté SEP — exactement ce que la ligne rouge
#       CLAUDE.md « écriture d'une classe encore JAMAIS testée » couvre. → **1er run = « go » explicite d'Albert REQUIS.**
#       Claude ne lance PAS ce script. Fail-closed à la 1re incohérence (A12 relu ≠ requête → Halted). Au pire : SAVE
#       xART (copie du store faite AVANT), Touch ID macOS + FileVault cassés (macOS déclaré SACRIFIABLE, Albert
#       2026-11-22 ; récupérable DFU + ré-enrôlement), SEP figé/panique jusqu'au reboot (SEPOS relancé par un `reboot`
#       Linux normal, VU n=7 ; power-cycle = Albert). Filet : alarm_p5.img + backup perso + DFU.
#       ⚠️ SERVICE : AVANT ce run : `touch /etc/sep-touchid/disabled` puis `reboot` (le service ne démarre pas).
#       APRÈS : vérifier que le store du service n'a pas divergé (fin du script), `rm /etc/sep-touchid/disabled`, reboot.
#       Ce script REFUSE de tourner si le service est actif, si sepd tourne, ou si STORE = /var/lib/sepd.
# RÉSULTAT ATTENDU : sepd.log = J9a/J9b (lockers sans UUID) + éventuels SAVE xART APRÈS make_system (persistance de
#       l'identité, attendu) ; dmesg « 'sks' ouvert », getcap « RÉPONDU (… theirs 2 → v2 …) », set_env « ACCEPTÉ »,
#       puis :
#         * « sks create_keybag > … DATA 0x00780000 … » → « VERDICT sks create_keybag : handle=0x… (PARAM 0) » (comme J15) ;
#         * « sks copy_keybag > … DATA 0x00640000 … » → « VERDICT sks copy_keybag : copié (PARAM 0) » (keybag sérialisé rendu) ;
#         * « sks make_system_keybag > … TYPE 0x05 … DATA 0x006c0000 … » → « VERDICT sks make_system_keybag : marqué system (PARAM 0) ».
#       sks_setenv rc 0 = make_system marqué system (identité liée) ; fichiers sks_identity_*_request.bin / sks_identity_outcome.bin
#       dans le log. Puis « VERDICT sbio : VIVANT » attendu comme J9b.
#       REFUS possibles (à trancher, docs/sks_native_plan.md §J16) : copy REFUS (le SEP exige autre chose avant make_system) ;
#       make_system REFUS -0xb/-0xd (handle_y à matcher entre les 3 ops ? identité liée au short-name/-uid exact de macOS ? INCONNU).
# PRÉPARÉ PAR : agent driver (session ALARM), 2026-12-06 (J16, create→copy→make_system enchaînés). JAMAIS LANCÉ.
#       1er run = « go » d'Albert : classe d'écriture jamais enchaînée (copy + persistance d'identité via make_system).
#
# Usage (root, boot normal SANS le service : /etc/sep-touchid/disabled présent, puis reboot) :
#   [ACCOUNT=albert] [UID_VAL=1000] [HANDLE_Y=1] pending/j16_sks_make_system.sh [STORE]
#   Défauts J15 gagnants : compte « albert » (5..8 o), uid 1000, handle_y 1 (handle_y 0 refusé -0xb en J15 → mappé à 1).
#   PAS de --uuid, PAS de --class, PAS de --type (corps réel : voir BUT).
#   STORE = store chaîné d'un seal frais réussi (défaut /var/lib/sepd-run-20261122-230441).
# Binaires attendus ($J18 = /home/albert/kbuild/j18) — À RECOMPILER sur ALARM depuis les sources J16 (sep_native.ko
#   allow_sks=9 : create_keybag gagnant J15 + copy_keybag + make_system TYPE 0x05 ; sks_setenv `run --identity`), puis
#   REMPLIR les sha256 ci-dessous :
#   sep_native.ko     ae9858191977790da51b32c74aae5e816710e06366497f6d637f05e08ee71445
#   sks_setenv        498270e6eeee5b800d1ca8cbe3ccbb50c6d8935e0d26ad4a61a473611585928e
#   sepd              6ad1992f12b0d300b37b6b20ba2e9e3c0cc44d4e02bd7b74ce031cc958e37f4a (= j5..j17, source inchangée)
#   sep_native_ovl.ko c6e39be2a04028bc8eb5aa2175ae7ce5052c961ee42a6040d378a6d435010309 (= j15)
#   sep-native.dtbo   8adbcb089a430fa63718c90a43dd5423afe0d52c8bfd0dc7eab0d60c51119771 (= j5..j17)
set -euo pipefail
J18=${J18:-/home/albert/kbuild/j18}
SERVICE_STORE=/var/lib/sepd
WANT_KO=ae9858191977790da51b32c74aae5e816710e06366497f6d637f05e08ee71445
WANT_TOOL=498270e6eeee5b800d1ca8cbe3ccbb50c6d8935e0d26ad4a61a473611585928e

# --- Valeurs userland (env ou argument). Défauts J15 gagnants : compte « albert », uid 1000, handle_y 1. ---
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
  || { echo "REFUS : recompiler sep_native.ko (allow_sks=9 : create gagnant J15 + copy_keybag + make_system TYPE 0x05) + sks_setenv (run --identity) sur ALARM, puis remplir WANT_KO/WANT_TOOL (sha256) dans ce script. Classe jamais enchaînée (copy + persistance d'identité) : 1er run = go explicite d'Albert."; exit 1; }
# Nom de compte : non vide, 5..8 octets (contrainte de la trame fixe 0x78).
[ -n "$ACCOUNT" ] || { echo "ACCOUNT vide"; exit 1; }
alen=${#ACCOUNT}
{ [ "$alen" -ge 5 ] && [ "$alen" -le 8 ]; } || { echo "ACCOUNT='$ACCOUNT' fait $alen octets : doit faire 5..8 (trame 0x78)"; exit 1; }
[ -n "$UID_VAL" ] || { echo "UID_VAL vide : fournir UID_VAL=<u32> (uid du compte, pour neg_uid)"; exit 1; }
want() {  # want FICHIER SHA256
  [ "$(sha256sum "$J18/$1" | cut -d' ' -f1)" = "$2" ] || { echo "$J18/$1 n'est pas le binaire relu (sha256)"; exit 1; }
}
want sep_native.ko     "$WANT_KO"
want sks_setenv        "$WANT_TOOL"
want sepd              6ad1992f12b0d300b37b6b20ba2e9e3c0cc44d4e02bd7b74ce031cc958e37f4a
want sep_native_ovl.ko c6e39be2a04028bc8eb5aa2175ae7ce5052c961ee42a6040d378a6d435010309
want sep-native.dtbo   8adbcb089a430fa63718c90a43dd5423afe0d52c8bfd0dc7eab0d60c51119771
modinfo -F parm "$J18/sep_native.ko" | grep -q "allow_sks" || { echo "$J18/sep_native.ko sans paramètre allow_sks"; exit 1; }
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

LOG=/home/albert/Desktop/sep-touchid/logs/$(date +%Y%m%d-%H%M%S)_j16-sks-make-system
mkdir -p "$LOG"
echo "voie identité : compte « $ACCOUNT » uid=$UID_VAL handle_y=$HANDLE_Y (défauts J15) ; create → copy → make_system" | tee "$LOG/userland.txt"
echo "STORE = $STORE (servi tel quel) :" | tee "$LOG/store.txt"; ls -l "$STORE" | tee -a "$LOG/store.txt"
sha256sum "$STORE"/*.bin >> "$LOG/store.txt"
BAK="${STORE%/}.avant-j16-$(date +%Y%m%d-%H%M%S)"; cp -a "$STORE" "$BAK"; echo "copie du store avant run : $BAK" | tee -a "$LOG/store.txt"
(cd "$J18" && sha256sum sep_native.ko sks_setenv sepd sep_native_ovl.ko sep-native.dtbo) > "$LOG/binaires.sha256"
cp "$J18/sep-native.dtbo" /lib/firmware/sep-native.dtbo
[ "$(sha256sum /lib/firmware/sep-native.dtbo | cut -d' ' -f1)" = 8adbcb089a430fa63718c90a43dd5423afe0d52c8bfd0dc7eab0d60c51119771 ] \
  || { echo "/lib/firmware/sep-native.dtbo ≠ binaire relu"; exit 1; }
insmod "$J18/sep_native_ovl.ko"
insmod "$J18/sep_native.ko" allow_boot=1 allow_xart=1 allow_xart_save_ack=1 allow_sbio=1 allow_sbio_relay=0 \
    sbio_open=1 allow_sks=9 &
for i in $(seq 1 300); do [ -e /dev/sep_native ] && break; sleep 0.1; done
if [ ! -e /dev/sep_native ]; then
    echo "/dev/sep_native absent après 30 s"
    journalctl -k -b --no-pager | grep sep_native > "$LOG/kernel.log" || true
    exit 1
fi
"$J18/sepd" --store "$STORE" --os-uuid-file /etc/sepd/os_uuid --dev /dev/sep_native 2> "$LOG/sepd.log" &
SEPD=$!
# sks_setenv run --identity (J16) : attend /dev/sep_sks, écrit get_capabilities, puis (v2 négociée) set_env, puis
# create_keybag (corps gagnant J15 : 0x60=0, 0x64=-1 ; compte « albert », handle_y 1), puis copy_keybag (handle de
# create réinjecté par le noyau), puis make_system_keybag TYPE 0x05 (handle de create réinjecté). cpx=2.
set +e
"$J18/sks_setenv" run --identity --account "$ACCOUNT" --uid "$UID_VAL" --handle-y "$HANDLE_Y" \
    --dev /dev/sep_sks --wait-s 300 --cpx 2 --out-dir "$LOG" > "$LOG/sks_identity.out" 2> "$LOG/sks_identity.log"
SE=$?
set -e
echo "sks_setenv rc=$SE (0 = make_system marqué system [PARAM 0] = identité liée, 1 = refusé, 2 = rien écrit / erreur)" | tee -a "$LOG/sks_identity.log"
for i in $(seq 1 1800); do
    journalctl -k -b --no-pager | grep -q "sep_native.*table de découverte" && break
    sleep 0.1
done
sleep 2
journalctl -k -b --no-pager | grep -E "sep_native" > "$LOG/kernel.log" || true
echo "journaux : $LOG (sepd reste lancé, pid $SEPD ; reboot pour finir)"
grep -E "sks getcap|sks setenv|create_keybag|copy_keybag|make_system|keystore|VERDICT|HALTED|découverte : EP 0x12" "$LOG/kernel.log" || true
cat "$LOG/sks_identity.out" || true
grep -E "locker|SAVE|STOP" "$LOG/sepd.log" | cut -c15- || true
# Divergence éventuelle avec le store du service (un SAVE pendant ce run = attendu si make_system persiste l'identité) :
# à régler AVANT de réactiver le service.
diverged=0
for f in "$STORE"/master_*.bin "$STORE"/locker_save_*.bin; do
  cmp -s "$f" "$BAK/$(basename "$f")" || diverged=1
done
if [ "$diverged" = 1 ]; then
  echo "ATTENTION : $STORE a CHANGÉ pendant ce run (SAVE — attendu si make_system a persisté l'identité) ; le store du service ($SERVICE_STORE) est PÉRIMÉ pour ce SEP."
  echo "            NE PAS réactiver le service avant décision d'Albert."
else
  echo "store inchangé (0 SAVE) : service réactivable (rm /etc/sep-touchid/disabled ; reboot)."
fi
