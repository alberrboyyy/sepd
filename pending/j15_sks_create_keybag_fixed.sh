#!/usr/bin/env bash
# ⚠️ CE RUN (J15, Albert 2026-12-06) = CREATE_KEYBAG SEUL via --sweep (allow_sks=8), compte « albert », STOP au 1er PARAM 0.
#    PAS de make_system/copy ce soir (verrou J13 : jamais plus d'UN keybag). copy+make_system = run suivant SI succès.
#    Le sweep fixe le compte à « albert » et BALAYE handle_y (OOL 0x58) sur {0, 1, -1} (sks_setenv main.rs
#    sweep_handle_ys), STOP au 1er PARAM 0 : au plus 3 create_keybag émis, 0 si succès avant.
# BUT : J15 = J9b (boot chaîné natif, lockers sans UUID = sepd par défaut, skdl/sks/scrd ouverts par le CNTL, UN
#       get_capabilities ACCEPTÉ — J9a vérifié matériel : état 0, theirs 2 → v2 — puis UN set_env ACCEPTÉ, J9b)
#       + la voie identité `create_keybag` avec le CORPS RÉEL décodé de la capture HV macOS du 2026-12-06
#       (traces/20261206-012002_hv-13_7_8-newacct-keybag-enroll, reverseur + analyste), CORRIGÉ J15 :
#         - `create_keybag` (TAG fil 0x01, TYPE 0x03, 0x78 o, DATA 0x00780000) = en-tête IPC v2 + discriminant 1 +
#           handle_y (balayé) + **0x60 = 0** + **0x64 = 0xffffffff (-1)** + UN blob1 NON VIDE {len, nom de compte} +
#           blob2 vide. CORRECTION CLÉ J15 : J14 a été refusé -0xb car il INVERSAIT 0x60 et 0x64 (0xffffffff en 0x60,
#           0 en 0x64) — erreur de table §11 de applekeystored_identity.md ; le hexdump ground truth 001759_12_A.bin a
#           0x60 = 0 et 0x64 = -1. Réponse succès TAG 0x81 PARAM 0, handle rendu à OOL B +0x58.
#         - `make_system_keybag` (TAG fil 0x0d, TYPE 0x04, 0x6c o, DATA 0x006c0000) = état 0 + handle_y 0 + handle
#           (celui rendu par create, réinjecté par le noyau à OOL 0x60) + neg_uid (= -uid) + blob vide. PAS d'uuid.
#           (NON émis ce run : create-only, make_system = run suivant si succès.)
#       NOTE (reverseur 2026-12-06) : la séquence HV réussie insère `copy_keybag` (TAG 0x02, 0x64 o) ENTRE create et
#       make_system (l'AP relit le keybag frais pour le persister). Son câblage dans la machine à états du noyau
#       (create → copy → make_system) RESTE À FAIRE ; `sep-proto::sks_keybag` fournit déjà la trame (copykeybag_word/
#       encode_copykeybag/finalize_copykeybag). Si le SEP refuse make_system sans copy avant, c'est ce qu'il faudra
#       ajouter (binaire à recompiler sur ALARM).
# ENDPOINTS TOUCHÉS : 0xFF/0xFE (boot), 0x00 (CNTL : SECMODE + tampons 0x13, 0x08, 0x17, 0x12, 0x0a, comme J9b),
#       0x13 (xART : store servi par sepd, lockers SANS UUID, SAVE acquittés si demandés), **0x12 : getcap + set_env +
#       create_keybag (sweep compte « albert », handle_y {0,1,-1}, STOP au 1er succès)** (portes noyau GetcapGate, SetenvGate, CreatekeybagSweepGate ; A12
#       contrôlé à chaque fois : constantes/condensé v2/cdhash ; nom de compte + uid libres, non contrôlés en
#       valeur), 0x08 (UN mot 0x73). AUCUN mot à 0x17/0x0a. AUCUN make_system, perform_operation, null_d_key, load_keybag.
#       Pas de relais. Paramètre : allow_sks=8 (sweep).
# CLASSE / RISQUE : ÉCRITURE SEP vers SKS (EP 0x12). **`create_keybag` avec un blob d'identité RÉEL (nom de compte) =
#       classe d'écriture JAMAIS testée sur matériel** : nos essais précédents échouaient AVANT de rien créer (-0xb,
#       0 SAVE, bénins). Ici, si le SEP ACCEPTE (PARAM 0, handle rendu), un keybag d'appareil est CRÉÉ côté SEP
#       (création/persistance d'identité, territoire gigalocker/xART) — exactement ce que la ligne rouge CLAUDE.md
#       « écriture d'une classe encore JAMAIS testée » couvre. → **1er run = « go » explicite d'Albert REQUIS.** Claude
#       ne lance PAS ce script. Fail-closed à la 1re incohérence (A12 relu ≠ requête → Halted). Au pire : SAVE xART
#       (copie du store faite AVANT), SEP figé/panique jusqu'au reboot (SEPOS relancé par un `reboot` Linux normal,
#       VU n=7 ; power-cycle = Albert) ; macOS déjà déclaré sacrifiable (Albert 2026-11-22). Filet : alarm_p5.img +
#       backup perso + DFU.
#       ⚠️ SERVICE : AVANT ce run : `touch /etc/sep-touchid/disabled` puis `reboot` (le service ne démarre pas).
#       APRÈS : vérifier que le store du service n'a pas divergé (fin du script), `rm /etc/sep-touchid/disabled`, reboot.
#       Ce script REFUSE de tourner si le service est actif, si sepd tourne, ou si STORE = /var/lib/sepd.
# RÉSULTAT ATTENDU : sepd.log = J9a/J9b (lockers sans UUID, 0 SAVE avant create) ; dmesg « 'sks' ouvert », getcap
#       « VERDICT sks getcap : RÉPONDU (… theirs 2 → v2 …) », set_env « VERDICT sks setenv : ACCEPTÉ », puis
#       « sks create_keybag > … DATA 0x00780000 … » et :
#         * SUCCÈS : « create sweep n°N (account="albert" handle_y=0x…) → SUCCÈS PARAM=0 handle=0x… » = 1er keybag natif CRÉÉ.
#           Le sweep STOPPE là (pas de make_system ce run). Prochaine étape = copy_keybag + make_system sur ce handle.
#         * REFUS create (PARAM≠0, p.ex. -0xb) sur les 3 handle_y : le SEP lie peut-être l'identité au short-name/-uid
#           exact de macOS, ou lit 0x58 autrement (INCONNU, docs/applekeystored_identity.md §11, sks_native_plan §J15) → à trancher.
#       sks_setenv rc 0 = create_keybag a rendu un handle (PARAM 0) ; fichiers sks_sweep_NN_hy…_request.bin / _outcome.bin
#       dans le log. Puis « VERDICT sbio : VIVANT » attendu comme J9b.
# PRÉPARÉ PAR : agent driver (session ALARM), 2026-12-06 (J15, fix inversion 0x60/0x64 + sweep handle_y). JAMAIS LANCÉ.
#       1er run = « go » d'Albert : classe d'écriture jamais testée (keybag d'appareil créé depuis un blob d'identité).
#
# Usage (root, boot normal SANS le service : /etc/sep-touchid/disabled présent, puis reboot) :
#   [UID_VAL=<u32>] pending/j15_sks_create_keybag_fixed.sh [STORE]
#   Le compte est FIXÉ à « albert » et handle_y BALAYÉ sur {0,1,-1} par le sweep (pas d'ACCOUNT/HANDLE_Y à fournir).
#   UID_VAL = uid du compte (passé au sweep, pour l'en-tête ; défaut = uid de l'utilisateur de login).
#   PAS de --uuid, PAS de --class, PAS de --type (corps réel : voir BUT).
#   STORE = store chaîné d'un seal frais réussi (défaut /var/lib/sepd-run-20261122-230441).
# Binaires attendus ($J18 = /home/albert/kbuild/j18) — À RECOMPILER sur ALARM depuis les sources J15 (sep_native.ko
#   allow_sks=8 avec le corps réel CORRIGÉ 0x60=0/0x64=-1 + sks_setenv `run --sweep`), puis REMPLIR les sha256 ci-dessous :
#   sep_native.ko     2a8a9b83113d6c901b7877c3644ff1696ada44e1b949f93589c5dee0a155f093
#   sks_setenv        83087740c510c413bcbf120f0345a79cf72a4fcb85b53d429ee55d6df9e428ba
#   sepd              6ad1992f12b0d300b37b6b20ba2e9e3c0cc44d4e02bd7b74ce031cc958e37f4a (= j5..j17, source inchangée)
#   sep_native_ovl.ko 02c1fcc2fb9b19363a89a8ad818422411eb968110720d039d3b822029ad517cd (= j5..j17)
#   sep-native.dtbo   8adbcb089a430fa63718c90a43dd5423afe0d52c8bfd0dc7eab0d60c51119771 (= j5..j17)
set -euo pipefail
J18=${J18:-/home/albert/kbuild/j18}
SERVICE_STORE=/var/lib/sepd
WANT_KO=2a8a9b83113d6c901b7877c3644ff1696ada44e1b949f93589c5dee0a155f093
WANT_TOOL=83087740c510c413bcbf120f0345a79cf72a4fcb85b53d429ee55d6df9e428ba

# --- Valeurs userland (env ou argument). Le compte est FIXÉ à « albert » et handle_y balayé {0,1,-1} par le sweep ;
#     seul UID_VAL (en-tête) reste réglable. Défaut : uid de l'utilisateur de login. ACCOUNT/HANDLE_Y restés acceptés
#     pour compat mais SANS effet sur le sweep (compte/handle_y fixés dans sks_setenv sweep_handle_ys). ---
LOGIN_USER=${SUDO_USER:-$(logname 2>/dev/null || echo "")}
ACCOUNT=${ACCOUNT:-albert}
UID_VAL=${UID_VAL:-$(id -u "$LOGIN_USER" 2>/dev/null || echo "")}
HANDLE_Y=${HANDLE_Y:-0}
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
  || { echo "REFUS : recompiler sep_native.ko (allow_sks=8, corps réel J15 : 0x60=0/0x64=0xffffffff) + sks_setenv (sweep handle_y) sur ALARM, puis remplir WANT_KO/WANT_TOOL (sha256) dans ce script. Classe d'écriture jamais testée : 1er run = go explicite d'Albert."; exit 1; }
# Nom de compte : non vide, 5..8 octets (contrainte de la trame fixe 0x78). Le sweep fixe « albert » (6 o), ce garde-fou reste pour cohérence.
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

LOG=/home/albert/Desktop/sep-touchid/logs/$(date +%Y%m%d-%H%M%S)_j15-sks-create-keybag-fixed
mkdir -p "$LOG"
echo "sweep : compte « albert » fixe, handle_y balayé {0,1,-1} ; UID_VAL=$UID_VAL (en-tête)" | tee "$LOG/userland.txt"
echo "STORE = $STORE (servi tel quel) :" | tee "$LOG/store.txt"; ls -l "$STORE" | tee -a "$LOG/store.txt"
sha256sum "$STORE"/*.bin >> "$LOG/store.txt"
BAK="${STORE%/}.avant-j15-$(date +%Y%m%d-%H%M%S)"; cp -a "$STORE" "$BAK"; echo "copie du store avant run : $BAK" | tee -a "$LOG/store.txt"
(cd "$J18" && sha256sum sep_native.ko sks_setenv sepd sep_native_ovl.ko sep-native.dtbo) > "$LOG/binaires.sha256"
cp "$J18/sep-native.dtbo" /lib/firmware/sep-native.dtbo
[ "$(sha256sum /lib/firmware/sep-native.dtbo | cut -d' ' -f1)" = 8adbcb089a430fa63718c90a43dd5423afe0d52c8bfd0dc7eab0d60c51119771 ] \
  || { echo "/lib/firmware/sep-native.dtbo ≠ binaire relu"; exit 1; }
insmod "$J18/sep_native_ovl.ko"
insmod "$J18/sep_native.ko" allow_boot=1 allow_xart=1 allow_xart_save_ack=1 allow_sbio=1 allow_sbio_relay=0 \
    sbio_open=1 allow_sks=8 &
for i in $(seq 1 300); do [ -e /dev/sep_native ] && break; sleep 0.1; done
if [ ! -e /dev/sep_native ]; then
    echo "/dev/sep_native absent après 30 s"
    journalctl -k -b --no-pager | grep sep_native > "$LOG/kernel.log" || true
    exit 1
fi
"$J18/sepd" --store "$STORE" --os-uuid-file /etc/sepd/os_uuid --dev /dev/sep_native 2> "$LOG/sepd.log" &
SEPD=$!
# sks_setenv run --sweep (CREATE ONLY, J15) : attend /dev/sep_sks, écrit get_capabilities, puis (v2 négociée) set_env,
# puis create_keybag au corps réel CORRIGÉ (0x60=0, 0x64=-1 ; compte « albert » fixe, handle_y balayé {0,1,-1} dans
# sweep_handle_ys()) et STOP au 1er PARAM 0. PAS de make_system ce run (verrou J13 : jamais plus d'un keybag). cpx=2.
set +e
"$J18/sks_setenv" run --sweep --uid "$UID_VAL" \
    --dev /dev/sep_sks --wait-s 300 --cpx 2 --out-dir "$LOG" > "$LOG/sks_keybag.out" 2> "$LOG/sks_keybag.log"
SE=$?
set -e
echo "sks_setenv rc=$SE (0 = create_keybag a rendu un handle [PARAM 0] = SUCCÈS, 1 = refusé, 2 = rien écrit / erreur)" | tee -a "$LOG/sks_keybag.log"
for i in $(seq 1 1800); do
    journalctl -k -b --no-pager | grep -q "sep_native.*table de découverte" && break
    sleep 0.1
done
sleep 2
journalctl -k -b --no-pager | grep -E "sep_native" > "$LOG/kernel.log" || true
echo "journaux : $LOG (sepd reste lancé, pid $SEPD ; reboot pour finir)"
grep -E "sks getcap|sks setenv|create_keybag|make_system|keystore|VERDICT|HALTED|découverte : EP 0x12" "$LOG/kernel.log" || true
cat "$LOG/sks_keybag.out" || true
grep -E "locker|SAVE|STOP" "$LOG/sepd.log" | cut -c15- || true
# Divergence éventuelle avec le store du service (un SAVE pendant ce run) : à régler AVANT de réactiver le service.
diverged=0
for f in "$STORE"/master_*.bin "$STORE"/locker_save_*.bin; do
  cmp -s "$f" "$BAK/$(basename "$f")" || diverged=1
done
if [ "$diverged" = 1 ]; then
  echo "ATTENTION : $STORE a CHANGÉ pendant ce run (SAVE) ; le store du service ($SERVICE_STORE) est PÉRIMÉ pour ce SEP."
  echo "            NE PAS réactiver le service avant décision d'Albert."
else
  echo "store inchangé (0 SAVE) : service réactivable (rm /etc/sep-touchid/disabled ; reboot)."
fi
