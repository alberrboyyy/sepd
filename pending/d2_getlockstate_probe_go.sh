#!/usr/bin/env bash
# ##########################################################################################################
# ⛔ INVALIDÉ 2026-12-09 — NE PAS LANCER, NE PAS CONSTRUIRE. Cette sonde NE TRANCHE PAS D2.
#    Preuve (hors-ligne, source: trace + source: kext, 554+272 get_device_state des captures 13.7.8) :
#    le `sls` (state_lock_state) rendu par get_device_state 0x19 vaut {0,1,2,7} = état de verrou du KEYBAG,
#    PAS un masque de bits. Son bit 2 NE COÏNCIDE PAS avec le bit 2 du u16 Mesa EP 0x08 (qui, lui, gate la bio) :
#    19/223 désaccords simultanés, dont le cas décisif Mesa=0x45 (blocage bio, bit2=1) ⇄ sls bit2=0. Le gate bio
#    `isAtLeastOneWithoutBioLockout` lit le u16 Mesa, jamais le dict keystore (aucun champ bio dans la famille
#    der_key_state). Lire le bit 2 du sls répondrait donc à la MAUVAISE question. Voir docs/d2_gating_verdict.md
#    (MàJ 2026-12-09) et journal. La vraie sonde D2 = OBSERVER la notif Mesa EP 0x08 TAG 0x01 (bit 2) pour l'uid
#    du keybag NATIF autour d'un unlock natif + tentative de match (classe neuve → pending/ + go Albert).
#    Script conservé pour la trace du raisonnement et pour le format byte-confirmé de get_device_state (cf. sks_protocol.md).
# ##########################################################################################################
# ⚠️ CE RUN (sonde D2 "get_lock_state ACTIF") = INTERROGATION ACTIVE de l'état de verrou du keystore (SKS, EP 0x12)
#       APRÈS un déverrouillage natif DÉJÀ ÉPROUVÉ. OFFLINE, SANS FileVault, SANS DOIGT, SANS 0x09, SANS image,
#       SANS enrôlement. LECTURE SEULE côté SEP : on INTERROGE l'état, on n'écrit RIEN de plus que l'unlock A1 déjà
#       éprouvé. Aucune clé, aucun secret, aucun passcode : get_device_state ne porte qu'un handle de keybag + drapeaux.
#
# BUT / RISQUE / RÉSULTAT (en-tête de classe, cf. règle « 1er run d'un script neuf = go Albert ») :
#   BUT     : trancher le point INDÉTERMINÉ laissé par pending/d2_lockstate_probe_go.sh (run 20261209-195444) — la
#             sonde PASSIVE n'a vu AUCUNE notif lockState EP 0x08 TAG 0x01 pour notre keybag natif. On passe donc en
#             INTERROGATION ACTIVE : après l'unlock A1, on envoie UN `get_device_state` (SKS wire TAG 0x19, EP 0x12) qui
#             fait RENDRE au SEP l'état de verrou du keystore pour NOTRE handle de keybag, et on lit le bit 2 (blocage
#             bio, hypothèse §9 d2_gating_verdict.md) dans la réponse.
#   RISQUE  : côté ÉCRITURE SEP, classe = J19-A1 (change_lock_state 0x04 cible 0) = DÉJÀ ÉPROUVÉE (n=6/8). Le
#             get_device_state est une LECTURE d'état (pas d'écriture, pas de secret). MAIS c'est (a) le 1er run d'un
#             SCRIPT NEUF et (b) une OP SKS JAMAIS ENVOYÉE NATIVEMENT (get_device_state 0x19) → classe NEUVE =>
#             « go » explicite d'Albert REQUIS + power-cycle = Albert. Claude ne lance PAS ce script. Fail-closed à la
#             1re incohérence. Au pire : identique à J19-A1 (SAVE xART possible, store du service périmé, Touch ID macOS
#             + FileVault cassés — macOS SACRIFIABLE, récupérable DFU + ré-enrôlement ; SEP figé jusqu'au reboot). Le
#             get_device_state en lui-même est bénin (le SEP rend un état ou un code d'erreur ; aucun état n'est modifié).
#             Filet AVANT : alarm_p5.img + backup perso + DFU.
#   RÉSULTAT: VERDICT à 4 issues sur le bit 2 de l'état RENDU par get_device_state (voir « VERDICT » bas) :
#             bit 2 EFFACÉ => « D2 PAS UN MUR (route native) » ; bit 2 TOUJOURS POSÉ => « gate DISTINCT (mur) » ;
#             get_device_state en ERREUR / SILENCE => « INDÉTERMINÉ (l'op n'a pas rendu d'état) » ; état rendu mais
#             bit 2 déjà clair AVANT l'unlock => « non attribuable ». RÉSERVE FORTE ci-dessous (§sémantique sls).
#
# SOURCE DU FORMAT (source: kext, macos/kernel.macho, build 13.7.8, bundle com.apple.driver.AppleSEPKeyStore) :
#   - L'interrogation active = l'op IPC SKS `get_device_state`. Code fil (TAG) = **0x19** — VU : `__ipc_get_device_state`
#     @0xfffffe000996ff50 charge `mov w1,#0x19` juste avant de soumettre la transaction à l'endpoint (c'est le code
#     d'opération du mot mailbox). Chaîne VU : userclient `get_device_state_gated(_get_lock_state_args*)`
#     @0xfffffe0009962c20 → `get_device_state(this, handle, flags, 0, &out, &outlen)` @0xfffffe00099542e4 →
#     `__ipc_get_device_state` @…996ff50 → codec `_code_ipc_get_device_state` @0xfffffe0009979da8.
#   - Mot mailbox de la requête (convention EP 0x12, sks_protocol.md §1.2) : `> EP=0x12 TAG=0x19 TYPE=seq PARAM=0
#     DATA=(len_req<<16)`. TYPE = compteur de transaction du boot (posé par le noyau) ; PARAM=0 ; la charge réelle est
#     dans l'OOL A (en-tête IPC 0x54 o + corps DER).
#   - Corps de la requête (jeu de champs VU dans `_code_ipc_get_device_state` : state word, u64 HANDLE DE KEYBAG,
#     2 mots de drapeaux, blob de sortie). AUCUN secret, AUCUN passcode, AUCUNE donnée crypto : c'est une REQUÊTE
#     d'état portant seulement le handle de NOTRE keybag natif (= neg_uid, réutilisé de la chaîne d'identité) + drapeaux
#     neutres (0). ⚠️ INCONNU : les OCTETS EXACTS du corps DER de get_device_state ne sont PAS byte-confirmés (l'OOL
#     0x12 n'a JAMAIS été capturé pour 0x19) — le builder DER est à finaliser au build ALARM (champs VU, bytes à poser).
#   - Mot mailbox de la réponse : `< EP=0x12 TAG=(0x19|0x80)=0x99 TYPE=seq PARAM=statut DATA=(len_resp<<16|flag)`.
#     PARAM (int8 signé, sks_protocol.md §1.6.4) : 0 = OK ; !=0 (0xff/0xfe/…) = pas d'état rendu (ERREUR). La réponse
#     (OOL B) porte la STATE DICT du keystore, dont le champ `sls` = state_lock_state (symbole
#     `___der_key_state_lock_state` @0xfffffe00074a6752, VU). Le bit 2 se lit dans la valeur de l'état de verrou rendu.
#
# OÙ/COMMENT LIRE LE BIT 2 (et sa RÉSERVE, honnête) :
#   - La valeur d'état de verrou rendue par get_device_state est le `sls` (state_lock_state) du keystore pour notre
#     handle. Le pilote (sep_native.rs, niveau allow_sks=20 À CONSTRUIRE) lit le mot d'état de verrou dans l'OOL B et le
#     journalise comme « get_device_state < état keystore : 0x.... ». Le décodeur bash ci-dessous en extrait le bit 2.
#   - ⚠️ RÉSERVE DÉCISIVE : le bit 2 = blocage bio est une HYPOTHÈSE établie sur le u16 lockState de la notification
#     EP 0x08 TAG 0x01 (côté Mesa/biométrie, testé par `isAtLeastOneWithoutBioLockout` : `ldrh [ctx+0x18]; tbnz #2`,
#     d2_gating_verdict.md §5/§9). RIEN NE PROUVE que le `sls` du keystore (côté SKS) emploie LE MÊME encodage de bits.
#     Les deux valeurs sont produites par le SEP mais leur layout peut différer. Donc : un bit 2 EFFACÉ dans `sls` après
#     l'unlock est un indice fort « pas un mur » MAIS reste à corréler au u16 Mesa ; un bit 2 POSÉ n'est concluant que si
#     l'encodage `sls`↔u16 est confirmé (matériel). Le script IMPRIME aussi l'état brut (hex) pour l'analyse manuelle.
#
# ENDPOINTS TOUCHÉS : identiques à J19-A1 PLUS une transaction SKS get_device_state. 0xFF/0xFE (boot), 0x00 (CNTL),
#       0x13 (xART : SAVE possible, classe gérée), 0x12 (getcap + set_env + create/copy/make_system + change_lock_state
#       + **get_device_state 0x19** — portes noyau), 0x08 (UN mot 0x73 + ÉCOUTE notifs). AUCUN relais capteur
#       (allow_sbio_relay=0), PAS de 0x03, PAS de 0x09, PAS DE DOIGT. Paramètre : allow_sks=20 (À CONSTRUIRE).
#
# PRÉPARÉ PAR : agent reverseur (worktree isolé), 2026-12-09. JAMAIS LANCÉ. 1er run = « go » d'Albert + power-cycle Albert.
#
# Usage :
#   SELFTEST (ne touche RIEN, aucune écriture, aucun SEP) :   pending/d2_getlockstate_probe_go.sh --selftest
#   RÉEL (root, après go d'Albert, boot SANS le service) :    [ACCOUNT=albert] [UID_VAL=1000] [HANDLE_Y=1] \
#                                                              pending/d2_getlockstate_probe_go.sh [STORE]
set -euo pipefail

D2=${D2:-/home/albert/kbuild/d2}
REPO=/home/albert/Desktop/sep-touchid
SERVICE_STORE=/var/lib/sepd
# sha ÉPINGLÉS — À REMPLIR après le build ALARM du .ko allow_sks=20 (chaîne J16 + change_lock_state A1 + get_device_state
# 0x19) et de sks_setenv (run --get-lock-state). Tant qu'ils valent REMPLIR_APRES_BUILD_ALARM, le run réel REFUSE de
# démarrer (garde « go d'Albert » + « classe neuve non encore construite »).
WANT_KO=${D2_KO_SHA:-REMPLIR_APRES_BUILD_ALARM}
WANT_TOOL=${D2_TOOL_SHA:-REMPLIR_APRES_BUILD_ALARM}
WANT_SEPD=${D2_SEPD_SHA:-ee31e4202f515179dd51635dbd4fc1a9a6abeab7d2cc87532e218ad9f1ee4c8d}
WANT_OVL=${D2_OVL_SHA:-c6e39be2a04028bc8eb5aa2175ae7ce5052c961ee42a6040d378a6d435010309}
WANT_DTBO=${D2_DTBO_SHA:-8adbcb089a430fa63718c90a43dd5423afe0d52c8bfd0dc7eab0d60c51119771}

ACCOUNT=${ACCOUNT:-albert}
UID_VAL=${UID_VAL:-1000}
HANDLE_Y=${HANDLE_Y:-1}

# --- Décodeur état de verrou (même CONVENTION que d2_lockstate_probe_go.sh : u16, bit 2 = blocage bio, HYPOTHÈSE) ----
# Ici l'état vient de get_device_state (sls keystore), PAS de la notif EP 0x08 — l'interprétation du bit 2 reste la MÊME
# hypothèse, avec la RÉSERVE ci-dessus (encodage sls↔u16 non confirmé).
ls_bit2()  { echo $(( ($1 >> 2) & 1 )); }                   # ls_bit2 STATE -> 0/1 (blocage bio, hypothèse)
# d2_verdict BEFORE_STATE AFTER_STATE : "" si absent. 4 étiquettes.
d2_verdict() {
  local b="$1" a="$2"
  if [ -z "$a" ]; then echo "NoActiveStateSeen"; return; fi
  if [ -z "$b" ]; then echo "Bit2ClearedActiveOnly"; return; fi
  if [ "$(ls_bit2 "$b")" = 0 ]; then echo "Bit2AlreadyClearBefore"; return; fi
  if [ "$(ls_bit2 "$a")" = 1 ]; then echo "Bit2StillSet"; else echo "Bit2Cleared"; fi
}

# --- SELFTEST : exerce le décodeur sur les valeurs VU (0x0015 boot bit2=1, 0x0228 après code bit2=0) et les gardes. ---
if [ "${1:-}" = "--selftest" ]; then
  echo "[selftest] décodeur bit 2 (valeurs VU d2_gating_verdict.md §1/§2, RÉSERVE : encodage sls↔u16 non confirmé) :"
  s15=$((0x0015));  echo "  0x0015 -> bit2=$(ls_bit2 "$s15") (attendu 1 : blocage bio posé au boot)"
  s228=$((0x0228)); echo "  0x0228 -> bit2=$(ls_bit2 "$s228") (attendu 0 : blocage bio levé après code)"
  [ "$(ls_bit2 "$s15")" = 1 ]  || { echo "[selftest] ÉCHEC bit2(0x0015)"; exit 1; }
  [ "$(ls_bit2 "$s228")" = 0 ] || { echo "[selftest] ÉCHEC bit2(0x0228)"; exit 1; }
  echo "[selftest] verdict (0x0015 -> 0x0228) = $(d2_verdict "$s15" "$s228") (attendu Bit2Cleared)"
  echo "[selftest] verdict (0x0015 -> 0x0015) = $(d2_verdict "$s15" "$s15") (attendu Bit2StillSet)"
  echo "[selftest] verdict (vide   -> 0x0228) = $(d2_verdict '' "$s228")   (attendu Bit2ClearedActiveOnly)"
  echo "[selftest] verdict (0x0015 -> absent) = $(d2_verdict "$s15" '')     (attendu NoActiveStateSeen)"
  [ "$(d2_verdict "$s15" "$s228")" = Bit2Cleared ]           || { echo "[selftest] ÉCHEC verdict Cleared"; exit 1; }
  [ "$(d2_verdict "$s15" "$s15")" = Bit2StillSet ]           || { echo "[selftest] ÉCHEC verdict StillSet"; exit 1; }
  [ "$(d2_verdict '' "$s228")" = Bit2ClearedActiveOnly ]     || { echo "[selftest] ÉCHEC verdict ActiveOnly"; exit 1; }
  [ "$(d2_verdict "$s15" '')" = NoActiveStateSeen ]          || { echo "[selftest] ÉCHEC verdict NoActiveStateSeen"; exit 1; }
  echo "[selftest] OK — AUCUNE écriture, AUCUN SEP touché, AUCUN module chargé."
  exit 0
fi

# ======================= À PARTIR D'ICI : RUN RÉEL (exige le « go » d'Albert + le build allow_sks=20) =======================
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
# Garde « go d'Albert » + « classe neuve non construite » : les sha256 du .ko (allow_sks=20) et du tool DOIVENT avoir
# été remplis après la compilation ALARM de la NOUVELLE op get_device_state.
[ "$WANT_KO" != REMPLIR_APRES_BUILD_ALARM ] && [ "$WANT_TOOL" != REMPLIR_APRES_BUILD_ALARM ] \
  || { echo "REFUS : construire sur ALARM (1) sep_native.ko niveau allow_sks=20 = chaîne J19-A1 (identité + change_lock_state unlock) PUIS UN get_device_state (wire TAG 0x19, corps DER = handle keybag neg_uid + drapeaux 0, AUCUN secret), lecture de l'état de verrou rendu dans l'OOL B ; (2) sks_setenv run --get-lock-state. Puis épingler WANT_KO/WANT_TOOL (sha256). 1er run d'un script neuf + op SKS neuve = go explicite d'Albert + power-cycle Albert. NB: les octets DER exacts de get_device_state ne sont PAS byte-confirmés (OOL 0x12 jamais capturé) — à figer au build (champs VU _code_ipc_get_device_state)."; exit 1; }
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

LOG=$REPO/logs/$(date +%Y%m%d-%H%M%S)_d2-getlockstate-probe
mkdir -p "$LOG"
echo "sonde D2 ACTIVE : identité (compte « $ACCOUNT » uid=$UID_VAL handle_y=$HANDLE_Y) + change_lock_state(cible 0) sur neg_uid + get_device_state(0x19) sur neg_uid, SANS secret ; lecture état de verrou rendu" | tee "$LOG/userland.txt"
echo "STORE = $STORE :" | tee "$LOG/store.txt"; ls -l "$STORE" | tee -a "$LOG/store.txt"; sha256sum "$STORE"/*.bin >> "$LOG/store.txt"
BAK="${STORE%/}.avant-d2get-$(date +%Y%m%d-%H%M%S)"; cp -a "$STORE" "$BAK"; echo "copie du store avant run : $BAK" | tee -a "$LOG/store.txt"
(cd "$D2" && sha256sum sep_native.ko sks_setenv sepd sep_native_ovl.ko sep-native.dtbo) > "$LOG/binaires.sha256"
cp "$D2/sep-native.dtbo" /lib/firmware/sep-native.dtbo
insmod "$D2/sep_native_ovl.ko"
# allow_sks=20 (J-D2-GET) : chaîne J19-A1 (identité + change_lock_state cible 0 SANS secret) PUIS UN get_device_state
# 0x19 (handle keybag neg_uid + drapeaux 0, AUCUN secret). EP 0x08 ouvert (allow_sbio=1) UNIQUEMENT pour recevoir/
# journaliser les notifications lockState. PAS de relais (allow_sbio_relay=0). Fix sbio 7.3.7 (sbio_open=1).
insmod "$D2/sep_native.ko" allow_boot=1 allow_xart=1 allow_xart_save_ack=1 allow_sbio=1 allow_sbio_relay=0 \
    sbio_open=1 allow_sks=20 &
for i in $(seq 1 300); do [ -e /dev/sep_native ] && break; sleep 0.1; done
if [ ! -e /dev/sep_native ]; then
    echo "/dev/sep_native absent après 30 s"
    journalctl -k -b --no-pager | grep sep_native > "$LOG/kernel.log" || true
    exit 1
fi
"$D2/sepd" --store "$STORE" --os-uuid-file /etc/sepd/os_uuid --dev /dev/sep_native 2> "$LOG/sepd.log" &
SEPD=$!
# get-lock-state : même orchestration que --unlock (identité A1 + change_lock_state), PLUS la lecture active
# get_device_state. sks_setenv doit partir TOUT DE SUITE après sepd (fenêtre getcap 20 s).
set +e
"$D2/sks_setenv" run --get-lock-state --account "$ACCOUNT" --uid "$UID_VAL" --handle-y "$HANDLE_Y" \
    --dev /dev/sep_sks --wait-s 300 --cpx 2 --out-dir "$LOG" > "$LOG/sks_getlockstate.out" 2> "$LOG/sks_getlockstate.log"
SE=$?
set -e
echo "sks_setenv rc=$SE (0 = keybag DÉVERROUILLÉ [NOTIF < TAG 0x00] ET get_device_state RÉPONDU PARAM 0)" | tee -a "$LOG/sks_getlockstate.log"
for i in $(seq 1 1800); do journalctl -k -b --no-pager | grep -q "sep_native.*table de découverte" && break; sleep 0.1; done
sleep 2
journalctl -k -b --no-pager | grep -E "sep_native" > "$LOG/kernel.log" || true
echo "journaux : $LOG (sepd reste lancé, pid $SEPD ; reboot pour finir)"
grep -E "create_keybag|copy_keybag|make_system|change_lock_state|get_device_state|VERDICT|HALTED|DÉVERROUILLÉ|notification lockState|état keystore" "$LOG/kernel.log" || true

# --- VERDICT D2 (actif) : lit (1) l'état de verrou RENDU par get_device_state (ligne « get_device_state < état
#     keystore : 0x.... »), et (2) à titre de corrélation, la notif lockState EP 0x08 AVANT l'unlock si elle existe. ---
# Le pilote (allow_sks=20) journalise la réponse get_device_state sous la forme :
#   « sks get_device_state < PARAM 0x00 état keystore : 0x0228 (sls, bit2=0) : 0x... »
# et le bit 2 brut extrait du mot d'état rendu (RÉSERVE : sémantique sls, voir en-tête).
AFTER=$(awk '/get_device_state < PARAM 0x00 .*état keystore/{for(i=1;i<=NF;i++){if($i=="keystore"){v=$(i+2); gsub(/[^0-9a-fAxX]/,"",v)}}; if(v!="")last=v} END{if(last!="")print strtonum(last)}' "$LOG/kernel.log")
# État de verrou AVANT (corrélation seulement) = dernière notif lockState EP 0x08 TAG 0x01 avant l'unlock, si vue.
BEFORE=$(awk '/notification lockState/{ty="";pm="";for(i=1;i<=NF;i++){if($i=="TYPE")ty=$(i+1);if($i=="PARAM")pm=$(i+1)};if(!u)last=strtonum(ty)+strtonum(pm)*256} /change_lock_state < NOTIF déverrouillage TAG 0x00/{u=1} END{if(last!="")print last}' "$LOG/kernel.log")

V=$(d2_verdict "${BEFORE:-}" "${AFTER:-}")
{
  echo "---- VERDICT D2 ACTIF (bit 2 = blocage bio, HYPOTHÈSE ; état = sls keystore rendu par get_device_state 0x19) ----"
  echo "état de verrou AVANT unlock (notif EP 0x08, corrélation) : ${BEFORE:+$(printf 0x%04x "$BEFORE") (bit2=$(ls_bit2 "$BEFORE"))}${BEFORE:-ABSENT}"
  echo "état de verrou ACTIF APRÈS unlock (get_device_state sls) : ${AFTER:+$(printf 0x%04x "$AFTER") (bit2=$(ls_bit2 "$AFTER"))}${AFTER:-ABSENT}"
  case "$V" in
    Bit2Cleared)            echo "=> bit 2 EFFACÉ (sls, actif) après notre unlock : INDICE FORT « D2 PAS UN MUR (route native) ». À corréler au u16 Mesa (RÉSERVE sls↔u16)." ;;
    Bit2ClearedActiveOnly)  echo "=> bit 2 CLAIR dans l'état actif (aucun état AVANT) : indice « pas un mur », mais non comparé à un état de boot — rejouer en capturant l'état au boot." ;;
    Bit2StillSet)           echo "=> bit 2 TOUJOURS POSÉ (sls, actif) après l'unlock : gate DISTINCT (mur) — SI l'encodage sls↔u16 est le même (RÉSERVE, non confirmé)." ;;
    Bit2AlreadyClearBefore) echo "=> bit 2 déjà clair AVANT l'unlock (état de boot inattendu) : non attribuable à notre unlock — rejouer." ;;
    NoActiveStateSeen)      echo "=> INDÉTERMINÉ : get_device_state n'a rendu aucun état (PARAM != 0 / SILENCE / NON ENVOYÉ). Vérifier le handle keybag et la fenêtre getcap ; le corps DER 0x19 n'est pas byte-confirmé (en-tête §SOURCE)." ;;
  esac
  echo "RÉSERVE 1 : sémantique du bit 2 = HYPOTHÈSE (noms de fonctions kext), non vérifiée matériel."
  echo "RÉSERVE 2 : l'état rendu par get_device_state est le sls KEYSTORE ; rien ne prouve que son bit 2 = le bit 2 du u16 lockState EP 0x08 (Mesa). Corrélation requise."
} | tee -a "$LOG/d2_getlockstate.txt"

grep -E "locker|SAVE|STOP" "$LOG/sepd.log" | cut -c15- || true
diverged=0
for f in "$STORE"/master_*.bin "$STORE"/locker_save_*.bin; do cmp -s "$f" "$BAK/$(basename "$f")" || diverged=1; done
if [ "$diverged" = 1 ]; then
  echo "ATTENTION : $STORE a CHANGÉ pendant ce run (SAVE — attendu si make_system/change_lock_state a persisté) ; store du service PÉRIMÉ. NE PAS réactiver le service avant décision d'Albert."
else
  echo "store inchangé (0 SAVE) : service réactivable (rm /etc/sep-touchid/disabled ; reboot)."
fi
