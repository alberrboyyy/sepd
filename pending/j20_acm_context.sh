#!/usr/bin/env bash
# ⚠️ CE RUN (J20-A CORRIGÉ §13) = SONDE scrd ContextCreate (EP 0x0a), OFFLINE. = la chaîne J19-A1 COMPLÈTE (allow_sks=10)
#       PUIS UN mot scrd ContextCreate AVEC L'UID DE SESSION. Paramètre : allow_sks=12 (`run --acm-context`).
# BUT : J20-A rejoue d'abord EXACTEMENT la voie J19-A1 (getcap → set_env → create_keybag → copy_keybag →
#       make_system_keybag → change_lock_state cible 0 = UNLOCK, compte « albert »/uid 1000/handle_y 1 par défaut, corps
#       gagnants J15/J16, SANS secret), PUIS le noyau émet LUI-MÊME UN mot scrd ContextCreate sur EP 0x0a (le credential
#       manager). CORRECTION issue du run du 2026-12-07 : le 1er essai (cadre 8 o SANS UID) a reçu **erreur SEP 94** —
#       le reverse (acm_token.md §13) a montré que `CreateCredentialSet` EXIGE un payload UID (`uid = *(u32 LE)`). Le
#       cadre est donc maintenant **12 octets, FOURNIS PAR LE NOYAU** (PAS d'écriture userland) :
#       `44 52 43 53 24 00 00 01` (magic 'SCRD' u32 LE 0x53435244 | cat 0x24 ContextCreate | cmd 0 | subcmd 0 | ver 1)
#       + **UID u32 LE** (par défaut l'UID du get_capabilities = notre compte, p.ex. 1000 = E8 03 00 00 ; override
#       insmod `scrd_acm_uid=502` pour tester l'UID de session macOS capturé). En-tête **VU** (reversé octet par octet,
#       AppleCredentialManager 13.7.8) ; la VALEUR d'UID = entrée appelant DÉDUITE (§13).
#       ENVELOPPE MAILBOX **VU** (§12, validée matériel le 2026-12-07 : INIT acquitté TAG 1 + ContextCreate répondu TAG 3) :
#       le noyau envoie D'ABORD l'INIT scrd obligatoire (mot EP 0x0a TAG 1, longueur 8 en bits 16-31, DATA 0 ; OOL =
#       44 52 43 53 0A 28 00 00 ; fire-and-forget), PUIS ContextCreate (mot EP 0x0a TAG 3, longueur 12 en bits 16-31,
#       DATA 0 ; OOL = les 12 o ci-dessus). Pas de compteur dans le mot ; OOL = cadre SCRD BRUT (pas d'en-tête IPC v2,
#       pas de digest). Réponse = mot EP 0x0a TAG 3 (écho, PAS |0x80) dont le champ **info** (bits 32-63 = DATA) est le
#       CODE RETOUR SEP : **info 0 = SUCCÈS** → 21 o en OOL B, handle 16 o au début, statut à +0x10 ; **info ≠ 0 = ERREUR
#       SEP** (ex. 94 = cadre sans UID). Si ERREUR persiste même avec UID : bénin, fail-closed, on relit `info`.
#       RIEN n'est `vérifié` matériel.
# ENDPOINTS TOUCHÉS : 0xFF/0xFE (boot), 0x00 (CNTL : SECMODE + tampons 0x13/0x08/0x17/0x12/0x0a, comme J16/J19),
#       0x13 (xART : store servi par sepd ; make_system ET change_lock_state peuvent déclencher des SAVE xART [persistance]
#       — ATTENDU, classe gérée par xart_gate, acquittés),
#       **0x12 : getcap + set_env + create_keybag + copy_keybag + make_system_keybag + change_lock_state** (portes noyau :
#       GetcapGate, SetenvGate, CreatekeybagGate, CopyKeybagGate, MskbAfterCopyGate, puis VarWordGate pour change_lock_state ;
#       A12 recontrôlé à chaque op : constantes / condensé v2 / cdhash ; nom de compte, uid, handle LIBRES, non contrôlés en
#       valeur, seulement en forme/longueur),
#       **0x0a : UN mot scrd INIT + UN mot scrd ContextCreate** (porte d'envoi NEUVE `ScrdCtxGate`, n'admet QUE ces 2 mots
#       armés, une fois chacun, sous allow_sks=12 uniquement ; les octets des cadres [8 o INIT, 12 o ContextCreate+UID] sont
#       posés par le noyau et relus avant envoi [A0a relu ≠ cadre → Halted]),
#       0x08 (UN mot 0x73). AUCUN mot à 0x17. PAS de relais, PAS de capteur, PAS de doigt. Paramètre : allow_sks=12.
#       J20-A (12) est identité+keystore+scrd PUR : la garde du probe REFUSE toute combinaison avec allow_sbio_relay /
#       allow_sbio_bio (fail-closed). EP 0x0a est le SEUL endpoint touché au-delà de 0x12 ; aucun autre mot n'y va jamais.
# CLASSE / RISQUE : = J19-A1 (déjà la chaîne identité + change_lock_state 0x04) + INIT + UNE commande scrd ContextCreate.
#       En-tête du cadre **VU** ; la VALEUR d'UID posée est DÉDUITE (§13) ; l'enveloppe mailbox est **VU** (validée le
#       2026-12-07). Au pire : le SEP renvoie encore une ERREUR (info ≠ 0) → bénin, aucun état modifié par un ContextCreate
#       en échec. Le cadre ContextCreate-AVEC-UID n'a JAMAIS été émis (classe neuve) → **1er run = « go » explicite d'Albert
#       REQUIS + reboot.** Claude ne lance PAS ce script. Fail-closed à la 1re
#       incohérence (A12/A0a relu ≠ cadre → Halted). PAS de doigt, pas forcément le mot de passe macOS. Au pire : SAVE xART
#       (copie du store faite AVANT) via la chaîne identité, Touch ID macOS + FileVault cassés (macOS déclaré SACRIFIABLE,
#       Albert 2026-11-22 ; récupérable DFU + ré-enrôlement), SEP figé/panique jusqu'au reboot (SEPOS relancé par un `reboot`
#       Linux normal, VU n=7 ; power-cycle = Albert). Filet AVANT : alarm_p5.img + backup perso + DFU.
#       ⚠️ SERVICE : AVANT ce run : `touch /etc/sep-touchid/disabled` puis `reboot`. APRÈS : vérifier que le store du
#       service n'a pas divergé (fin du script), `rm /etc/sep-touchid/disabled`, reboot. REFUSE de tourner si le service
#       est actif, si sepd tourne, ou si STORE = /var/lib/sepd.
# RÉSULTAT ATTENDU : comme J19-A1 jusqu'au change_lock_state (« VERDICT sks change_lock_state : DÉVERROUILLÉ (NOTIF < TAG
#       0x00) » attendu après le J19-A1 vérifié), PUIS :
#         « scrd INIT > EP 0x0a TAG 1 longueur 0x8 … » puis « scrd ContextCreate > EP 0x0a TAG 3 longueur 0xc … + UID … » puis
#              * « VERDICT scrd ContextCreate : RÉPONDU info 0 → SUCCÈS ; handle=… » (le credential manager crée le contexte,
#                handle 16 o lisible en OOL B) — LE RÉSULTAT ESPÉRÉ, débloque GetData (J20-B)
#              * OU « … ERREUR SEP info=N » (N ≠ 94 = nouvelle précondition ; N = 94 encore = l'UID ne suffit pas → essayer
#                scrd_acm_uid=502, ou reverse de la précondition suivante)
#              * OU « … SILENCE » (très improbable désormais, l'enveloppe a répondu le 2026-12-07).
#              sks_setenv rc 0 = ContextCreate SUCCÈS (info 0).
#       Fichiers sks_change_lock_state_request.bin / sks_acm_context_outcome.bin dans le log. Puis « VERDICT sbio : VIVANT ».
#       INCONNUS (non tranchables hors matériel) : (1) la VALEUR d'UID attendue (1000 notre compte vs 502 session macOS —
#       DÉDUIT §13, d'où l'override scrd_acm_uid) ; (2) l'existence d'une précondition SEP supplémentaire (AddCredential/
#       SetData) avant un ContextCreate acceptable — une erreur ≠ 94 le dirait ; (3) le wrapping octet exact de la réponse
#       succès (handle en B0a +0, VU §11.1/§13 mais jamais capturé sur le fil).
# PRÉPARÉ PAR : agent driver (session ALARM), 2026-12-06 puis CORRIGÉ 2026-12-07 (§13 : ajout de l'UID, erreur 94 comprise).
#       1er run du cadre ContextCreate-AVEC-UID (classe neuve) = « go » d'Albert.
#
# Usage (root, boot normal SANS le service : /etc/sep-touchid/disabled présent, puis reboot) :
#   [ACCOUNT=albert] [UID_VAL=1000] [HANDLE_Y=1] pending/j20_acm_context.sh [STORE]        # allow_sks=12
#   Défauts identité J16/J19 gagnants : compte « albert » (5..8 o), uid 1000, handle_y 1. Le handle déverrouillé = neg_uid
#   de UID_VAL (INTERPRÉTÉ ; override tool `--unlock-handle`). Les 8 octets scrd sont fournis par le noyau (pas d'option).
# Binaires attendus ($J20 = /home/albert/kbuild/j20) — À RECOMPILER sur ALARM depuis les sources J20-A (sep_native.ko
#   allow_sks=12 : chaîne J19-A1 + scrd ContextCreate ; sks_setenv `run --acm-context`), puis REMPLIR les sha256 ci-dessous :
#   sep_native.ko     REMPLIR_APRES_BUILD_ALARM
#   sks_setenv        REMPLIR_APRES_BUILD_ALARM
#   sepd              REMPLIR_APRES_BUILD_ALARM (source inchangée vs j16/j19 ; remettre son sha256 après build)
#   sep_native_ovl.ko REMPLIR_APRES_BUILD_ALARM (source inchangée vs j15..j19)
#   sep-native.dtbo   REMPLIR_APRES_BUILD_ALARM (source inchangée vs j5..j19)
set -euo pipefail
J20=${J20:-/home/albert/kbuild/j20}
SERVICE_STORE=/var/lib/sepd
WANT_KO=a50b16cbaa7fb5c1940515d2cbad45fe3cbccc1b7af5b78454a767106ecf8a85
WANT_TOOL=2a07d7a4f77db3cfdc4d3a92ab0df9e68c45c267726c9f251731a1292b88d2bf
WANT_SEPD=6ad1992f12b0d300b37b6b20ba2e9e3c0cc44d4e02bd7b74ce031cc958e37f4a
WANT_OVL=c6e39be2a04028bc8eb5aa2175ae7ce5052c961ee42a6040d378a6d435010309
WANT_DTBO=8adbcb089a430fa63718c90a43dd5423afe0d52c8bfd0dc7eab0d60c51119771

# --- Valeurs userland (env ou argument). Défauts J16/J19 gagnants : compte « albert », uid 1000, handle_y 1. ---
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
  || { echo "REFUS : recompiler sep_native.ko (allow_sks=12 : chaîne J19-A1 + scrd ContextCreate) + sks_setenv (run --acm-context) sur ALARM, puis remplir WANT_KO/WANT_TOOL (sha256) dans ce script. 1er mot jamais émis vers EP 0x0a + enveloppe mailbox INTERPRÉTÉE : 1er run = go explicite d'Albert + reboot."; exit 1; }
# Nom de compte : non vide, 5..8 octets (contrainte de la trame fixe 0x78 de create_keybag).
[ -n "$ACCOUNT" ] || { echo "ACCOUNT vide"; exit 1; }
alen=${#ACCOUNT}
{ [ "$alen" -ge 5 ] && [ "$alen" -le 8 ]; } || { echo "ACCOUNT='$ACCOUNT' fait $alen octets : doit faire 5..8 (trame 0x78)"; exit 1; }
[ -n "$UID_VAL" ] || { echo "UID_VAL vide : fournir UID_VAL=<u32> (uid du compte, pour neg_uid)"; exit 1; }
want() {  # want FICHIER SHA256 ; saute le contrôle tant que le sha256 reste le marqueur REMPLIR_APRES_BUILD_ALARM
  [ "$2" = REMPLIR_APRES_BUILD_ALARM ] && return 0
  [ "$(sha256sum "$J20/$1" | cut -d' ' -f1)" = "$2" ] || { echo "$J20/$1 n'est pas le binaire relu (sha256)"; exit 1; }
}
want sep_native.ko     "$WANT_KO"
want sks_setenv        "$WANT_TOOL"
want sepd              "$WANT_SEPD"
want sep_native_ovl.ko "$WANT_OVL"
want sep-native.dtbo   "$WANT_DTBO"
modinfo -F parm "$J20/sep_native.ko" | grep -q "allow_sks" || { echo "$J20/sep_native.ko sans paramètre allow_sks"; exit 1; }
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

LOG=/home/albert/Desktop/sep-touchid/logs/$(date +%Y%m%d-%H%M%S)_j20-acm-context
mkdir -p "$LOG"
echo "J20-A §13 (allow_sks=12) : chaîne J19-A1 (compte « $ACCOUNT » uid=$UID_VAL handle_y=$HANDLE_Y) puis scrd INIT + ContextCreate (EP 0x0a, 12 o = en-tête VU + UID de session, fournis par le noyau ; override scrd_acm_uid absent = UID du getcap)" | tee "$LOG/userland.txt"
echo "STORE = $STORE (servi tel quel) :" | tee "$LOG/store.txt"; ls -l "$STORE" | tee -a "$LOG/store.txt"
sha256sum "$STORE"/*.bin >> "$LOG/store.txt"
BAK="${STORE%/}.avant-j20-$(date +%Y%m%d-%H%M%S)"; cp -a "$STORE" "$BAK"; echo "copie du store avant run : $BAK" | tee -a "$LOG/store.txt"
(cd "$J20" && sha256sum sep_native.ko sks_setenv sepd sep_native_ovl.ko sep-native.dtbo) > "$LOG/binaires.sha256"
cp "$J20/sep-native.dtbo" /lib/firmware/sep-native.dtbo
insmod "$J20/sep_native_ovl.ko"
# allow_sks=12 (chaîne J19-A1 + scrd ContextCreate). PAS de relais (allow_sbio_relay=0).
insmod "$J20/sep_native.ko" allow_boot=1 allow_xart=1 allow_xart_save_ack=1 allow_sbio=1 allow_sbio_relay=0 \
    sbio_open=1 allow_sks=12 &
for i in $(seq 1 300); do [ -e /dev/sep_native ] && break; sleep 0.1; done
if [ ! -e /dev/sep_native ]; then
    echo "/dev/sep_native absent après 30 s"
    journalctl -k -b --no-pager | grep sep_native > "$LOG/kernel.log" || true
    exit 1
fi
"$J20/sepd" --store "$STORE" --os-uuid-file /etc/sepd/os_uuid --dev /dev/sep_native 2> "$LOG/sepd.log" &
SEPD=$!
# sks_setenv run --acm-context = chaîne J19-A1 (getcap, set_env, create, copy, make_system, change_lock_state cible 0),
# puis le noyau émet scrd ContextCreate (8 o fournis par le noyau) ; l'outil lit le verdict ContextCreate. cpx=2.
set +e
"$J20/sks_setenv" run --acm-context --account "$ACCOUNT" --uid "$UID_VAL" --handle-y "$HANDLE_Y" \
    --dev /dev/sep_sks --wait-s 300 --cpx 2 --out-dir "$LOG" > "$LOG/sks_acm.out" 2> "$LOG/sks_acm.log"
SE=$?
set -e
echo "sks_setenv rc=$SE (0 = scrd ContextCreate SUCCÈS info 0 + handle, 1 = ERREUR SEP/SILENCE/non déverrouillé, 2 = rien écrit / erreur)" | tee -a "$LOG/sks_acm.log"
for i in $(seq 1 1800); do
    journalctl -k -b --no-pager | grep -q "sep_native.*table de découverte" && break
    sleep 0.1
done
sleep 2
journalctl -k -b --no-pager | grep -E "sep_native" > "$LOG/kernel.log" || true
echo "journaux : $LOG (sepd reste lancé, pid $SEPD ; reboot pour finir)"
grep -E "sks getcap|sks setenv|create_keybag|copy_keybag|make_system|change_lock_state|scrd INIT|scrd ContextCreate|keystore|VERDICT|HALTED|DÉVERROUILLÉ|RÉPONDU|découverte : EP 0x0a" "$LOG/kernel.log" || true
cat "$LOG/sks_acm.out" || true
grep -E "locker|SAVE|STOP" "$LOG/sepd.log" | cut -c15- || true
# Divergence éventuelle avec le store du service (un SAVE pendant ce run = attendu si make_system/change_lock_state persiste) :
diverged=0
for f in "$STORE"/master_*.bin "$STORE"/locker_save_*.bin; do
  cmp -s "$f" "$BAK/$(basename "$f")" || diverged=1
done
if [ "$diverged" = 1 ]; then
  echo "ATTENTION : $STORE a CHANGÉ pendant ce run (SAVE — attendu si make_system/change_lock_state a persisté) ; le store du service ($SERVICE_STORE) est PÉRIMÉ pour ce SEP."
  echo "            NE PAS réactiver le service avant décision d'Albert."
else
  echo "store inchangé (0 SAVE) : service réactivable (rm /etc/sep-touchid/disabled ; reboot)."
fi
