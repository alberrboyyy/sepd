#!/usr/bin/env bash
# BUT : J31, Route B / passe de match — ÉTAPE « catacombe intégrée ». En plus de servir au SEP natif l'ÉPOQUE xART
#       d'enrôlement macOS 13.5 (verrou 2, PROUVÉ J30 : store mac-store-K servi VERBATIM sur EP 0x13), IMPORTER la
#       catacombe biométrique macOS 13.5 (uid 501) dans le SEP : deux 0x6d LoadCatacomb sur EP 0x08 (sbio),
#       fragmentés AP→SEP comme le 0x5b, uid 0xffffffff d'abord puis uid 501 (docs/catacombe_0x6c_0x6d.md,
#       docs/j31_plan.md §2-3). C'est le PRÉREQUIS d'une passe de match : sans la catacombe, le SEP n'a pas les
#       gabarits de l'enrôlement macOS.
#
# CE QUE FAIT LE RUN (après go Albert) :
#   1. insmod sep_native allow_boot=1 allow_xart=1 allow_xart_save_ack=0 allow_sbio=1 allow_sbio_relay=1 sbio_open=1
#      allow_sbio_params=3 allow_catacomb=1 allow_sks=0.
#        - allow_xart_save_ack=0 : LE point de sûreté (comme serve_macos_epoch) — un SAVE xART reçu sans ACK autorisé
#          => HALTED propre, le compteur scellé N'AVANCE PAS, l'époque K du disque reste intacte. NE JAMAIS mettre
#          allow_xart_save_ack=1 ici.
#        - allow_catacomb=1 : porte J31 — admet UNIQUEMENT deux 0x6d LoadCatacomb, dans l'ordre, structure LTFC pinée
#          (sbio_gate::check_catacomb : magic / version 0x0a / uid / taille). Tout autre opcode => Halted (fail-closed).
#   2. sepd --store mac-store-K : sert l'époque xART macOS 13.5 VERBATIM sur EP 0x13 (2 masters + 10 lockers + os_uuid).
#   3. sbiod run --upto import-catacomb --calib <CALIB> --catacomb mac-catacomb-135 : init capteur (2 passes macOS,
#      patch + params + calibration, EXIGE le capteur physique), PUIS pousse les deux 0x6d (le noyau fragmente), et
#      EXIGE l'ack vide < fc TYPE 0x6d de chacun. Le capteur est coupé en fin de run (gpio0 196) dans tous les cas.
#
# CE QU'ON SERT — DEUX stores (charges SEULES, aucun secret interprété) :
#   - xART : /home/albert/mac-store-K (12 .bin + os_uuid, vérifiés contre SHA256SUMS ; masters épinglés en plus).
#   - catacombe : /home/albert/mac-catacomb-135 (catacomb_uid_none.bin uid 0xffffffff 244 o + catacomb_uid_501.bin
#     uid 0x1f5 37655 o + SHA256SUMS + provenance.json), vérifiés contre SHA256SUMS ; shas épinglés en plus. Ordre
#     d'import = uid -1 PUIS 501 (daemon::import_order ; sbiod::load_catacomb_store le garantit).
#
# ENDPOINTS TOUCHÉS : 0xFF/0xFE (boot SEPOS), 0x00 (CNTL), 0x13 (xART servi ; SAVE JAMAIS acquitté => Halt),
#   0x08 (sbio : handshake 0x73 + 2 passes d'init capteur + DEUX 0x6d LoadCatacomb). AUCUN EP 0x12. PAS de 0x03,
#   PAS de create/unlock keybag, PAS d'enrôlement, PAS de match, PAS DE DOIGT. Les requêtes de boot macOS qui
#   entourent l'import (0x7c/0x6b/0x79/0x54/0x39/0x2b/0x33/0x36/0x6e/0x7a/0x71/0x28) NE SONT PAS émises : leur
#   trame n'est pas VU (certaines portent des octets spécifiques au gabarit/compte) — on ne les invente pas.
#
# RISQUE : écriture SEP, CLASSE D'ÉCRITURE NEUVE (0x6d LoadCatacomb JAMAIS testé sur matériel). Deux inconnues
#   (docs/catacombe_0x6c_0x6d.md §8) : (a) le SEP 13.7.8 accepte-t-il une catacombe 13.5 ? (b) accepte-t-il un import
#   ISOLÉ, sans les requêtes de boot qui l'entourent ? Effet attendu côté scellé : nul — aucun SAVE acquitté (Halt
#   sinon), aucun keybag ouvert, aucun secret, aucun doigt. Filet : image disque OS alarm_p5.img + backup perso
#   d'Albert + DFU (ipsw) ; macOS SACRIFIABLE (Albert 2026-11-22). Fail-closed partout : la moindre incohérence
#   (fragment/ack dévié, opcode hors liste, SAVE) => Halt AVANT d'agir / exit AVANT tout envoi.
#   1er run = « go » d'Albert. Power-cycle physique = TOUJOURS Albert.
#
# RÉSULTAT ATTENDU (l'analyse tranche ; le script classe et journalise) :
#   - IMPORTÉ = sbiod VERDICT « catacombe importée : 2 blob(s) 0x6d LoadCatacomb acquittés » ET 0 SAVE / 0 Halt côté
#     xART (époque K préservée). Reste à juger si le SEP l'a INTÉGRÉE (le 0x54 topologie le confirmerait mais exige
#     l'identifiant de gabarit, non VU : hors scope) — c'est la passe de match qui le dira.
#   - REFUSÉ = Halt pendant un 0x6d (fragment/ack dévié, ou refus du SEP) => extraire la dernière transaction avant
#     le Halt (kernel.log) pour départager « emballage » vs « refus d'époque/origine ».
#   - xART : mêmes 3 cas que serve_macos_epoch (ACCEPTÉ / REFUSÉ=SAVE / IGNORÉ), jugés sur EP 0x13.
#
# PRÉPARÉ PAR : driver agent (worktree isolé), 2026-12-09. JAMAIS LANCÉ, RIEN BUILDÉ, RIEN CHARGÉ. 1er run = go Albert.
#
# Usage :
#   SELFTEST (ne touche RIEN) :            pending/import_catacomb_135_go.sh --selftest
#   RÉEL (root, APRÈS go Albert + build) : J5_KO_SHA=<sha du .ko buildé> pending/import_catacomb_135_go.sh
set -euo pipefail

J5=${J5:-/home/albert/kbuild/routeb}
# sep_native.ko = build LOCAL ALARM (arbre source linux-asahi 7.3.7 complet, 2026-12-09), AVEC allow_catacomb + le
# fix sbio 7.3.7 (0xFD+tailles déclenche la dispo, ack 0x1d optionnel). overlay/sepd/dtbo = J5 (vermagic 7.3.7 OK).
WANT_KO_SHA=${J5_KO_SHA:-41bbfe349e1cb0f3b19ea8b3f7d08aaded5291629e308e38479cc36230b087c7}
STORE=/home/albert/mac-store-K                 # époque xART macOS 13.5 (servie VERBATIM par sepd, EP 0x13)
STORE_CAT=/home/albert/mac-catacomb-135         # catacombe LTFC 13.5 (importée par sbiod, EP 0x08, 0x6d)
CALIB=${CALIB:-$J5/calib_c12.bin}               # calibration capteur (sha vérifié par sbiod : CALIB_SHA256 d5a6117d…)
OS_UUID_FILE="$STORE/os_uuid"
LINUX_SERVICE_UUID=4c494e55580000000000000000000000
REPO=/home/albert/Desktop/sep-touchid

# insmod : xART servi + ACK SAVE refusé + relais capteur (2 passes) + porte catacombe. JAMAIS allow_xart_save_ack=1.
INSMOD_ARGS="allow_boot=1 allow_xart=1 allow_xart_save_ack=0 allow_sbio=1 allow_sbio_relay=1 sbio_open=1 allow_sbio_params=3 allow_catacomb=1 allow_sks=0"

# sha256 ÉPINGLÉS des 2 masters xART (serve_macos_epoch) — double garde en plus de $STORE/SHA256SUMS.
WANT_M1_SHA=fc779cfce14096123983c3abfbf34d20a6f4421a0d03533cc8d1e0e5869120dd
WANT_M2_SHA=8219c9e32f0f653cdf8a09a9f31d043a90238aa144d98326aeeccfd432602af7
# sha256 ÉPINGLÉS des 2 blobs catacombe (docs/j31_plan.md §2) — double garde en plus de $STORE_CAT/SHA256SUMS.
WANT_CAT_NONE_SHA=5965c62142fd02cca09e73d4b21398c76a7183c536f8dcaa27ddb556910a9c22
WANT_CAT_501_SHA=88a99564db7e93be7163c07f3d325c8f7c98643e73c878f74458c174828f1ecc

# DISCRIMINANT EP 0x13 (serve_macos_epoch) : 6 UUID macOS-only (absents du store natif).
MACOS_ONLY_UUIDS=(
    9af32c69e0ddb2f7d209280d5edbf51d 8624497a8c2ff2582625a036fab3b8e3 c1de4b219dde7ad3bfd028ff7741809a
    276377ed2009be0562de50954a060ad7 7233c4d571671e3e4a464d18533242fa 0269986b1d16375f1fe6e1e703e724db
)

SELFTEST=0
[ "${1:-}" = "--selftest" ] && { SELFTEST=1; shift; }
[ $# -eq 0 ] || { echo "usage: $0 [--selftest]"; exit 64; }

fail() { echo "REFUS (fail-closed) : $*" >&2; exit 1; }
sha_of() { sha256sum "$1" | cut -d' ' -f1; }

# ---- validation des stores (AUCUN contact SEP) ------------------------------------------------------------------
REAL_STORE=$(readlink -f "$STORE" 2>/dev/null || echo "$STORE")
[ "$REAL_STORE" = "$STORE" ] || fail "le store xART se résout ailleurs ($REAL_STORE) : attendu $STORE"
case "$REAL_STORE" in /var/lib/sepd|/var/lib/sepd/*|*sepd-run*) fail "store xART interdit (service sepd) : $REAL_STORE" ;; esac
[ -d "$STORE" ] || fail "store xART $STORE absent"
[ -d "$STORE_CAT" ] || fail "store catacombe $STORE_CAT absent"

validate_xart() {
    ls "$STORE"/locker_save_*.bin >/dev/null 2>&1 && fail "le store xART contient des locker_save_*.bin : incompatible avec une époque macOS verbatim"
    local n; n=$(ls "$STORE"/*.bin 2>/dev/null | wc -l)
    [ "$n" -eq 12 ] || fail "$n .bin dans le store xART, 12 attendus (2 masters + 10 lockers)"
    [ -s "$STORE/SHA256SUMS" ] || fail "$STORE/SHA256SUMS absent"
    [ "$(wc -l < "$STORE/SHA256SUMS")" -eq 13 ] || fail "$STORE/SHA256SUMS : 13 entrées attendues (12 .bin + os_uuid)"
    ( cd "$STORE" && sha256sum -c SHA256SUMS >/dev/null ) || fail "SHA256SUMS xART : un fichier ne correspond pas"
    [ "$(sha_of "$STORE/master_1.bin")" = "$WANT_M1_SHA" ] || fail "master_1.bin : sha256 != $WANT_M1_SHA"
    [ "$(sha_of "$STORE/master_2.bin")" = "$WANT_M2_SHA" ] || fail "master_2.bin : sha256 != $WANT_M2_SHA"
    [ -s "$OS_UUID_FILE" ] || fail "$OS_UUID_FILE absent/vide"
    local u; u=$(tr -d '[:space:]' < "$OS_UUID_FILE" | tr 'A-F' 'a-f')
    [[ "$u" =~ ^[0-9a-f]{32}$ ]] || fail "$OS_UUID_FILE mal formé ('$u')"
    { [ "$u" != "$LINUX_SERVICE_UUID" ] && [ "$u" != "0" ]; } || fail "os_uuid = UUID LINUX du service ou zéro"
    OS_UUID_VALUE=$u
}

validate_catacomb() {
    local n; n=$(ls "$STORE_CAT"/*.bin 2>/dev/null | wc -l)
    [ "$n" -eq 2 ] || fail "$n .bin dans le store catacombe, 2 attendus (uid_none + uid_501)"
    [ -s "$STORE_CAT/SHA256SUMS" ] || fail "$STORE_CAT/SHA256SUMS absent"
    ( cd "$STORE_CAT" && sha256sum -c SHA256SUMS >/dev/null ) || fail "SHA256SUMS catacombe : un fichier ne correspond pas"
    [ -f "$STORE_CAT/catacomb_uid_none.bin" ] || fail "catacomb_uid_none.bin absent"
    [ -f "$STORE_CAT/catacomb_uid_501.bin" ] || fail "catacomb_uid_501.bin absent"
    [ "$(sha_of "$STORE_CAT/catacomb_uid_none.bin")" = "$WANT_CAT_NONE_SHA" ] || fail "catacomb_uid_none.bin : sha256 != $WANT_CAT_NONE_SHA"
    [ "$(sha_of "$STORE_CAT/catacomb_uid_501.bin")" = "$WANT_CAT_501_SHA" ] || fail "catacomb_uid_501.bin : sha256 != $WANT_CAT_501_SHA"
    # Garde-fou LTFC : magic 'LTFC' (4346544c LE) au début de chaque blob (structure uniquement, corps non lu).
    for f in catacomb_uid_none.bin catacomb_uid_501.bin; do
        head -c4 "$STORE_CAT/$f" | od -An -tx1 | tr -d ' \n' | grep -qi '4c544643' || fail "$f : magic LTFC absent au +0x00"
    done
}

show_stores() {
    echo "store xART = $STORE (EP 0x13, verbatim) :"; ls -l "$STORE"/*.bin
    echo "os_uuid (apfs-preboot-uuid macOS) = $OS_UUID_VALUE"
    echo "store catacombe = $STORE_CAT (EP 0x08, 0x6d LoadCatacomb) :"; ls -l "$STORE_CAT"/*.bin
    echo "ordre d'import = catacomb_uid_none (uid 0xffffffff) PUIS catacomb_uid_501 (uid 0x1f5)"
}

# ---- SELFTEST : montre tout, ne touche RIEN ---------------------------------------------------------------------
if [ "$SELFTEST" = 1 ]; then
    echo "=== SELFTEST : aucun contact SEP, aucun module chargé, aucun fichier écrit ==="
    validate_xart
    validate_catacomb
    show_stores
    echo
    echo "séquence qui SERAIT jouée (après go Albert + build du .ko avec allow_catacomb) :"
    echo "  cp \$J5/sep-native.dtbo /lib/firmware/ ; insmod \$J5/sep_native_ovl.ko"
    echo "  insmod \$J5/sep_native.ko $INSMOD_ARGS   (J5=$J5)"
    echo "  \$J5/sepd --store $STORE --os-uuid-file $OS_UUID_FILE --dev /dev/sep_native   (sert l'époque xART)"
    echo "  \$J5/sbiod preflight"
    echo "  \$J5/sbiod run --upto import-catacomb --calib $CALIB --catacomb $STORE_CAT --dev /dev/sep_sbio --log <LOG>"
    echo "UUID macOS-only attendus en FETCH xART (discriminant acceptation d'époque) : ${MACOS_ONLY_UUIDS[*]}"
    if [ -f "$J5/sep_native.ko" ]; then
        got=$(sha_of "$J5/sep_native.ko")
        echo "sep_native.ko présent : sha256 $got  (attendu $WANT_KO_SHA)"
        [ "$WANT_KO_SHA" = "TODO-epingler-apres-build" ] && echo "  => .ko sha EN TODO (pas de build dans cette prépa) : à épingler via J5_KO_SHA au run réel"
        modinfo -F parm "$J5/sep_native.ko" 2>/dev/null | grep -q "^allow_catacomb:" \
            && echo "  => .ko expose allow_catacomb : OK" \
            || echo "  => ATTENTION : .ko N'EXPOSE PAS allow_catacomb (rebuild requis avec la source courante)"
    else
        echo "sep_native.ko ABSENT sous $J5 (sera requis, buildé avec allow_catacomb)."
    fi
    [ -f "$CALIB" ] && echo "calibration $CALIB présente : sha256 $(sha_of "$CALIB")" || echo "calibration $CALIB ABSENTE (sbiod calib-prepare --from <c12> --out $CALIB)."
    [ -x "$J5/sbiod" ] && echo "sbiod présent : sha256 $(sha_of "$J5/sbiod")" || echo "sbiod ABSENT/non exécutable sous $J5 (requis)."
    echo "=== SELFTEST OK : stores cohérents (12 .bin xART + os_uuid, 2 blobs LTFC). Rien n'a été envoyé au SEP. ==="
    exit 0
fi

# ---- RÉEL : garde-fous matériel + service (fail-closed) ---------------------------------------------------------
[ "$(id -u)" = 0 ] || fail "à lancer en root"
[ "$WANT_KO_SHA" != "TODO-epingler-apres-build" ] || fail "sha du .ko non épinglé : builder le .ko (avec allow_catacomb) puis relancer avec J5_KO_SHA=<sha>"
[ -e /etc/sep-touchid/disabled ] || fail "/etc/sep-touchid/disabled absent : désactiver le service (touch) puis reboot d'abord"
systemctl is-active --quiet sep-touchid 2>/dev/null && fail "service sep-touchid actif : refus"
pgrep -x sepd >/dev/null && fail "un sepd tourne déjà : refus"
pgrep -x sbiod >/dev/null && fail "un sbiod tourne déjà : refus"
lsmod | grep -q "^sep_native " && fail "sep_native déjà chargé (SEP déjà touché depuis ce boot) : power-cycle d'abord"
[ -e /dev/sep_native ] && fail "/dev/sep_native existe déjà : refus"

for b in sep_native.ko sep_native_ovl.ko sep-native.dtbo sepd sbiod; do [ -e "$J5/$b" ] || fail "$J5/$b absent"; done
[ "$(sha_of "$J5/sep_native.ko")" = "$WANT_KO_SHA" ] || fail "$J5/sep_native.ko : sha256 != $WANT_KO_SHA"
modinfo -F parm "$J5/sep_native.ko" | grep -q "^allow_catacomb:" || fail "$J5/sep_native.ko sans paramètre allow_catacomb (rebuild avec la source courante)"
modinfo -F parm "$J5/sep_native.ko" | grep -q "^allow_xart_save_ack:" || fail "$J5/sep_native.ko sans paramètre allow_xart_save_ack"
[ -f "$CALIB" ] || fail "calibration $CALIB absente (sbiod calib-prepare --from <c12 dir> --out $CALIB)"
[ -f "$J5/SHA256SUMS.j5" ] && { ( cd "$J5" && sha256sum -c SHA256SUMS.j5 >/dev/null ) || fail "SHA256SUMS.j5 : un binaire J5 ne correspond pas"; }
validate_xart
validate_catacomb

# Mailbox et DART du SEP liées avant l'insmod (comme le service).
bound() { basename "$(readlink -f "$1/driver" 2>/dev/null)" 2>/dev/null || true; }
for i in $(seq 1 600); do
    [ "$(bound /sys/bus/platform/devices/396408000.mbox)" = apple-mailbox ] \
        && [ "$(bound /sys/bus/platform/devices/3952c0000.iommu)" = apple-dart ] && break
    sleep 0.1
done
[ "$(bound /sys/bus/platform/devices/396408000.mbox)" = apple-mailbox ] || fail "mailbox SEP non liée"
[ "$(bound /sys/bus/platform/devices/3952c0000.iommu)" = apple-dart ] || fail "DART SEP non liée"

LOG="$REPO/logs/$(date +%Y%m%d-%H%M%S)_import-catacomb-135"
mkdir -p "$LOG"
{
    echo "import catacombe 13.5 + époque xART macOS K servie — $(date -Iseconds)"
    echo "insmod : $INSMOD_ARGS (AUCUN ACK de SAVE)"
    show_stores
} > "$LOG/stores.txt"
cat "$LOG/stores.txt"
BAK="$STORE.avant-import-$(date +%Y%m%d-%H%M%S)"; cp -a "$STORE" "$BAK"; echo "copie du store xART avant run : $BAK" | tee -a "$LOG/stores.txt"
for b in sep_native.ko sep_native_ovl.ko sep-native.dtbo sepd sbiod; do sha256sum "$J5/$b"; done > "$LOG/binaires.sha256"
sha256sum "$CALIB" >> "$LOG/binaires.sha256"

cp "$J5/sep-native.dtbo" /lib/firmware/
insmod "$J5/sep_native_ovl.ko"
insmod "$J5/sep_native.ko" $INSMOD_ARGS &

for i in $(seq 1 300); do [ -e /dev/sep_native ] && break; sleep 0.1; done
if [ ! -e /dev/sep_native ]; then
    journalctl -k -b --no-pager | grep sep_native > "$LOG/kernel.log" 2>/dev/null || true
    fail "boot SEPOS / probe échoué (voir $LOG/kernel.log)"
fi

"$J5/sepd" --store "$STORE" --os-uuid-file "$OS_UUID_FILE" --dev /dev/sep_native 2> "$LOG/sepd.log" &
SEPD=$!

# sbiod : préflight (sensor + /dev/sep_sbio) puis l'init capteur et les 2 imports 0x6d. Le capteur est coupé en fin.
for i in $(seq 1 600); do [ -e /dev/sep_sbio ] && break; sleep 0.1; done
set +e
"$J5/sbiod" preflight --log "$LOG/sbiod.log" > "$LOG/sbiod_preflight.out" 2>&1
PF=$?
if [ "$PF" -ne 0 ]; then
    echo "sbiod preflight rc=$PF : capteur/relais indisponible (voir $LOG/sbiod_preflight.out)" | tee -a "$LOG/sbiod.log"
else
    "$J5/sbiod" run --upto import-catacomb --calib "$CALIB" --catacomb "$STORE_CAT" --dev /dev/sep_sbio --log "$LOG/sbiod.log" > "$LOG/sbiod_run.out" 2>&1
    echo "sbiod run --upto import-catacomb rc=$? (voir $LOG/sbiod_run.out)" | tee -a "$LOG/sbiod.log"
fi
set -e

sleep 2
journalctl -k -b --no-pager | grep -E "sep_native" > "$LOG/kernel.log" 2>/dev/null || true
SEPD_LOGS=("$LOG/sepd.log"); [ -f "$STORE/sepd.log" ] && { cp "$STORE/sepd.log" "$LOG/sepd-store.log"; SEPD_LOGS+=("$LOG/sepd-store.log"); }

# ---- verdict INDICATIF (l'analyse tranche) ----------------------------------------------------------------------
echo "========================================================"
echo "--- catacombe (sbiod, EP 0x08 0x6d) ---"
grep -E "catacombe|LoadCatacomb|VERDICT" "$LOG/sbiod_run.out" 2>/dev/null | sed 's/^/  /' || true
echo "--- xART (EP 0x13, sepd) ---"
grep -hE "master t[0-9]+ (SERVED|ABSENT)|locker [0-9a-f]{32} (SERVED|ABSENT)" "${SEPD_LOGS[@]}" 2>/dev/null | sort -u | sed 's/^/  /' || true
echo "--- noyau : découverte / SAVE / Halt ---"
grep -iE "découverte|SAVE|HALTED|Halted|catacombe|LoadCatacomb" "$LOG/kernel.log" 2>/dev/null | sed 's/^/  /' || true

SAVE_SEEN=0; HALT_SEEN=0; CAT_OK=0
grep -qF "SAVE xART reçu et allow_xart_save_ack=0" "$LOG/kernel.log" 2>/dev/null && SAVE_SEEN=1
grep -qF "HALTED :" "$LOG/kernel.log" 2>/dev/null && HALT_SEEN=1
grep -qE "catacombe importée : 2 blob" "$LOG/sbiod_run.out" 2>/dev/null && CAT_OK=1

echo "--------------------------------------------------------"
echo "signaux : catacombe_importée=$CAT_OK | xART SAVE=$SAVE_SEEN HALT=$HALT_SEEN"
if [ "$CAT_OK" = 1 ] && [ "$SAVE_SEEN" = 0 ] && [ "$HALT_SEEN" = 0 ]; then
    echo "VERDICT : IMPORTÉ — les 2 blobs 0x6d LoadCatacomb ont été acquittés et l'époque xART K est préservée (0 SAVE,"
    echo "0 Halt). INTÉGRATION non prouvée ici (le 0x54 topologie n'est pas émis : identifiant de gabarit non VU) =>"
    echo "la passe de match tranchera. Route B : prérequis catacombe POSÉ."
elif [ "$HALT_SEEN" = 1 ] || [ "$SAVE_SEEN" = 1 ]; then
    echo "VERDICT : REFUSÉ/HALT — extraire la dernière transaction avant le Halt pour départager emballage vs refus"
    echo "d'époque/origine. save_ack=0 a préservé l'époque K. Dernières lignes :"
    grep -iE "halted|SAVE xART reçu|refusée à l'étape" "$LOG/kernel.log" 2>/dev/null | tail -6 | sed 's/^/    /' || true
else
    echo "VERDICT : INDÉTERMINÉ — voir $LOG (sbiod_run.out, kernel.log, sepd.log)."
fi
echo "--- RÉSERVE ---"
echo "0x6d LoadCatacomb = CLASSE D'ÉCRITURE NEUVE, jamais testée. Deux inconnues : (a) SEP 13.7.8 ⟵ catacombe 13.5,"
echo "(b) import ISOLÉ sans les requêtes de boot. Un REFUSÉ est AMBIGU (emballage vs origine), départageable au re-run."
echo "========================================================"
echo "journaux : $LOG (sepd pid $SEPD ; capteur coupé par sbiod). Power-cycle physique = Albert pour finir."
