#!/usr/bin/env bash
# BUT : Route B / passe de match — ÉTAPE 2 « LE MATCH TOKEN-LESS », le test décisif de tout le projet. Sur l'ÉPOQUE
#       COURANTE « L » (post-DFU 2026-12-10), après avoir (ré)importé la catacombe macOS (uid 501, = étape 1, déjà
#       réussie), jouer UNE tentative d'AUTO-MATCH SANS JETON ACM (commandStartMatch(NULL,0) : matchFlags=0, 0x06 de
#       0x97 o SANS les 16 o d'autorisation) avec le DOIGT ENRÔLÉ d'Albert, et LIRE le verdict du SEP (match_info_t).
#       Question tranchée : le SEP rend-il un verdict POSITIF pour l'uid 501 sans le jeton passcode-macOS (→ Touch ID
#       natif FONCTIONNE), ou refuse-t-il systématiquement (→ mur ACM réel, D2/D6). docs/match_pass_wire.md,
#       docs/hypotheses.md (« EXPÉRIENCE HUMAINE — ÉTAPE 2 »), docs/secu_archi.md. On NE FORGE AUCUN secret : le 0x06
#       est une SONDE marquée token-less (zone d'autorisation prouvée NULLE), l'image est celle du capteur, relayée.
#
# CE QUE FAIT LE RUN (après go Albert + build + DOIGT) :
#   1. insmod sep_native allow_boot=1 allow_xart=1 allow_xart_save_ack=0 allow_sbio=1 allow_sbio_relay=1 sbio_open=1
#      allow_sbio_params=3 allow_catacomb=1 allow_sbio_match=1 allow_sks=0.
#        - allow_xart_save_ack=0 : LE point de sûreté — un SAVE xART reçu sans ACK autorisé => HALTED propre, le
#          compteur scellé N'AVANCE PAS, l'époque L2 du disque reste intacte (macOS Touch ID/FileVault PRÉSERVÉS).
#          NE JAMAIS mettre allow_xart_save_ack=1 ici. Aucun SAVE n'est attendu dans un match (lecture seule).
#        - allow_catacomb=1 : porte J31 — admet les deux 0x6d LoadCatacomb (structure LTFC pinée) ; prérequis de la
#          porte de match.
#        - allow_sbio_match=1 : porte ÉTAPE 2 — une fois les 2 imports acquittés (cat_done>=2), admet UNIQUEMENT la
#          passe ordonnée sbio_gate::MATCH_SEQUENCE (0x23,0x06,0x65,0x07,0x28,0x09,0x0b). Le 0x06 est épinglé
#          token-less (check_match_params_probe : matchFlags bit3=0, longueur ACM +0x93=0, zone +0x4c..+0x96 NULLE).
#          Tout autre opcode => Halted (fail-closed).
#   2. sepd --store mac-store-L2 : sert l'époque xART macOS L VERBATIM sur EP 0x13 (2 masters + 9 lockers + os_uuid).
#   3. sbiod run --upto match-probe --calib <CALIB> --catacomb <DIR-IMPORT> : init capteur (2 passes), import des 2
#      0x6d, PUIS la passe de match : 0x23 -> 0x06 (sonde token-less) -> ATTENTE DU DOIGT -> lecture de l'image
#      capteur -> 0x65 (image relayée, ~0x7200 o, 2 fragments) -> 0x07 (image exploitable ?) -> 0x28 -> 0x09 (VERDICT
#      match_info_t : uid 501 ou 0xffffffff) -> 0x0b (clôture). Capteur coupé en fin de run (gpio0 196) dans tous les cas.
#
# CE QU'ON SERT — DEUX stores (charges SEULES, aucun secret interprété) :
#   - xART : /home/albert/mac-store-L2 (11 .bin = 2 masters + 9 lockers + os_uuid, vérifiés ; os_uuid L).
#   - catacombe : /home/albert/mac-catacomb-L (2 LTFC importés + biolockout HRLB EXCLU), vérifiés contre SHA256SUMS.
#
# ENDPOINTS TOUCHÉS : 0xFF/0xFE (boot SEPOS), 0x00 (CNTL), 0x13 (xART servi ; SAVE JAMAIS acquitté => Halt),
#   0x08 (sbio : handshake + 2 passes d'init + 2 imports 0x6d + LA PASSE DE MATCH). AUCUN EP 0x12. PAS d'armement
#   0x27/0x25 (auto-match token-less). On N'ÉMET PAS les requêtes de boot macOS (trame non VU) : fail-closed.
#   La notif d'OUVERTURE du keybag (< EP 0x12 TAG 0x00) au succès est SPONTANÉE (SEP->AP), pas une commande.
#
# RISQUE : écriture SEP, CLASSE D'ÉCRITURE NEUVE (MATCH_PASS + image 0x65 JAMAIS testés sur matériel). Inconnues :
#   (a) le SEP accepte-t-il un match token-less (verdict positif) ou mur ACM ? (b) la lecture d'image capteur native
#   (0x65) marche-t-elle (maillon « image DMA+doigt » non prouvé) ? Effet attendu côté scellé : NUL — aucun SAVE
#   acquitté (Halt sinon), aucun keybag forcé, aucun secret, l'image n'est PAS persistée. Un match N'ÉCRIT RIEN de
#   persistant (save_ack=0 garde l'époque L2). Filet : image disque OS alarm_p5.img + backup perso d'Albert + DFU ;
#   macOS SACRIFIABLE (Albert 2026-11-22). Fail-closed partout. 1er run = « go » d'Albert. DOIGT = Albert.
#   Power-cycle physique = TOUJOURS Albert.
#
# RÉSULTAT ATTENDU (l'analyse tranche ; le script classe et journalise) :
#   - MATCH = sbiod VERDICT « MATCH ✓ uid 0x1f5 » (match_info_t +0x00 = uid positif, +0x04 id gabarit non-nul) :
#     le SEP a reconnu le doigt SANS jeton ACM => D2/D6 TOMBE, Touch ID natif FONCTIONNE (à confirmer n>=2 + mauvais
#     doigt). Au succès, notif spontanée d'ouverture du keybag attendue.
#   - PAS DE MATCH = match_info_t +0x00 = 0xffffffff : soit mur ACM réel (le SEP exige le jeton passcode), soit doigt
#     non reconnu/image faible — distinguer via le 0x07 (image exploitable 01 01 ?) avant de conclure au mur.
#   - HALT avant 0x09 = problème de CÂBLAGE (image non lisible, opcode dévié), PAS un verdict SEP => corriger et re-run.
#   - xART : aucun SAVE attendu ; un SAVE/Halt EP 0x13 = anomalie (époque L2 préservée par save_ack=0).
#
# PRÉPARÉ PAR : Claude (driver), 2026-12-11. 1er run = go Albert + DOIGT + power-cycle Albert.
#   PRÉREQUIS DE BUILD (sinon le run refuse, fail-closed) : (1) sep_native.ko buildé AVEC allow_sbio_match (sha
#   169147c43122f3b1102dbdb0b852545928b1ae387c430d497333fd0db4623189, déployé sous $J5) ; (2) sbiod buildé sous $J5
#   (celui de driver/rust/sbiod/target/release) ; (3) calibration $CALIB (sbiod calib-prepare --from <c12> --out $CALIB).
#
# REPOINTÉ 2026-12-12 04:xx (Claude, diagnostic) : STORE L2 -> L3 (masters re-épinglés), SANS toucher allow_sks=0
#   (ligne 78, inchangée). BUT du run avec ce repointage : isoler la variable entre les 5 Halt « SAVE xART » du
#   12/12 (allow_sks=20, L2 PUIS L3, 100 % Halt) et les 13 runs du 11/12 (allow_sks=0, L2, 0 Halt SAVE) — cf.
#   docs/journal.md 12/12 04:07. Ce script-ci reste allow_sks=0, SEULE l'époque change (L3 au lieu de L2) : si le
#   Halt SAVE n'apparaît PAS ici, l'époque n'était pas le problème — le vrai mur est la combinaison SKS+xART du
#   script match_after_unlock_go.sh, pas la fraîcheur. Lancer avec le .ko COURANT (celui qui vient de Halter) :
#     sudo J5=/home/albert/kbuild/routeb J5_KO_SHA=00b47daedafdae9c7a402bf1469fc8e7f966da87957a0cb05fa50bd8c6b7d958 \
#          pending/match_probe_go.sh
#   (le .ko actuel supporte allow_sks mais la valeur passée ici reste 0 : code SKS inactif, chemin identique aux
#   8 runs réussis du 11/12 hormis le binaire .ko sous-jacent.)
#
# Usage :
#   SELFTEST (ne touche RIEN) :            pending/match_probe_go.sh --selftest
#   RÉEL (root, APRÈS go Albert + build) : J5_KO_SHA=<sha du .ko buildé> pending/match_probe_go.sh
set -euo pipefail

J5=${J5:-/home/albert/kbuild/j34}
# sep_native.ko = build AVEC allow_sbio_match (buildé 2026-12-11 contre linux-asahi-7.3.7). Défaut épinglé ci-dessous ;
# surchargeable via J5_KO_SHA. Le .ko doit être déployé sous $J5 (cp driver/rust/kmod/sep_native.ko $J5/).
WANT_KO_SHA=${J5_KO_SHA:-f7aa745ab584278d487c75175c8ff26176a6c5cf650a287ff62fb626594199d7}
STORE=/home/albert/mac-store-L6                 # époque xART macOS L6 (boot HV 2026-12-16 20:04, cohérente catacombe+keybag L6)
                                                 # pour le test diagnostic allow_sks=0 vs 20 (docs/journal.md 12/12 04:07)
STORE_CAT=/home/albert/mac-catacomb-L6          # catacombe LTFC L6 (extraite trace 0x6d, même boot)
CALIB=${CALIB:-$J5/calib_c12.bin}               # calibration capteur (sha vérifié par sbiod : CALIB_SHA256 d5a6117d…)
OS_UUID_FILE="$STORE/os_uuid"
LINUX_SERVICE_UUID=4c494e55580000000000000000000000
WANT_OS_UUID=7a22cf9cf6ec4943afe221c03c46ea06   # apfs-preboot-uuid macOS de l'époque L4 (double garde)
REPO=/home/albert/Desktop/sep-touchid

# insmod : xART servi + ACK SAVE refusé + relais capteur (2 passes) + porte catacombe + porte MATCH. JAMAIS save_ack=1.
INSMOD_ARGS="allow_boot=1 allow_xart=1 allow_xart_save_ack=0 allow_sbio=1 allow_sbio_relay=1 sbio_open=1 allow_sbio_params=3 allow_catacomb=1 allow_sbio_match=1 allow_sks=0"

# sha256 ÉPINGLÉS des 2 masters xART de L3 — double garde en plus de $STORE/SHA256SUMS.
WANT_M1_SHA=ad31e0cb88d4c7315422119cd216eaf3aecb5489e5fe89d562f6f586372f41fb
WANT_M2_SHA=a7a857ea6d85e1c388a5bfe7ebd64c11d27c4ad843f2d3984e8f8bd992f8341b
# sha256 ÉPINGLÉS des 3 fichiers catacombe de L — double garde en plus de $STORE_CAT/SHA256SUMS.
WANT_CAT_NONE_SHA=46bb382e9c08b275f05da21193abb68599eda476a978d3058040e34e77ae5948
WANT_CAT_501_SHA=10dc2b7890012e098dcc519c7160fcafdf5fac3346f7d30f2436323ff9874f9f
WANT_BIOLOCKOUT_SHA=f71455e48e6112a753a0d7eb191c0d69ebb22b40e07d004c49aa531eecea0f67

# DISCRIMINANT EP 0x13 : UUID de locker macOS-only (absents du store natif ; un FETCH SERVED prouve le chargement de
# l'époque macOS). Les 4 device-stables (407e94c4/e01e3b5e/2438821b/9133c5d5) ne comptent pas (présents aussi natif).
MACOS_ONLY_UUIDS=(
    9af32c69e0ddb2f7d209280d5edbf51d 8624497a8c2ff2582625a036fab3b8e3 c1de4b219dde7ad3bfd028ff7741809a
    276377ed2009be0562de50954a060ad7 21c3e35af1bfac4c14ae10b3112daa06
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
    [ "$n" -eq 11 ] || fail "$n .bin dans le store xART, 11 attendus (2 masters + 9 lockers)"
    [ -s "$STORE/SHA256SUMS" ] || fail "$STORE/SHA256SUMS absent"
    [ "$(wc -l < "$STORE/SHA256SUMS")" -eq 12 ] || fail "$STORE/SHA256SUMS : 12 entrées attendues (11 .bin + os_uuid)"
    ( cd "$STORE" && sha256sum -c SHA256SUMS >/dev/null ) || fail "SHA256SUMS xART : un fichier ne correspond pas"
    [ "$(sha_of "$STORE/master_1.bin")" = "$WANT_M1_SHA" ] || fail "master_1.bin : sha256 != $WANT_M1_SHA"
    [ "$(sha_of "$STORE/master_2.bin")" = "$WANT_M2_SHA" ] || fail "master_2.bin : sha256 != $WANT_M2_SHA"
    [ -s "$OS_UUID_FILE" ] || fail "$OS_UUID_FILE absent/vide"
    local u; u=$(tr -d '[:space:]' < "$OS_UUID_FILE" | tr 'A-F' 'a-f')
    [[ "$u" =~ ^[0-9a-f]{32}$ ]] || fail "$OS_UUID_FILE mal formé ('$u')"
    { [ "$u" != "$LINUX_SERVICE_UUID" ] && [ "$u" != "0" ]; } || fail "os_uuid = UUID LINUX du service ou zéro"
    [ "$u" = "$WANT_OS_UUID" ] || fail "os_uuid = $u, attendu $WANT_OS_UUID (époque L)"
    OS_UUID_VALUE=$u
}

validate_catacomb() {
    local n; n=$(ls "$STORE_CAT"/*.bin 2>/dev/null | wc -l)
    [ "$n" -eq 3 ] || fail "$n .bin dans le store catacombe, 3 attendus (uid_none + uid_501 + biolockout)"
    [ -s "$STORE_CAT/SHA256SUMS" ] || fail "$STORE_CAT/SHA256SUMS absent"
    ( cd "$STORE_CAT" && sha256sum -c SHA256SUMS >/dev/null ) || fail "SHA256SUMS catacombe : un fichier ne correspond pas"
    for f in catacomb_uid_none.bin catacomb_uid_501.bin biolockout.bin; do
        [ -f "$STORE_CAT/$f" ] || fail "$f absent"
    done
    [ "$(sha_of "$STORE_CAT/catacomb_uid_none.bin")" = "$WANT_CAT_NONE_SHA" ] || fail "catacomb_uid_none.bin : sha256 != $WANT_CAT_NONE_SHA"
    [ "$(sha_of "$STORE_CAT/catacomb_uid_501.bin")" = "$WANT_CAT_501_SHA" ] || fail "catacomb_uid_501.bin : sha256 != $WANT_CAT_501_SHA"
    [ "$(sha_of "$STORE_CAT/biolockout.bin")" = "$WANT_BIOLOCKOUT_SHA" ] || fail "biolockout.bin : sha256 != $WANT_BIOLOCKOUT_SHA"
    # Garde-fou structurel (corps JAMAIS lu) : magic 'LTFC' (4c544643) sur les 2 blobs importés, 'HRLB' (48524c42)
    # sur le biolockout EXCLU de l'import.
    for f in catacomb_uid_none.bin catacomb_uid_501.bin; do
        head -c4 "$STORE_CAT/$f" | od -An -tx1 | tr -d ' \n' | grep -qi '4c544643' || fail "$f : magic LTFC absent au +0x00"
    done
    head -c4 "$STORE_CAT/biolockout.bin" | od -An -tx1 | tr -d ' \n' | grep -qi '48524c42' || fail "biolockout.bin : magic HRLB absent au +0x00"
}

# Stage les 2 blobs LTFC (uid -1 puis 501) dans $1 ; biolockout EXCLU. Re-vérifie leur sha octet-près. $1 doit être
# un répertoire propre (sbiod::load_catacomb_store lit TOUS les *.bin et refuse tout .bin non-LTFC : fail-closed).
stage_catacomb() {
    local dst="$1"
    rm -rf "$dst"; mkdir -p "$dst"
    cp "$STORE_CAT/catacomb_uid_none.bin" "$dst/catacomb_uid_none.bin"
    cp "$STORE_CAT/catacomb_uid_501.bin" "$dst/catacomb_uid_501.bin"
    [ "$(sha_of "$dst/catacomb_uid_none.bin")" = "$WANT_CAT_NONE_SHA" ] || fail "staging : catacomb_uid_none.bin corrompu"
    [ "$(sha_of "$dst/catacomb_uid_501.bin")" = "$WANT_CAT_501_SHA" ] || fail "staging : catacomb_uid_501.bin corrompu"
    [ "$(ls "$dst"/*.bin 2>/dev/null | wc -l)" -eq 2 ] || fail "staging : le répertoire d'import doit contenir exactement 2 .bin LTFC"
}

show_stores() {
    echo "store xART = $STORE (EP 0x13, verbatim) :"; ls -l "$STORE"/*.bin
    echo "os_uuid (apfs-preboot-uuid macOS) = $OS_UUID_VALUE"
    echo "store catacombe = $STORE_CAT (EP 0x08, 0x6d LoadCatacomb) :"; ls -l "$STORE_CAT"/*.bin
    echo "importés (0x6d) = catacomb_uid_none (uid 0xffffffff) PUIS catacomb_uid_501 (uid 0x1f5) ; biolockout.bin EXCLU (HRLB, non émis)"
}

# ---- SELFTEST : montre tout, ne touche RIEN ---------------------------------------------------------------------
if [ "$SELFTEST" = 1 ]; then
    echo "=== SELFTEST : aucun contact SEP, aucun module chargé, aucun fichier écrit ==="
    validate_xart
    validate_catacomb
    show_stores
    echo
    echo "séquence qui SERAIT jouée (après go Albert + build du .ko avec allow_sbio_match + build sbiod + DOIGT) :"
    echo "  cp \$J5/sep-native.dtbo /lib/firmware/ ; insmod \$J5/sep_native_ovl.ko"
    echo "  insmod \$J5/sep_native.ko $INSMOD_ARGS   (J5=$J5)"
    echo "  \$J5/sepd --store $STORE --os-uuid-file $OS_UUID_FILE --dev /dev/sep_native   (sert l'époque xART L)"
    echo "  stage des 2 LTFC dans <LOG>/catacomb-import/ (biolockout exclu)"
    echo "  \$J5/sbiod preflight"
    echo "  \$J5/sbiod run --upto match-probe --calib $CALIB --catacomb <LOG>/catacomb-import --dev /dev/sep_sbio --log <LOG>"
    echo "    => init capteur + 2 imports 0x6d PUIS passe de match : 0x23/0x06(sonde token-less)/[DOIGT]/0x65/0x07/0x28/0x09(verdict)/0x0b"
    echo "  >>> le DOIGT ENRÔLÉ (uid 501) devra être posé quand sbiod l'affiche (POSE LE DOIGT) <<<"
    if [ -f "$J5/sep_native.ko" ]; then
        got=$(sha_of "$J5/sep_native.ko")
        echo "sep_native.ko présent : sha256 $got  (attendu $WANT_KO_SHA)"
        [ "$WANT_KO_SHA" = "TODO-epingler-apres-build" ] && echo "  => .ko sha EN TODO : rebuild AVEC allow_sbio_match, puis épingler via J5_KO_SHA au run réel"
        modinfo -F parm "$J5/sep_native.ko" 2>/dev/null | grep -q "^allow_sbio_match:" \
            && echo "  => .ko expose allow_sbio_match : OK" \
            || echo "  => ATTENTION : .ko N'EXPOSE PAS allow_sbio_match (rebuild requis avec la source courante)"
    else
        echo "sep_native.ko ABSENT sous $J5 (sera requis, buildé avec allow_catacomb)."
    fi
    [ -f "$CALIB" ] && echo "calibration $CALIB présente : sha256 $(sha_of "$CALIB")" || echo "calibration $CALIB ABSENTE (sbiod calib-prepare --from <c12> --out $CALIB)."
    [ -x "$J5/sbiod" ] && echo "sbiod présent : sha256 $(sha_of "$J5/sbiod")" || echo "sbiod ABSENT/non exécutable sous $J5 (REQUIS : à builder)."
    echo "=== SELFTEST OK : stores cohérents (11 .bin xART + os_uuid L ; 3 fichiers catacombe, 2 LTFC importés)."
    echo "    Au run réel : import des 2 LTFC PUIS passe de match token-less avec le DOIGT. Rien n'a été envoyé au SEP ici. ==="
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
modinfo -F parm "$J5/sep_native.ko" | grep -q "^allow_sbio_match:" || fail "$J5/sep_native.ko sans paramètre allow_sbio_match (rebuild avec la source courante)"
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

LOG="$REPO/logs/$(date +%Y%m%d-%H%M%S)_match-probe-L"
mkdir -p "$LOG"
CAT_IMPORT_DIR="$LOG/catacomb-import"
stage_catacomb "$CAT_IMPORT_DIR"
{
    echo "MATCH token-less (étape 2) + import catacombe L + époque xART L2 servie — $(date -Iseconds)"
    echo "insmod : $INSMOD_ARGS (AUCUN ACK de SAVE)"
    show_stores
    echo "répertoire d'import (2 LTFC staged) = $CAT_IMPORT_DIR"
} > "$LOG/stores.txt"
cat "$LOG/stores.txt"
BAK="$STORE.avant-match-$(date +%Y%m%d-%H%M%S)"; cp -a "$STORE" "$BAK"; echo "copie du store xART avant run : $BAK" | tee -a "$LOG/stores.txt"
for b in sep_native.ko sep_native_ovl.ko sep-native.dtbo sepd sbiod; do sha256sum "$J5/$b"; done > "$LOG/binaires.sha256"
sha256sum "$CALIB" >> "$LOG/binaires.sha256"

# --- Mise en route du capteur SPI (spidev) AVANT tout contact SEP (repris de sep-touchid-boot.sh run_sep §1) ---
# Le service le fait normalement ; ici le service est désactivé, donc on le fait nous-mêmes. Fail-closed : si le
# capteur ne monte pas, on sort AVANT d'insmod sep_native (aucun SEP touché, pas de power-cycle pour re-tenter).
BIOSENSOR=spi@39b108000/biosensor@0
WANT_MESADTBO=9ef18640b12c0a17c2f58297cd0ebe3994f711d41dc4994c5199536ace746174
spidev_node() { local d; for d in /sys/bus/spi/devices/*; do case "$(readlink -f "$d/of_node" 2>/dev/null)" in *"$BIOSENSOR") basename "$d"; return 0;; esac; done; return 1; }
if ! spidev_node >/dev/null; then
    [ -e "$J5/mesa_ovl.ko" ] || fail "$J5/mesa_ovl.ko absent (capteur)"
    [ -e "$J5/mesa-spi2.dtbo" ] || fail "$J5/mesa-spi2.dtbo absent (capteur)"
    [ "$(sha_of "$J5/mesa-spi2.dtbo")" = "$WANT_MESADTBO" ] || fail "$J5/mesa-spi2.dtbo : sha256 != $WANT_MESADTBO"
    cp "$J5/mesa-spi2.dtbo" /lib/firmware/mesa-spi2.dtbo
    insmod "$J5/mesa_ovl.ko"
fi
for i in $(seq 1 300); do spidev_node >/dev/null && break; sleep 0.1; done
DEV=$(spidev_node) || fail "pas de device SPI sur $BIOSENSOR après l'overlay mesa"
D=/sys/bus/spi/devices/$DEV
[ -e "$D/driver" ] && [ "$(basename "$(readlink -f "$D/driver")")" != spidev ] && fail "$DEV déjà lié à $(basename "$(readlink -f "$D/driver")")"
echo spidev > "$D/driver_override"
if [ -d /sys/module/spidev ]; then
    [ "$(cat /sys/module/spidev/parameters/bufsiz)" -ge 65536 ] || fail "spidev déjà chargé avec bufsiz < 65536 : redémarrer"
else
    modprobe spidev bufsiz=65536
fi
[ -e "$D/driver" ] || echo "$DEV" > /sys/bus/spi/drivers/spidev/bind
[ "$(basename "$(readlink -f "$D/driver")")" = spidev ] || fail "$DEV non lié à spidev"
CTRL=$(readlink -f "$D/..")
[ -w "$CTRL/power/control" ] && echo on > "$CTRL/power/control"
echo "capteur : $DEV (contrôleur $(basename "$CTRL"))" | tee -a "$LOG/stores.txt"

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

# sbiod : préflight (sensor + /dev/sep_sbio) puis l'init capteur, les 2 imports 0x6d et LA PASSE DE MATCH. La sortie
# est AFFICHÉE EN DIRECT (tee) pour que le message « POSE LE DOIGT » soit visible : la passe attend le doigt jusqu'à 90 s.
for i in $(seq 1 600); do [ -e /dev/sep_sbio ] && break; sleep 0.1; done
set +e
"$J5/sbiod" preflight --log "$LOG/sbiod.log" > "$LOG/sbiod_preflight.out" 2>&1
PF=$?
if [ "$PF" -ne 0 ]; then
    echo "sbiod preflight rc=$PF : capteur/relais indisponible (voir $LOG/sbiod_preflight.out)" | tee -a "$LOG/sbiod.log"
else
    echo
    echo "############################################################"
    echo "#  QUAND TU VERRAS 'POSE LE DOIGT' CI-DESSOUS :             #"
    echo "#  pose ton DOIGT ENRÔLÉ (celui du login macOS, uid 501)    #"
    echo "#  sur le capteur Touch ID et GARDE-LE posé ~2 s.           #"
    echo "#  Fenêtre : 90 s. Une SEULE pose suffit (ignore les        #"
    echo "#  'RETIREZ/REPOSEZ' : dès qu'une image est lue, ça passe). #"
    echo "############################################################"
    echo
    # Affichage live (tee) ET fichier ; rc = celui de sbiod (PIPESTATUS[0]), pas de tee.
    "$J5/sbiod" run --upto match-probe --calib "$CALIB" --catacomb "$CAT_IMPORT_DIR" --dev /dev/sep_sbio --log "$LOG/sbiod.log" 2>&1 | tee "$LOG/sbiod_run.out"
    echo "sbiod run --upto match-probe rc=${PIPESTATUS[0]} (voir $LOG/sbiod_run.out)" | tee -a "$LOG/sbiod.log"
fi
set -e

sleep 2
journalctl -k -b --no-pager | grep -E "sep_native" > "$LOG/kernel.log" 2>/dev/null || true
SEPD_LOGS=("$LOG/sepd.log"); [ -f "$STORE/sepd.log" ] && { cp "$STORE/sepd.log" "$LOG/sepd-store.log"; SEPD_LOGS+=("$LOG/sepd-store.log"); }

# ---- verdict INDICATIF (l'analyse tranche) ----------------------------------------------------------------------
echo "========================================================"
echo "--- passe de match (sbiod, EP 0x08) ---"
grep -E "catacombe|VERDICT|MATCH|image|0x07|0x09|POSE LE DOIGT|arrêt" "$LOG/sbiod_run.out" 2>/dev/null | sed 's/^/  /' || true
echo "--- xART (EP 0x13, sepd) : aucun SAVE attendu ---"
grep -hE "master t[0-9]+ (SERVED|ABSENT)|locker [0-9a-f]{32} (SERVED|ABSENT)" "${SEPD_LOGS[@]}" 2>/dev/null | sort -u | sed 's/^/  /' || true
echo "--- noyau : SAVE / Halt / notifs sbio + ouverture keybag (EP 0x12 TAG 0x00) ---"
grep -iE "SAVE|HALTED|Halted|catacombe|cacheCapture|handleMatch|match|notif|TAG 0x0[0123]|nb_gabarit|lockState|fffffe" "$LOG/kernel.log" 2>/dev/null | sed 's/^/  /' || true

SAVE_SEEN=0; HALT_SEEN=0; CAT_OK=0; MATCH_OK=0; NOMATCH=0
grep -qF "SAVE xART reçu et allow_xart_save_ack=0" "$LOG/kernel.log" 2>/dev/null && SAVE_SEEN=1
grep -qF "HALTED :" "$LOG/kernel.log" 2>/dev/null && HALT_SEEN=1
grep -qE "catacombe : import #1 ACQUITTÉ" "$LOG/sbiod_run.out" 2>/dev/null && CAT_OK=1
grep -qE "MATCH ✓" "$LOG/sbiod_run.out" 2>/dev/null && MATCH_OK=1
grep -qE "PAS DE MATCH" "$LOG/sbiod_run.out" 2>/dev/null && NOMATCH=1
# Ouverture spontanée du keybag (EP 0x12 TAG 0x00, DATA fffffe..) = signe fort d'un succès côté SEP.
KEYBAG_OPEN=0; grep -qiE "TAG 0x00 .*fffffe|keybag.*ouv" "$LOG/kernel.log" 2>/dev/null && KEYBAG_OPEN=1

echo "--------------------------------------------------------"
echo "signaux : catacombe_importée=$CAT_OK | MATCH=$MATCH_OK | PAS_DE_MATCH=$NOMATCH | keybag_ouvert=$KEYBAG_OPEN | xART SAVE=$SAVE_SEEN HALT=$HALT_SEEN"
if [ "$MATCH_OK" = 1 ]; then
    echo "VERDICT : *** MATCH ✓ *** — le SEP a rendu un verdict POSITIF pour l'uid 501 avec un 0x06 TOKEN-LESS (pas de"
    echo "jeton ACM). D2/D6 TOMBE : Touch ID natif FONCTIONNE en réutilisant l'enrôlement macOS. À confirmer (n>=2 +"
    echo "mauvais doigt doit donner PAS DE MATCH). Keybag ouvert=$KEYBAG_OPEN (attendu 1 au succès)."
elif [ "$NOMATCH" = 1 ]; then
    echo "VERDICT : PAS DE MATCH (match_info_t +0x00 = 0xffffffff). Avant de conclure au MUR ACM, vérifier le 0x07 :"
    echo "si image NON exploitable (00 00) => doigt mal posé, re-run ; si image exploitable (01 01) ET refus => le SEP"
    echo "exige le jeton passcode (mur ACM réel, D2/D6 confirmé pour Route B)."
    grep -E "0x07|image exploitable|NON exploitable" "$LOG/sbiod_run.out" 2>/dev/null | tail -3 | sed 's/^/    /' || true
elif [ "$HALT_SEEN" = 1 ]; then
    echo "VERDICT : HALT (fail-closed) AVANT le verdict — problème de CÂBLAGE (image 0x65 non lisible, opcode dévié),"
    echo "PAS un verdict SEP. save_ack=0 a préservé l'époque L2. Dernières lignes :"
    grep -iE "halted|refusée à l'étape|match pass" "$LOG/kernel.log" 2>/dev/null | tail -8 | sed 's/^/    /' || true
else
    echo "VERDICT : INDÉTERMINÉ (catacombe_importée=$CAT_OK) — voir $LOG (sbiod_run.out, kernel.log, sepd.log)."
    echo "Si l'import a eu lieu mais pas la passe : le doigt n'a peut-être pas été lu (image). Voir 'POSE LE DOIGT'."
fi
echo "--- RÉSERVE ---"
echo "MATCH_PASS + lecture d'image 0x65 = CLASSE D'ÉCRITURE NEUVE, jamais testée. Le 0x06 est une SONDE token-less"
echo "(zone d'autorisation prouvée NULLE), PAS un credential forgé. Un PAS DE MATCH peut venir (a) du mur ACM, (b) d'une"
echo "image faible, (c) du maillon image DMA non abouti : départager via 0x07 et les logs AVANT de conclure. Aucun SAVE"
echo "attendu : un SAVE/Halt EP 0x13 = anomalie (époque L2 préservée par save_ack=0)."
echo "========================================================"
echo "journaux : $LOG (sepd pid $SEPD ; capteur coupé par sbiod). Power-cycle physique = Albert pour finir."
