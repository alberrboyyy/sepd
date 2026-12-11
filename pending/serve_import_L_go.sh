#!/usr/bin/env bash
# BUT : Route B / passe de match — ÉTAPE 1 « charger NATIVEMENT le gabarit Touch ID macOS (uid 501) dans le SEP, SANS
#       doigt », pour l'ÉPOQUE COURANTE « L » (post-DFU 2026-12-10). En plus de servir au SEP natif l'ÉPOQUE xART L
#       (verrou 2, PROUVÉ propre J31 : store macOS servi VERBATIM sur EP 0x13), IMPORTER la catacombe biométrique
#       macOS de L (uid 501) dans le SEP : deux 0x6d LoadCatacomb sur EP 0x08 (sbio), fragmentés AP->SEP comme le 0x5b,
#       uid 0xffffffff d'abord puis uid 501 (docs/catacombe_0x6c_0x6d.md, docs/j31_plan.md §3, daemon::import_order).
#       C'est le PRÉREQUIS d'une passe de match : sans la catacombe, le SEP natif n'a pas les gabarits de l'enrôlement
#       macOS. PAS de MATCH_PASS, PAS de 0x03, PAS DE DOIGT ici (étape 2, hors scope).
#
# CE QUE FAIT LE RUN (après go Albert + build) :
#   1. insmod sep_native allow_boot=1 allow_xart=1 allow_xart_save_ack=0 allow_sbio=1 allow_sbio_relay=1 sbio_open=1
#      allow_sbio_params=3 allow_catacomb=1 allow_sks=0.
#        - allow_xart_save_ack=0 : LE point de sûreté (comme serve_macos_epoch_L) — un SAVE xART reçu sans ACK autorisé
#          => HALTED propre, le compteur scellé N'AVANCE PAS, l'époque L2 du disque reste intacte. NE JAMAIS mettre
#          allow_xart_save_ack=1 ici.
#        - allow_catacomb=1 : porte J31 — admet UNIQUEMENT deux 0x6d LoadCatacomb, dans l'ordre, structure LTFC pinée
#          (sbio_gate::check_catacomb : magic / version 0x0a / uid / taille). Tout autre opcode => Halted (fail-closed).
#          La porte EXIGE allow_sbio_params=3, allow_sbio_relay=1, allow_sbio_bio=0, allow_sks=0 (gardes du noyau).
#   2. sepd --store mac-store-L2 : sert l'époque xART macOS L VERBATIM sur EP 0x13 (2 masters + 9 lockers + os_uuid).
#   3. sbiod run --upto import-catacomb --calib <CALIB> --catacomb <DIR-IMPORT> : init capteur (2 passes macOS, patch +
#      params + calibration, EXIGE le capteur physique), PUIS pousse les deux 0x6d (le noyau fragmente), et EXIGE l'ack
#      vide < fc TYPE 0x6d de chacun. Le capteur est coupé en fin de run (gpio0 196) dans tous les cas.
#
# CE QU'ON SERT — DEUX stores (charges SEULES, aucun secret interprété) :
#   - xART : /home/albert/mac-store-L2 (11 .bin = 2 masters + 9 lockers + os_uuid, vérifiés contre SHA256SUMS ;
#     masters épinglés en plus). os_uuid = apfs-preboot-uuid macOS de L = 71d6e897a3724895bcf8f2434c2d8c2d.
#   - catacombe : /home/albert/mac-catacomb-L (catacomb_uid_none.bin uid 0xffffffff 236 o + catacomb_uid_501.bin
#     uid 0x1f5 21125 o + biolockout.bin HRLB 105 o + SHA256SUMS + provenance.json), vérifiés contre SHA256SUMS ;
#     shas épinglés en plus. SEULS les DEUX blobs LTFC sont importés (0x6d) : biolockout.bin (HRLB, PAS LTFC) est
#     poussé par macOS via une autre requête de boot qu'on N'ÉMET PAS (trame non VU) => il est EXCLU de l'import, pas
#     inventé. Le script stage les 2 LTFC dans un répertoire propre (sbiod::load_catacomb_store refuse tout .bin
#     non-LTFC : fail-closed), vérifie leur sha octet-près, et passe CE répertoire à sbiod. Ordre d'import = uid -1
#     PUIS 501 (daemon::import_order ; sbiod::load_catacomb_store le garantit).
#
# ENDPOINTS TOUCHÉS : 0xFF/0xFE (boot SEPOS), 0x00 (CNTL), 0x13 (xART servi ; SAVE JAMAIS acquitté => Halt),
#   0x08 (sbio : handshake 0x73 + 2 passes d'init capteur + DEUX 0x6d LoadCatacomb). AUCUN EP 0x12. PAS de 0x03,
#   PAS de create/unlock keybag, PAS d'enrôlement, PAS de MATCH_PASS, PAS DE DOIGT. Les requêtes de boot macOS qui
#   entourent l'import (0x7c/0x6b/0x79/0x54/0x39/0x2b/0x33/0x36/0x6e/0x7a/0x71/0x28) NE SONT PAS émises : leur
#   trame n'est pas VU (certaines portent des octets spécifiques au gabarit/compte, p.ex. le 0x54 topologie porte un
#   identifiant de gabarit de 16 o) — on ne les invente pas (ligne rouge). L'INTÉGRATION (0x54) reste donc à juger par
#   la passe de match ; l'import en lui-même = les 2 acks 0x6d.
#
# RISQUE : écriture SEP, CLASSE D'ÉCRITURE NEUVE (0x6d LoadCatacomb JAMAIS testé sur matériel). Deux inconnues
#   (docs/catacombe_0x6c_0x6d.md §8) : (a) le SEP accepte-t-il cette catacombe pour l'époque L servie ? (b) accepte-t-il
#   un import ISOLÉ, sans les requêtes de boot qui l'entourent ? Effet attendu côté scellé : nul — aucun SAVE acquitté
#   (Halt sinon), aucun keybag ouvert, aucun secret, aucun doigt. Filet : image disque OS alarm_p5.img + backup perso
#   d'Albert + DFU (ipsw) ; macOS SACRIFIABLE (Albert 2026-11-22). Fail-closed partout : la moindre incohérence
#   (fragment/ack dévié, opcode hors liste, SAVE) => Halt AVANT d'agir / exit AVANT tout envoi.
#   1er run = « go » d'Albert. Power-cycle physique = TOUJOURS Albert.
#
# RÉSULTAT ATTENDU (l'analyse tranche ; le script classe et journalise) :
#   - IMPORTÉ = sbiod VERDICT « catacombe importée : 2 blob(s) 0x6d LoadCatacomb acquittés » (< fc TYPE 0x6d vide ×2)
#     ET 0 SAVE / 0 Halt côté xART (époque L2 préservée). BONUS informatif (NON requis pour le verdict, car non
#     sollicité) : si le SEP émet spontanément une notif EP 0x08 TAG 0x02 (nb_gabarits) et/ou TAG 0x01 (lockState),
#     elles sont relevées dans le log — lecture indicative de D2. L'INTÉGRATION (0x54 topologie) n'est PAS prouvée ici
#     (identifiant de gabarit non VU : opcode non émis) => c'est la passe de match (étape 2) qui tranchera.
#   - REFUSÉ = Halt pendant un 0x6d (fragment/ack dévié, ou refus du SEP) => extraire la dernière transaction avant
#     le Halt (kernel.log) pour départager « emballage » vs « refus d'époque/origine ».
#   - xART : mêmes 3 cas que serve_macos_epoch_L (ACCEPTÉ / REFUSÉ=SAVE / IGNORÉ), jugés sur EP 0x13.
#
# PRÉPARÉ PAR : driver agent, 2026-12-11. JAMAIS LANCÉ, RIEN BUILDÉ, RIEN CHARGÉ. 1er run = go Albert.
#   PRÉREQUIS DE BUILD (sinon le run refuse, fail-closed) : (1) sep_native.ko RE-BUILDÉ avec allow_catacomb (le .ko
#   courant de $J5, sha 2d350fb5…, ne l'expose PAS) — épingler son sha via J5_KO_SHA ; (2) sbiod buildé sous $J5
#   (absent au 2026-12-11) ; (3) calibration $CALIB (sbiod calib-prepare --from <c12> --out $CALIB).
#
# Usage :
#   SELFTEST (ne touche RIEN) :            pending/serve_import_L_go.sh --selftest
#   RÉEL (root, APRÈS go Albert + build) : J5_KO_SHA=<sha du .ko buildé> pending/serve_import_L_go.sh
set -euo pipefail

J5=${J5:-/home/albert/kbuild/j5}
# sep_native.ko = build AVEC allow_catacomb (le .ko courant de $J5, sha 2d350fb5…, ne l'expose PAS : rebuild requis).
# À épingler via J5_KO_SHA au run réel ; sinon le run refuse (fail-closed).
WANT_KO_SHA=${J5_KO_SHA:-TODO-epingler-apres-build}
STORE=/home/albert/mac-store-L2                 # époque xART macOS L (servie VERBATIM par sepd, EP 0x13)
STORE_CAT=/home/albert/mac-catacomb-L           # catacombe LTFC de L (importée par sbiod, EP 0x08, 0x6d)
CALIB=${CALIB:-$J5/calib_c12.bin}               # calibration capteur (sha vérifié par sbiod : CALIB_SHA256 d5a6117d…)
OS_UUID_FILE="$STORE/os_uuid"
LINUX_SERVICE_UUID=4c494e55580000000000000000000000
WANT_OS_UUID=71d6e897a3724895bcf8f2434c2d8c2d   # apfs-preboot-uuid macOS de l'époque L (double garde)
REPO=/home/albert/Desktop/sep-touchid

# insmod : xART servi + ACK SAVE refusé + relais capteur (2 passes) + porte catacombe. JAMAIS allow_xart_save_ack=1.
INSMOD_ARGS="allow_boot=1 allow_xart=1 allow_xart_save_ack=0 allow_sbio=1 allow_sbio_relay=1 sbio_open=1 allow_sbio_params=3 allow_catacomb=1 allow_sks=0"

# sha256 ÉPINGLÉS des 2 masters xART de L2 — double garde en plus de $STORE/SHA256SUMS.
WANT_M1_SHA=47fb55fdf09e7d31ff5a101a18b50a93435c2819f63e01bb8a9334e055b74f18
WANT_M2_SHA=7d8d606a2063e151b70050ebef8675d78e02a67803f629cd80c9bfbd5fa83994
# sha256 ÉPINGLÉS des 3 fichiers catacombe de L — double garde en plus de $STORE_CAT/SHA256SUMS.
WANT_CAT_NONE_SHA=4a9d6b6ca84126a34e8467ba8ded7f03db66d0e1d7e9ee8f77b62aba2c6d81d8
WANT_CAT_501_SHA=3fbc9b838b1548fb78e956d438b0d1ada88b6ee855c7369b499a046347eea141
WANT_BIOLOCKOUT_SHA=385dd48f8adfc21763ffc3b86c769eca468effa3c1eff786f7b8b2c6d674f43b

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
    echo "séquence qui SERAIT jouée (après go Albert + build du .ko avec allow_catacomb + build sbiod) :"
    echo "  cp \$J5/sep-native.dtbo /lib/firmware/ ; insmod \$J5/sep_native_ovl.ko"
    echo "  insmod \$J5/sep_native.ko $INSMOD_ARGS   (J5=$J5)"
    echo "  \$J5/sepd --store $STORE --os-uuid-file $OS_UUID_FILE --dev /dev/sep_native   (sert l'époque xART L)"
    echo "  stage des 2 LTFC dans <LOG>/catacomb-import/ (biolockout exclu)"
    echo "  \$J5/sbiod preflight"
    echo "  \$J5/sbiod run --upto import-catacomb --calib $CALIB --catacomb <LOG>/catacomb-import --dev /dev/sep_sbio --log <LOG>"
    echo "UUID macOS-only attendus en FETCH xART (discriminant acceptation d'époque) : ${MACOS_ONLY_UUIDS[*]}"
    if [ -f "$J5/sep_native.ko" ]; then
        got=$(sha_of "$J5/sep_native.ko")
        echo "sep_native.ko présent : sha256 $got  (attendu $WANT_KO_SHA)"
        [ "$WANT_KO_SHA" = "TODO-epingler-apres-build" ] && echo "  => .ko sha EN TODO : rebuild AVEC allow_catacomb, puis épingler via J5_KO_SHA au run réel"
        modinfo -F parm "$J5/sep_native.ko" 2>/dev/null | grep -q "^allow_catacomb:" \
            && echo "  => .ko expose allow_catacomb : OK" \
            || echo "  => ATTENTION : .ko N'EXPOSE PAS allow_catacomb (rebuild requis avec la source courante)"
    else
        echo "sep_native.ko ABSENT sous $J5 (sera requis, buildé avec allow_catacomb)."
    fi
    [ -f "$CALIB" ] && echo "calibration $CALIB présente : sha256 $(sha_of "$CALIB")" || echo "calibration $CALIB ABSENTE (sbiod calib-prepare --from <c12> --out $CALIB)."
    [ -x "$J5/sbiod" ] && echo "sbiod présent : sha256 $(sha_of "$J5/sbiod")" || echo "sbiod ABSENT/non exécutable sous $J5 (REQUIS : à builder)."
    echo "=== SELFTEST OK : stores cohérents (11 .bin xART + os_uuid L ; 3 fichiers catacombe, 2 LTFC importés). Rien n'a été envoyé au SEP. ==="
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

LOG="$REPO/logs/$(date +%Y%m%d-%H%M%S)_serve-import-L"
mkdir -p "$LOG"
CAT_IMPORT_DIR="$LOG/catacomb-import"
stage_catacomb "$CAT_IMPORT_DIR"
{
    echo "import catacombe L + époque xART macOS L2 servie — $(date -Iseconds)"
    echo "insmod : $INSMOD_ARGS (AUCUN ACK de SAVE)"
    show_stores
    echo "répertoire d'import (2 LTFC staged) = $CAT_IMPORT_DIR"
} > "$LOG/stores.txt"
cat "$LOG/stores.txt"
BAK="$STORE.avant-import-$(date +%Y%m%d-%H%M%S)"; cp -a "$STORE" "$BAK"; echo "copie du store xART avant run : $BAK" | tee -a "$LOG/stores.txt"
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

# sbiod : préflight (sensor + /dev/sep_sbio) puis l'init capteur et les 2 imports 0x6d. Le capteur est coupé en fin.
for i in $(seq 1 600); do [ -e /dev/sep_sbio ] && break; sleep 0.1; done
set +e
"$J5/sbiod" preflight --log "$LOG/sbiod.log" > "$LOG/sbiod_preflight.out" 2>&1
PF=$?
if [ "$PF" -ne 0 ]; then
    echo "sbiod preflight rc=$PF : capteur/relais indisponible (voir $LOG/sbiod_preflight.out)" | tee -a "$LOG/sbiod.log"
else
    "$J5/sbiod" run --upto import-catacomb --calib "$CALIB" --catacomb "$CAT_IMPORT_DIR" --dev /dev/sep_sbio --log "$LOG/sbiod.log" > "$LOG/sbiod_run.out" 2>&1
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
echo "--- noyau : découverte / SAVE / Halt / notifs sbio (D2, informatif) ---"
grep -iE "découverte|SAVE|HALTED|Halted|catacombe|LoadCatacomb|notif|TAG 0x0[12]|nb_gabarit|lockState" "$LOG/kernel.log" 2>/dev/null | sed 's/^/  /' || true

SAVE_SEEN=0; HALT_SEEN=0; CAT_OK=0
grep -qF "SAVE xART reçu et allow_xart_save_ack=0" "$LOG/kernel.log" 2>/dev/null && SAVE_SEEN=1
grep -qF "HALTED :" "$LOG/kernel.log" 2>/dev/null && HALT_SEEN=1
grep -qE "catacombe importée : 2 blob" "$LOG/sbiod_run.out" 2>/dev/null && CAT_OK=1

echo "--------------------------------------------------------"
echo "signaux : catacombe_importée=$CAT_OK | xART SAVE=$SAVE_SEEN HALT=$HALT_SEEN"
if [ "$CAT_OK" = 1 ] && [ "$SAVE_SEEN" = 0 ] && [ "$HALT_SEEN" = 0 ]; then
    echo "VERDICT : IMPORTÉ — les 2 blobs 0x6d LoadCatacomb ont été acquittés et l'époque xART L2 est préservée (0 SAVE,"
    echo "0 Halt). INTÉGRATION non prouvée ici (le 0x54 topologie n'est pas émis : identifiant de gabarit non VU) =>"
    echo "la passe de match (étape 2) tranchera. Route B étape 1 : gabarit macOS POSÉ dans le SEP."
elif [ "$HALT_SEEN" = 1 ] || [ "$SAVE_SEEN" = 1 ]; then
    echo "VERDICT : REFUSÉ/HALT — extraire la dernière transaction avant le Halt pour départager emballage vs refus"
    echo "d'époque/origine. save_ack=0 a préservé l'époque L2. Dernières lignes :"
    grep -iE "halted|SAVE xART reçu|refusée à l'étape" "$LOG/kernel.log" 2>/dev/null | tail -6 | sed 's/^/    /' || true
else
    echo "VERDICT : INDÉTERMINÉ — voir $LOG (sbiod_run.out, kernel.log, sepd.log)."
fi
echo "--- RÉSERVE ---"
echo "0x6d LoadCatacomb = CLASSE D'ÉCRITURE NEUVE, jamais testée. Deux inconnues : (a) acceptation de la catacombe L,"
echo "(b) import ISOLÉ sans les requêtes de boot. Un REFUSÉ est AMBIGU (emballage vs origine), départageable au re-run."
echo "Pas de MATCH_PASS, pas de doigt ici : étape 1 (poser le gabarit) seulement."
echo "========================================================"
echo "journaux : $LOG (sepd pid $SEPD ; capteur coupé par sbiod). Power-cycle physique = Albert pour finir."
