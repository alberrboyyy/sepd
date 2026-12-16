#!/usr/bin/env bash
# BUT (J34, suite directe de J32/allow_sks=21 ; docs/journal.md 2026-12-16) : premier MATCH natif Touch ID avec le VRAI
#       keybag/escrow macOS. Au lieu de créer NOTRE keybag vide (identité J16, qui ne lève PAS bit2 pour l'uid 501 —
#       prouvé J32/uid-501), on IMPORTE le keybag utilisateur macOS 13.5 (uid 501) + son escrow VEK/KEK capturés au login
#       HV (load_keybag ~0x630 + fv_unwrap_vek ~0x1ec, byte-stables §15.3), servis SOUS une époque xART macOS FRAÎCHE (L5).
#       CE SCRIPT = j32_match_after_unlock_catacomb_first.sh (allow_sks=21) MAIS la chaîne EP 0x12 DIFFÉRÉE est l'IMPORT
#       (niveau 19/J29) au lieu de l'identité+unlock. NOUVEAU niveau pilote allow_sks=22 (J34) : DIFFÈRE l'import EP 0x12
#       jusqu'APRÈS les deux imports 0x6d (run_keystore_deferred), puis la porte de match attend sks_fv==Done (pas sks_cls).
#       RUN#1 = OBSERVATION NON DESTRUCTIVE (save_ack=0) : lire (a) le PARAM de load_keybag SOUS l'époque fraîche servie
#       (le mur −11 tombe-t-il ?), (b) le PARAM de fv_unwrap_vek, (c) les notifs lockState uid 501 à T0 (après catacombe)
#       vs T1 (après import) — bit2 passe-t-il à 0 ? Si OUI, la passe de match suit DANS LE MÊME RUN (DOIGT posé) → MATCH
#       natif testé ce soir. Si bit2 reste à 1, on LIT pourquoi (balayer --fv-file sur 000538/000563/000179, cf. analyse E1).
#       AUCUN secret forgé ; corps capturés VERBATIM (escrow réel d'Albert, données LOCALES) ; image = capteur. Rien de fabriqué.
#       Réf : docs/journal.md (2026-12-16), docs/sks_keybag_unlock.md §15 (import J29), docs/match_code1.md, docs/hypotheses.md.
#
# POURQUOI C'EST PROTOCOLAIREMENT SAIN (revue driver) : ni le 0x73 ni l'import catacombe ne dépendent de l'EP 0x12 — le
#   run de match allow_sks=0 (8× sur matériel) envoie le 0x73 et importe les deux 0x6d SANS JAMAIS toucher l'EP 0x12 ;
#   et macOS charge la catacombe au boot AVANT le déverrouillage du keybag au login (kext_sepmanager.md §D2). AUCUNE
#   contrainte VU n'impose l'EP 0x12 avant l'EP 0x08. RESTE INCONNU (jamais testé, pas interdit) : ouvrir skdl/sks/scrd
#   (CNTL) et jouer la chaîne identité APRÈS que le capteur est vivant et la catacombe importée. Fail-closed partout.
#
# CE QUE FAIT LE RUN (après go Albert + build .ko allow_sks=22 + DOIGT), dans l'ordre, MÊME boot :
#   1. insmod sep_native allow_boot=1 allow_xart=1 allow_xart_save_ack=0 allow_sbio=1 allow_sbio_relay=1 sbio_open=1
#      allow_sbio_params=3 allow_catacomb=1 allow_sbio_match=1 allow_sbio_bio=0 allow_sks=22.
#        - allow_sks=22 (J34) : la chaîne EP 0x12 est DIFFÉRÉE. run_sbio NE la lance PAS avant le 0x73 ; le relais joue
#          les 2 passes macOS puis importe les 2 0x6d (T0), PUIS run_keystore_deferred lance l'IMPORT load_keybag+fv_unwrap
#          (T1), PUIS la porte de match (qui attend sks_fv==Done) admet la passe MATCH_SEQUENCE.
#        - allow_xart_save_ack=0 : LE point de sûreté — un SAVE xART reçu sans ACK autorisé => HALTED propre, le compteur
#          scellé N'AVANCE PAS, l'époque du disque reste intacte. NE JAMAIS mettre allow_xart_save_ack=1 ici.
#        - allow_catacomb=1 / allow_sbio_match=1 : portes J31 / étape 2 (mêmes qu'au niveau 20).
#   2. sepd --store <STORE> : sert l'époque xART macOS FRAÎCHE VERBATIM sur EP 0x13.
#   3. sks_setenv run --enroll-import : /dev/sep_sks existe dès le probe (allow_sks>=2) ; sks_setenv est lancé TÔT, il
#      EAGAIN-attend que run_keystore_deferred arme les phases (APRÈS les 2 imports catacombe). Rejoue load_keybag (corps
#      ~0x630) puis, si PARAM 0, fv_unwrap_vek (corps ~0x1ec) ; en-tête IPC reconstruit, handle branché par le noyau.
#   4. sbiod run --upto match-probe : /dev/sep_sbio apparaît après le 0x73 ; init capteur (2 passes), import des 2 0x6d
#      (T0), PUIS la passe de match attend l'unlock différé (T1) côté noyau, PUIS : 0x23/0x06(sonde token-less)/[DOIGT]/
#      0x65(image)/0x07/0x28/0x09(VERDICT)/0x0b. Capteur coupé en fin de run.
#
# BLOCAGE FRAÎCHEUR (docs/hypotheses.md, VÉRIFIÉ 2026-12-12) : l'époque xART macOS servie DOIT être FRAÎCHE — L2/L3 sont
#   désormais périmés (Halt SAVE dès fetch_master). Avant le run réel : (1) Albert ne boote PAS macOS, (2) capture RO
#   fraîche (tools/dump_apfs_ro.py), (3) reconstruire le store (mac-store-L4) + la catacombe apparentée, (4) re-pointer
#   STORE/STORE_CAT + RE-ÉPINGLER les sha par époque (WANT_M1_SHA/WANT_M2_SHA/WANT_CAT_*_SHA/WANT_OS_UUID ci-dessous) et
#   lancer SANS aucune escale macOS. Ce verrou est SÉPARÉ de D2 ; il bloque le lancement tant qu'il n'est pas respecté.
#
# ENDPOINTS TOUCHÉS : 0xFF/0xFE (boot SEPOS), 0x00 (CNTL), 0x13 (xART servi ; SAVE JAMAIS acquitté => Halt), 0x12
#   (getcap + set_env PUIS load_keybag(import) + fv_unwrap_vek — DIFFÉRÉE après la catacombe), 0x08 (sbio : handshake
#   + 2 passes + 2 imports 0x6d + passe de match). PAS d'armement 0x27/0x25 (auto-match token-less). PAS de 0x03 (bio=0).
#
# RISQUE : écriture SEP, CLASSE D'ÉCRITURE NEUVE (allow_sks=22 = IMPORT keybag/escrow macOS DIFFÉRÉ après catacombe PUIS MATCH_PASS +
#   image 0x65, JAMAIS testé sur matériel ; ET l'ordre inverse lui-même JAMAIS testé). Inconnues : (a) l'ordre inverse
#   (catacombe puis identité/unlock mid-relais, skdl/sks/scrd ouverts tard) est-il toléré par SEPOS ? (b) une notif
#   lockState 501 bouge-t-elle à T1 ? (c) l'image 0x65 est-elle lisible ? Effet attendu côté scellé : NUL — aucun SAVE
#   acquitté (Halt sinon), unlock A1 SAVE-free (J24/J25), aucun keybag forcé, aucun secret, l'image n'est PAS persistée.
#   Filet : image disque OS alarm_p5.img + backup perso d'Albert + DFU ; macOS SACRIFIABLE (Albert 2026-11-22).
#   Fail-closed partout. 1er run = « go » d'Albert. DOIGT = Albert. Power-cycle physique = TOUJOURS Albert.
#
# RÉSULTAT ATTENDU (l'analyse tranche ; le script classe et journalise) :
#   - T0 : dans kernel.log, la (les) notif(s) < EP 0x08 TAG 0x01 ... DATA 0x000001f5 qui suivent les 2 imports 0x6d
#     (attendu lockState=0x0015, bit2=1), puis la ligne pilote « J32 : N imports catacombe acquittés ... lancement DIFFÉRÉ ».
#   - UNLOCK (T1) : sks_setenv rc 0 + dmesg « VERDICT sks change_lock_state : DÉVERROUILLÉ (NOTIF < TAG 0x00) » + la
#     ligne pilote « J32 : unlock natif terminé (T1 ...) ». Scanner toute NOUVELLE notif 501 apparue ENTRE T0 et T1.
#   - MATCH (T2) : sbiod VERDICT + code du 0x09. Croiser avec T0/T1 selon la grille de docs/hypotheses.md.
#   - HALT avant 0x09 = problème de CÂBLAGE (image, opcode, ou ordre inverse refusé par SEPOS), PAS un verdict => corriger.
#   - xART : aucun SAVE attendu ; un SAVE/Halt EP 0x13 = anomalie (époque préservée par save_ack=0).
#
# PRÉPARÉ PAR : Claude (driver, Opus 5.5), 2026-12-12. JAMAIS LANCÉ. 1er run = go Albert + DOIGT + power-cycle Albert.
#   PRÉREQUIS DE BUILD (sinon le run refuse, fail-closed) : (1) sep_native.ko REBUILDÉ depuis la source COURANTE (qui
#   contient allow_sks niveau 22 / J32), puis ÉPINGLER sa sha via J5_KO_SHA=<sha> ; (2) sbiod + sks_setenv sous $J5 ;
#   (3) calibration $CALIB ; (4) store/catacombe FRAÎCHE + sha re-épinglées (blocage fraîcheur ci-dessus).
#
# Usage :
#   SELFTEST (ne touche RIEN) :            pending/j32_match_after_unlock_catacomb_first.sh --selftest
#   RÉEL (root, APRÈS go Albert + build) : J5_KO_SHA=<sha> [STORE=...] [STORE_CAT=...] [ACCOUNT=albert] [UID_VAL=1000] \
#                                          pending/j32_match_after_unlock_catacomb_first.sh
set -euo pipefail

J5=${J5:-/home/albert/kbuild/j34}
# sep_native.ko = build depuis la source COURANTE (allow_sks niveau 22 / J34), contre linux-asahi-7.3.7.
WANT_KO_SHA=${J5_KO_SHA:-f7aa745ab584278d487c75175c8ff26176a6c5cf650a287ff62fb626594199d7}  # buildé + déployé 2026-12-16 (Claude, build.sh KDIR=linux-asahi-7.3.7 ; inclut le fix validation catacomb allow_sks=22)
WANT_SBIOD_SHA=${J5_SBIOD_SHA:-20bb4ebc3d0ea00d597c3790e1bee73d3bbe98f43fb53dbfaa0bccf57b1bff0e}   # sbiod (run --upto match-probe)
WANT_SKS_SHA=${J5_SKS_SHA:-a0707dabf8c59cc5f5a2054134a8da35e48a92e9c12de85a0a720a888fe92770}       # sks_setenv (run --enroll-import)
STORE=${STORE:-/home/albert/mac-store-L5}       # époque xART macOS FRAÎCHE (servie VERBATIM par sepd, EP 0x13)
STORE_CAT=${STORE_CAT:-/home/albert/mac-catacomb-L4}  # catacombe LTFC MÊME SESSION que L5 (même os_uuid 7a22cf9c)
CALIB=${CALIB:-$J5/calib_c12.bin}               # calibration capteur (sha vérifié par sbiod)
OS_UUID_FILE="$STORE/os_uuid"
LINUX_SERVICE_UUID=4c494e55580000000000000000000000
REPO=/home/albert/Desktop/sep-touchid

# IMPORT natif (J29/allow_sks=19, ici DIFFÉRÉ sous allow_sks=22) : rejeu des corps capturés load_keybag + fv_unwrap_vek
# du login macOS 13.5. Lus de $CAP au RUNTIME (escrow RÉEL d'Albert = données LOCALES, JAMAIS committées). sha de trame
# (head -c LEN) épinglé (anti-dérive). Les corps sont CONSTANTS entre boots sauf en-tête IPC + handle (reconstruits §15.3).
CAP=${CAP:-/home/albert/hv-capture-l4}
LKB_FILE=${LKB_FILE:-$CAP/000637_12_A.bin}
LKB_LEN=${LKB_LEN:-1584}   # 0x630 (VU sep.log seq 637 : > TAG 0x03 DATA=0x06300000, réponse PARAM 0)
LKB_SHA=${LKB_SHA:-cfd02253d73024ae6bf0b77b1253017652ba3cb6ef48fb85ca6f2a86f2227885}
FV_FILE=${FV_FILE:-$CAP/000604_12_A.bin}   # candidat bit2 ; balayable sans rebuild (538/563/179 cf. analyse E1)
FV_LEN=${FV_LEN:-492}      # 0x1ec (VU sep.log seq 604 : > TAG 0x41 DATA=0x01ec0000, réponse PARAM 0)
FV_SHA=${FV_SHA:-18c05efb0685b19b7fce459be9fb396ef964b686c2a6fdd70b6fe2dc212cae8b}

UID_VAL=${UID_VAL:-501}            # uid du compte macOS enrôlé (Touch ID uid 501) ; en-tête IPC reconstruit
IMPORT_HANDLE=${IMPORT_HANDLE:-0}  # handle de session @0x58 de load_keybag (INCONNU §15.9, défaut 0 comme J29)

# insmod : xART servi + ACK SAVE REFUSÉ + IMPORT natif DIFFÉRÉ (allow_sks=22) + relais capteur (2 passes) + porte
# catacombe + porte MATCH, SANS 0x03 (bio=0). JAMAIS save_ack=1.
INSMOD_ARGS="allow_boot=1 allow_xart=1 allow_xart_save_ack=0 allow_sbio=1 allow_sbio_relay=1 sbio_open=1 allow_sbio_params=3 allow_catacomb=1 allow_sbio_match=1 allow_sbio_bio=0 allow_sks=22"

# sha256 ÉPINGLÉS par ÉPOQUE — époque FRAÎCHE L5 (os_uuid 7a22cf9c, masters du build 2026-12-16).
WANT_M1_SHA=${WANT_M1_SHA:-321b6c1c2f6ed76213ca38b6a87359326bfee5cb9d1ba276c8917f1d07cc4333}
WANT_M2_SHA=${WANT_M2_SHA:-455c5a15c46f02ab6ed93c9bbd7042b3e63d296dff6f3b7bb57356e833d775dd}
WANT_OS_UUID=${WANT_OS_UUID:-7a22cf9cf6ec4943afe221c03c46ea06}
WANT_CAT_NONE_SHA=${WANT_CAT_NONE_SHA:-84d5cafdf1aa52daafb075241b25b85db07bd03a7c8a2b332172aa181f19b034}
WANT_CAT_501_SHA=${WANT_CAT_501_SHA:-d7ae7017b5713430687023f922b7337cd90427bedb58da03070fe5ab8f7753f3}
WANT_BIOLOCKOUT_SHA=${WANT_BIOLOCKOUT_SHA:-4d609a59e618f5a49db5db7922153ee38fc27eb93f529f3e1fb6f18848971944}

SELFTEST=0
[ "${1:-}" = "--selftest" ] && { SELFTEST=1; shift; }
[ $# -eq 0 ] || { echo "usage: $0 [--selftest]"; exit 64; }

fail() { echo "REFUS (fail-closed) : $*" >&2; exit 1; }
sha_of() { sha256sum "$1" | cut -d' ' -f1; }

# J34 : l'IMPORT ne crée PAS de keybag (pas de nom de compte 0x78) ; il rejoue les corps capturés. On valide leur
# présence, leur longueur de trame et le sha de la trame (head -c LEN) — anti-dérive/substitution (comme J29).
[ -n "$UID_VAL" ] || fail "UID_VAL vide"
for pair in "load_keybag:$LKB_FILE:$LKB_LEN:$LKB_SHA" "fv_unwrap_vek:$FV_FILE:$FV_LEN:$FV_SHA"; do
    name=${pair%%:*}; rest=${pair#*:}; bfile=${rest%%:*}; rest=${rest#*:}; blen=${rest%%:*}; bsha=${rest##*:}
    [ -s "$bfile" ] || fail "corps $name absent : $bfile (capture HV locale ~/hv-capture-l4)"
    bsz=$(stat -c%s "$bfile"); [ "$bsz" -ge "$blen" ] || fail "corps $name ($bfile) fait $bsz o < longueur de trame $blen"
    [ "$(head -c "$blen" "$bfile" | sha256sum | cut -d' ' -f1)" = "$bsha" ] || fail "corps $name : sha256 de la trame ($blen o) != $bsha (corps différent ?)"
done

# ---- validation des stores (AUCUN contact SEP) ------------------------------------------------------------------
# En SELFTEST, l'absence de l'époque FRAÎCHE (pas encore reconstruite) n'est PAS une erreur : le selftest la signale
# et valide la structure si elle existe. En réel, ces gardes sont dures (fail-closed).
if [ "$SELFTEST" != 1 ]; then
    REAL_STORE=$(readlink -f "$STORE" 2>/dev/null || echo "$STORE")
    [ "$REAL_STORE" = "$STORE" ] || fail "le store xART se résout ailleurs ($REAL_STORE) : attendu $STORE"
    case "$REAL_STORE" in /var/lib/sepd|/var/lib/sepd/*|*sepd-run*) fail "store xART interdit (service sepd) : $REAL_STORE" ;; esac
    [ -d "$STORE" ] || fail "store xART $STORE absent (reconstruire l'époque FRAÎCHE : cf. blocage fraîcheur)"
    [ -d "$STORE_CAT" ] || fail "store catacombe $STORE_CAT absent (reconstruire la catacombe apparentée)"
fi

validate_xart() {
    ls "$STORE"/locker_save_*.bin >/dev/null 2>&1 && fail "le store xART contient des locker_save_*.bin : incompatible avec une époque macOS verbatim"
    local n; n=$(ls "$STORE"/*.bin 2>/dev/null | wc -l)
    [ "$n" -eq 11 ] || fail "$n .bin dans le store xART, 11 attendus (2 masters + 9 lockers)"
    [ -s "$STORE/SHA256SUMS" ] || fail "$STORE/SHA256SUMS absent"
    [ "$(wc -l < "$STORE/SHA256SUMS")" -eq 12 ] || fail "$STORE/SHA256SUMS : 12 entrées attendues (11 .bin + os_uuid)"
    ( cd "$STORE" && sha256sum -c SHA256SUMS >/dev/null ) || fail "SHA256SUMS xART : un fichier ne correspond pas"
    [ "$(sha_of "$STORE/master_1.bin")" = "$WANT_M1_SHA" ] || fail "master_1.bin : sha256 != $WANT_M1_SHA (re-épingler WANT_M1_SHA pour l'époque fraîche)"
    [ "$(sha_of "$STORE/master_2.bin")" = "$WANT_M2_SHA" ] || fail "master_2.bin : sha256 != $WANT_M2_SHA (re-épingler WANT_M2_SHA pour l'époque fraîche)"
    [ -s "$OS_UUID_FILE" ] || fail "$OS_UUID_FILE absent/vide"
    local u; u=$(tr -d '[:space:]' < "$OS_UUID_FILE" | tr 'A-F' 'a-f')
    [[ "$u" =~ ^[0-9a-f]{32}$ ]] || fail "$OS_UUID_FILE mal formé ('$u')"
    { [ "$u" != "$LINUX_SERVICE_UUID" ] && [ "$u" != "0" ]; } || fail "os_uuid = UUID LINUX du service ou zéro"
    [ "$u" = "$WANT_OS_UUID" ] || fail "os_uuid = $u, attendu $WANT_OS_UUID (re-épingler WANT_OS_UUID pour l'époque fraîche)"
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
    [ "$(sha_of "$STORE_CAT/catacomb_uid_none.bin")" = "$WANT_CAT_NONE_SHA" ] || fail "catacomb_uid_none.bin : sha256 != $WANT_CAT_NONE_SHA (re-épingler pour l'époque fraîche)"
    [ "$(sha_of "$STORE_CAT/catacomb_uid_501.bin")" = "$WANT_CAT_501_SHA" ] || fail "catacomb_uid_501.bin : sha256 != $WANT_CAT_501_SHA (re-épingler pour l'époque fraîche)"
    [ "$(sha_of "$STORE_CAT/biolockout.bin")" = "$WANT_BIOLOCKOUT_SHA" ] || fail "biolockout.bin : sha256 != $WANT_BIOLOCKOUT_SHA (re-épingler pour l'époque fraîche)"
    # Garde-fou structurel (corps JAMAIS lu) : magic 'LTFC' sur les 2 blobs importés, 'HRLB' sur le biolockout EXCLU.
    for f in catacomb_uid_none.bin catacomb_uid_501.bin; do
        head -c4 "$STORE_CAT/$f" | od -An -tx1 | tr -d ' \n' | grep -qi '4c544643' || fail "$f : magic LTFC absent au +0x00"
    done
    head -c4 "$STORE_CAT/biolockout.bin" | od -An -tx1 | tr -d ' \n' | grep -qi '48524c42' || fail "biolockout.bin : magic HRLB absent au +0x00"
}

# Stage les 2 blobs LTFC (uid -1 puis 501) dans $1 ; biolockout EXCLU. $1 doit être un répertoire propre.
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
    echo "importés (0x6d) = catacomb_uid_none (uid 0xffffffff) PUIS catacomb_uid_501 (uid 0x1f5) [T0] ; biolockout.bin EXCLU"
    echo "import (EP 0x12, DIFFÉRÉ après la catacombe [T1]) : load_keybag($LKB_FILE, $LKB_LEN o) PUIS fv_unwrap_vek($FV_FILE, $FV_LEN o) uid=$UID_VAL handle=$IMPORT_HANDLE (corps capturés verbatim, AUCUN secret vivant)"
}

# ---- SELFTEST : montre tout, ne touche RIEN ---------------------------------------------------------------------
if [ "$SELFTEST" = 1 ]; then
    echo "=== SELFTEST J34 : aucun contact SEP, aucun module chargé, aucun fichier écrit ==="
    echo "ORDRE J34 (allow_sks=22) = comme 21 mais la chaîne EP 0x12 différée = IMPORT (load_keybag+fv_unwrap) : catacombe (T0) PUIS import natif (T1) PUIS match."
    if [ -d "$STORE" ] && [ -d "$STORE_CAT" ]; then
        validate_xart
        validate_catacomb
        show_stores
    else
        echo "NB : $STORE ou $STORE_CAT absent — attendu TANT QUE l'époque FRAÎCHE n'est pas reconstruite (blocage fraîcheur)."
        echo "     Le selftest de structure sera complet une fois STORE/STORE_CAT reconstruits et re-pointés."
    fi
    echo
    echo "séquence qui SERAIT jouée (après go Albert + build .ko allow_sks=22 + build sbiod/sks_setenv + époque fraîche + DOIGT) :"
    echo "  cp \$J5/sep-native.dtbo /lib/firmware/ ; insmod \$J5/sep_native_ovl.ko"
    echo "  insmod \$J5/sep_native.ko $INSMOD_ARGS   (J5=$J5)"
    echo "  \$J5/sepd --store $STORE --os-uuid-file $OS_UUID_FILE --dev /dev/sep_native   (époque xART FRAÎCHE)"
    echo "  \$J5/sks_setenv run --enroll-import --uid $UID_VAL --import-handle $IMPORT_HANDLE --lkb-file $LKB_FILE --lkb-len $LKB_LEN --fv-file $FV_FILE --fv-len $FV_LEN --dev /dev/sep_sks ...  (EAGAIN-attend l'armement DIFFÉRÉ)"
    echo "  stage des 2 LTFC dans <LOG>/catacomb-import/ (biolockout exclu)"
    echo "  \$J5/sbiod run --upto match-probe --calib $CALIB --catacomb <LOG>/catacomb-import --dev /dev/sep_sbio --log <LOG>"
    echo "    => init capteur + 2 imports 0x6d [T0] PUIS (noyau attend l'unlock différé [T1]) PUIS passe de match : 0x23/0x06/[DOIGT]/0x65/0x07/0x28/0x09/0x0b"
    echo "  >>> le DOIGT ENRÔLÉ (uid 501) devra être posé quand sbiod l'affiche (POSE LE DOIGT) <<<"
    if [ -f "$J5/sep_native.ko" ]; then
        got=$(sha_of "$J5/sep_native.ko")
        echo "sep_native.ko présent : sha256 $got  (attendu $WANT_KO_SHA)"
        [ "$got" = "$WANT_KO_SHA" ] && echo "  => sha .ko OK" || echo "  => ATTENTION : sha .ko != attendu (rebuild / épingler J5_KO_SHA)"
        if modinfo -F parm "$J5/sep_native.ko" 2>/dev/null | grep "^allow_sks:" | grep -q "22 (J34"; then
            echo "  => .ko expose allow_sks niveau 22 (J34) : OK"
        else
            echo "  => ATTENTION : .ko N'EXPOSE PAS allow_sks niveau 22 (J34) (rebuild requis avec la source courante)"
        fi
        for p in allow_catacomb allow_sbio_match allow_sbio_bio allow_xart_save_ack; do
            modinfo -F parm "$J5/sep_native.ko" 2>/dev/null | grep -q "^$p:" \
                && echo "  => paramètre $p présent" || echo "  => ATTENTION : paramètre $p ABSENT"
        done
    else
        echo "sep_native.ko ABSENT sous $J5 (sera requis, buildé avec allow_sks=22)."
    fi
    [ -f "$CALIB" ] && echo "calibration $CALIB présente : sha256 $(sha_of "$CALIB")" || echo "calibration $CALIB ABSENTE (sbiod calib-prepare)."
    if [ -x "$J5/sbiod" ]; then echo "sbiod présent : sha256 $(sha_of "$J5/sbiod")  (attendu $WANT_SBIOD_SHA)"; else echo "sbiod ABSENT/non exécutable sous $J5 (REQUIS)."; fi
    if [ -x "$J5/sks_setenv" ]; then echo "sks_setenv présent : sha256 $(sha_of "$J5/sks_setenv")  (attendu $WANT_SKS_SHA)"; else echo "sks_setenv ABSENT/non exécutable sous $J5 (REQUIS)."; fi
    echo "=== SELFTEST OK. Rien n'a été envoyé au SEP. Le run réel reste bloqué tant que : .ko allow_sks=22 buildé+épinglé,"
    echo "    époque xART/catacombe FRAÎCHE reconstruite+re-épinglée, go Albert + DOIGT + power-cycle Albert. ==="
    exit 0
fi

# ---- RÉEL : garde-fous matériel + service (fail-closed) ---------------------------------------------------------
[ "$(id -u)" = 0 ] || fail "à lancer en root"
[ "$WANT_KO_SHA" != "TODO-epingler-apres-build" ] || fail "sha du .ko non épinglé : builder le .ko (allow_sks=22) puis relancer avec J5_KO_SHA=<sha>"
[ -e /etc/sep-touchid/disabled ] || fail "/etc/sep-touchid/disabled absent : désactiver le service (touch) puis reboot d'abord"
systemctl is-active --quiet sep-touchid 2>/dev/null && fail "service sep-touchid actif : refus"
pgrep -x sepd >/dev/null && fail "un sepd tourne déjà : refus"
pgrep -x sbiod >/dev/null && fail "un sbiod tourne déjà : refus"
pgrep -x sks_setenv >/dev/null && fail "un sks_setenv tourne déjà : refus"
lsmod | grep -q "^sep_native " && fail "sep_native déjà chargé (SEP déjà touché depuis ce boot) : power-cycle d'abord"
lsmod | grep -qE "^mesa_(probe|statloop|irqwatch) " && fail "un module mesa_* tient le capteur : reboot d'abord"
[ -e /dev/sep_native ] && fail "/dev/sep_native existe déjà : refus"

for b in sep_native.ko sep_native_ovl.ko sep-native.dtbo sepd sbiod sks_setenv; do [ -e "$J5/$b" ] || fail "$J5/$b absent"; done
[ "$(sha_of "$J5/sep_native.ko")" = "$WANT_KO_SHA" ] || fail "$J5/sep_native.ko : sha256 != $WANT_KO_SHA"
[ "$(sha_of "$J5/sbiod")" = "$WANT_SBIOD_SHA" ] || fail "$J5/sbiod : sha256 != $WANT_SBIOD_SHA"
[ "$(sha_of "$J5/sks_setenv")" = "$WANT_SKS_SHA" ] || fail "$J5/sks_setenv : sha256 != $WANT_SKS_SHA"
modinfo -F parm "$J5/sep_native.ko" | grep "^allow_sks:" | grep -q "22 (J34" || fail "$J5/sep_native.ko : allow_sks sans niveau 22 (J34) (rebuild avec la source courante)"
modinfo -F parm "$J5/sep_native.ko" | grep -q "^allow_catacomb:" || fail "$J5/sep_native.ko sans paramètre allow_catacomb (rebuild avec la source courante)"
modinfo -F parm "$J5/sep_native.ko" | grep -q "^allow_sbio_match:" || fail "$J5/sep_native.ko sans paramètre allow_sbio_match (rebuild avec la source courante)"
modinfo -F parm "$J5/sep_native.ko" | grep -q "^allow_sbio_bio:" || fail "$J5/sep_native.ko sans paramètre allow_sbio_bio"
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

LOG="$REPO/logs/$(date +%Y%m%d-%H%M%S)_j32-catacomb-first"
mkdir -p "$LOG"
CAT_IMPORT_DIR="$LOG/catacomb-import"
stage_catacomb "$CAT_IMPORT_DIR"
{
    echo "J32 : import catacombe [T0] PUIS unlock natif DIFFÉRÉ [T1] PUIS MATCH token-less — $(date -Iseconds)"
    echo "insmod : $INSMOD_ARGS (AUCUN ACK de SAVE)"
    show_stores
    echo "répertoire d'import (2 LTFC staged) = $CAT_IMPORT_DIR"
} > "$LOG/stores.txt"
cat "$LOG/stores.txt"
BAK="$STORE.avant-j32-$(date +%Y%m%d-%H%M%S)"; cp -a "$STORE" "$BAK"; echo "copie du store xART avant run : $BAK" | tee -a "$LOG/stores.txt"
for b in sep_native.ko sep_native_ovl.ko sep-native.dtbo sepd sbiod sks_setenv; do sha256sum "$J5/$b"; done > "$LOG/binaires.sha256"
sha256sum "$CALIB" >> "$LOG/binaires.sha256"

# --- Mise en route du capteur SPI (spidev) AVANT tout contact SEP ---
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
# insmod reste en fond : le probe boote, ouvre 0x13 (sepd), 0x08, crée /dev/sep_sks, envoie le 0x73, crée /dev/sep_sbio,
# PUIS (J32) run_keystore_deferred attend les 2 imports catacombe puis joue identité+unlock ; le fil du probe ne rend
# la main qu'une fois l'unlock fait (ou Halt).
insmod "$J5/sep_native.ko" $INSMOD_ARGS &
INSMOD=$!

for i in $(seq 1 300); do [ -e /dev/sep_native ] && break; sleep 0.1; done
if [ ! -e /dev/sep_native ]; then
    journalctl -k -b --no-pager | grep sep_native > "$LOG/kernel.log" 2>/dev/null || true
    fail "boot SEPOS / probe échoué (voir $LOG/kernel.log)"
fi

"$J5/sepd" --store "$STORE" --os-uuid-file "$OS_UUID_FILE" --dev /dev/sep_native 2> "$LOG/sepd.log" &
SEPD=$!

# --- UNLOCK natif DIFFÉRÉ (EP 0x12) : /dev/sep_sks existe dès le probe ; sks_setenv est lancé TÔT et EAGAIN-attend que
#     run_keystore_deferred arme les phases (APRÈS les 2 imports catacombe). rc 0 = DÉVERROUILLÉ (T1).
for i in $(seq 1 300); do [ -e /dev/sep_sks ] && break; kill -0 "$INSMOD" 2>/dev/null || break; sleep 0.1; done
if [ ! -e /dev/sep_sks ]; then
    journalctl -k -b --no-pager | grep -E 'sks|keystore|VERDICT|HALTED|J32' | tail -20 > "$LOG/kernel.log" 2>/dev/null || true
    fail "/dev/sep_sks absent : identité/unlock non préparée (voir $LOG/kernel.log)"
fi
set +e
"$J5/sks_setenv" run --enroll-import --uid "$UID_VAL" --import-handle "$IMPORT_HANDLE" \
    --lkb-file "$LKB_FILE" --lkb-len "$LKB_LEN" --fv-file "$FV_FILE" --fv-len "$FV_LEN" \
    --dev /dev/sep_sks --wait-s 600 --cpx 2 --out-dir "$LOG" > "$LOG/sks_unlock.out" 2> "$LOG/sks_unlock.log" &
SKS=$!
set -e

# sbiod : préflight puis init capteur, les 2 imports 0x6d [T0] et LA PASSE DE MATCH (qui attend l'unlock différé [T1]
# côté noyau). /dev/sep_sbio apparaît après le 0x73. La sortie est AFFICHÉE EN DIRECT pour le message « POSE LE DOIGT ».
for i in $(seq 1 1800); do [ -e /dev/sep_sbio ] && break; kill -0 "$INSMOD" 2>/dev/null || break; sleep 0.1; done
sleep 0.5
if [ ! -e /dev/sep_sbio ]; then
    journalctl -k -b --no-pager | grep -E 'sbio|sks|keystore|VERDICT|HALTED|J32' | tail -40 > "$LOG/kernel.log" 2>/dev/null || true
    fail "/dev/sep_sbio absent (sbio MUET ou Halted) : passe de match non lancée (voir $LOG/kernel.log)"
fi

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
    echo "#  NB J32 : la passe de match attend d'abord l'unlock       #"
    echo "#  différé ; l'invite peut arriver un peu plus tard qu'en   #"
    echo "#  niveau 20. Une SEULE pose suffit.                        #"
    echo "############################################################"
    echo
    "$J5/sbiod" run --upto match-probe --calib "$CALIB" --catacomb "$CAT_IMPORT_DIR" --dev /dev/sep_sbio --log "$LOG/sbiod.log" 2>&1 | tee "$LOG/sbiod_run.out"
    echo "sbiod run --upto match-probe rc=${PIPESTATUS[0]} (voir $LOG/sbiod_run.out)" | tee -a "$LOG/sbiod.log"
fi
set -e

set +e; wait "$SKS"; SE=$?; SKS=; set -e
echo "sks_setenv rc=$SE (0 = verdicts load_keybag + fv_unwrap LUS [peu importe le PARAM, T1] ; 1 = mot incohérent/SILENCE ; 2 = rien écrit)" | tee -a "$LOG/sks_unlock.log"
cat "$LOG/sks_unlock.out" 2>/dev/null || true

sleep 2
journalctl -k -b --no-pager | grep -E "sep_native" > "$LOG/kernel.log" 2>/dev/null || true
SEPD_LOGS=("$LOG/sepd.log"); [ -f "$STORE/sepd.log" ] && { cp "$STORE/sepd.log" "$LOG/sepd-store.log"; SEPD_LOGS+=("$LOG/sepd-store.log"); }

# ---- verdict INDICATIF (l'analyse tranche selon la grille T0/T1/T2 de docs/hypotheses.md) -----------------------
echo "========================================================"
echo "--- T0 : import catacombe + notifs lockState uid 501 (EP 0x08 TAG 0x01) ---"
grep -E "J32 : [0-9]+ imports catacombe|catacombe|TAG 0x01.*01f5|0015|lockState" "$LOG/kernel.log" 2>/dev/null | tail -16 | sed 's/^/  /' || true
echo "--- T1 : import natif différé load_keybag+fv_unwrap (0x12, sks_setenv) + toute nouvelle notif 501 ---"
echo "  sks_setenv rc=$SE"
grep -E "chaîne EP 0x12 différée terminée|CHARGÉ|DÉSENVELOPPÉ|REFUS|load_keybag|fv_unwrap|import|TAG 0x00 .*fffffe" "$LOG/kernel.log" 2>/dev/null | tail -12 | sed 's/^/  /' || true
echo "--- T2 : passe de match (sbiod, EP 0x08) ---"
grep -E "catacombe|VERDICT|MATCH|image|0x07|0x09|POSE LE DOIGT|arrêt|refusée" "$LOG/sbiod_run.out" 2>/dev/null | sed 's/^/  /' || true
echo "--- xART (EP 0x13, sepd) : aucun SAVE attendu ---"
grep -hE "master t[0-9]+ (SERVED|ABSENT)|locker [0-9a-f]{32} (SERVED|ABSENT)" "${SEPD_LOGS[@]}" 2>/dev/null | sort -u | sed 's/^/  /' || true
echo "--- noyau : SAVE / Halt / J32 / notifs ---"
grep -iE "SAVE|HALTED|Halted|J32|catacombe|handleMatch|match|notif|TAG 0x0[0123]|lockState|fffffe" "$LOG/kernel.log" 2>/dev/null | sed 's/^/  /' || true

SAVE_SEEN=0; HALT_SEEN=0; CAT_OK=0; MATCH_OK=0; NOMATCH=0; UNLOCK_OK=0
[ "$SE" = 0 ] && UNLOCK_OK=1
grep -qE "chaîne EP 0x12 différée terminée|DÉSENVELOPPÉ|CHARGÉ" "$LOG/kernel.log" 2>/dev/null && UNLOCK_OK=1
grep -qF "SAVE xART reçu et allow_xart_save_ack=0" "$LOG/kernel.log" 2>/dev/null && SAVE_SEEN=1
grep -qiE "HALTED :|Halted" "$LOG/kernel.log" 2>/dev/null && HALT_SEEN=1
grep -qE "J32 : [0-9]+ imports catacombe acquittés" "$LOG/kernel.log" 2>/dev/null && CAT_OK=1
grep -qE "MATCH ✓" "$LOG/sbiod_run.out" 2>/dev/null && MATCH_OK=1
grep -qE "PAS DE MATCH" "$LOG/sbiod_run.out" 2>/dev/null && NOMATCH=1

echo "--------------------------------------------------------"
echo "signaux : catacombe_T0=$CAT_OK | unlock_T1=$UNLOCK_OK | MATCH=$MATCH_OK | PAS_DE_MATCH=$NOMATCH | xART SAVE=$SAVE_SEEN HALT=$HALT_SEEN"
echo "ANALYSE : croiser (1) les notifs lockState uid 501 APRÈS T0 vs APRÈS T1 et (2) le code du 0x09, selon la grille de"
echo "          docs/hypotheses.md (« Spécification de l'expérience qui tranche »). Une notif 501 bit2->0 entre T0 et T1"
echo "          écarte D2-bit2 PAR OBSERVATION ; aucune notif = INCONCLUSIF pour D2 (modèle par-uid), ne PAS conclure (b)."
echo "--- RÉSERVE ---"
echo "allow_sks=22 (J34 : ordre INVERSE catacombe->unlock->match) = CLASSE D'ÉCRITURE NEUVE, jamais testée. L'ordre"
echo "inverse lui-même (identité EP 0x12 jouée APRÈS le capteur/catacombe) n'a jamais été essayé : un Halt/refus précoce"
echo "peut venir de l'ORDRE, pas du verdict. Aucun SAVE attendu ; un SAVE/Halt EP 0x13 = anomalie (époque préservée)."
echo "========================================================"
echo "journaux : $LOG (sepd pid $SEPD ; capteur coupé par sbiod). Power-cycle physique = Albert pour finir."
