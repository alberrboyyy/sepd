#!/usr/bin/env bash
# BUT : LEVIER P0 de docs/TODO.md — « unlock natif PUIS passe de match », DANS UN SEUL BOOT. D'abord DÉVERROUILLER NOTRE
#       keybag natif (chaîne identité J16 + change_lock_state A1 J19, déjà VÉRIFIÉE, SANS secret ni FileVault), PUIS, sur
#       l'ÉPOQUE COURANTE « L » (post-DFU 2026-12-10) et APRÈS (ré)import de la catacombe macOS (uid 501, étape 1 déjà
#       réussie), jouer UNE tentative d'AUTO-MATCH SANS JETON ACM (commandStartMatch(NULL,0) : matchFlags=0, 0x06 de 0x97 o
#       SANS les 16 o d'autorisation) avec le DOIGT ENRÔLÉ d'Albert, et LIRE le verdict du SEP (match_info_t / code 0x09).
#       Question tranchée : lever le bit2 natif (= déverrouiller notre keybag) débloque-t-il le verdict 0x09 qui refuse
#       aujourd'hui avec le code SEP 1 (reverse docs/match_code1.md) ?
#         (a) 0x09 -> w22=0 + match_info_t  => c'était D2 (bio-lockout bit2) => Touch ID natif ATTEIGNABLE (confirmer n>=2).
#         (b) code 1 persiste              => mur = liaison-gabarit (notre unlock = NOTRE keybag, pas 501) => route enrôlement.
#       docs/TODO.md P0, docs/match_pass_wire.md, docs/match_code1.md, docs/sks_keybag_unlock.md §J19, docs/secu_archi.md.
#       On NE FORGE AUCUN secret : l'unlock A1 est un REPLAY byte-exact de l'unlock macOS capturé (VU 001769), SANS
#       credential ; le 0x06 du match est une SONDE marquée token-less (zone d'autorisation prouvée NULLE) ; l'image est
#       celle du capteur, relayée. Rien de fabriqué.
#
# CE QUE FAIT LE RUN (après go Albert + build + DOIGT), dans l'ordre, MÊME boot :
#   1. insmod sep_native allow_boot=1 allow_xart=1 allow_xart_save_ack=0 allow_sbio=1 allow_sbio_relay=1 sbio_open=1
#      allow_sbio_params=3 allow_catacomb=1 allow_sbio_match=1 allow_sbio_bio=0 allow_sks=20.
#        - allow_sks=20 (J-match) : nouvelle valeur = EXACTEMENT la chaîne keystore J19-A1 de 10/17 sur EP 0x12 (identité
#          getcap..make_system PUIS change_lock_state A1 UNLOCK, SANS change_secret), MAIS admise AVEC le relais capteur
#          et les portes catacombe+match (comme le run de match allow_sks=0), SANS la sonde 0x03 (allow_sbio_bio=0).
#        - allow_xart_save_ack=0 : LE point de sûreté — un SAVE xART reçu sans ACK autorisé => HALTED propre, le compteur
#          scellé N'AVANCE PAS, l'époque L2 du disque reste intacte (macOS Touch ID/FileVault PRÉSERVÉS). NE JAMAIS mettre
#          allow_xart_save_ack=1 ici. L'unlock A1 est SAVE-free (J24/J25 : store inchangé, 0 SAVE) ; un match est en
#          lecture. Un SAVE/Halt EP 0x13 = anomalie, pas un verdict.
#        - allow_catacomb=1 : porte J31 — admet les deux 0x6d LoadCatacomb (structure LTFC pinée) ; prérequis du match.
#        - allow_sbio_match=1 : porte ÉTAPE 2 — une fois les 2 imports acquittés (cat_done>=2), admet UNIQUEMENT la passe
#          ordonnée sbio_gate::MATCH_SEQUENCE (0x23,0x06,0x65,0x07,0x28,0x09,0x0b). Le 0x06 est épinglé token-less
#          (check_match_params_probe : matchFlags bit3=0, longueur ACM +0x93=0, zone +0x4c..+0x96 NULLE). Tout autre
#          opcode => Halted (fail-closed).
#   2. sepd --store mac-store-L2 : sert l'époque xART macOS L VERBATIM sur EP 0x13 (2 masters + 9 lockers + os_uuid).
#   3. sks_setenv run --unlock : /dev/sep_sks est créé AVANT le relais capteur ; sks_setenv écrit getcap, set_env,
#      create_keybag, copy_keybag, make_system_keybag PUIS change_lock_state A1 (cible 0 = UNLOCK), SANS secret. Succès =
#      NOTIF < EP 0x12 TAG 0x00 (déverrouillage). C'est la MÊME sous-commande que J19-A1 (allow_sks=10) : rien ajouté.
#   4. sbiod run --upto match-probe --calib <CALIB> --catacomb <DIR-IMPORT> : /dev/sep_sbio apparaît APRÈS le 0x73 ; init
#      capteur (2 passes), import des 2 0x6d, PUIS la passe de match : 0x23 -> 0x06 (sonde token-less) -> ATTENTE DU DOIGT
#      -> lecture image capteur -> 0x65 (image relayée, ~0x7200 o, 2 fragments) -> 0x07 (image exploitable ?) -> 0x28 ->
#      0x09 (VERDICT match_info_t : uid 501 ou 0xffffffff / code) -> 0x0b (clôture). Capteur coupé en fin de run (gpio0 196).
#
# CE QU'ON SERT — DEUX stores (charges SEULES, aucun secret interprété) :
#   - xART : /home/albert/mac-store-L2 (11 .bin = 2 masters + 9 lockers + os_uuid, vérifiés ; os_uuid L).
#   - catacombe : /home/albert/mac-catacomb-L (2 LTFC importés + biolockout HRLB EXCLU), vérifiés contre SHA256SUMS.
#   L'unlock (EP 0x12) n'utilise AUCUN fichier secret : compte « albert », uid/handle_y = valeurs userland libres (J15/J16).
#
# ENDPOINTS TOUCHÉS : 0xFF/0xFE (boot SEPOS), 0x00 (CNTL), 0x13 (xART servi ; SAVE JAMAIS acquitté => Halt), 0x12
#   (identité getcap..make_system PUIS change_lock_state A1 UNLOCK), 0x08 (sbio : handshake + 2 passes d'init + 2 imports
#   0x6d + LA PASSE DE MATCH). PAS d'armement 0x27/0x25 (auto-match token-less). PAS de 0x03 (allow_sbio_bio=0). On N'ÉMET
#   PAS les requêtes de boot macOS (trame non VU) : fail-closed. La notif d'OUVERTURE du keybag (< EP 0x12 TAG 0x00) au
#   succès de l'unlock est SPONTANÉE (SEP->AP), pas une commande.
#
# RISQUE : écriture SEP, CLASSE D'ÉCRITURE NEUVE (allow_sks=20 = unlock natif IMMÉDIATEMENT suivi de MATCH_PASS + image
#   0x65 JAMAIS testé sur matériel). Inconnues : (a) l'unlock passé, le SEP rend-il un match token-less (verdict positif)
#   ou garde-t-il le mur (code 1) ? (b) la lecture d'image capteur native (0x65) marche-t-elle ? Effet attendu côté scellé :
#   NUL — aucun SAVE acquitté (Halt sinon), unlock A1 SAVE-free (J24/J25), aucun keybag forcé, aucun secret, l'image n'est
#   PAS persistée. Filet : image disque OS alarm_p5.img + backup perso d'Albert + DFU ; macOS SACRIFIABLE (Albert
#   2026-11-22). Fail-closed partout. 1er run = « go » d'Albert. DOIGT = Albert. Power-cycle physique = TOUJOURS Albert.
#
# RÉSULTAT ATTENDU (l'analyse tranche ; le script classe et journalise) :
#   - UNLOCK : sks_setenv rc 0 + dmesg « VERDICT sks change_lock_state : DÉVERROUILLÉ (NOTIF < TAG 0x00) ». Si l'unlock
#     ÉCHOUE (secret requis / silence), le match qui suit n'a plus de sens => re-regarder la chaîne d'identité.
#   - MATCH = sbiod VERDICT « MATCH ✓ uid 0x1f5 » (match_info_t +0x00 = uid positif) APRÈS un unlock réussi => issue (a) :
#     le bit2 natif était le mur, Touch ID natif FONCTIONNE (à confirmer n>=2 + mauvais doigt).
#   - PAS DE MATCH / code 1 malgré unlock réussi => issue (b) : liaison-gabarit (notre keybag n'est pas le 501) =>
#     distinguer via le 0x07 (image exploitable 01 01 ?) avant de conclure.
#   - HALT avant 0x09 = problème de CÂBLAGE (image non lisible, opcode dévié), PAS un verdict SEP => corriger et re-run.
#   - xART : aucun SAVE attendu ; un SAVE/Halt EP 0x13 = anomalie (époque L2 préservée par save_ack=0).
#
# PRÉPARÉ PAR : Claude (driver, Opus 4.8), 2026-12-12. JAMAIS LANCÉ. 1er run = go Albert + DOIGT + power-cycle Albert.
#   PRÉREQUIS DE BUILD (sinon le run refuse, fail-closed) : (1) sep_native.ko buildé AVEC allow_sks niveau 20 (sha
#   WANT_KO_SHA ci-dessous, déployé sous $J5) ; (2) sbiod + sks_setenv buildés sous $J5 ; (3) calibration $CALIB.
#
# Usage :
#   SELFTEST (ne touche RIEN) :            pending/match_after_unlock_go.sh --selftest
#   RÉEL (root, APRÈS go Albert + build) : [ACCOUNT=albert] [UID_VAL=1000] [HANDLE_Y=1] pending/match_after_unlock_go.sh
set -euo pipefail

J5=${J5:-/home/albert/kbuild/routeb}
# sep_native.ko = build AVEC allow_sks niveau 20 (J-match), contre linux-asahi-7.3.7. Défaut épinglé ci-dessous ;
# surchargeable via J5_KO_SHA. Le .ko doit être déployé sous $J5.
WANT_KO_SHA=${J5_KO_SHA:-00b47daedafdae9c7a402bf1469fc8e7f966da87957a0cb05fa50bd8c6b7d958}
WANT_SBIOD_SHA=20bb4ebc3d0ea00d597c3790e1bee73d3bbe98f43fb53dbfaa0bccf57b1bff0e   # sbiod (run --upto match-probe)
WANT_SKS_SHA=a0707dabf8c59cc5f5a2054134a8da35e48a92e9c12de85a0a720a888fe92770     # sks_setenv (run --unlock)
STORE=/home/albert/mac-store-L2                 # époque xART macOS L (servie VERBATIM par sepd, EP 0x13)
STORE_CAT=/home/albert/mac-catacomb-L           # catacombe LTFC de L (importée par sbiod, EP 0x08, 0x6d)
CALIB=${CALIB:-$J5/calib_c12.bin}               # calibration capteur (sha vérifié par sbiod : CALIB_SHA256 d5a6117d…)
OS_UUID_FILE="$STORE/os_uuid"
LINUX_SERVICE_UUID=4c494e55580000000000000000000000
WANT_OS_UUID=71d6e897a3724895bcf8f2434c2d8c2d   # apfs-preboot-uuid macOS de l'époque L (double garde)
REPO=/home/albert/Desktop/sep-touchid

# Valeurs userland de l'unlock (identité J15/J16 : compte 5..8 o, uid/handle_y libres ; AUCUN secret).
ACCOUNT=${ACCOUNT:-albert}
UID_VAL=${UID_VAL:-1000}
HANDLE_Y=${HANDLE_Y:-1}

# insmod : xART servi + ACK SAVE refusé + UNLOCK natif (allow_sks=20) + relais capteur (2 passes) + porte catacombe +
# porte MATCH, SANS 0x03 (bio=0). JAMAIS save_ack=1.
INSMOD_ARGS="allow_boot=1 allow_xart=1 allow_xart_save_ack=0 allow_sbio=1 allow_sbio_relay=1 sbio_open=1 allow_sbio_params=3 allow_catacomb=1 allow_sbio_match=1 allow_sbio_bio=0 allow_sks=20"

# sha256 ÉPINGLÉS des 2 masters xART de L2 — double garde en plus de $STORE/SHA256SUMS.
WANT_M1_SHA=47fb55fdf09e7d31ff5a101a18b50a93435c2819f63e01bb8a9334e055b74f18
WANT_M2_SHA=7d8d606a2063e151b70050ebef8675d78e02a67803f629cd80c9bfbd5fa83994
# sha256 ÉPINGLÉS des 3 fichiers catacombe de L — double garde en plus de $STORE_CAT/SHA256SUMS.
WANT_CAT_NONE_SHA=4a9d6b6ca84126a34e8467ba8ded7f03db66d0e1d7e9ee8f77b62aba2c6d81d8
WANT_CAT_501_SHA=3fbc9b838b1548fb78e956d438b0d1ada88b6ee855c7369b499a046347eea141
WANT_BIOLOCKOUT_SHA=385dd48f8adfc21763ffc3b86c769eca468effa3c1eff786f7b8b2c6d674f43b

SELFTEST=0
[ "${1:-}" = "--selftest" ] && { SELFTEST=1; shift; }
[ $# -eq 0 ] || { echo "usage: $0 [--selftest]"; exit 64; }

fail() { echo "REFUS (fail-closed) : $*" >&2; exit 1; }
sha_of() { sha256sum "$1" | cut -d' ' -f1; }

# Nom de compte : non vide, 5..8 octets (trame fixe 0x78 de create_keybag). Pas un secret : valeur d'identité libre.
[ -n "$ACCOUNT" ] || fail "ACCOUNT vide"
alen=${#ACCOUNT}
{ [ "$alen" -ge 5 ] && [ "$alen" -le 8 ]; } || fail "ACCOUNT='$ACCOUNT' fait $alen octets : doit faire 5..8 (trame 0x78)"
[ -n "$UID_VAL" ] || fail "UID_VAL vide"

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
    echo "unlock (EP 0x12) : compte « $ACCOUNT » uid=$UID_VAL handle_y=$HANDLE_Y (identité libre, AUCUN secret)"
}

# ---- SELFTEST : montre tout, ne touche RIEN ---------------------------------------------------------------------
if [ "$SELFTEST" = 1 ]; then
    echo "=== SELFTEST : aucun contact SEP, aucun module chargé, aucun fichier écrit ==="
    validate_xart
    validate_catacomb
    show_stores
    echo
    echo "séquence qui SERAIT jouée (après go Albert + build du .ko avec allow_sks=20 + build sbiod/sks_setenv + DOIGT) :"
    echo "  cp \$J5/sep-native.dtbo /lib/firmware/ ; insmod \$J5/sep_native_ovl.ko"
    echo "  insmod \$J5/sep_native.ko $INSMOD_ARGS   (J5=$J5)"
    echo "  \$J5/sepd --store $STORE --os-uuid-file $OS_UUID_FILE --dev /dev/sep_native   (sert l'époque xART L)"
    echo "  \$J5/sks_setenv run --unlock --account $ACCOUNT --uid $UID_VAL --handle-y $HANDLE_Y --dev /dev/sep_sks ...  (UNLOCK natif J19-A1, SANS secret)"
    echo "  stage des 2 LTFC dans <LOG>/catacomb-import/ (biolockout exclu)"
    echo "  \$J5/sbiod preflight"
    echo "  \$J5/sbiod run --upto match-probe --calib $CALIB --catacomb <LOG>/catacomb-import --dev /dev/sep_sbio --log <LOG>"
    echo "    => init capteur + 2 imports 0x6d PUIS passe de match : 0x23/0x06(sonde token-less)/[DOIGT]/0x65/0x07/0x28/0x09(verdict)/0x0b"
    echo "  >>> le DOIGT ENRÔLÉ (uid 501) devra être posé quand sbiod l'affiche (POSE LE DOIGT) <<<"
    if [ -f "$J5/sep_native.ko" ]; then
        got=$(sha_of "$J5/sep_native.ko")
        echo "sep_native.ko présent : sha256 $got  (attendu $WANT_KO_SHA)"
        [ "$got" = "$WANT_KO_SHA" ] && echo "  => sha .ko OK" || echo "  => ATTENTION : sha .ko != attendu (rebuild / mauvais binaire)"
        if modinfo -F parm "$J5/sep_native.ko" 2>/dev/null | grep "^allow_sks:" | grep -q "20 (J-match"; then
            echo "  => .ko expose allow_sks niveau 20 (J-match) : OK"
        else
            echo "  => ATTENTION : .ko N'EXPOSE PAS allow_sks niveau 20 (rebuild requis avec la source courante)"
        fi
        for p in allow_catacomb allow_sbio_match allow_sbio_bio allow_xart_save_ack; do
            modinfo -F parm "$J5/sep_native.ko" 2>/dev/null | grep -q "^$p:" \
                && echo "  => paramètre $p présent" || echo "  => ATTENTION : paramètre $p ABSENT"
        done
    else
        echo "sep_native.ko ABSENT sous $J5 (sera requis, buildé avec allow_sks=20)."
    fi
    [ -f "$CALIB" ] && echo "calibration $CALIB présente : sha256 $(sha_of "$CALIB")" || echo "calibration $CALIB ABSENTE (sbiod calib-prepare --from <c12> --out $CALIB)."
    if [ -x "$J5/sbiod" ]; then
        echo "sbiod présent : sha256 $(sha_of "$J5/sbiod")  (attendu $WANT_SBIOD_SHA)"
    else
        echo "sbiod ABSENT/non exécutable sous $J5 (REQUIS : à builder)."
    fi
    if [ -x "$J5/sks_setenv" ]; then
        echo "sks_setenv présent : sha256 $(sha_of "$J5/sks_setenv")  (attendu $WANT_SKS_SHA)"
        { "$J5/sks_setenv" run --help 2>&1 || true; } | grep -q -- "--unlock" && echo "  => sks_setenv expose run --unlock : OK" || echo "  => (usage n'énumère pas --unlock ; garanti par la sha256 épinglée)"
    else
        echo "sks_setenv ABSENT/non exécutable sous $J5 (REQUIS : à builder)."
    fi
    echo "=== SELFTEST OK : stores cohérents (11 .bin xART + os_uuid L ; 3 fichiers catacombe, 2 LTFC importés)."
    echo "    Au run réel : UNLOCK natif (0x12) PUIS import des 2 LTFC PUIS passe de match token-less avec le DOIGT."
    echo "    Rien n'a été envoyé au SEP ici. ==="
    exit 0
fi

# ---- RÉEL : garde-fous matériel + service (fail-closed) ---------------------------------------------------------
[ "$(id -u)" = 0 ] || fail "à lancer en root"
[ "$WANT_KO_SHA" != "TODO-epingler-apres-build" ] || fail "sha du .ko non épinglé : builder le .ko (allow_sks=20) puis relancer avec J5_KO_SHA=<sha>"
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
modinfo -F parm "$J5/sep_native.ko" | grep "^allow_sks:" | grep -q "20 (J-match" || fail "$J5/sep_native.ko : allow_sks sans niveau 20 (J-match) (rebuild avec la source courante)"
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

LOG="$REPO/logs/$(date +%Y%m%d-%H%M%S)_match-after-unlock-L"
mkdir -p "$LOG"
CAT_IMPORT_DIR="$LOG/catacomb-import"
stage_catacomb "$CAT_IMPORT_DIR"
{
    echo "UNLOCK natif (0x12) + MATCH token-less (étape 2) + import catacombe L + époque xART L2 servie — $(date -Iseconds)"
    echo "insmod : $INSMOD_ARGS (AUCUN ACK de SAVE)"
    show_stores
    echo "répertoire d'import (2 LTFC staged) = $CAT_IMPORT_DIR"
} > "$LOG/stores.txt"
cat "$LOG/stores.txt"
BAK="$STORE.avant-match-$(date +%Y%m%d-%H%M%S)"; cp -a "$STORE" "$BAK"; echo "copie du store xART avant run : $BAK" | tee -a "$LOG/stores.txt"
for b in sep_native.ko sep_native_ovl.ko sep-native.dtbo sepd sbiod sks_setenv; do sha256sum "$J5/$b"; done > "$LOG/binaires.sha256"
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
# insmod reste en fond : le probe boote, ouvre 0x13 (sepd), 0x08, crée /dev/sep_sks, exécute identité+UNLOCK, envoie le
# 0x73, écoute, PUIS crée /dev/sep_sbio (relais + imports catacombe + passe de match).
insmod "$J5/sep_native.ko" $INSMOD_ARGS &
INSMOD=$!

for i in $(seq 1 300); do [ -e /dev/sep_native ] && break; sleep 0.1; done
if [ ! -e /dev/sep_native ]; then
    journalctl -k -b --no-pager | grep sep_native > "$LOG/kernel.log" 2>/dev/null || true
    fail "boot SEPOS / probe échoué (voir $LOG/kernel.log)"
fi

"$J5/sepd" --store "$STORE" --os-uuid-file "$OS_UUID_FILE" --dev /dev/sep_native 2> "$LOG/sepd.log" &
SEPD=$!

# --- UNLOCK natif (EP 0x12) : /dev/sep_sks apparaît AVANT le relais capteur ; sks_setenv écrit identité + change_lock_state
#     A1 (cible 0 = UNLOCK), SANS secret. MÊME sous-commande que J19-A1 (allow_sks=10). rc 0 = DÉVERROUILLÉ.
for i in $(seq 1 300); do [ -e /dev/sep_sks ] && break; kill -0 "$INSMOD" 2>/dev/null || break; sleep 0.1; done
if [ ! -e /dev/sep_sks ]; then
    journalctl -k -b --no-pager | grep -E 'sks|keystore|VERDICT|HALTED' | tail -20 > "$LOG/kernel.log" 2>/dev/null || true
    fail "/dev/sep_sks absent : identité/unlock non ouverte (voir $LOG/kernel.log)"
fi
set +e
"$J5/sks_setenv" run --unlock --account "$ACCOUNT" --uid "$UID_VAL" --handle-y "$HANDLE_Y" \
    --dev /dev/sep_sks --wait-s 300 --cpx 2 --out-dir "$LOG" > "$LOG/sks_unlock.out" 2> "$LOG/sks_unlock.log" &
SKS=$!
set -e

# sbiod : préflight (sensor + /dev/sep_sbio) puis l'init capteur, les 2 imports 0x6d et LA PASSE DE MATCH. /dev/sep_sbio
# n'apparaît qu'APRÈS l'unlock + le 0x73. La sortie est AFFICHÉE EN DIRECT (tee) pour le message « POSE LE DOIGT ».
for i in $(seq 1 1800); do [ -e /dev/sep_sbio ] && break; kill -0 "$INSMOD" 2>/dev/null || break; sleep 0.1; done
set +e; wait "$SKS"; SE=$?; SKS=; set -e
echo "sks_setenv rc=$SE (0 = keybag DÉVERROUILLÉ [NOTIF < TAG 0x00] ; 1 = non déverrouillé/secret requis ; 2 = rien écrit)" | tee -a "$LOG/sks_unlock.log"
cat "$LOG/sks_unlock.out" 2>/dev/null || true
sleep 0.5
if [ ! -e /dev/sep_sbio ]; then
    journalctl -k -b --no-pager | grep -E 'sbio|sks|keystore|VERDICT|HALTED' | tail -40 > "$LOG/kernel.log" 2>/dev/null || true
    fail "/dev/sep_sbio absent (unlock refusé, sbio MUET, ou Halted) : passe de match non lancée (voir $LOG/kernel.log)"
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
echo "--- unlock natif (0x12, sks_setenv) ---"
echo "  sks_setenv rc=$SE"
grep -E "sks getcap|sks setenv|create_keybag|copy_keybag|make_system|change_lock_state|DÉVERROUILLÉ|VERDICT sks|keystore" "$LOG/kernel.log" 2>/dev/null | tail -14 | sed 's/^/  /' || true
echo "--- passe de match (sbiod, EP 0x08) ---"
grep -E "catacombe|VERDICT|MATCH|image|0x07|0x09|POSE LE DOIGT|arrêt" "$LOG/sbiod_run.out" 2>/dev/null | sed 's/^/  /' || true
echo "--- xART (EP 0x13, sepd) : aucun SAVE attendu ---"
grep -hE "master t[0-9]+ (SERVED|ABSENT)|locker [0-9a-f]{32} (SERVED|ABSENT)" "${SEPD_LOGS[@]}" 2>/dev/null | sort -u | sed 's/^/  /' || true
echo "--- noyau : SAVE / Halt / notifs sbio + ouverture keybag (EP 0x12 TAG 0x00) ---"
grep -iE "SAVE|HALTED|Halted|catacombe|cacheCapture|handleMatch|match|notif|TAG 0x0[0123]|nb_gabarit|lockState|fffffe" "$LOG/kernel.log" 2>/dev/null | sed 's/^/  /' || true

SAVE_SEEN=0; HALT_SEEN=0; CAT_OK=0; MATCH_OK=0; NOMATCH=0; UNLOCK_OK=0
[ "$SE" = 0 ] && UNLOCK_OK=1
grep -qE "VERDICT sks change_lock_state : DÉVERROUILLÉ" "$LOG/kernel.log" 2>/dev/null && UNLOCK_OK=1
grep -qF "SAVE xART reçu et allow_xart_save_ack=0" "$LOG/kernel.log" 2>/dev/null && SAVE_SEEN=1
grep -qF "HALTED :" "$LOG/kernel.log" 2>/dev/null && HALT_SEEN=1
grep -qE "catacombe : import #1 ACQUITTÉ" "$LOG/sbiod_run.out" 2>/dev/null && CAT_OK=1
grep -qE "MATCH ✓" "$LOG/sbiod_run.out" 2>/dev/null && MATCH_OK=1
grep -qE "PAS DE MATCH" "$LOG/sbiod_run.out" 2>/dev/null && NOMATCH=1
# Ouverture spontanée du keybag (EP 0x12 TAG 0x00, DATA fffffe..) = signe fort d'un succès côté SEP.
KEYBAG_OPEN=0; grep -qiE "TAG 0x00 .*fffffe|keybag.*ouv|DÉVERROUILLÉ" "$LOG/kernel.log" 2>/dev/null && KEYBAG_OPEN=1

echo "--------------------------------------------------------"
echo "signaux : unlock=$UNLOCK_OK | catacombe_importée=$CAT_OK | MATCH=$MATCH_OK | PAS_DE_MATCH=$NOMATCH | keybag_ouvert=$KEYBAG_OPEN | xART SAVE=$SAVE_SEEN HALT=$HALT_SEEN"
if [ "$UNLOCK_OK" != 1 ]; then
    echo "VERDICT : UNLOCK ÉCHOUÉ (sks_setenv rc=$SE, pas de NOTIF < TAG 0x00) — le match qui suit n'a PAS le levier P0."
    echo "Re-regarder la chaîne identité/unlock (comme J19-A1) AVANT de lire le verdict de match."
elif [ "$MATCH_OK" = 1 ]; then
    echo "VERDICT : *** UNLOCK + MATCH ✓ *** — après le déverrouillage natif de NOTRE keybag, le SEP rend un verdict"
    echo "POSITIF pour l'uid 501 avec un 0x06 TOKEN-LESS. ISSUE (a) : le bit2 natif était le mur => Touch ID natif"
    echo "ATTEIGNABLE. À confirmer (n>=2 + mauvais doigt doit donner PAS DE MATCH). Keybag ouvert=$KEYBAG_OPEN."
elif [ "$NOMATCH" = 1 ]; then
    echo "VERDICT : UNLOCK OK mais PAS DE MATCH (match_info_t +0x00 = 0xffffffff / code 1). Avant de conclure ISSUE (b)"
    echo "(liaison-gabarit : notre keybag != 501), vérifier le 0x07 : si image NON exploitable (00 00) => doigt mal posé,"
    echo "re-run ; si image exploitable (01 01) ET refus => le mur n'est PAS le bit2 (liaison-gabarit) => route enrôlement."
    grep -E "0x07|image exploitable|NON exploitable|code" "$LOG/sbiod_run.out" 2>/dev/null | tail -4 | sed 's/^/    /' || true
elif [ "$HALT_SEEN" = 1 ]; then
    echo "VERDICT : HALT (fail-closed) — unlock OK mais problème AVANT le verdict de match (câblage image 0x65, opcode"
    echo "dévié), PAS un verdict SEP. save_ack=0 a préservé l'époque L2. Dernières lignes :"
    grep -iE "halted|refusée à l'étape|match pass" "$LOG/kernel.log" 2>/dev/null | tail -8 | sed 's/^/    /' || true
else
    echo "VERDICT : INDÉTERMINÉ (unlock=$UNLOCK_OK catacombe_importée=$CAT_OK) — voir $LOG (sbiod_run.out, kernel.log, sks_unlock.out)."
    echo "Si l'import a eu lieu mais pas la passe : le doigt n'a peut-être pas été lu (image). Voir 'POSE LE DOIGT'."
fi
echo "--- RÉSERVE ---"
echo "allow_sks=20 (unlock natif + MATCH_PASS + image 0x65) = CLASSE D'ÉCRITURE NEUVE, jamais testée. L'unlock A1 est un"
echo "REPLAY byte-exact (SANS secret) ; le 0x06 est une SONDE token-less (zone d'autorisation NULLE), PAS un credential."
echo "Un PAS DE MATCH peut venir (a) de la liaison-gabarit, (b) d'une image faible, (c) du maillon image DMA : départager"
echo "via 0x07 et les logs. Aucun SAVE attendu : un SAVE/Halt EP 0x13 = anomalie (époque L2 préservée par save_ack=0)."
echo "========================================================"
echo "journaux : $LOG (sepd pid $SEPD ; capteur coupé par sbiod). Power-cycle physique = Albert pour finir."
