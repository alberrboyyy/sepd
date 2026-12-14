#!/usr/bin/env bash
# BUT (J33, docs/j33_savemaster_design.md « Scénario A », journal.md 2026-12-14 « CONSOLIDATION 5 agents ») : FRANCHIR le
#       SAVE MASTER xART qui HALTE J32 au bord du verdict, en ACQUITTANT la SÉQUENCE de SAVE master que macOS émet lui-même
#       sur le chemin match « login-gated » (famille SEP-xART …0103 à l'unlock keybag PUIS famille USER-xART …0007 à chaque
#       pose de doigt), afin d'atteindre le verdict 0x09 par le VRAI chemin natif fidèle.
#       CE SCRIPT = j32_match_after_unlock_catacomb_first.sh (allow_sks=21, ordre INVERSE catacombe[T0]->unlock[T1]->match[T2])
#       à l'IDENTIQUE, SAUF UN SEUL changement fonctionnel : allow_xart_save_ack=1 (J32 était =0 → Halt sur le 1er SAVE).
#
# CE QU'A ÉTABLI J32 (le fait, pas une hypothèse — journal 2026-12-14, captures HV à l'appui) : la chaîne native va
#   jusqu'au doigt (image 0x7200 lue propre) puis, à la réconciliation unlock-après-catacombe, le SEP émet un SAVE MASTER
#   xART (EP 0x13 type 0x01, mot VU 0x6f21010358011713). allow_xart_save_ack=0 le refuse => Halt fail-closed, 0x09 jamais
#   atteint, époque préservée. Consolidation 5 agents : ce SAVE est le RESEAL SEP-master « login » que macOS fait
#   lui-même (FIDÈLE, pas un artefact de l'ordre inverse) ; il est HORS-CHEMIN du verdict côté AP (le 0x09 ne lit aucun
#   état xART) ; mais ACKer le SEUL SAVE SEP-master de login est INSUFFISANT — le match réclamera ENSUITE des SAVE master
#   USER (…0007, ~2 par pose de doigt). Donc save_ack=1 doit couvrir une SÉQUENCE de SAVE master, pas un seul mot.
#
# ⚠️⚠️ CE QUE FAIT allow_xart_save_ack=1 DANS LE .ko/sepd DÉPLOYÉ (1cb675f2) — LU DANS LE CODE, À SAVOIR AVANT DE LANCER :
#   C'EST UN INTERRUPTEUR GLOBAL, PAS CIBLÉ. Le noyau (sep_native.rs on_xarm) cesse de HALTER sur un SAVE et le remet au
#   démon ; xart_gate::check_reply autorise ALORS tout OP_SAVE_XART (maître 0x01) ET tout OP_SAVE_LOCKER (0x06), SEP comme
#   USER, SANS distinction de famille, jusqu'au budget MAX_SAVES=48 ; sepd::put_master ÉCRIT master_1.bin (USER t1) /
#   master_2.bin (SEP t2) et put_locker_save écrit locker_save_<uuid>.bin DANS LE STORE SERVI, AVANT de renvoyer l'ACK.
#   => Il n'existe AUCUN filtre « ACK uniquement le mot 0x6f210103 » dans le .ko déployé (la cible fine de
#      docs/j33_savemaster_design.md §4 N'EST PAS implémentée). Ce run acquitte DONC toute la séquence de SAVE du chemin,
#      maîtres ET lockers éventuels. C'est ASSUMÉ par le but (couvrir la séquence) MAIS ça élargit l'écriture : à relire.
#
# ISOLATION DE L'ÉPOQUE SOURCE (OBLIGATOIRE, nouveau vs J32) : comme sepd persiste les SAVE DANS LE STORE QU'IL SERT, on NE
#   SERT JAMAIS mac-store-L4 directement (sinon l'époque source serait MUTÉE et on ne pourrait plus re-tenter). Le script
#   COPIE $STORE (L4, validé contre ses sha épinglés) vers un STORE DE TRAVAIL JETABLE sous le dossier de log, re-valide la
#   copie, et NE SERT QUE LA COPIE. L4 d'origine reste intacte, octet pour octet, pour un re-run après DFU/ré-enrôlement.
#   La catacombe ($STORE_CAT) est seulement LUE (stagée en lecture), comme en J32.
#
# RISQUE — CLASSE D'ÉCRITURE NEUVE, JAMAIS TESTÉE SUR MATÉRIEL (1er run = go Albert + DOIGT + power-cycle Albert) :
#   allow_xart_save_ack=1 AVANCE L'ÉTAT SCELLÉ du SEP (compteur xART) => BRÛLE L'ÉPOQUE : perte PROBABLE du Touch ID
#   macOS + FileVault (ACCEPTÉ par Albert 2026-11-22, macOS sacrifiable — NE PAS redemander pour ça). Le run peut aussi
#   RETOMBER sur le « code 1 » du match (mur D2 / liaison gabarit↔keybag) : dans ce cas l'époque L4 est brûlée POUR RIEN
#   côté verdict et il faut DFU + ré-enrôler pour une nouvelle époque fraîche. Autres inconnues héritées de J32 : l'ordre
#   inverse (identité EP 0x12 jouée APRÈS capteur+catacombe) et l'ouverture tardive de skdl/sks/scrd sont NON TESTÉS, pas
#   interdits ; un Halt précoce peut venir de l'ORDRE, pas du verdict.
#   Filet : image disque OS alarm_p5.img + backup perso d'Albert + DFU/IPSW dans ~/mac-dfu. Fail-closed partout (tout SAVE
#   hors budget / toute requête inconnue / mauvaise longueur B => Halt, époque de travail figée là). Power-cycle = Albert.
#
# RÉSULTAT ATTENDU (grille ; l'analyse tranche, le script classe et journalise) :
#   - 0x09 avec w22=0 + match_info_t (uid lu, != 0xffffffff)  => MATCH NATIF PROUVÉ (l'objectif). Le chemin login-gated
#       fidèle mène au verdict ; la voie « racine commune code1↔SAVE » (liaison scellée) est CONFIRMÉE comme le levier.
#   - 0x09 avec code 1 (verdict atteint mais refus)           => MUR D2 / liaison persiste MALGRÉ les SAVE acquittés =>
#       l'hypothèse « racine commune » est AFFAIBLIE (l'ACK n'était pas le levier) ; L4 brûlée, DFU pour re-tenter.
#   - Halt sur un SAVE non prévu (budget 48, type/longueur, ou ordre refusé AVANT 0x09) => la SÉQUENCE d'ACK est à
#       AFFINER (ou l'ordre inverse est refusé par SEPOS) ; ce n'est PAS un verdict. Le détail des SAVE acquittés (famille,
#       maître/locker, compte) est dans sepd.log pour reconstruire la séquence réelle et décider de la suite.
#
# ENDPOINTS TOUCHÉS : 0xFF/0xFE (boot SEPOS), 0x00 (CNTL), 0x13 (xART servi depuis la COPIE de L4 ; SAVE DÉSORMAIS
#   ACQUITTÉS + persistés dans la copie), 0x12 (identité getcap..make_system PUIS change_lock_state A1 UNLOCK, DIFFÉRÉE
#   après la catacombe), 0x08 (sbio : handshake + 2 passes + 2 imports 0x6d + passe de match). PAS de 0x27/0x25, PAS de
#   0x03 (bio=0). AUCUN secret : l'identité est un REPLAY byte-exact de l'unlock macOS ; l'image vient du capteur.
#
# PRÉPARÉ PAR : Claude (driver, Opus 4.8), 2026-12-14. BROUILLON — JAMAIS LANCÉ. 1er run de la classe « ACK SAVE master
#   séquence » = GO EXPLICITE d'Albert + DOIGT d'Albert + power-cycle physique d'Albert. Rien d'auto-exécutable ici ;
#   relecture par Claude (lead) AVANT tout go. PRÉREQUIS DE BUILD : le .ko 1cb675f2 (allow_sks=21, déjà éprouvé J32 avec
#   save_ack=0) EXPOSE déjà allow_xart_save_ack — AUCUN rebuild n'est requis pour ce paramètre ; seule sa VALEUR change.
#
# Usage :
#   SELFTEST (ne touche RIEN) :            pending/j33_match_ack_saveseq_go.sh --selftest
#   RÉEL (root, APRÈS go Albert + DOIGT) : J5_KO_SHA=<sha> [STORE=...] [STORE_CAT=...] [ACCOUNT=albert] [UID_VAL=1000] \
#                                          pending/j33_match_ack_saveseq_go.sh
set -euo pipefail

J5=${J5:-/home/albert/kbuild/routeb}
# sep_native.ko = le MÊME binaire que J32 (allow_sks niveau 21, allow_xart_save_ack exposé). Déployé sous $J5.
WANT_KO_SHA=${J5_KO_SHA:-1cb675f2377d5aa48b17adb341a8cdfe9e69c858cbd65f934a9d5af5a50a4c3b}  # buildé + déployé 2026-12-12 (= J32)
WANT_SBIOD_SHA=${J5_SBIOD_SHA:-20bb4ebc3d0ea00d597c3790e1bee73d3bbe98f43fb53dbfaa0bccf57b1bff0e}   # sbiod (run --upto match-probe)
WANT_SKS_SHA=${J5_SKS_SHA:-a0707dabf8c59cc5f5a2054134a8da35e48a92e9c12de85a0a720a888fe92770}       # sks_setenv (run --unlock) ; inchangé
STORE=${STORE:-/home/albert/mac-store-L4}       # époque xART macOS FRAÎCHE L4 — SOURCE, JAMAIS servie directement, JAMAIS écrite
STORE_CAT=${STORE_CAT:-/home/albert/mac-catacomb-L4}  # catacombe LTFC apparentée à L4 (LUE seulement, importée par sbiod)
CALIB=${CALIB:-$J5/calib_c12.bin}               # calibration capteur (sha vérifié par sbiod)
LINUX_SERVICE_UUID=4c494e55580000000000000000000000
REPO=/home/albert/Desktop/sep-touchid

# Valeurs userland de l'unlock (identité J15/J16 : compte 5..8 o, uid/handle_y libres ; AUCUN secret).
ACCOUNT=${ACCOUNT:-albert}
UID_VAL=${UID_VAL:-1000}
HANDLE_Y=${HANDLE_Y:-1}

# insmod : xART servi + ACK SAVE AUTORISÉ (le SEUL changement vs J32) + UNLOCK natif DIFFÉRÉ (allow_sks=21) + relais
# capteur (2 passes) + porte catacombe + porte MATCH, SANS 0x03 (bio=0).
INSMOD_ARGS="allow_boot=1 allow_xart=1 allow_xart_save_ack=1 allow_sbio=1 allow_sbio_relay=1 sbio_open=1 allow_sbio_params=3 allow_catacomb=1 allow_sbio_match=1 allow_sbio_bio=0 allow_sks=21"

# sha256 ÉPINGLÉS pour l'époque L4 (défauts = L4, cf. j32_... ligne par ligne). Double garde en plus de SHA256SUMS.
WANT_M1_SHA=${WANT_M1_SHA:-5ef5b03ba33770c6456c2ee7903d37876b341ecce2359301fcfd17c22a8d196f}
WANT_M2_SHA=${WANT_M2_SHA:-5be3d84ca1ec3aec6723dfc12616cb44d637e98533ec8df190364ab3e4731a33}
WANT_OS_UUID=${WANT_OS_UUID:-7a22cf9cf6ec4943afe221c03c46ea06}
WANT_CAT_NONE_SHA=${WANT_CAT_NONE_SHA:-84d5cafdf1aa52daafb075241b25b85db07bd03a7c8a2b332172aa181f19b034}
WANT_CAT_501_SHA=${WANT_CAT_501_SHA:-d7ae7017b5713430687023f922b7337cd90427bedb58da03070fe5ab8f7753f3}
WANT_BIOLOCKOUT_SHA=${WANT_BIOLOCKOUT_SHA:-4d609a59e618f5a49db5db7922153ee38fc27eb93f529f3e1fb6f18848971944}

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

# ---- garde-fou dur : save_ack=1 est bien le SEUL changement fonctionnel vs J32 (anti-dérive de l'INSMOD_ARGS) --------
echo "$INSMOD_ARGS" | grep -q "allow_xart_save_ack=1" || fail "INSMOD_ARGS sans allow_xart_save_ack=1 : ce script EST l'ACK de séquence (sinon utiliser j32)"
echo "$INSMOD_ARGS" | grep -q "allow_sks=21"           || fail "INSMOD_ARGS sans allow_sks=21 (ordre inverse J32)"
echo "$INSMOD_ARGS" | grep -q "allow_catacomb=1"       || fail "INSMOD_ARGS sans allow_catacomb=1"
echo "$INSMOD_ARGS" | grep -q "allow_sbio_match=1"     || fail "INSMOD_ARGS sans allow_sbio_match=1"
echo "$INSMOD_ARGS" | grep -q "allow_sbio_bio=0"       || fail "INSMOD_ARGS sans allow_sbio_bio=0 (pas de 0x03)"

# ---- validation d'un store xART (AUCUN contact SEP) : $1 = dossier, $2 = étiquette ----------------------------------
# Appelée sur la SOURCE L4 (structure complète : 11 .bin, pas de locker_save, sha épinglés) et sur la COPIE servie.
validate_xart() {
    local dir="$1" label="$2" ouf="$1/os_uuid"
    ls "$dir"/locker_save_*.bin >/dev/null 2>&1 && fail "$label : contient des locker_save_*.bin (époque déjà mutée : repartir d'une L4 propre)"
    local n; n=$(ls "$dir"/*.bin 2>/dev/null | wc -l)
    [ "$n" -eq 11 ] || fail "$label : $n .bin, 11 attendus (2 masters + 9 lockers)"
    [ -s "$dir/SHA256SUMS" ] || fail "$label : SHA256SUMS absent"
    [ "$(wc -l < "$dir/SHA256SUMS")" -eq 12 ] || fail "$label : SHA256SUMS = 12 entrées attendues (11 .bin + os_uuid)"
    ( cd "$dir" && sha256sum -c SHA256SUMS >/dev/null ) || fail "$label : SHA256SUMS, un fichier ne correspond pas"
    [ "$(sha_of "$dir/master_1.bin")" = "$WANT_M1_SHA" ] || fail "$label : master_1.bin sha256 != $WANT_M1_SHA"
    [ "$(sha_of "$dir/master_2.bin")" = "$WANT_M2_SHA" ] || fail "$label : master_2.bin sha256 != $WANT_M2_SHA"
    [ -s "$ouf" ] || fail "$label : os_uuid absent/vide"
    local u; u=$(tr -d '[:space:]' < "$ouf" | tr 'A-F' 'a-f')
    [[ "$u" =~ ^[0-9a-f]{32}$ ]] || fail "$label : os_uuid mal formé ('$u')"
    { [ "$u" != "$LINUX_SERVICE_UUID" ] && [ "$u" != "0" ]; } || fail "$label : os_uuid = UUID LINUX du service ou zéro"
    [ "$u" = "$WANT_OS_UUID" ] || fail "$label : os_uuid = $u, attendu $WANT_OS_UUID"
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
    # Garde-fou structurel (corps JAMAIS lu) : magic 'LTFC' sur les 2 blobs importés, 'HRLB' sur le biolockout EXCLU.
    for f in catacomb_uid_none.bin catacomb_uid_501.bin; do
        head -c4 "$STORE_CAT/$f" | od -An -tx1 | tr -d ' \n' | grep -qi '4c544643' || fail "$f : magic LTFC absent au +0x00"
    done
    head -c4 "$STORE_CAT/biolockout.bin" | od -An -tx1 | tr -d ' \n' | grep -qi '48524c42' || fail "biolockout.bin : magic HRLB absent au +0x00"
}

# Copie JETABLE de la source L4 vers $1, re-validée. C'est CETTE copie que sepd sert ET mute.
stage_work_store() {
    local dst="$1"
    rm -rf "$dst"; mkdir -p "$dst"
    cp -a "$STORE"/. "$dst"/
    # La copie doit être fidèle à L4 AVANT d'être servie (sinon fail-closed : on ne sert pas une copie douteuse).
    validate_xart "$dst" "store de travail (copie L4)"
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
    echo "store xART SOURCE (L4, JAMAIS servi/écrit) = $STORE :"; ls -l "$STORE"/*.bin
    echo "store xART SERVI = copie JETABLE $WORK_STORE (EP 0x13 ; SAVE y seront persistés)"
    echo "os_uuid (apfs-preboot-uuid macOS) = $OS_UUID_VALUE"
    echo "store catacombe = $STORE_CAT (LU seulement, EP 0x08, 0x6d LoadCatacomb) :"; ls -l "$STORE_CAT"/*.bin
    echo "importés (0x6d) = catacomb_uid_none (uid 0xffffffff) PUIS catacomb_uid_501 (uid 0x1f5) [T0] ; biolockout.bin EXCLU"
    echo "unlock (EP 0x12, DIFFÉRÉ après la catacombe [T1]) : compte « $ACCOUNT » uid=$UID_VAL handle_y=$HANDLE_Y (identité libre, AUCUN secret)"
    echo "SAVE xART : ACQUITTÉS (allow_xart_save_ack=1) et persistés DANS LA COPIE $WORK_STORE — jamais dans $STORE"
}

# ---- SELFTEST : montre tout, ne touche RIEN -------------------------------------------------------------------------
if [ "$SELFTEST" = 1 ]; then
    echo "=== SELFTEST J33 : aucun contact SEP, aucun module chargé, aucun fichier SEP écrit ==="
    echo "J33 = J32 (allow_sks=21, catacombe[T0]->unlock[T1]->match[T2]) + UN SEUL changement : allow_xart_save_ack=1."
    echo "insmod qui SERAIT joué : $INSMOD_ARGS"
    echo "⚠️  allow_xart_save_ack=1 dans le .ko déployé = ACK GLOBAL (tout SAVE maître 0x01 ET locker 0x06, SEP+USER,"
    echo "    budget 48), PAS un filtre ciblé sur le mot 0x6f210103. => AVANCE l'état scellé = brûle l'époque."
    WORK_STORE="<log>/work-store (copie jetable de $STORE ; servie et mutée à la place de L4)"
    if [ -d "$STORE" ] && [ -d "$STORE_CAT" ]; then
        validate_xart "$STORE" "store SOURCE L4"
        validate_catacomb
        show_stores
    else
        echo "NB : $STORE ou $STORE_CAT absent — reconstruire/re-pointer l'époque L4 FRAÎCHE avant le run réel."
    fi
    echo
    echo "séquence qui SERAIT jouée (après go Albert + époque L4 fraîche + DOIGT) :"
    echo "  cp -a \$STORE/. <log>/work-store/   (COPIE JETABLE ; sepd sert et MUTE cette copie, pas L4)"
    echo "  cp \$J5/sep-native.dtbo /lib/firmware/ ; insmod \$J5/sep_native_ovl.ko"
    echo "  insmod \$J5/sep_native.ko $INSMOD_ARGS   (J5=$J5)"
    echo "  \$J5/sepd --store <log>/work-store --os-uuid-file <log>/work-store/os_uuid --dev /dev/sep_native"
    echo "  \$J5/sks_setenv run --unlock --account $ACCOUNT --uid $UID_VAL --handle-y $HANDLE_Y --dev /dev/sep_sks ...  (EAGAIN-attend l'armement DIFFÉRÉ)"
    echo "  stage des 2 LTFC dans <log>/catacomb-import/ (biolockout exclu)"
    echo "  \$J5/sbiod run --upto match-probe --calib $CALIB --catacomb <log>/catacomb-import --dev /dev/sep_sbio --log <log>"
    echo "    => 2 imports 0x6d [T0] PUIS unlock différé [T1] (le SEP peut émettre un SAVE SEP-master …0103 ICI, DÉSORMAIS ACQUITTÉ)"
    echo "    => passe de match : 0x23/0x06/[DOIGT]/0x65/0x07/0x28/0x09/0x0b (SAVE USER-master …0007 ~2x, ACQUITTÉS), 0x09 = VERDICT"
    echo "  >>> le DOIGT ENRÔLÉ (uid 501) devra être posé quand sbiod l'affiche (POSE LE DOIGT) <<<"
    if [ -f "$J5/sep_native.ko" ]; then
        got=$(sha_of "$J5/sep_native.ko")
        echo "sep_native.ko présent : sha256 $got  (attendu $WANT_KO_SHA = celui de J32)"
        [ "$got" = "$WANT_KO_SHA" ] && echo "  => sha .ko OK (= J32, aucun rebuild requis pour save_ack)" || echo "  => ATTENTION : sha .ko != attendu"
        if modinfo -F parm "$J5/sep_native.ko" 2>/dev/null | grep "^allow_sks:" | grep -q "21 (J32"; then
            echo "  => .ko expose allow_sks niveau 21 (J32) : OK"
        else
            echo "  => ATTENTION : .ko N'EXPOSE PAS allow_sks niveau 21 (J32)"
        fi
        for p in allow_catacomb allow_sbio_match allow_sbio_bio allow_xart_save_ack; do
            modinfo -F parm "$J5/sep_native.ko" 2>/dev/null | grep -q "^$p:" \
                && echo "  => paramètre $p présent" || echo "  => ATTENTION : paramètre $p ABSENT"
        done
    else
        echo "sep_native.ko ABSENT sous $J5 (requis = celui de J32, sha $WANT_KO_SHA)."
    fi
    [ -f "$CALIB" ] && echo "calibration $CALIB présente : sha256 $(sha_of "$CALIB")" || echo "calibration $CALIB ABSENTE (sbiod calib-prepare)."
    if [ -x "$J5/sbiod" ]; then echo "sbiod présent : sha256 $(sha_of "$J5/sbiod")  (attendu $WANT_SBIOD_SHA)"; else echo "sbiod ABSENT/non exécutable sous $J5 (REQUIS)."; fi
    if [ -x "$J5/sks_setenv" ]; then echo "sks_setenv présent : sha256 $(sha_of "$J5/sks_setenv")  (attendu $WANT_SKS_SHA)"; else echo "sks_setenv ABSENT/non exécutable sous $J5 (REQUIS)."; fi
    echo "=== SELFTEST OK. Rien n'a été envoyé au SEP, L4 intacte. Le run réel reste bloqué tant que : .ko (J32) présent+épinglé,"
    echo "    époque L4 FRAÎCHE + sha re-pointés, go Albert (classe « ACK SAVE master séquence ») + DOIGT + power-cycle Albert. ==="
    exit 0
fi

# ---- RÉEL : garde-fous matériel + service (fail-closed) -------------------------------------------------------------
[ "$(id -u)" = 0 ] || fail "à lancer en root"
[ "$WANT_KO_SHA" != "TODO-epingler-apres-build" ] || fail "sha du .ko non épinglé"
[ -e /etc/sep-touchid/disabled ] || fail "/etc/sep-touchid/disabled absent : désactiver le service (touch) puis reboot d'abord"
systemctl is-active --quiet sep-touchid 2>/dev/null && fail "service sep-touchid actif : refus"
pgrep -x sepd >/dev/null && fail "un sepd tourne déjà : refus"
pgrep -x sbiod >/dev/null && fail "un sbiod tourne déjà : refus"
pgrep -x sks_setenv >/dev/null && fail "un sks_setenv tourne déjà : refus"
lsmod | grep -q "^sep_native " && fail "sep_native déjà chargé (SEP déjà touché depuis ce boot) : power-cycle d'abord"
lsmod | grep -qE "^mesa_(probe|statloop|irqwatch) " && fail "un module mesa_* tient le capteur : reboot d'abord"
[ -e /dev/sep_native ] && fail "/dev/sep_native existe déjà : refus"

# La SOURCE L4 ne doit jamais être un chemin de service, et doit se résoudre sur elle-même (pas de lien détourné).
REAL_STORE=$(readlink -f "$STORE" 2>/dev/null || echo "$STORE")
[ "$REAL_STORE" = "$STORE" ] || fail "le store xART source se résout ailleurs ($REAL_STORE) : attendu $STORE"
case "$REAL_STORE" in /var/lib/sepd|/var/lib/sepd/*|*sepd-run*) fail "store xART interdit (service sepd) : $REAL_STORE" ;; esac
[ -d "$STORE" ] || fail "store xART source $STORE absent (reconstruire l'époque L4 FRAÎCHE)"
[ -d "$STORE_CAT" ] || fail "store catacombe $STORE_CAT absent"

for b in sep_native.ko sep_native_ovl.ko sep-native.dtbo sepd sbiod sks_setenv; do [ -e "$J5/$b" ] || fail "$J5/$b absent"; done
[ "$(sha_of "$J5/sep_native.ko")" = "$WANT_KO_SHA" ] || fail "$J5/sep_native.ko : sha256 != $WANT_KO_SHA"
[ "$(sha_of "$J5/sbiod")" = "$WANT_SBIOD_SHA" ] || fail "$J5/sbiod : sha256 != $WANT_SBIOD_SHA"
[ "$(sha_of "$J5/sks_setenv")" = "$WANT_SKS_SHA" ] || fail "$J5/sks_setenv : sha256 != $WANT_SKS_SHA"
modinfo -F parm "$J5/sep_native.ko" | grep "^allow_sks:" | grep -q "21 (J32" || fail "$J5/sep_native.ko : allow_sks sans niveau 21 (J32)"
modinfo -F parm "$J5/sep_native.ko" | grep -q "^allow_catacomb:" || fail "$J5/sep_native.ko sans paramètre allow_catacomb"
modinfo -F parm "$J5/sep_native.ko" | grep -q "^allow_sbio_match:" || fail "$J5/sep_native.ko sans paramètre allow_sbio_match"
modinfo -F parm "$J5/sep_native.ko" | grep -q "^allow_sbio_bio:" || fail "$J5/sep_native.ko sans paramètre allow_sbio_bio"
modinfo -F parm "$J5/sep_native.ko" | grep -q "^allow_xart_save_ack:" || fail "$J5/sep_native.ko sans paramètre allow_xart_save_ack"
[ -f "$CALIB" ] || fail "calibration $CALIB absente (sbiod calib-prepare --from <c12 dir> --out $CALIB)"
[ -f "$J5/SHA256SUMS.j5" ] && { ( cd "$J5" && sha256sum -c SHA256SUMS.j5 >/dev/null ) || fail "SHA256SUMS.j5 : un binaire J5 ne correspond pas"; }
validate_xart "$STORE" "store SOURCE L4"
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

LOG="$REPO/logs/$(date +%Y%m%d-%H%M%S)_j33-ack-saveseq"
mkdir -p "$LOG"
# COPIE JETABLE de L4 servie à la place de l'original : c'est elle que sepd mute via les SAVE acquittés.
WORK_STORE="$LOG/work-store"
WORK_OS_UUID_FILE="$WORK_STORE/os_uuid"
stage_work_store "$WORK_STORE"
CAT_IMPORT_DIR="$LOG/catacomb-import"
stage_catacomb "$CAT_IMPORT_DIR"
{
    echo "J33 : ACK de SÉQUENCE de SAVE master (allow_xart_save_ack=1) — $(date -Iseconds)"
    echo "insmod : $INSMOD_ARGS"
    show_stores
    echo "répertoire d'import (2 LTFC staged) = $CAT_IMPORT_DIR"
    echo "store SERVI (jetable, muté) = $WORK_STORE ; source L4 PRÉSERVÉE = $STORE"
} > "$LOG/stores.txt"
cat "$LOG/stores.txt"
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
# insmod reste en fond : le probe boote, ouvre 0x13 (sepd sert la COPIE), 0x08, crée /dev/sep_sks, envoie le 0x73, crée
# /dev/sep_sbio, PUIS (J32) run_keystore_deferred attend les 2 imports catacombe puis joue identité+unlock ; le fil du
# probe ne rend la main qu'une fois l'unlock fait (ou Halt). Avec save_ack=1, les SAVE sont acquittés au lieu de halter.
insmod "$J5/sep_native.ko" $INSMOD_ARGS &
INSMOD=$!

for i in $(seq 1 300); do [ -e /dev/sep_native ] && break; sleep 0.1; done
if [ ! -e /dev/sep_native ]; then
    journalctl -k -b --no-pager | grep sep_native > "$LOG/kernel.log" 2>/dev/null || true
    fail "boot SEPOS / probe échoué (voir $LOG/kernel.log)"
fi

"$J5/sepd" --store "$WORK_STORE" --os-uuid-file "$WORK_OS_UUID_FILE" --dev /dev/sep_native 2> "$LOG/sepd.log" &
SEPD=$!

# --- UNLOCK natif DIFFÉRÉ (EP 0x12) : /dev/sep_sks existe dès le probe ; sks_setenv est lancé TÔT et EAGAIN-attend que
#     run_keystore_deferred arme les phases (APRÈS les 2 imports catacombe). rc 0 = DÉVERROUILLÉ (T1).
for i in $(seq 1 300); do [ -e /dev/sep_sks ] && break; kill -0 "$INSMOD" 2>/dev/null || break; sleep 0.1; done
if [ ! -e /dev/sep_sks ]; then
    journalctl -k -b --no-pager | grep -E 'sks|keystore|VERDICT|HALTED|J32' | tail -20 > "$LOG/kernel.log" 2>/dev/null || true
    fail "/dev/sep_sks absent : identité/unlock non préparée (voir $LOG/kernel.log)"
fi
set +e
"$J5/sks_setenv" run --unlock --account "$ACCOUNT" --uid "$UID_VAL" --handle-y "$HANDLE_Y" \
    --dev /dev/sep_sks --wait-s 600 --cpx 2 --out-dir "$LOG" > "$LOG/sks_unlock.out" 2> "$LOG/sks_unlock.log" &
SKS=$!
set -e

# sbiod : préflight puis init capteur, les 2 imports 0x6d [T0] et LA PASSE DE MATCH (qui attend l'unlock différé [T1]
# côté noyau). /dev/sep_sbio apparaît après le 0x73. La sortie est AFFICHÉE EN DIRECT pour le message « POSE LE DOIGT ».
for i in $(seq 1 1800); do [ -e /dev/sep_sbio ] && break; kill -0 "$INSMOD" 2>/dev/null || break; sleep 0.1; done
sleep 0.5
if [ ! -e /dev/sep_sbio ]; then
    journalctl -k -b --no-pager | grep -E 'sbio|sks|keystore|VERDICT|HALTED|SAVE|J32' | tail -40 > "$LOG/kernel.log" 2>/dev/null || true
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
    echo "#  NB J33 : les SAVE master sont ACQUITTÉS (époque brûlée) ; #"
    echo "#  l'invite peut arriver un peu après l'unlock différé.     #"
    echo "############################################################"
    echo
    "$J5/sbiod" run --upto match-probe --calib "$CALIB" --catacomb "$CAT_IMPORT_DIR" --dev /dev/sep_sbio --log "$LOG/sbiod.log" 2>&1 | tee "$LOG/sbiod_run.out"
    echo "sbiod run --upto match-probe rc=${PIPESTATUS[0]} (voir $LOG/sbiod_run.out)" | tee -a "$LOG/sbiod.log"
fi
set -e

set +e; wait "$SKS"; SE=$?; SKS=; set -e
echo "sks_setenv rc=$SE (0 = keybag DÉVERROUILLÉ [NOTIF < TAG 0x00, T1] ; 1 = non déverrouillé/secret requis ; 2 = rien écrit)" | tee -a "$LOG/sks_unlock.log"
cat "$LOG/sks_unlock.out" 2>/dev/null || true

sleep 2
journalctl -k -b --no-pager | grep -E "sep_native" > "$LOG/kernel.log" 2>/dev/null || true
SEPD_LOGS=("$LOG/sepd.log"); [ -f "$WORK_STORE/sepd.log" ] && { cp "$WORK_STORE/sepd.log" "$LOG/sepd-store.log"; SEPD_LOGS+=("$LOG/sepd-store.log"); }

# ---- verdict INDICATIF (l'analyse tranche selon la grille 0x09 du haut) ---------------------------------------------
echo "========================================================"
echo "--- T0 : import catacombe + notifs lockState uid 501 (EP 0x08 TAG 0x01) ---"
grep -E "J32 : [0-9]+ imports catacombe|catacombe|TAG 0x01.*01f5|0015|lockState" "$LOG/kernel.log" 2>/dev/null | tail -16 | sed 's/^/  /' || true
echo "--- T1 : unlock natif différé (0x12, sks_setenv) ---"
echo "  sks_setenv rc=$SE"
grep -E "J32 : unlock natif terminé|DÉVERROUILLÉ|VERDICT sks change_lock_state|change_lock_state|TAG 0x00 .*fffffe" "$LOG/kernel.log" 2>/dev/null | tail -10 | sed 's/^/  /' || true
echo "--- SAVE xART ACQUITTÉS (sepd) : LA SÉQUENCE est la donnée clé ---"
grep -hE "SAVE master t[0-9]+ PERSISTED|SAVE locker .* PERSISTED|\[SAVE #" "${SEPD_LOGS[@]}" 2>/dev/null | sed 's/^/  /' || true
grep -hE "master t[0-9]+ (SERVED|ABSENT)|locker [0-9a-f]{32} (SERVED|ABSENT)" "${SEPD_LOGS[@]}" 2>/dev/null | sort -u | sed 's/^/  /' || true
echo "--- T2 : passe de match (sbiod, EP 0x08) + verdict 0x09 ---"
grep -E "catacombe|VERDICT|MATCH|image|0x07|0x09|match_info|code|POSE LE DOIGT|arrêt|refusée|w22" "$LOG/sbiod_run.out" 2>/dev/null | sed 's/^/  /' || true
echo "--- noyau : SAVE / Halt / J32 / match ---"
grep -iE "SAVE|HALTED|Halted|J32|catacombe|handleMatch|match|notif|TAG 0x0[0123]|lockState|fffffe" "$LOG/kernel.log" 2>/dev/null | sed 's/^/  /' || true

SAVE_ACK=0; HALT_SEEN=0; CAT_OK=0; MATCH_OK=0; NOMATCH=0; UNLOCK_OK=0; VERDICT_SEEN=0
[ "$SE" = 0 ] && UNLOCK_OK=1
grep -qE "VERDICT sks change_lock_state : DÉVERROUILLÉ|J32 : unlock natif terminé" "$LOG/kernel.log" 2>/dev/null && UNLOCK_OK=1
SAVE_ACK=$(grep -hcE "SAVE master t[0-9]+ PERSISTED|SAVE locker .* PERSISTED" "${SEPD_LOGS[@]}" 2>/dev/null | paste -sd+ | bc 2>/dev/null || echo 0)
grep -qiE "HALTED :|Halted" "$LOG/kernel.log" 2>/dev/null && HALT_SEEN=1
grep -qE "J32 : [0-9]+ imports catacombe acquittés" "$LOG/kernel.log" 2>/dev/null && CAT_OK=1
grep -qE "0x09|match_info|VERDICT" "$LOG/sbiod_run.out" 2>/dev/null && VERDICT_SEEN=1
grep -qE "MATCH ✓" "$LOG/sbiod_run.out" 2>/dev/null && MATCH_OK=1
grep -qE "PAS DE MATCH|code 1" "$LOG/sbiod_run.out" 2>/dev/null && NOMATCH=1

echo "--------------------------------------------------------"
echo "signaux : catacombe_T0=$CAT_OK | unlock_T1=$UNLOCK_OK | SAVE acquittés=$SAVE_ACK | 0x09 atteint=$VERDICT_SEEN | MATCH=$MATCH_OK | code1/PAS_DE_MATCH=$NOMATCH | HALT=$HALT_SEEN"
echo "GRILLE 0x09 (l'analyse tranche) :"
echo "  0x09 w22=0 + match_info_t (uid != 0xffffffff)  => MATCH NATIF PROUVÉ (objectif atteint ; racine commune code1<->SAVE CONFIRMÉE)."
echo "  0x09 code 1 (verdict atteint, refus)           => mur D2/liaison PERSISTE malgré les SAVE => « racine commune » AFFAIBLIE ; L4 brûlée."
echo "  Halt AVANT 0x09 (budget 48 / type / ordre)     => AFFINER la séquence d'ACK (voir la liste des SAVE ci-dessus) ; PAS un verdict."
echo "--- RÉSERVE ---"
echo "allow_xart_save_ack=1 = ACK GLOBAL (tout SAVE maître+locker, SEP+USER, budget 48), PAS ciblé sur 0x6f210103 : l'état"
echo "scellé A AVANCÉ => l'époque L4 est BRÛLÉE (Touch ID macOS + FileVault probablement perdus, accepté 2026-11-22)."
echo "La SÉQUENCE réelle de SAVE acquittés (famille, maître/locker) est dans sepd.log : c'est elle qui informe la suite."
echo "========================================================"
echo "journaux : $LOG (sepd pid $SEPD ; copie servie=$WORK_STORE ; source L4=$STORE intacte). Power-cycle physique = Albert."
