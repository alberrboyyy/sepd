#!/usr/bin/env bash
# pending/mk26_save_deferred_match_go.sh — chaîne keybag de login (mk25 variante C) PUIS passe de match, avec le SAVE xART
#   « DIFFÉRÉ » : ni acquitté, ni répondu, et SANS Halt (sep_native allow_sks=25 xart_save_policy=1, .ko ~/kbuild/mk26).
#   AVEC DOIGT. Userland (sepd, sbiod, sks_setenv) = binaires mk25 inchangés ; seul le .ko change.
#
# BUT : le run C de mk25 (logs/20261220-004447_mk25-kbchain) a obtenu lockState uid 501 = 0x0228 (état macOS d'après
#   login), puis le SEP a émis un SAVE xART master (mot 0x4b19010359011713, famille login …0103) et le noyau s'est arrêté
#   (save_ack=0 => Halt) AVANT la passe de match. Ici on ne répond PAS au SAVE et on continue, pour savoir :
#     (a) si le SEP sert encore sbio (EP 0x08) pendant qu'un SAVE reste en attente ;
#     (b) si le 0x09 rend un match_info_t quand lockState = 0x0228 (« code 1 » = keybag pas déverrouillé ?).
#   Séquence = mk25 KEYBAG_CHAIN=1 EXACTE (mêmes trames, mêmes binaires userland, même époque B_hv) :
#     1. relais capteur 2 passes + 2 imports 0x6d (state/catacomb-bhv)                              -> « BIT2 T0 »
#     2. chaîne EP 0x12 différée : getcap, set_env, [0x32 si BIT2_STEPS bit0]                       -> « BIT2 T1 »
#     3. [0x71 LoadBioLockoutRecord si BIT2_STEPS bit1]                                             -> « BIT2 T2 »
#     4. chaîne keybag de login 0x03 0x0d 0x05 0x04 0x18 (~/hv-capture-bit2/ool)                    -> « LOCKSTATE T3 »
#        => SAVE xART attendu ici : « SAVE xART DIFFÉRÉ #1/8 » (journalisé, AUCUN mot renvoyé sur 0x13)
#     5. passe de match token-less 0x23/0x06/[DOIGT]/0x65/0x07/0x28/0x09/0x0b                       -> verdict 0x09
#   Mode différé (xart_save_policy=1, admis par le .ko SEULEMENT avec allow_sks=25 et allow_xart_save_ack=0) :
#     - le SAVE n'est pas mis en file pour sepd : sepd ne le voit pas, rien n'est persisté, le store n'est pas écrit ;
#     - B13 n'est ni copié ni écrit nulle part : seuls sa longueur et sha256/8 vont dans dmesg ;
#     - les AUTRES requêtes 0x13 (FETCH master/locker, 0x07, 0x1d) restent servies par sepd comme avant (lecture seule) ;
#     - plafond 8 SAVE différés, le 9e => Halt ; tout TYPE 0x13 inconnu => Halt comme aujourd'hui ; jamais d'ACK.
#   XART_SAVE_POLICY=0 redonne le comportement mk25 (SAVE => Halt) avec ce même .ko.
#   Variantes A/B de mk25 toujours disponibles, désactivées par défaut (M06_POSTPONE, M06_UID, M06_FLAGS, MATCH_SKIP_28).
#
# RISQUE : écriture SEP (EP 0x08 / 0x12, classes déjà jouées par mk25 run C). NOUVEAU = ne pas répondre à un SAVE et
#   continuer : jamais fait => 1er run = GO ALBERT. Aucune écriture xART : 0 ACK (le .ko refuse save_ack=1 à ce niveau),
#   donc le compteur scellé n'avance pas par nous et l'époque state/store-bhv reste servable (précédents : J32 et mk25
#   run C, SAVE refusé puis époque resservie après reboot). Ce qu'on ne sait PAS : ce que fait le SEP d'un SAVE jamais
#   acquitté — il peut bloquer son fil xART, ne plus répondre à sbio (timeout 6 s par mot => Halt propre), ré-émettre
#   le SAVE (compté, plafond 8), ou refuser le 0x09. Pire cas attendu = SEP muet => reboot (Albert). Fail-closed partout.
#   Doigt = Albert ; reboot entre deux runs = Albert. LIGNE ROUGE SECRET : comme mk25, aucune réponse EP 0x12 n'est
#   journalisée (longueur + sha256/8 seulement) ; les corps de la chaîne ne sont ni affichés ni copiés.
#
# RÉSULTAT À LIRE (blocs en fin de run, tirés de dmesg) :
#   (i)   0x09 -> TAG 0xfc + match_info_t 0xca2 o  => VERDICT OBTENU SANS ACK (uid 501 = match, 0xffffffff = non reconnu) :
#         le SAVE n'est pas sur le chemin du verdict, et 0x0228 lève le code 1.
#   (ii)  0x09 -> TAG 0xff, erreur GT code N       => noter N. N = 1 encore : lockState 0x0228 ne suffit pas (reste jeton
#         ACM, ou le SAVE non acquitté) ; N ≠ 1 : nouveau code, à nommer.
#   (iii) silence sbio (« pas de réponse GT en 6 s ALORS QU'UN SAVE xART DIFFÉRÉ est en attente ») => le SEP attend l'ACK
#         avant de servir sbio : décision d'Albert (acquitter = brûler l'époque, ou write-back cohérent).
#   (iv)  nouveaux SAVE pendant la passe           => comptés (« SAVE xART DIFFÉRÉ #n/8 », sélecteur …0103 login ou …0007
#         user) ; même mot/sha8 répété = ré-émission, sha8 différent = nouveau scellé.
#   Dans tous les cas : « sha256sum -c » du store en fin de run doit être OK (store inchangé).
#
# Usage :
#   SELFTEST (ne touche RIEN, n'écrit rien) :
#       pending/mk26_save_deferred_match_go.sh --selftest
#   RÉEL (root, APRÈS go Albert, SEP vierge depuis le boot, doigt enrôlé prêt) :
#       sudo pending/mk26_save_deferred_match_go.sh
#   Options (env) : XART_SAVE_POLICY=0|1 (défaut 1), KEYBAG_CHAIN=0|1 (défaut 1), BIT2_STEPS (défaut 3), et les
#   variantes mk25 M06_POSTPONE / M06_UID / M06_FLAGS / MATCH_SKIP_28 (défaut : désactivées).
set -euo pipefail

REPO=/home/albert/Desktop/sep-touchid
J5=${J5:-/home/albert/kbuild/mk26}
WANT_KO_SHA=${J5_KO_SHA:-07ee17ad3d36431a7d5ec39979eeca757fa7e5d523926ddf707583c11c6392f1}
BIT2_STEPS=${BIT2_STEPS:-3}
UID_VAL=${UID_VAL:-501}
CPX=${CPX:-}   # vide = sks_setenv lit l'ADT (absent -> 0, comme mk24) ; macOS envoie 2 (hv_bit2 §4)

# ---- mk26 : chaîne keybag + SAVE différé PAR DÉFAUT ; variantes A/B de mk25 désactivées par défaut -------------------
XART_SAVE_POLICY=${XART_SAVE_POLICY:-1}
MAX_DEFERRED=8
M06_POSTPONE=${M06_POSTPONE:-0}
M06_UID=${M06_UID:-1f5}
M06_FLAGS=${M06_FLAGS:-0}
MATCH_SKIP_28=${MATCH_SKIP_28:-0}
KEYBAG_CHAIN=${KEYBAG_CHAIN:-1}
CHAIN_Y=${CHAIN_Y:-}   # vide = u64 @0x58 tel que macOS (valeur de la capture) ; sinon valeur imposée (ex. 1), non nulle

STORE=$REPO/state/store-bhv                       # époque B_hv (même boot que la catacombe, le biolockout et la chaîne)
OS_UUID_FILE=$STORE/os_uuid
WANT_OS_UUID=375ac68e71094f35a7ec8706c6a59c03
WANT_M1_SHA=70e938bd602470c2342cd3fd956bb74e3f02658fca814aecc969783828a31371
WANT_M2_SHA=f6d6f5fd1b1beb4d8ecbfac77e49cb7576dd8a800059261db8d3a5882d0a8859
STORE_CAT=$REPO/state/catacomb-bhv
WANT_CAT_NONE_SHA=d8403efc09fa5600ff1d97254dfa65e63b8dc6c98b0c6cdf4b48a6a3115d2297
WANT_CAT_501_SHA=93004f60013c6f136fdb3983ddec210048d4325332f9b519ee9110452412f4bd
WANT_BIOLOCKOUT_SHA=22b758ffd7d37d3c658ee3bc1571b4e2671f10ce1abc86c1c37c0c29bcbd2a6f
MEDIAKEY_BODY=/home/albert/apfs-keybag-20261218-153900/unwrap_media_key_0x32_body.bin
WANT_BODY_SHA=43b15e59388f92845790690fd382c1ff6c8bcaf2f9dbe22b1cd0ad5ae045f49a
CALIB=$J5/calib_c12.bin
WANT_CALIB_SHA=d5a6117dc8b5482320ab4d86c94148f190a7b08530c6235735636b9abd23ddda
WANT_MESADTBO=9ef18640b12c0a17c2f58297cd0ebe3994f711d41dc4994c5199536ace746174
LINUX_SERVICE_UUID=4c494e55580000000000000000000000

# ---- variante C : chaîne keybag de login, capture HV du MÊME boot macOS que l'époque servie (hors repo) --------------
HVCAP=/home/albert/hv-capture-bit2
WANT_SEPLOG_SHA=9d10a785eed7f317b4a86a0d9ead81c1baaa6399a1f221a8b1a7c7f2cd6a9c90
# rang : seq OOL, TAG fil, TYPE macOS, longueur (DATA >> 16), sha256 du fichier OOL A (= sha8 du sep.log), nom
CHAIN_SEQ=(000619 000621 000624 000626 000628)
CHAIN_TAG=(0x03 0x0d 0x05 0x04 0x18)
CHAIN_TY=(0x57 0x58 0x59 0x5a 0x5b)
CHAIN_LEN=(0x630 0x6c 0x64 0x6c 0x7c)
CHAIN_SHA=(d02c3785cccf44f7800e11ef6fd73e79a27085ad48dc29dae573e9188531f320
           80e983f251a7a84d306c77aebdb024594f6ee8dc85633ae336c1f558585b3858
           a5ec37b87c5f86c21b374f065a68a6c8c064124e58fc3c269ea9f6de221555db
           0baddbc614feb682fe737c02056ca057f37683e9bb16e4e16a1c1d308e458ecc
           e63f4f97e87023e06e3626858f101035219ec0f2b1d7b797ed68abc6719df9d2)
CHAIN_NAME=(load_keybag make_system_keybag unload_keybag change_lock_state device_state_transition)

SELFTEST=0
[ "${1:-}" = "--selftest" ] && { SELFTEST=1; shift; }
[ $# -eq 0 ] || { echo "usage: $0 [--selftest]"; exit 64; }
fail() { echo "REFUS (fail-closed) : $*" >&2; exit 1; }
sha_of() { sha256sum "$1" | cut -d' ' -f1; }
hex_at() { od -An -tx1 -j "$2" -N "$3" "$1" | tr -d ' \n'; }

# ---- variantes -> match_variant (bits) + options sbiod. Chaque variable n'admet QUE sa valeur mk24 ou sa variante. ----
MV=0; ACTIVE=(); SBIOD_VAR=()
case "$M06_POSTPONE" in 0) ;; 1) MV=$((MV | 1)); ACTIVE+=("A:M06_POSTPONE=1 (+0x04 = 1)"); SBIOD_VAR+=(--m06-postpone 1) ;; *) fail "M06_POSTPONE=$M06_POSTPONE (0 ou 1)" ;; esac
case "${M06_UID,,}" in 1f5|0x1f5) ;; ffffffff|0xffffffff) MV=$((MV | 2)); ACTIVE+=("A:M06_UID=ffffffff (+0x67 = 0xffffffff)"); SBIOD_VAR+=(--m06-uid ffffffff) ;; *) fail "M06_UID=$M06_UID (1f5 ou ffffffff)" ;; esac
case "${M06_FLAGS,,}" in 0|0x0|0x00) ;; 1|0x1|0x01) MV=$((MV | 4)); ACTIVE+=("A:M06_FLAGS=0x01 (matchFlags ForUnlock)"); SBIOD_VAR+=(--m06-flags 1) ;; *) fail "M06_FLAGS=$M06_FLAGS (0 ou 0x01 ; tout autre bit, dont bit3 ForCredentialSet, est interdit)" ;; esac
case "$MATCH_SKIP_28" in 0) ;; 1) MV=$((MV | 8)); ACTIVE+=("B:MATCH_SKIP_28=1 (passe sans 0x28)"); SBIOD_VAR+=(--skip-28 1) ;; *) fail "MATCH_SKIP_28=$MATCH_SKIP_28 (0 ou 1)" ;; esac
case "$KEYBAG_CHAIN" in 0) ;; 1) MV=$((MV | 16)); ACTIVE+=("C:KEYBAG_CHAIN=1 (0x03 0x0d 0x05 0x04 0x18 sur EP 0x12 après le 0x71)") ;; *) fail "KEYBAG_CHAIN=$KEYBAG_CHAIN (0 ou 1)" ;; esac
case "$XART_SAVE_POLICY" in 0|1) ;; *) fail "XART_SAVE_POLICY=$XART_SAVE_POLICY (0 = SAVE => Halt, 1 = SAVE différé)" ;; esac
[ $((MV & 5)) -ne 5 ] || fail "M06_POSTPONE=1 et M06_FLAGS=0x01 sont exclusifs (le kext ne pose +0x04 que si matchFlags & 0x109 == 0)"
[ -z "$CHAIN_Y" ] || { [ "$KEYBAG_CHAIN" = 1 ] || fail "CHAIN_Y sans KEYBAG_CHAIN=1"; [[ "$CHAIN_Y" =~ ^(0x[0-9a-fA-F]+|[0-9]+)$ ]] || fail "CHAIN_Y=$CHAIN_Y non numérique"; [ $((CHAIN_Y)) -ne 0 ] || fail "CHAIN_Y=0 interdit (0 => -11 BadArgument)"; }

INSMOD_ARGS="allow_boot=1 allow_xart=1 allow_xart_save_ack=0 allow_sbio=1 allow_sbio_relay=1 sbio_open=1 allow_sbio_params=3 allow_sbio_bio=0 allow_catacomb=1 allow_sbio_match=1 allow_sks=25 bit2_steps=$BIT2_STEPS match_variant=$MV xart_save_policy=$XART_SAVE_POLICY"

# ---- validation (AUCUN contact SEP) -----------------------------------------------------------------------------
case "$BIT2_STEPS" in 0|1|2|3) ;; *) fail "BIT2_STEPS=$BIT2_STEPS (0..3 attendu)" ;; esac
# save_ack=0 OBLIGATOIRE : un SAVE xART n'est JAMAIS acquitté (policy 0 = Halt, policy 1 = différé sans réponse) ; le .ko
# refuse aussi allow_sks=25 avec save_ack=1, et xart_save_policy=1 hors allow_sks=25 / save_ack=0.
case " $INSMOD_ARGS " in *" allow_xart_save_ack=0 "*) ;; *) fail "save_ack != 0 dans INSMOD_ARGS" ;; esac
case " $INSMOD_ARGS " in *" allow_xart_save_ack=1 "*) fail "allow_xart_save_ack=1 présent dans INSMOD_ARGS" ;; esac
case " $INSMOD_ARGS " in *" allow_sks=25 "*) ;; *) fail "allow_sks != 25 dans INSMOD_ARGS (xart_save_policy=1 l'exige)" ;; esac
[ -z "$CPX" ] || [[ "$CPX" =~ ^[0-9]+$ ]] || fail "CPX=$CPX non numérique"
[ "$(readlink -f "$STORE")" = "$STORE" ] || fail "store xART $STORE est un lien"
case "$STORE" in /var/lib/sepd|/var/lib/sepd/*|*sepd-run*) fail "store xART interdit (service sepd)" ;; esac

validate_xart() {
    [ -d "$STORE" ] || fail "store xART $STORE absent"
    ls "$STORE"/locker_save_*.bin >/dev/null 2>&1 && fail "le store contient des locker_save_*.bin"
    [ "$(ls "$STORE"/*.bin 2>/dev/null | wc -l)" -eq 11 ] || fail "11 .bin attendus dans $STORE (2 masters + 9 lockers)"
    [ -s "$STORE/SHA256SUMS" ] || fail "$STORE/SHA256SUMS absent"
    ( cd "$STORE" && sha256sum --quiet -c SHA256SUMS ) || fail "SHA256SUMS store : un fichier ne correspond pas"
    [ "$(sha_of "$STORE/master_1.bin")" = "$WANT_M1_SHA" ] || fail "master_1.bin : sha != $WANT_M1_SHA"
    [ "$(sha_of "$STORE/master_2.bin")" = "$WANT_M2_SHA" ] || fail "master_2.bin : sha != $WANT_M2_SHA"
    local u; u=$(tr -d '[:space:]' < "$OS_UUID_FILE" | tr 'A-F' 'a-f')
    [ "$u" = "$WANT_OS_UUID" ] || fail "os_uuid = $u, attendu $WANT_OS_UUID"
    { [ "$u" != "$LINUX_SERVICE_UUID" ] && [ "$u" != "0" ]; } || fail "os_uuid = UUID Linux du service ou zéro"
}
validate_catacomb() {
    [ "$(ls "$STORE_CAT"/*.bin 2>/dev/null | wc -l)" -eq 3 ] || fail "3 .bin attendus dans $STORE_CAT"
    ( cd "$STORE_CAT" && sha256sum --quiet -c SHA256SUMS ) || fail "SHA256SUMS catacombe : un fichier ne correspond pas"
    [ "$(sha_of "$STORE_CAT/catacomb_uid_none.bin")" = "$WANT_CAT_NONE_SHA" ] || fail "catacomb_uid_none.bin : sha"
    [ "$(sha_of "$STORE_CAT/catacomb_uid_501.bin")" = "$WANT_CAT_501_SHA" ] || fail "catacomb_uid_501.bin : sha"
    [ "$(sha_of "$STORE_CAT/biolockout.bin")" = "$WANT_BIOLOCKOUT_SHA" ] || fail "biolockout.bin : sha"
    for f in catacomb_uid_none.bin catacomb_uid_501.bin; do
        [ "$(hex_at "$STORE_CAT/$f" 0 4)" = 4c544643 ] || fail "$f : magic LTFC absent"
    done
    [ "$(stat -c %s "$STORE_CAT/biolockout.bin")" = 105 ] || fail "biolockout.bin : taille != 105"
    [ "$(hex_at "$STORE_CAT/biolockout.bin" 0 4)" = 48524c42 ] || fail "biolockout.bin : magic HRLB absent"
    [ "$(hex_at "$STORE_CAT/biolockout.bin" 4 4)" = 01000000 ] || fail "biolockout.bin : version (+4) != 1"
}
validate_body() {
    [ -f "$MEDIAKEY_BODY" ] || fail "corps 0x32 absent : $MEDIAKEY_BODY"
    [ "$(stat -c %s "$MEDIAKEY_BODY")" = 148 ] || fail "corps 0x32 : taille != 148"
    [ "$(sha_of "$MEDIAKEY_BODY")" = "$WANT_BODY_SHA" ] || fail "corps 0x32 : sha != $WANT_BODY_SHA"
}
validate_bins() {
    for b in sep_native.ko sep_native_ovl.ko sep-native.dtbo mesa_ovl.ko mesa-spi2.dtbo sepd sbiod sks_setenv calib_c12.bin SHA256SUMS.mk26; do
        [ -e "$J5/$b" ] || fail "$J5/$b absent"
    done
    ( cd "$J5" && sha256sum --quiet -c SHA256SUMS.mk26 ) || fail "SHA256SUMS.mk26 : un binaire de $J5 ne correspond pas"
    [ "$(sha_of "$J5/sep_native.ko")" = "$WANT_KO_SHA" ] || fail "sep_native.ko : sha != $WANT_KO_SHA"
    [ "$(sha_of "$CALIB")" = "$WANT_CALIB_SHA" ] || fail "calibration : sha != $WANT_CALIB_SHA"
    [ "$(sha_of "$J5/mesa-spi2.dtbo")" = "$WANT_MESADTBO" ] || fail "mesa-spi2.dtbo : sha"
    local p; p=$(modinfo -F parm "$J5/sep_native.ko")
    for k in allow_sks allow_xart_save_ack allow_catacomb allow_sbio_match bit2_steps match_variant xart_save_policy; do
        grep -q "^$k:" <<<"$p" || fail "sep_native.ko sans paramètre $k"
    done
    local vm; vm=$(modinfo -F vermagic "$J5/sep_native.ko" | cut -d' ' -f1)
    [ "$vm" = "$(uname -r)" ] || fail "vermagic $vm != noyau $(uname -r)"
    local u; u=$("$J5/sbiod" 2>&1 || true)
    grep -q "bit2-match" <<<"$u" || fail "sbiod de $J5 ne connaît pas --upto bit2-match"
    grep -q -- "--m06-postpone" <<<"$u" || fail "sbiod de $J5 ne connaît pas les variantes mk25 (--m06-*)"
    grep -q -- "--skip-28" <<<"$u" || fail "sbiod de $J5 ne connaît pas --skip-28"
    # ligne rouge secret : le caviardage des réponses EP 0x12 doit être compilé dans le .ko ET dans sks_setenv
    grep -aq -- "--mediakey-file" "$J5/sks_setenv" || fail "sks_setenv de $J5 ne connaît pas --mediakey-file"
    grep -aq -- "--chain-frame" "$J5/sks_setenv" || fail "sks_setenv de $J5 ne connaît pas --chain-frame"
    grep -aq "CAVIARDÉE" "$J5/sks_setenv" || fail "sks_setenv de $J5 sans caviardage des réponses EP 0x12"
    grep -aq "B12 CAVIARDÉ" "$J5/sep_native.ko" || fail "sep_native.ko sans caviardage des réponses EP 0x12"
    grep -aq "LOCKSTATE T3" "$J5/sep_native.ko" || fail "sep_native.ko sans le jalon LOCKSTATE T3 (pas un .ko mk25)"
    grep -aq "SAVE xART DIFFÉRÉ" "$J5/sep_native.ko" || fail "sep_native.ko sans le mode SAVE différé (pas un .ko mk26)"
    grep -aq "plafond de SAVE différés atteint" "$J5/sep_native.ko" || fail "sep_native.ko sans plafond de SAVE différés"
}
# Variante C : les 5 corps (sha épinglés = sha8 du sep.log), leurs lignes dans sep.log (seq / TAG / TYPE / longueur, et
# réponse PARAM 0 sous macOS), puis reconstruction + porte HORS LIGNE par sks_setenv (aucun périphérique ouvert).
CHAIN_ARGS=()
validate_chain() {
    [ "$(sha_of "$HVCAP/sep.log")" = "$WANT_SEPLOG_SHA" ] || fail "$HVCAP/sep.log : sha != $WANT_SEPLOG_SHA"
    local i f tag ty len data
    for i in 0 1 2 3 4; do
        f=$HVCAP/ool/${CHAIN_SEQ[$i]}_12_A.bin
        [ -f "$f" ] || fail "corps de chaîne absent : $f"
        [ "$(sha_of "$f")" = "${CHAIN_SHA[$i]}" ] || fail "$f : sha != ${CHAIN_SHA[$i]}"
        tag=${CHAIN_TAG[$i]}; ty=${CHAIN_TY[$i]}; len=${CHAIN_LEN[$i]}
        data=$(printf '0x%04x0000' "$((len))")
        grep -q "seq=$((10#${CHAIN_SEQ[$i]})) EP=0x12 dir=> buf=A sha=${CHAIN_SHA[$i]:0:8} .*file=${CHAIN_SEQ[$i]}_12_A.bin" "$HVCAP/sep.log" \
            || fail "sep.log : pas de ligne OOL seq=${CHAIN_SEQ[$i]} sha ${CHAIN_SHA[$i]:0:8} (requête EP 0x12)"
        grep -q "> EP=0x12 TAG=$tag TYPE=$ty PARAM=0x00 DATA=$data\$" "$HVCAP/sep.log" \
            || fail "sep.log : pas de requête > EP=0x12 TAG=$tag TYPE=$ty DATA=$data (${CHAIN_NAME[$i]})"
        grep -q "< EP=0x12 TAG=$(printf '0x%02x' $((tag | 0x80))) TYPE=$ty PARAM=0x00 " "$HVCAP/sep.log" \
            || fail "sep.log : la réponse macOS à ${CHAIN_NAME[$i]} (TYPE $ty) n'est pas PARAM 0"
        CHAIN_ARGS+=(--chain-frame "$f:$len")
    done
    grep -q "< EP=0x08 TAG=0x01 TYPE=0x28 PARAM=0x02 DATA=0x000001f5" "$HVCAP/sep.log" || fail "sep.log : notif lockState PARAM 0x02 uid 0x1f5 absente"
    [ -z "$CHAIN_Y" ] || CHAIN_ARGS+=(--chain-y "$CHAIN_Y")
    CHAIN_CHECK=$("$J5/sks_setenv" check-chain --uid "$UID_VAL" "${CHAIN_ARGS[@]}" 2>&1) || fail "sks_setenv check-chain (hors ligne) : $CHAIN_CHECK"
}
validate_xart; validate_catacomb; validate_body; validate_bins
CHAIN_CHECK=""
[ "$KEYBAG_CHAIN" = 0 ] || validate_chain

STEP_TXT="0x32=$([ $((BIT2_STEPS & 1)) = 1 ] && echo OUI || echo non) 0x71=$([ $((BIT2_STEPS & 2)) = 2 ] && echo OUI || echo non)"
BL_ARGS=(); [ $((BIT2_STEPS & 2)) = 2 ] && BL_ARGS=(--biolockout "$STORE_CAT/biolockout.bin")
CPX_ARGS=(); [ -n "$CPX" ] && CPX_ARGS=(--cpx "$CPX")
TAGNAME=mk24
SBIOD_MAX_S=${SBIOD_MAX_S:-420}   # filet : chaque attente est déjà bornée (noyau 6 s/mot, attentes 120 s, doigt 90 s)
[ "$MV" = 0 ] || TAGNAME=$( { [ "$M06_POSTPONE" = 1 ] && printf 'pp'; [ $((MV & 2)) = 2 ] && printf 'uidany'; [ $((MV & 4)) = 4 ] && printf 'fu'; [ "$MATCH_SKIP_28" = 1 ] && printf 'no28'; [ "$KEYBAG_CHAIN" = 1 ] && printf 'kbchain'; true; } )
[ "$XART_SAVE_POLICY" = 0 ] || TAGNAME="savedefer-$TAGNAME"

show() {
    echo "époque xART = $STORE (os_uuid $WANT_OS_UUID, masters ${WANT_M1_SHA:0:8}/${WANT_M2_SHA:0:8}) ; servie VERBATIM, save_ack=0 (0 ACK)"
    if [ "$XART_SAVE_POLICY" = 1 ]; then
        echo "SAVE xART   = DIFFÉRÉ (xart_save_policy=1) : ni ACK ni réponse ni Halt ; non remis à sepd, B13 non copié (longueur + sha8) ; plafond $MAX_DEFERRED ; FETCH servis comme avant"
    else
        echo "SAVE xART   = Halt (xart_save_policy=0, comportement mk25)"
    fi
    echo "catacombe   = $STORE_CAT (uid_none ${WANT_CAT_NONE_SHA:0:8}, uid_501 ${WANT_CAT_501_SHA:0:8}, biolockout ${WANT_BIOLOCKOUT_SHA:0:8})"
    echo "corps 0x32  = $MEDIAKEY_BODY (148 o, ${WANT_BODY_SHA:0:8}) ; u64 @0x58 = 1 imposé"
    echo "étapes      = BIT2_STEPS=$BIT2_STEPS ($STEP_TXT)${CPX:+ ; cpx=$CPX}"
    if [ ${#ACTIVE[@]} -eq 0 ]; then
        echo "VARIANTES   = AUCUNE (match_variant=0) : comportement mk24 exact"
    else
        echo "VARIANTES   = ${#ACTIVE[@]} active(s) (match_variant=$MV) :"
        local a; for a in "${ACTIVE[@]}"; do echo "                - $a"; done
        [ ${#ACTIVE[@]} -le 1 ] || echo "              ATTENTION : plusieurs variables changent à la fois (résultat non attribuable à une seule)"
    fi
    echo "0x06        = token-less 0x97 o : matchFlags $([ $((MV & 4)) = 4 ] && echo 0x01 || echo 0x00), +0x04 $([ $((MV & 1)) = 1 ] && echo 1 || echo 0), uid $([ $((MV & 2)) = 2 ] && echo 0xffffffff || echo 0x1f5), acmLen 0"
    echo "passe       = 0x23 0x06 [DOIGT] 0x65 0x07 $([ $((MV & 8)) = 8 ] || printf '0x28 ')0x09 0x0b"
    if [ "$KEYBAG_CHAIN" = 1 ]; then
        echo "chaîne C    = $HVCAP/ool : ${CHAIN_SEQ[*]} (TAG ${CHAIN_TAG[*]}, longueurs ${CHAIN_LEN[*]}) ; sep.log ${WANT_SEPLOG_SHA:0:8}"
        sed 's/^/              /' <<<"$CHAIN_CHECK"
    fi
    echo "insmod      = $INSMOD_ARGS"
    echo ".ko         = $J5/sep_native.ko sha ${WANT_KO_SHA:0:16}… vermagic $(modinfo -F vermagic "$J5/sep_native.ko" | cut -d' ' -f1)"
}

if [ "$SELFTEST" = 1 ]; then
    echo "=== SELFTEST mk26 : aucun contact SEP, aucun module chargé, aucun fichier écrit ==="
    show
    echo
    echo "séquence qui SERAIT jouée (root, après GO ALBERT, SEP vierge depuis le boot, DOIGT) :"
    echo "  spidev capteur (mesa_ovl) ; insmod sep_native_ovl.ko ; insmod sep_native.ko $INSMOD_ARGS"
    echo "  sepd --store $STORE --os-uuid-file $OS_UUID_FILE --dev /dev/sep_native"
    echo "  sks_setenv run --mediakey-file $MEDIAKEY_BODY --uid $UID_VAL ${CPX_ARGS[*]} ${CHAIN_ARGS[*]} --dev /dev/sep_sks --out-dir <LOG>"
    echo "  sbiod run --upto bit2-match --calib $CALIB --catacomb <LOG>/catacomb-import ${BL_ARGS[*]} ${SBIOD_VAR[*]} --dev /dev/sep_sbio --log <LOG>/sbiod.log"
    echo "  => T0 (2x 0x6d) / T1 (getcap/set_env/[0x32], AVANT le 0x71) / T2 ([0x71])$([ "$KEYBAG_CHAIN" = 1 ] && printf ' / chaîne keybag 5 trames -> LOCKSTATE T3') puis passe de match (doigt)"
    echo "  bornes : 6 s par mot GT attendu (noyau, => Halt), 90 s pour le doigt (sbiod), ${SBIOD_MAX_S} s au total pour sbiod (filet du script)"
    echo "  fin de run : jalons T0..T3, une ligne par SAVE reçu, verdict 0x09, état final, sha256sum -c du store"
    echo "=== SELFTEST OK ==="
    exit 0
fi

# ---- RUN RÉEL (root) --------------------------------------------------------------------------------------------
[ "$(id -u)" = 0 ] || fail "run réel = root requis"
systemctl is-active --quiet sep-touchid 2>/dev/null && fail "service sep-touchid actif"
pgrep -x sepd >/dev/null && fail "un sepd tourne déjà"
pgrep -x sbiod >/dev/null && fail "un sbiod tourne déjà"
lsmod | grep -q "^sep_native " && fail "sep_native déjà chargé (SEP déjà touché depuis ce boot) : reboot d'abord (Albert)"
[ -e /dev/sep_native ] && fail "/dev/sep_native existe déjà"

LOG="$REPO/logs/$(date +%Y%m%d-%H%M%S)_mk26-$TAGNAME"
mkdir -p "$LOG"
CAT_IMPORT_DIR="$LOG/catacomb-import"
mkdir -p "$CAT_IMPORT_DIR"
cp "$STORE_CAT/catacomb_uid_none.bin" "$STORE_CAT/catacomb_uid_501.bin" "$CAT_IMPORT_DIR/"
[ "$(sha_of "$CAT_IMPORT_DIR/catacomb_uid_none.bin")" = "$WANT_CAT_NONE_SHA" ] || fail "staging uid_none corrompu"
[ "$(sha_of "$CAT_IMPORT_DIR/catacomb_uid_501.bin")" = "$WANT_CAT_501_SHA" ] || fail "staging uid_501 corrompu"
{ echo "=== mk26 SAVE différé + chaîne keybag + match (allow_sks=25 xart_save_policy=$XART_SAVE_POLICY) — $(date -Iseconds)"; show; } | tee "$LOG/stores.txt"
( cd "$J5" && sha256sum * ) > "$LOG/binaires.sha256"
BAK="$STORE.avant-mk26-$(date +%Y%m%d-%H%M%S)"; cp -a "$STORE" "$BAK"; echo "copie du store avant run : $BAK" | tee -a "$LOG/stores.txt"

cleanup() { set +e; pkill -x sbiod 2>/dev/null; pkill -x sks_setenv 2>/dev/null; }
trap cleanup EXIT

# --- capteur (spidev) AVANT tout contact SEP — calqué sur mk24 ---
BIOSENSOR=spi@39b108000/biosensor@0
spidev_node() { local d; for d in /sys/bus/spi/devices/*; do case "$(readlink -f "$d/of_node" 2>/dev/null)" in *"$BIOSENSOR") basename "$d"; return 0;; esac; done; return 1; }
if ! spidev_node >/dev/null; then
    cp "$J5/mesa-spi2.dtbo" /lib/firmware/mesa-spi2.dtbo
    insmod "$J5/mesa_ovl.ko"
fi
for i in $(seq 1 300); do spidev_node >/dev/null && break; sleep 0.1; done
DEV=$(spidev_node) || fail "pas de device SPI sur $BIOSENSOR (aucun SEP touché)"
D=/sys/bus/spi/devices/$DEV
[ -e "$D/driver" ] && [ "$(basename "$(readlink -f "$D/driver")")" != spidev ] && fail "$DEV déjà lié à un autre pilote"
echo spidev > "$D/driver_override"
if [ -d /sys/module/spidev ]; then
    [ "$(cat /sys/module/spidev/parameters/bufsiz)" -ge 65536 ] || fail "spidev déjà chargé avec bufsiz < 65536 : reboot"
else
    modprobe spidev bufsiz=65536
fi
[ -e "$D/driver" ] || echo "$DEV" > /sys/bus/spi/drivers/spidev/bind
[ "$(basename "$(readlink -f "$D/driver")")" = spidev ] || fail "$DEV non lié à spidev"
CTRL=$(readlink -f "$D/..")
[ -w "$CTRL/power/control" ] && echo on > "$CTRL/power/control"
echo "capteur : $DEV" | tee -a "$LOG/stores.txt"

# --- SEP ---
cp "$J5/sep-native.dtbo" /lib/firmware/
insmod "$J5/sep_native_ovl.ko"
insmod "$J5/sep_native.ko" $INSMOD_ARGS &
for i in $(seq 1 300); do [ -e /dev/sep_native ] && break; sleep 0.1; done
[ -e /dev/sep_native ] || { journalctl -k -b --no-pager | grep sep_native > "$LOG/kernel.log" 2>/dev/null || true; fail "boot SEPOS/probe échoué (voir $LOG/kernel.log)"; }
"$J5/sepd" --store "$STORE" --os-uuid-file "$OS_UUID_FILE" --dev /dev/sep_native >"$LOG/sepd.log" 2>&1 &
SEPD_PID=$!
# sks_setenv tôt : EAGAIN-attend la chaîne EP 0x12 différée (après les 2 imports 0x6d), puis — variante C — les 5 trames
# de la chaîne keybag que le noyau ne demande qu'APRÈS le 0x71. Les corps de la chaîne ne sont ni affichés ni copiés.
"$J5/sks_setenv" run --mediakey-file "$MEDIAKEY_BODY" --uid "$UID_VAL" "${CPX_ARGS[@]}" "${CHAIN_ARGS[@]}" --dev /dev/sep_sks --out-dir "$LOG" >"$LOG/sks_setenv.log" 2>&1 &
SKS_PID=$!
for i in $(seq 1 600); do [ -e /dev/sep_sbio ] && break; sleep 0.1; done
set +e
"$J5/sbiod" preflight --log "$LOG/sbiod.log" >"$LOG/sbiod_preflight.out" 2>&1
PF=$?
if [ "$PF" -ne 0 ]; then
    echo "sbiod preflight rc=$PF (voir $LOG/sbiod_preflight.out)"
else
    echo
    echo "############################################################"
    echo "#  Quand sbiod affiche 'POSE LE DOIGT' : doigt ENRÔLÉ        #"
    echo "#  (uid 501) sur le capteur, ~2 s. Fenêtre 90 s.            #"
    echo "#  (avant : imports, chaîne EP 0x12, 0x71 — sans doigt)     #"
    echo "############################################################"
    timeout --foreground -s TERM "$SBIOD_MAX_S" "$J5/sbiod" run --upto bit2-match --calib "$CALIB" --catacomb "$CAT_IMPORT_DIR" "${BL_ARGS[@]}" "${SBIOD_VAR[@]}" --dev /dev/sep_sbio --log "$LOG/sbiod.log" 2>&1 | tee "$LOG/sbiod_run.out"
    SBIOD_RC=${PIPESTATUS[0]}
    echo "sbiod rc=$SBIOD_RC"
    [ "$SBIOD_RC" != 124 ] || echo "!!! sbiod arrêté par le filet du script après ${SBIOD_MAX_S} s : le SEP ne répond plus (voir dmesg) — reboot (Albert)"
fi
wait "$SKS_PID" 2>/dev/null; echo "sks_setenv rc=$?"
set -e
sleep 2
journalctl -k -b --no-pager | grep sep_native > "$LOG/kernel.log" 2>/dev/null || true

echo "========================================================"
echo "=== mk26 (xart_save_policy=$XART_SAVE_POLICY match_variant=$MV ; BIT2_STEPS=$BIT2_STEPS : $STEP_TXT) ==="
K="$LOG/kernel.log"
kl() { sed -E 's/^.*kernel: sep_native [^ ]+ //'; }
echo "--- 1. jalons lockState uid 501 (T0 / T1 / T2 / T3) ---"
grep -E "BIT2 T[012]|LOCKSTATE T3" "$K" | kl | sed 's/^/  /' || echo "  aucun jalon (run arrêté avant les imports ?)"
echo "--- 2. détail : notifs lockState, 0x32, 0x71, chaîne keybag ---"
grep -E "BIT2 T[012]|LOCKSTATE T3|TAG 0x01 TYPE 0x[0-9a-f]+ PARAM 0x[0-9a-f]+ DATA 0x000001f5|unwrap_media_key (<|>|: SAUTÉ)|VERDICT sks unwrap_media_key|loadBioLockoutRecord|0x71|chaîne keybag #[0-4] [a-z_]+ (>|<)|VERDICT sks chaîne keybag|CHAÎNE KEYBAG|SAVE xART" "$K" \
    | kl > "$LOG/mk26.log" || true
sed 's/^/  /' "$LOG/mk26.log"
echo "--- 3. SAVE xART : une ligne par SAVE reçu (mot, TAG, sélecteur, longueur déclarée, B13 = longueur + sha8 seulement) ---"
N_DEF=$(grep -c "SAVE xART DIFFÉRÉ #" "$K" || true)
N_ACK=$(grep -c "SAVE acquitté #" "$K" || true)
grep -E "SAVE xART DIFFÉRÉ #|HALTED : SAVE xART reçu" "$K" | kl | sed 's/^/  /' || echo "  aucun SAVE reçu"
echo "  => SAVE reçus et différés : $N_DEF (plafond $MAX_DEFERRED) ; SAVE acquittés : $N_ACK (attendu 0)"
[ "$N_ACK" = 0 ] || echo "  !!! ANOMALIE : un SAVE a été acquitté alors que save_ack=0 — NE PAS relancer, prévenir Albert"
N_AFTER=$(grep -c "reçue APRÈS .* SAVE différé" "$K" || true)
echo "  requêtes 0x13 (FETCH…) reçues et servies APRÈS un SAVE différé : $N_AFTER"
grep -E "^[0-9.]+ < seq [0-9]+ TAG 0x[0-9a-f]+ TYPE 0x0[16] |SAVE .* PERSISTED" "$LOG/sepd.log" >/dev/null 2>&1 \
    && echo "  !!! ANOMALIE : sepd a vu/persisté un SAVE (voir $LOG/sepd.log)" || echo "  sepd : aucun SAVE vu ni persisté (attendu)"
echo "--- 4. sks_setenv (verdicts EP 0x12 : PARAM, longueur, sha8 seulement) ---"
grep -E "VERDICT|CAVIARD|NON affich|media-key|chaîne keybag" "$LOG/sks_setenv.log" | sed 's/^/  /' || true
echo "--- 5. sbiod (0x71, passe de match) ---"
grep -E "VARIANTE|variante|bit2|catacombe|0x06|0x07|0x28|0x09|VERDICT|MATCH|POSE LE DOIGT|STOP" "$LOG/sbiod_run.out" 2>/dev/null | sed 's/^/  /' || true
echo "--- 6. VERDICT 0x09 côté noyau (TAG 0xfc = match_info_t ; TAG 0xff = erreur GT, code à OOL +0x10) ---"
grep -E "sbio < TAG 0xf[0-9a-f] TYPE 0x09 |handleMatch|REFUSÉE, rien envoyé" "$K" | kl | sed 's/^/  /' || true
V09=$(grep -E "sbio < TAG 0xf[0-9a-f] TYPE 0x09 " "$K" | tail -1 | sed -E 's/^.*sbio < TAG (0xf[0-9a-f]) TYPE 0x09 .*$/\1/' || true)
C09=$(grep -E "handleMatch \(0x09\) TAG 0xff : erreur GT code" "$K" | tail -1 | sed -E 's/^.*erreur GT code (0x[0-9a-f]+).*$/\1/' || true)
S09=$(grep -E "handleMatch \(0x09\) terminé, réponse" "$K" | tail -1 | sed -E 's/^.*réponse ([0-9]+) o.*$/\1/' || true)
SENT09=$(grep -c "sbio relais > handleMatch (0x09)" "$K" || true)
echo "--- 7. état final ---"
if grep -q "HALTED :" "$K"; then
    echo "  ÉTAT FINAL : Halted — $(grep "HALTED :" "$K" | head -1 | kl)"
    grep -E "au Halted :" "$K" | kl | sed 's/^/    /' || true
else
    echo "  ÉTAT FINAL : NON Halted (noyau toujours Running à la collecte du journal)"
fi
echo "--- 8. store xART (doit être INCHANGÉ : aucun SAVE n'est remis à sepd, 0 ACK) ---"
STORE_OK=1
if ( cd "$STORE" && sha256sum --quiet -c SHA256SUMS ); then echo "  sha256sum -c $STORE/SHA256SUMS : OK"; else STORE_OK=0; echo "  !!! sha256sum -c $STORE/SHA256SUMS : ÉCHEC — store modifié, NE PAS resservir, prévenir Albert"; fi
if diff -rq -x sepd.log "$BAK" "$STORE" >/dev/null; then echo "  diff -r avec la copie d'avant run ($BAK, hors sepd.log) : identique"; else STORE_OK=0; echo "  !!! diff -r avec $BAK : DIFFÉRENCES"; diff -rq -x sepd.log "$BAK" "$STORE" | sed 's/^/    /' || true; fi
echo "--------------------------------------------------------"
echo "LECTURE (variantes actives = ${ACTIVE[*]:-aucune} ; SAVE différés = $N_DEF) :"
if [ "$SENT09" = 0 ]; then
    if grep -q "SAVE xART DIFFÉRÉ est en attente" "$K"; then
        echo "  (iii) SILENCE sbio AVANT le 0x09 avec un SAVE en attente : le SEP ne sert plus EP 0x08 tant que le SAVE n'est pas acquitté (ou il est muet). Le 0x09 n'a pas été envoyé."
    else
        echo "  0x09 JAMAIS envoyé : lire l'état final ci-dessus (chaîne arrêtée, Halt, doigt non lu, plafond de SAVE…)."
    fi
elif [ "$V09" = 0xfc ] && [ "$S09" = 3234 ]; then
    echo "  (i) 0x09 = TAG 0xfc + match_info_t 0xca2 o : VERDICT OBTENU SANS ACK du SAVE (uid : voir « VERDICT MATCH » de sbiod ci-dessus)."
elif [ "$V09" = 0xff ]; then
    echo "  (ii) 0x09 = TAG 0xff, erreur GT code ${C09:-?} avec lockState T3 ci-dessus et $N_DEF SAVE en attente. Code 1 = inchangé ; autre = nouveau code à noter."
elif [ -z "$V09" ]; then
    echo "  (iii) 0x09 envoyé, AUCUNE réponse : le SEP ne répond plus sur sbio (SAVE en attente : $N_DEF) => il attend probablement l'ACK."
else
    echo "  0x09 = TAG ${V09}, réponse ${S09:-?} o : forme inattendue, lire le bloc 6."
fi
[ "$N_DEF" -le 1 ] || echo "  (iv) $N_DEF SAVE reçus : comparer mots et sha8 du bloc 3 (identiques = ré-émission ; différents = nouveaux scellés ; sélecteur …0103 login / …0007 user)."
[ "$KEYBAG_CHAIN" = 0 ] || echo "  chaîne C : LOCKSTATE T3 attendu PARAM 0x02 (0x0228) ; chaîne arrêtée => passe refusée par le noyau."
if [ "$STORE_OK" = 1 ] && [ "$N_ACK" = 0 ]; then
    echo "RAPPEL : 0 ACK, store INCHANGÉ (sha256sum -c OK, identique à la copie d'avant run) => époque $STORE non avancée par ce run."
else
    echo "!!! ATTENTION : store modifié ou SAVE acquitté (blocs 3 et 8) — ne pas resservir cette époque sans analyse."
fi
echo "journaux : $LOG (sepd pid $SEPD_PID). SEP chargé : reboot (Albert) avant tout autre run."
