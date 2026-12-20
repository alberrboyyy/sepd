#!/usr/bin/env bash
# pending/mk29_reduced_go.sh — mk28 RÉDUIT (`.ko` et sks_setenv ~/kbuild/mk29 ; sepd, sbiod, overlays = binaires mk28).
#   Même séquence SEP que mk28 (02:38, 3 matchs dans une session), à DEUX changements près :
#     1. SANS 0x32 unwrap_media_key : bit2_steps=2 imposé (plus d'option BIT2_STEPS). Prouvé inutile pour lever bit2 (run
#        00:17 : 0x71 → 0x11 sans lui). sks_setenv ne reçoit plus le fichier du corps 0x32 (seule trame EP 0x12 dont la
#        réponse porte une clé) : getcap (TYPE 1), set_env (TYPE 2), puis la chaîne keybag renumérotée TYPE 3..7 (mk28 : 4..8).
#     2. Pauses fixes du noyau remplacées par des attentes sur événement, chacune BORNÉE par l'ancienne durée :
#        - DISCOVERY_SETTLE_MS (3 s)  → fin de la découverte de boot : xarm annoncé + CNTL spontané 0x10 (83/83 boots) ;
#        - SBIO_QUIET_MS (2 s)        → 1 s de calme 0x13 une fois sks (EP 0x12) annoncé (dernière annonce de la rafale de
#                                       boot ; plus grand écart vu ensuite 0,39 s) ; sans cette annonce, 2 s comme avant ;
#        - SBIO_LISTEN_MS (6 s)       → sortie dès `< fc 0x73` (68/68 : plus rien sur 0x08 ensuite) ;
#        - BIT2_SETTLE_MS (0,5 s ×4)  → T0 : 2e notif lockState uid 501 ; T1 : aucune attente (sans 0x32 rien n'est
#                                       attendu ; T1 reste lu AVANT d'admettre le 0x71) ; T2 : 1re notif après le 0x71 ;
#                                       T3 : notif PARAM 0x02 (0x0228).
#     Inchangés : 2 passes d'init capteur, calibration 0x5b, catacombe uid none + 501, 0x28, chaîne keybag complète,
#     fin de passe macOS, 0x70 par passe, SAVE acquittés après 0x02xx, MAX_REFUS, PASSES.
#
# BUT : vérifier que la séquence réduite rend toujours le verdict (uid 0x1f5), et mesurer le gain (mk28 : ~16-17 s de
#   l'insmod au 1er verdict, dont ~12,5 s de pauses fixes ; attendu ~4-5 s + le doigt). Bloc « 0. DURÉES » en fin de run.
#
# RISQUE : ÉCRITURE xART comme mk27/mk28 (l'époque avance, ~3 SAVE au login + 2 par passe). JAMAIS JOUÉ sur matériel :
#   (a) chaîne keybag sans 0x32 (TYPE 3..7) ; (b) 0x13 ouvert ~2,5 s plus tôt ; (c) 0x73 1 s plus tôt après la rafale de
#   boot ; (d) relais sbio ouvert dès `< fc 0x73` ; (e) 0x71 rendu à sbiod sans attendre la fin de la chaîne keybag (la
#   porte de match du noyau attend toujours cette fin) → le 0x23 peut tomber pendant la rafale xART de login (vu une
#   fois à 02:03 sans dommage). Échecs attendus et leur place : découverte / 0x73 (rien d'acquitté, gratuit) ; chaîne
#   keybag PARAM ≠ 0 ou pas de 0x0228 (gratuit : pas de SAVE acquitté) ; 0x09 TAG 0xff / uid 0xffffffff (1 refus compté).
#   => 1er run = GO ALBERT. Fail-closed partout ; doigt et reboot = Albert. LIGNE ROUGE SECRET : aucune réponse EP 0x12,
#   aucun contenu de SAVE / HRLB ; match_info_t = uid + sha256/8.
#
# RÉSULTAT ATTENDU : (i) N verdicts uid 0x1f5 comme mk28 ET bloc « 0. DURÉES » ≈ 4-5 s hors doigt => réduction validée ;
#   (ii) LOCKSTATE T3 ≠ 0x0228 ou trame de chaîne PARAM ≠ 0 => le 0x32 (ou son TYPE 3) comptait : refaire avec mk28 ;
#   (iii) arrêt avant le 0x73 / sbio MUET / Halt à la découverte => une des attentes sur événement : lire le bloc
#   « attentes » (événement reçu ou borne atteinte) ; (iv) verdict refusé => noter, run de référence mk28 avant toute suite.
#
# Usage :
#   SELFTEST (ne touche RIEN, n'écrit rien, ne crée PAS le store de travail) :
#       FROM_STORE=/home/albert/Desktop/sep-touchid/state/store-linux-<dernier> pending/mk29_reduced_go.sh --selftest
#   RÉEL (root, APRÈS go Albert, SEP vierge depuis le boot, doigt enrôlé prêt) :
#       sudo env FROM_STORE=/home/albert/Desktop/sep-touchid/state/store-linux-<dernier> pending/mk29_reduced_go.sh
#   Options (env) : FROM_STORE=<state/store-linux-…> OBLIGATOIRE (recopié, jamais écrit) ; PASSES=1..8 (défaut 3) ;
#   MAX_REFUS=1..4 (défaut 1) ; INTERPASS=macos|mk27 (défaut macos) ; SENSOR_STOP=41|30 (défaut 41) ; PASS_WINDOW=10..120 s
#   (défaut 60) ; et celles de mk27/mk28 (PLAY_70, KEYBAG_CHAIN, M06_*, MATCH_SKIP_28), inchangées. Plus de BIT2_STEPS.
set -euo pipefail

REPO=/home/albert/Desktop/sep-touchid
J5=${J5:-/home/albert/kbuild/mk29}
WANT_KO_SHA=${J5_KO_SHA:-8c618c2e541c4bab82368bb006a5adba8116aa955f529ba068bc17c2d5cd585e}
BIT2_STEPS_ASKED=${BIT2_STEPS:-2}
BIT2_STEPS=2   # mk29 : 0x71 seul, PAS de 0x32 (non réglable ; pour le 0x32, utiliser mk28)
UID_VAL=${UID_VAL:-501}
CPX=${CPX:-}   # vide = sks_setenv lit l'ADT (absent -> 0, comme mk24) ; macOS envoie 2 (hv_bit2 §4)

# ---- mk27 : SAVE acquittés (policy 2, non réglable ici : pour 0/1 utiliser mk26) ; variantes A/B de mk25 désactivées -----
XART_SAVE_POLICY=2
PLAY_70=${PLAY_70:-1}
FROM_STORE=${FROM_STORE:-}
# ---- mk28 : boucle de passes ----
PASSES=${PASSES:-3}
MAX_REFUS=${MAX_REFUS:-1}
INTERPASS=${INTERPASS:-macos}
SENSOR_STOP=${SENSOR_STOP:-41}
PASS_WINDOW=${PASS_WINDOW:-60}
M06_POSTPONE=${M06_POSTPONE:-0}
M06_UID=${M06_UID:-1f5}
M06_FLAGS=${M06_FLAGS:-0}
MATCH_SKIP_28=${MATCH_SKIP_28:-0}
KEYBAG_CHAIN=${KEYBAG_CHAIN:-1}
CHAIN_Y=${CHAIN_Y:-}   # vide = u64 @0x58 tel que macOS (valeur de la capture) ; sinon valeur imposée (ex. 1), non nulle

STORE_BHV=$REPO/state/store-bhv                   # époque B_hv : RÉFÉRENCE, jamais écrite par ce script
if [ -n "$FROM_STORE" ]; then SRC_STORE=$(readlink -f "$FROM_STORE"); else SRC_STORE=$STORE_BHV; fi
STORE=$SRC_STORE                                  # source (lecture seule). sepd tourne sur $WORK, créé au run réel seulement.
OS_UUID_FILE=$STORE/os_uuid
WANT_OS_UUID=375ac68e71094f35a7ec8706c6a59c03
WANT_M1_SHA=70e938bd602470c2342cd3fd956bb74e3f02658fca814aecc969783828a31371
WANT_M2_SHA=f6d6f5fd1b1beb4d8ecbfac77e49cb7576dd8a800059261db8d3a5882d0a8859
STORE_CAT=$REPO/state/catacomb-bhv
WANT_CAT_NONE_SHA=d8403efc09fa5600ff1d97254dfa65e63b8dc6c98b0c6cdf4b48a6a3115d2297
WANT_CAT_501_SHA=93004f60013c6f136fdb3983ddec210048d4325332f9b519ee9110452412f4bd
WANT_BIOLOCKOUT_SHA=22b758ffd7d37d3c658ee3bc1571b4e2671f10ce1abc86c1c37c0c29bcbd2a6f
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
[ $# -eq 0 ] || { echo "usage: FROM_STORE=<state/store-linux-…> $0 [--selftest]"; exit 64; }
fail() { echo "REFUS (fail-closed) : $*" >&2; exit 1; }
# mk28/mk29 : FROM_STORE obligatoire (store-bhv est périmé depuis le 2026-12-20 ; on repart toujours du DERNIER store de travail).
[ -n "$FROM_STORE" ] || fail "FROM_STORE=<$REPO/state/store-linux-<horodatage>> est obligatoire (le dernier store de travail scellé ; voir docs/ETAT.md)"
[ -d "$FROM_STORE" ] || fail "FROM_STORE=$FROM_STORE : dossier absent"
sha_of() { sha256sum "$1" | cut -d' ' -f1; }
hex_at() { od -An -tx1 -j "$2" -N "$3" "$1" | tr -d ' \n'; }

# ---- variantes -> match_variant (bits) + options sbiod. Chaque variable n'admet QUE sa valeur mk24 ou sa variante. ----
MV=0; ACTIVE=(); SBIOD_VAR=()
case "$M06_POSTPONE" in 0) ;; 1) MV=$((MV | 1)); ACTIVE+=("A:M06_POSTPONE=1 (+0x04 = 1)"); SBIOD_VAR+=(--m06-postpone 1) ;; *) fail "M06_POSTPONE=$M06_POSTPONE (0 ou 1)" ;; esac
case "${M06_UID,,}" in 1f5|0x1f5) ;; ffffffff|0xffffffff) MV=$((MV | 2)); ACTIVE+=("A:M06_UID=ffffffff (+0x67 = 0xffffffff)"); SBIOD_VAR+=(--m06-uid ffffffff) ;; *) fail "M06_UID=$M06_UID (1f5 ou ffffffff)" ;; esac
case "${M06_FLAGS,,}" in 0|0x0|0x00) ;; 1|0x1|0x01) MV=$((MV | 4)); ACTIVE+=("A:M06_FLAGS=0x01 (matchFlags ForUnlock)"); SBIOD_VAR+=(--m06-flags 1) ;; *) fail "M06_FLAGS=$M06_FLAGS (0 ou 0x01 ; tout autre bit, dont bit3 ForCredentialSet, est interdit)" ;; esac
case "$MATCH_SKIP_28" in 0) ;; 1) MV=$((MV | 8)); ACTIVE+=("B:MATCH_SKIP_28=1 (passe sans 0x28)"); SBIOD_VAR+=(--skip-28 1) ;; *) fail "MATCH_SKIP_28=$MATCH_SKIP_28 (0 ou 1)" ;; esac
case "$KEYBAG_CHAIN" in 0) ;; 1) MV=$((MV | 16)); ACTIVE+=("C:KEYBAG_CHAIN=1 (0x03 0x0d 0x05 0x04 0x18 sur EP 0x12 après le 0x71)") ;; *) fail "KEYBAG_CHAIN=$KEYBAG_CHAIN (0 ou 1)" ;; esac
case "$PLAY_70" in 0) ;; 1) MV=$((MV | 32)) ;; *) fail "PLAY_70=$PLAY_70 (0 ou 1)" ;; esac
case "$PASSES" in 1|2|3|4|5|6|7|8) ;; *) fail "PASSES=$PASSES (1..8)" ;; esac
case "$MAX_REFUS" in 1|2|3|4) ;; *) fail "MAX_REFUS=$MAX_REFUS (1..4 ; 5 refus verrouillent la biométrie)" ;; esac
case "$INTERPASS" in macos) MV=$((MV | 64)) ;; mk27) ;; *) fail "INTERPASS=$INTERPASS (macos ou mk27)" ;; esac
case "$SENSOR_STOP" in 41|30) ;; *) fail "SENSOR_STOP=$SENSOR_STOP (41 ou 30)" ;; esac
[[ "$PASS_WINDOW" =~ ^[0-9]+$ ]] && [ "$PASS_WINDOW" -ge 10 ] && [ "$PASS_WINDOW" -le 120 ] || fail "PASS_WINDOW=$PASS_WINDOW (10..120 s)"
PASS_ARGS=(--passes "$PASSES" --max-refus "$MAX_REFUS" --interpass "$INTERPASS" --sensor-stop "$SENSOR_STOP" --pass-window "$PASS_WINDOW")
[ $((MV & 5)) -ne 5 ] || fail "M06_POSTPONE=1 et M06_FLAGS=0x01 sont exclusifs (le kext ne pose +0x04 que si matchFlags & 0x109 == 0)"
[ -z "$CHAIN_Y" ] || { [ "$KEYBAG_CHAIN" = 1 ] || fail "CHAIN_Y sans KEYBAG_CHAIN=1"; [[ "$CHAIN_Y" =~ ^(0x[0-9a-fA-F]+|[0-9]+)$ ]] || fail "CHAIN_Y=$CHAIN_Y non numérique"; [ $((CHAIN_Y)) -ne 0 ] || fail "CHAIN_Y=0 interdit (0 => -11 BadArgument)"; }

INSMOD_ARGS="allow_boot=1 allow_xart=1 allow_xart_save_ack=1 allow_sbio=1 allow_sbio_relay=1 sbio_open=1 allow_sbio_params=3 allow_sbio_bio=0 allow_catacomb=1 allow_sbio_match=1 allow_sks=25 bit2_steps=$BIT2_STEPS match_variant=$MV xart_save_policy=$XART_SAVE_POLICY match_passes=$PASSES"

# ---- validation (AUCUN contact SEP, AUCUNE écriture) ---------------------------------------------------------------
[ "$BIT2_STEPS_ASKED" = 2 ] || fail "BIT2_STEPS=$BIT2_STEPS_ASKED : mk29 joue 2 seulement (sans 0x32) ; pour le 0x32, pending/mk28_multipass_go.sh"
case " $INSMOD_ARGS " in *" bit2_steps=2 "*) ;; *) fail "bit2_steps != 2 dans INSMOD_ARGS" ;; esac
# mk27 = save_ack=1 + xart_save_policy=2 + allow_sks=25, les trois ensemble (le .ko refuse toute autre combinaison).
case " $INSMOD_ARGS " in *" allow_xart_save_ack=1 "*) ;; *) fail "allow_xart_save_ack != 1 dans INSMOD_ARGS" ;; esac
case " $INSMOD_ARGS " in *" xart_save_policy=2 "*) ;; *) fail "xart_save_policy != 2 dans INSMOD_ARGS" ;; esac
case " $INSMOD_ARGS " in *" allow_sks=25 "*) ;; *) fail "allow_sks != 25 dans INSMOD_ARGS" ;; esac
case " $INSMOD_ARGS " in *" match_passes=$PASSES "*) ;; *) fail "match_passes != $PASSES dans INSMOD_ARGS" ;; esac
[ -z "$CPX" ] || [[ "$CPX" =~ ^[0-9]+$ ]] || fail "CPX=$CPX non numérique"
[ -d "$STORE" ] || fail "store source $STORE absent"
[ "$(readlink -f "$STORE")" = "$STORE" ] || fail "store source $STORE est un lien"
case "$STORE" in /var/lib/sepd|/var/lib/sepd/*|*sepd-run*) fail "store xART interdit (service sepd)" ;; esac
if [ -n "$FROM_STORE" ]; then
    case "$STORE" in "$REPO"/state/store-linux-[0-9]*) ;; *) fail "FROM_STORE doit être un $REPO/state/store-linux-<horodatage> (reçu : $STORE)" ;; esac
fi
# Garde-fou : dès qu'un store de travail existe, store-bhv est probablement PÉRIMÉ (époque avancée). Le resservir ferait
# re-sceller le SEP. Repartir du store de travail (FROM_STORE=…), ou FORCE_FROM_BHV=1 si le run précédent n'a acquitté AUCUN SAVE.
PREV_WORK=$(ls -d "$REPO"/state/store-linux-[0-9]* 2>/dev/null | sort | tail -1 || true)
STALE_WARN=""
if [ -z "$FROM_STORE" ] && [ -n "$PREV_WORK" ] && [ "${FORCE_FROM_BHV:-0}" != 1 ]; then
    STALE_WARN="un store de travail existe déjà ($PREV_WORK) : store-bhv est probablement périmé. Relancer avec FROM_STORE=$PREV_WORK (ou FORCE_FROM_BHV=1 si ce run n'a acquitté aucun SAVE)"
fi

BL_SERVE=$REPO/state/catacomb-bhv/biolockout.bin   # enregistrement HRLB du 0x71 ; remplacé par celui du run précédent si FROM_STORE en a un
validate_xart() {
    [ -s "$STORE/SHA256SUMS" ] || fail "$STORE/SHA256SUMS absent"
    ( cd "$STORE" && sha256sum --quiet -c SHA256SUMS ) || fail "SHA256SUMS de $STORE : un fichier ne correspond pas (store modifié après son scellement ?)"
    [ -s "$STORE/master_1.bin" ] && [ -s "$STORE/master_2.bin" ] || fail "masters absents de $STORE"
    if [ -z "$FROM_STORE" ]; then
        ls "$STORE"/locker_save_*.bin >/dev/null 2>&1 && fail "store-bhv contient des locker_save_*.bin (il a été écrit ?)"
        [ "$(ls "$STORE"/*.bin 2>/dev/null | wc -l)" -eq 11 ] || fail "11 .bin attendus dans $STORE (2 masters + 9 lockers)"
        [ "$(sha_of "$STORE/master_1.bin")" = "$WANT_M1_SHA" ] || fail "master_1.bin : sha != $WANT_M1_SHA"
        [ "$(sha_of "$STORE/master_2.bin")" = "$WANT_M2_SHA" ] || fail "master_2.bin : sha != $WANT_M2_SHA"
    else
        [ -s "$STORE/PROVENANCE.txt" ] || fail "FROM_STORE sans PROVENANCE.txt (pas un store de travail mk27)"
        grep -q "^scellé : " "$STORE/PROVENANCE.txt" || fail "FROM_STORE non scellé (le run précédent ne s'est pas terminé proprement : lire son PROVENANCE.txt et son sepd.log)"
        if [ -e "$STORE/biolockout_after.bin" ]; then BL_SERVE=$STORE/biolockout_after.bin; fi
    fi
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
    [ "$(stat -c %s "$BL_SERVE")" = 105 ] || fail "$BL_SERVE : taille != 105"
    [ "$(hex_at "$BL_SERVE" 0 4)" = 48524c42 ] || fail "$BL_SERVE : magic HRLB absent"
    [ "$(hex_at "$BL_SERVE" 4 4)" = 01000000 ] || fail "$BL_SERVE : version (+4) != 1"
}
validate_bins() {
    for b in sep_native.ko sep_native_ovl.ko sep-native.dtbo mesa_ovl.ko mesa-spi2.dtbo sepd sbiod sks_setenv calib_c12.bin SHA256SUMS.mk29; do
        [ -e "$J5/$b" ] || fail "$J5/$b absent"
    done
    ( cd "$J5" && sha256sum --quiet -c SHA256SUMS.mk29 ) || fail "SHA256SUMS.mk29 : un binaire de $J5 ne correspond pas"
    [ "$(sha_of "$J5/sep_native.ko")" = "$WANT_KO_SHA" ] || fail "sep_native.ko : sha != $WANT_KO_SHA"
    [ "$(sha_of "$CALIB")" = "$WANT_CALIB_SHA" ] || fail "calibration : sha != $WANT_CALIB_SHA"
    [ "$(sha_of "$J5/mesa-spi2.dtbo")" = "$WANT_MESADTBO" ] || fail "mesa-spi2.dtbo : sha"
    local p; p=$(modinfo -F parm "$J5/sep_native.ko")
    for k in allow_sks allow_xart_save_ack allow_catacomb allow_sbio_match bit2_steps match_variant xart_save_policy match_passes; do
        grep -q "^$k:" <<<"$p" || fail "sep_native.ko sans paramètre $k"
    done
    grep -q "^xart_save_policy:.*2 = ACKNOWLEDGE" <<<"$p" || fail "sep_native.ko : xart_save_policy sans la valeur 2 (pas un .ko mk27)"
    local vm; vm=$(modinfo -F vermagic "$J5/sep_native.ko" | cut -d' ' -f1)
    [ "$vm" = "$(uname -r)" ] || fail "vermagic $vm != noyau $(uname -r)"
    local u; u=$("$J5/sbiod" 2>&1 || true)
    grep -q "bit2-match" <<<"$u" || fail "sbiod de $J5 ne connaît pas --upto bit2-match"
    grep -q -- "--m06-postpone" <<<"$u" || fail "sbiod de $J5 ne connaît pas les variantes mk25 (--m06-*)"
    grep -q -- "--skip-28" <<<"$u" || fail "sbiod de $J5 ne connaît pas --skip-28"
    grep -q -- "--biolockout-out" <<<"$u" || fail "sbiod de $J5 ne connaît pas --biolockout-out (pas un sbiod mk27)"
    # ligne rouge secret : le caviardage des réponses EP 0x12 doit être compilé dans le .ko ET dans sks_setenv
    grep -aq "0x32 retiré, mk29" "$J5/sks_setenv" || fail "sks_setenv de $J5 ne sait pas jouer la chaîne sans 0x32 (pas un sks_setenv mk29)"
    grep -aq -- "--chain-frame" "$J5/sks_setenv" || fail "sks_setenv de $J5 ne connaît pas --chain-frame"
    grep -aq "CAVIARDÉE" "$J5/sks_setenv" || fail "sks_setenv de $J5 sans caviardage des réponses EP 0x12"
    grep -aq "B12 CAVIARDÉ" "$J5/sep_native.ko" || fail "sep_native.ko sans caviardage des réponses EP 0x12"
    grep -aq "LOCKSTATE T3" "$J5/sep_native.ko" || fail "sep_native.ko sans le jalon LOCKSTATE T3 (pas un .ko mk25+)"
    # mk27 : journal des SAVE, fenêtre d'ACK, verdict, 0x70 — dans le .ko ; persistance + remplacement de locker — dans sepd
    grep -aq "SAVE xART REÇU #" "$J5/sep_native.ko" || fail "sep_native.ko sans le journal des SAVE reçus (pas un .ko mk27)"
    grep -aq "FENÊTRE D'ACK OUVERTE" "$J5/sep_native.ko" || fail "sep_native.ko sans la fenêtre d'ACK (pas un .ko mk27)"
    grep -aq "AVANT lockState uid 501" "$J5/sep_native.ko" || fail "sep_native.ko sans le Halt des SAVE précoces"
    grep -aq "VERDICT 0x09 :" "$J5/sep_native.ko" || fail "sep_native.ko sans le journal du verdict"
    grep -aq "AUCUNE réponse au 0x09 en 60 s" "$J5/sep_native.ko" || fail "sep_native.ko sans l'attente longue du 0x09"
    grep -aq "avant-save" "$J5/sepd" || fail "sepd de $J5 sans le remplacement des lockers sauvés (pas un sepd mk27)"
    grep -aq "PERSISTED" "$J5/sepd" || fail "sepd de $J5 sans persistance des SAVE"
    # mk28 : boucle de passes — porte de la passe suivante et fin de passe dans le .ko, options dans sbiod
    grep -aq "mk28 MULTI-PASSES" "$J5/sep_native.ko" || fail "sep_native.ko sans le mode multi-passes (pas un .ko mk28)"
    grep -aq "REFUSÉE, rien envoyé (pas de Halted)" "$J5/sep_native.ko" || fail "sep_native.ko sans le refus non bloquant de la passe suivante"
    grep -aq "PASSES FERMÉES" "$J5/sep_native.ko" || fail "sep_native.ko sans la fermeture des passes sur lockState"
    grep -aq "0x21 NON émis" "$J5/sep_native.ko" || fail "sep_native.ko sans l'attente de la notification TAG 0x03"
    # mk29 : attentes sur événement (découverte, calme après sks, écoute 0x73, jalons T0..T3)
    grep -aq "découverte de boot : " "$J5/sep_native.ko" || fail "sep_native.ko sans la fin de découverte sur événement (pas un .ko mk29)"
    grep -aq "sbio : écoute close après " "$J5/sep_native.ko" || fail "sep_native.ko sans la fin d'écoute sur < fc 0x73 (pas un .ko mk29)"
    grep -aq " après l'annonce de sks" "$J5/sep_native.ko" || fail "sep_native.ko sans le calme xART après sks (pas un .ko mk29)"
    grep -aq "événement reçu" "$J5/sep_native.ko" || fail "sep_native.ko sans les jalons T0..T3 sur événement (pas un .ko mk29)"
    grep -q -- "--passes" <<<"$u" || fail "sbiod de $J5 ne connaît pas --passes (pas un sbiod mk28)"
    grep -q -- "--max-refus" <<<"$u" || fail "sbiod de $J5 ne connaît pas --max-refus"
    grep -q -- "--interpass" <<<"$u" || fail "sbiod de $J5 ne connaît pas --interpass"
    grep -q -- "--sensor-stop" <<<"$u" || fail "sbiod de $J5 ne connaît pas --sensor-stop"
    grep -aq "contenu NON journalisé" "$J5/sbiod" || fail "sbiod de $J5 sans caviardage du match_info_t / HRLB"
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
validate_xart; validate_catacomb; validate_bins
CHAIN_CHECK=""
[ "$KEYBAG_CHAIN" = 0 ] || validate_chain

STEP_TXT="0x32=$([ $((BIT2_STEPS & 1)) = 1 ] && echo OUI || echo non) 0x71=$([ $((BIT2_STEPS & 2)) = 2 ] && echo OUI || echo non)"
BL_ARGS=(); [ $((BIT2_STEPS & 2)) = 2 ] && BL_ARGS=(--biolockout "$BL_SERVE")
CPX_ARGS=(); [ -n "$CPX" ] && CPX_ARGS=(--cpx "$CPX")
SBIOD_MAX_S=${SBIOD_MAX_S:-$((540 + 150 * PASSES))}   # filet : chaque attente est bornée (noyau 6 s/mot, 60 s pour 0x09 et 0x70, doigt 90 s)
TAGNAME=reduced-p${PASSES}-${INTERPASS}-$( { [ "$M06_POSTPONE" = 1 ] && printf 'pp'; [ $((MV & 2)) = 2 ] && printf 'uidany'; [ $((MV & 4)) = 4 ] && printf 'fu'; [ "$MATCH_SKIP_28" = 1 ] && printf 'no28'; [ "$KEYBAG_CHAIN" = 1 ] && printf 'kbchain' || printf 'nochain'; true; } )

show() {
    echo "store SOURCE = $STORE (os_uuid $WANT_OS_UUID, masters $(sha_of "$STORE/master_1.bin" | cut -c1-8)/$(sha_of "$STORE/master_2.bin" | cut -c1-8)) ; LECTURE SEULE, recopié"
    echo "store TRAVAIL= $REPO/state/store-linux-<horodatage>/ (créé au run réel seulement) ; sepd y persiste chaque SAVE AVANT l'ACK"
    echo "SAVE xART    = ACQUITTÉS (allow_xart_save_ack=1 xart_save_policy=2), seulement APRÈS lockState uid 501 = 0x02xx ; avant => Halt sans ACK ; budget $([ "$PASSES" = 1 ] && echo 48 || echo $((8 + 4 * PASSES))) (attendu : 3 + 2 par passe)"
    echo "PASSES       = $PASSES (match_passes=$PASSES) ; arrêt après $MAX_REFUS refus ; fenêtre du doigt 90 s (1re) puis $PASS_WINDOW s"
    echo "fin de passe = INTERPASS=$INTERPASS : $([ "$INTERPASS" = macos ] && echo '0x1f 0x22 [0x0b si match] 0x70 [0x21 si notif TAG 0x03] ; 0x0b final après un refus' || echo '0x0b 0x70') ; 0x70 après CHAQUE passe (macOS 68/68)"
    echo "capteur      = entre deux poses : trame 0x$SENSOR_STOP ($([ "$SENSOR_STOP" = 41 ] && echo 'attend le lever du doigt' || echo 'repos immédiat')), images en attente lues et jetées, repos 0x00, puis 0x40"
    echo "catacombe    = $STORE_CAT (uid_none ${WANT_CAT_NONE_SHA:0:8}, uid_501 ${WANT_CAT_501_SHA:0:8}) ; HRLB du 0x71 = $BL_SERVE ($(sha_of "$BL_SERVE" | cut -c1-8))"
    echo "0x32         = RETIRÉ (mk29) : aucun corps media-key lu, sks_setenv = getcap, set_env, puis les 5 trames (TYPE 3..7)"
    echo "attentes     = sur événement, bornées par les anciennes pauses : découverte (xarm + CNTL 0x10, 3 s), calme 0x13 (1 s après sks, sinon 2 s), écoute 0x73 (< fc 0x73, 6 s), T0/T2/T3 (notif lockState, 0,5 s), T1 sans attente"
    echo "étapes       = BIT2_STEPS=$BIT2_STEPS ($STEP_TXT)${CPX:+ ; cpx=$CPX}"
    if [ ${#ACTIVE[@]} -eq 0 ]; then
        echo "VARIANTES    = AUCUNE"
    else
        echo "VARIANTES    = ${#ACTIVE[@]} active(s) (match_variant=$MV) :"
        local a; for a in "${ACTIVE[@]}"; do echo "                - $a"; done
    fi
    echo "0x06         = token-less 0x97 o : matchFlags $([ $((MV & 4)) = 4 ] && echo 0x01 || echo 0x00), +0x04 $([ $((MV & 1)) = 1 ] && echo 1 || echo 0), uid $([ $((MV & 2)) = 2 ] && echo 0xffffffff || echo 0x1f5), acmLen 0"
    echo "passe        = [DOIGT] 0x23 0x06 0x65 0x07 $([ $((MV & 8)) = 8 ] || printf '0x28 ')0x09 (verdict, attente 60 s/mot) puis la fin de passe ; HRLB du dernier 0x70 -> biolockout_after.bin"
    if [ "$KEYBAG_CHAIN" = 1 ]; then
        echo "chaîne C     = $HVCAP/ool : ${CHAIN_SEQ[*]} (TAG ${CHAIN_TAG[*]}, longueurs ${CHAIN_LEN[*]}) ; sep.log ${WANT_SEPLOG_SHA:0:8}"
        sed 's/^/               /' <<<"$CHAIN_CHECK"
    else
        echo "chaîne C     = DÉSACTIVÉE : sans elle lockState n'atteint pas 0x02xx => tout SAVE sera refusé (Halt sans ACK)"
    fi
    echo "insmod       = $INSMOD_ARGS"
    echo ".ko          = $J5/sep_native.ko sha ${WANT_KO_SHA:0:16}… vermagic $(modinfo -F vermagic "$J5/sep_native.ko" | cut -d' ' -f1)"
    [ -z "$STALE_WARN" ] || echo "!!! REFUS AU RUN RÉEL : $STALE_WARN"
}

if [ "$SELFTEST" = 1 ]; then
    echo "=== SELFTEST mk29 : aucun contact SEP, aucun module chargé, aucun fichier écrit, store de travail NON créé ==="
    show
    echo
    echo "séquence qui SERAIT jouée (root, après GO ALBERT, SEP vierge depuis le boot, DOIGT) :"
    echo "  sha256sum -c de $STORE ; cp -a (sans sepd.log) vers state/store-linux-<horodatage>/ ; refus si la cible existe"
    echo "  spidev capteur (mesa_ovl) ; insmod sep_native_ovl.ko ; insmod sep_native.ko $INSMOD_ARGS"
    echo "  sepd --store <TRAVAIL> --os-uuid-file <TRAVAIL>/os_uuid --dev /dev/sep_native"
    echo "  sks_setenv run --uid $UID_VAL ${CPX_ARGS[*]} ${CHAIN_ARGS[*]} --dev /dev/sep_sks --out-dir <LOG>"
    echo "  sbiod run --upto bit2-match --calib $CALIB --catacomb <LOG>/catacomb-import ${BL_ARGS[*]} ${SBIOD_VAR[*]}$([ "$PLAY_70" = 1 ] && printf ' --biolockout-out <TRAVAIL>/biolockout_after.bin') ${PASS_ARGS[*]} --dev /dev/sep_sbio --log <LOG>/sbiod.log"
    echo "  => T0 / T1 / T2 / chaîne keybag -> LOCKSTATE T3 0x0228 -> FENÊTRE D'ACK -> SAVE acquittés -> $PASSES × [ doigt -> passe -> VERDICT 0x09 -> fin de passe -> capteur au repos ]"
    echo "  fin de run : calme 0x13, arrêt de sepd, jalons, une ligne par SAVE, UNE LIGNE PAR PASSE, état final, source inchangée, store de travail scellé"
    echo "=== SELFTEST OK ==="
    exit 0
fi

# ---- RUN RÉEL (root) --------------------------------------------------------------------------------------------
[ "$(id -u)" = 0 ] || fail "run réel = root requis"
[ -z "$STALE_WARN" ] || fail "$STALE_WARN"
systemctl is-active --quiet sep-touchid 2>/dev/null && fail "service sep-touchid actif"
pgrep -x sepd >/dev/null && fail "un sepd tourne déjà"
pgrep -x sbiod >/dev/null && fail "un sbiod tourne déjà"
lsmod | grep -q "^sep_native " && fail "sep_native déjà chargé (SEP déjà touché depuis ce boot) : reboot d'abord (Albert)"
[ -e /dev/sep_native ] && fail "/dev/sep_native existe déjà"

TS=$(date +%Y%m%d-%H%M%S)
LOG="$REPO/logs/${TS}_mk29-$TAGNAME"
WORK="$REPO/state/store-linux-$TS"
[ ! -e "$WORK" ] || fail "le store de travail $WORK existe déjà"
[ "$WORK" != "$STORE" ] && [ "$WORK" != "$STORE_BHV" ] || fail "store de travail = store source"
mkdir -p "$LOG"
# Empreinte COMPLÈTE de la source (tous les fichiers, sepd.log compris) : comparée en fin de run.
src_print() { ( cd "$STORE" && find . -maxdepth 1 -type f -printf '%f\n' | sort | xargs -d '\n' sha256sum ); }
src_print > "$LOG/store_source.avant.sha256"
bhv_print() { ( cd "$STORE_BHV" && find . -maxdepth 1 -type f -printf '%f\n' | sort | xargs -d '\n' sha256sum ); }
bhv_print > "$LOG/store_bhv.avant.sha256"
( cd "$STORE" && sha256sum --quiet -c SHA256SUMS ) || fail "SHA256SUMS de la source : échec juste avant la copie"
mkdir "$WORK"
( cd "$STORE" && find . -maxdepth 1 -type f ! -name sepd.log ! -name PROVENANCE.txt ! -name 'SHA256SUMS.*' ! -name biolockout_after.bin ! -name biolockout_served.bin -printf '%f\0' | xargs -0 cp -a -t "$WORK" )
if [ "$BL_SERVE" = "$STORE/biolockout_after.bin" ]; then cp -a "$BL_SERVE" "$WORK/biolockout_served.bin"; fi
# La copie laisse volontairement de côté biolockout_after.bin (resservi sous le nom biolockout_served.bin) : on retire sa
# ligne de la liste d'empreintes copiée, sinon la vérification échoue toujours en mode FROM_STORE (bug vu le 2026-12-20 01:52).
( cd "$WORK" && grep -vE '  (biolockout_after|biolockout_served)\.bin$' SHA256SUMS > SHA256SUMS.copie && mv SHA256SUMS.copie SHA256SUMS ) || fail "copie du store vers $WORK : liste d'empreintes illisible (rien n'a été envoyé au SEP)"
if [ "$BL_SERVE" = "$STORE/biolockout_after.bin" ]; then
    cmp -s "$BL_SERVE" "$WORK/biolockout_served.bin" || fail "copie de biolockout_after.bin vers $WORK/biolockout_served.bin : différente (rien n'a été envoyé au SEP)"
fi
( cd "$WORK" && sha256sum --quiet -c SHA256SUMS ) || fail "copie du store vers $WORK : sha256sum -c échoue (rien n'a été envoyé au SEP)"
cp -a "$WORK/SHA256SUMS" "$WORK/SHA256SUMS.depart"
{ echo "store de travail mk29 : $WORK"; echo "créé : $(date -Iseconds)"; echo "source : $STORE (sha256 de son SHA256SUMS : $(sha_of "$STORE/SHA256SUMS"))"; echo "journal du run : $LOG"; } > "$WORK/PROVENANCE.txt"
[ ! -e "$WORK/biolockout_after.bin" ] || fail "$WORK/biolockout_after.bin existe déjà"
OS_UUID_FILE=$WORK/os_uuid
CAT_IMPORT_DIR="$LOG/catacomb-import"
mkdir -p "$CAT_IMPORT_DIR"
cp "$STORE_CAT/catacomb_uid_none.bin" "$STORE_CAT/catacomb_uid_501.bin" "$CAT_IMPORT_DIR/"
[ "$(sha_of "$CAT_IMPORT_DIR/catacomb_uid_none.bin")" = "$WANT_CAT_NONE_SHA" ] || fail "staging uid_none corrompu"
[ "$(sha_of "$CAT_IMPORT_DIR/catacomb_uid_501.bin")" = "$WANT_CAT_501_SHA" ] || fail "staging uid_501 corrompu"
{ echo "=== mk29 RÉDUIT (sans 0x32, attentes sur événement) : SAVE acquittés + chaîne keybag + $PASSES passe(s) de match (allow_sks=25 save_ack=1 xart_save_policy=2 match_passes=$PASSES bit2_steps=2) — $(date -Iseconds)"; show; echo "store de travail : $WORK"; } | tee "$LOG/stores.txt"
( cd "$J5" && sha256sum * ) > "$LOG/binaires.sha256"
P70_ARGS=(); [ "$PLAY_70" = 1 ] && P70_ARGS=(--biolockout-out "$WORK/biolockout_after.bin")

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
T_INSMOD=$(date +%s.%N)   # mk29 : origine du bloc « 0. DURÉES » (même horloge que sepd.log / sbiod.log)
echo "$T_INSMOD" > "$LOG/t_insmod"
insmod "$J5/sep_native.ko" $INSMOD_ARGS &
for i in $(seq 1 300); do [ -e /dev/sep_native ] && break; sleep 0.1; done
[ -e /dev/sep_native ] || { journalctl -k -b --no-pager | grep sep_native > "$LOG/kernel.log" 2>/dev/null || true; fail "boot SEPOS/probe échoué (voir $LOG/kernel.log)"; }
"$J5/sepd" --store "$WORK" --os-uuid-file "$OS_UUID_FILE" --dev /dev/sep_native >"$LOG/sepd.log" 2>&1 &
SEPD_PID=$!
# sks_setenv tôt : EAGAIN-attend la chaîne EP 0x12 différée (après les 2 imports 0x6d), puis les 5 trames de la chaîne keybag
# que le noyau ne demande qu'APRÈS le 0x71. Les corps de la chaîne ne sont ni affichés ni copiés.
"$J5/sks_setenv" run --uid "$UID_VAL" "${CPX_ARGS[@]}" "${CHAIN_ARGS[@]}" --dev /dev/sep_sks --out-dir "$LOG" >"$LOG/sks_setenv.log" 2>&1 &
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
    echo "#  À CHAQUE ligne 'PASSE k/$PASSES : pose le doigt' : doigt     #"
    echo "#  ENRÔLÉ (uid 501) sur le capteur, ~2 s, puis RETIRE-le    #"
    echo "#  quand sbiod le demande. $PASSES passe(s) ; arrêt au ${MAX_REFUS}er/e refus.  #"
    echo "#  (5 refus => verrouillage bio : pas de mauvais doigt.)    #"
    echo "############################################################"
    timeout --foreground -s TERM "$SBIOD_MAX_S" "$J5/sbiod" run --upto bit2-match --calib "$CALIB" --catacomb "$CAT_IMPORT_DIR" "${BL_ARGS[@]}" "${SBIOD_VAR[@]}" "${P70_ARGS[@]}" "${PASS_ARGS[@]}" --dev /dev/sep_sbio --log "$LOG/sbiod.log" 2>&1 | tee "$LOG/sbiod_run.out"
    SBIOD_RC=${PIPESTATUS[0]}
    echo "sbiod rc=$SBIOD_RC"
    [ "$SBIOD_RC" != 124 ] || echo "!!! sbiod arrêté par le filet du script après ${SBIOD_MAX_S} s : le SEP ne répond plus (voir dmesg) — reboot (Albert)"
fi
wait "$SKS_PID" 2>/dev/null; echo "sks_setenv rc=$?"
# Calme de l'EP 0x13 avant de sceller : le journal de sepd (dans le store de travail) ne bouge plus pendant 5 s et ne finit
# pas sur une requête sans réponse (max 40 s). Puis arrêt de sepd : un SAVE émis APRÈS ne sera ni acquitté ni persisté, donc
# le store scellé reste l'image de la dernière époque acquittée.
QUIET=0; LASTSZ=-1
for i in $(seq 1 40); do
    SZ=$(stat -c %s "$WORK/sepd.log" 2>/dev/null || echo 0)
    if [ "$SZ" = "$LASTSZ" ] && ! tail -n 1 "$WORK/sepd.log" 2>/dev/null | grep -q " < seq "; then QUIET=$((QUIET + 1)); else QUIET=0; fi
    LASTSZ=$SZ
    [ "$QUIET" -ge 5 ] && break
    kill -0 "$SEPD_PID" 2>/dev/null || break
    sleep 1
done
SEPD_PENDING=0; tail -n 1 "$WORK/sepd.log" 2>/dev/null | grep -q " < seq " && SEPD_PENDING=1
SEPD_ALIVE=0; kill -0 "$SEPD_PID" 2>/dev/null && SEPD_ALIVE=1
kill -TERM "$SEPD_PID" 2>/dev/null; wait "$SEPD_PID" 2>/dev/null
set -e
sleep 1
journalctl -k -b -o short-precise --no-pager | grep sep_native > "$LOG/kernel.log" 2>/dev/null || true
cp "$WORK/sepd.log" "$LOG/sepd_store.log" 2>/dev/null || true

echo "========================================================"
echo "=== mk29 (save_ack=1 xart_save_policy=2 match_variant=$MV match_passes=$PASSES ; INTERPASS=$INTERPASS SENSOR_STOP=$SENSOR_STOP MAX_REFUS=$MAX_REFUS ; BIT2_STEPS=$BIT2_STEPS : $STEP_TXT ; PLAY_70=$PLAY_70) ==="
K="$LOG/kernel.log"
SD="$WORK/sepd.log"
kl() { sed -E 's/^.*kernel: sep_native [^ ]+ //'; }
# ---- 0. DURÉES de l'insmod au 1er verdict (horloge murale commune : date du script, sepd.log, sbiod.log, en ms) ----
SB="$LOG/sbiod.log"
ts_first() { grep -E "$2" "$1" 2>/dev/null | head -1 | cut -d' ' -f1; }
T_INS=$(cat "$LOG/t_insmod" 2>/dev/null || true)
T_X1=$(ts_first "$SD" '^[0-9.]+ > seq 1 ')
T_SB=$(head -1 "$SB" 2>/dev/null | cut -d' ' -f1)
T_XB=$(awk -v lim="${T_SB:-0}" '$2 ~ /^[<>]$/ && $3 == "seq" && (lim == 0 || $1 + 0 < lim + 0) { t = $1 } END { print t }' "$SD" 2>/dev/null)
T_INIT=$(ts_first "$SB" 'VERDICT : 2e passe terminée')
T_CAT=$(ts_first "$SB" 'catacombe : import #1 ACQUITTÉ')
T_71=$(ts_first "$SB" 'bit2 : 0x71 ACQUITTÉ')
T_ARM=$(ts_first "$SB" 'PASSE 1/[0-9]+ : pose le doigt')
T_IMG=$(ts_first "$SB" 'SPI< image ')
T_23=$(ts_first "$SB" 'SEP> 0x23 ')
T_09=$(ts_first "$SB" 'SEP> 0x09 ')
T_V=$(ts_first "$SB" 'SEP< 0x09 ')
dur() { if [ -n "$1" ] && [ -n "$2" ]; then awk -v a="$1" -v b="$2" 'BEGIN { printf "%7.3f s", b - a }'; else printf "      ? s"; fi; }
echo "--- 0. DURÉES (insmod → 1er verdict ; mk27/mk28 : ≈ 16-17 s, dont ≈ 12,5 s de pauses fixes) ---"
echo "  A. insmod → 1er mot xART servi (boot SEPOS + découverte)          : $(dur "$T_INS" "$T_X1")   (mk28 ≈ 3,7 s)"
echo "  B. rafale xART de boot                                            : $(dur "$T_X1" "$T_XB")   (mk28 ≈ 0,8 s)"
echo "  C. fin de rafale → sbiod (calme 0x13 + 0x73 + écoute)             : $(dur "$T_XB" "$T_SB")   (mk28 ≈ 8,2 s)"
echo "  D-F. préflight + 2 passes d'init capteur                          : $(dur "$T_SB" "$T_INIT")   (mk28 ≈ 1,1 s)"
echo "  G. 2 imports catacombe                                            : $(dur "$T_INIT" "$T_CAT")"
echo "  H. EP 0x12 (getcap, set_env) + 0x71 → rendu à sbiod               : $(dur "$T_CAT" "$T_71")   (mk28 ≈ 1,6-2,1 s)"
echo "  I. armement → image prête (DOIGT)                                 : $(dur "$T_ARM" "$T_IMG")"
echo "  J-K. image → 0x23 … 0x09 envoyé (porte : fin de chaîne keybag)    : $(dur "$T_IMG" "$T_09")"
echo "  L. 0x09 → verdict                                                 : $(dur "$T_09" "$T_V")   (mk28 ≈ 0,2 s)"
echo "  TOTAL insmod → 1er verdict                                        : $(dur "$T_INS" "$T_V")"
if [ -n "$T_ARM" ] && [ -n "$T_IMG" ] && [ -n "$T_INS" ] && [ -n "$T_V" ]; then
    echo "  TOTAL hors doigt (moins I)                                        : $(awk -v a="$T_INS" -v b="$T_V" -v c="$T_ARM" -v d="$T_IMG" 'BEGIN { printf "%7.3f s", (b - a) - (d - c) }')"
fi
echo "  attentes sur événement (noyau) :"
grep -E "découverte de boot : |xART calme \(|sbio : écoute close après |attente T[0-3] : " "$K" | kl | sed 's/^/    /' || echo "    aucune ligne (pas un .ko mk29 ?)"
echo "--- 1. jalons lockState uid 501 (T0 / T1 / T2 / T3) et fenêtre d'ACK ---"
grep -E "BIT2 T[012]|LOCKSTATE T3|FENÊTRE D'ACK OUVERTE" "$K" | kl | sed 's/^/  /' || echo "  aucun jalon (run arrêté avant les imports ?)"
echo "--- 2. détail : notifs lockState, 0x32, 0x71, chaîne keybag ---"
grep -E "BIT2 T[012]|LOCKSTATE T3|TAG 0x01 TYPE 0x[0-9a-f]+ PARAM 0x[0-9a-f]+ DATA 0x000001f5|unwrap_media_key (<|>|: SAUTÉ)|VERDICT sks unwrap_media_key|loadBioLockoutRecord|0x71|chaîne keybag #[0-4] [a-z_]+ (>|<)|VERDICT sks chaîne keybag|CHAÎNE KEYBAG|SAVE |FENÊTRE|VERDICT 0x09|0x70|PASSE |PASSES FERMÉES|MULTI-PASSES" "$K" \
    | kl > "$LOG/mk29.log" || true
sed 's/^/  /' "$LOG/mk29.log"
echo "--- 3. SAVE xART : une ligne par SAVE — reçu (noyau) / acquitté (noyau) / persisté (sepd : fichier + sha256). Jamais le contenu ---"
N_RX=$(grep -c "SAVE xART REÇU #" "$K" || true)
N_ACK=$(grep -c "SAVE acquitté #[0-9]* détail" "$K" || true)
N_PERS=$(grep -c "PERSISTED" "$SD" 2>/dev/null || true)
for n in $(seq 1 "$N_RX"); do
    echo "  SAVE #$n"
    grep -E "SAVE xART REÇU #$n :" "$K" | kl | sed -E 's/ ; remis au démon.*$//; s/^/    reçu     : /' || true
    grep -E "SAVE acquitté #$n détail" "$K" | kl | sed -E 's/^SAVE acquitté #[0-9]+ détail : //; s/^/    acquitté : /' || echo "    acquitté : NON"
    grep -E "PERSISTED.*\[SAVE #$n/" "$SD" 2>/dev/null | sed -E 's/^[0-9.]+ > seq [0-9]+ [^:]*: //; s/^/    persisté : /' || echo "    persisté : NON"
done
[ "$N_RX" != 0 ] || echo "  aucun SAVE reçu"
echo "  => reçus $N_RX / acquittés $N_ACK / persistés $N_PERS"
[ "$N_RX" = "$N_ACK" ] && [ "$N_RX" = "$N_PERS" ] || echo "  !!! les trois comptes diffèrent : un SAVE reçu n'a pas été persisté+acquitté (Halt, sepd arrêté, ou SAVE refusé hors fenêtre) — lire les blocs 7 et 8"
grep -E "HALTED : SAVE xART" "$K" | kl | sed 's/^/  /' || true
echo "  autres mots 0x13 servis (TYPE : nombre) : $(grep -E "^[0-9.]+ < seq " "$SD" 2>/dev/null | sed -E 's/^.* TYPE (0x[0-9a-f]+) \(([a-z_?]+)\).*$/\1 \2/' | sort | uniq -c | awk '{printf "%s %s ×%s ; ", $2, $3, $1}')"
grep -E "absent \(SEP\) ack" "$SD" 2>/dev/null | grep -v "DATA 0x00000000" | sed -E 's/^/  0x07 à DATA non nul : /' || true
grep -E "^[0-9.]+ STOP" "$SD" 2>/dev/null | sed 's/^/  !!! sepd : /' || true
echo "  sepd à la fin du run : $([ "$SEPD_ALIVE" = 1 ] && echo "vivant, arrêté par le script après le calme" || echo "DÉJÀ ARRÊTÉ avant la fin (voir STOP ci-dessus)") ; requête 0x13 sans réponse : $([ "$SEPD_PENDING" = 1 ] && echo "OUI (!!!)" || echo non)"
echo "--- 4. sks_setenv (verdicts EP 0x12 : PARAM, longueur, sha8 seulement) ---"
grep -E "VERDICT|CAVIARD|NON affich|media-key|chaîne keybag" "$LOG/sks_setenv.log" | sed 's/^/  /' || true
echo "--- 5. sbiod (0x71, passes de match, fins de passe, capteur) ---"
grep -E "VARIANTE|variante|bit2|catacombe|0x06|0x07 :|0x28 :|0x09|0x70 Save|VERDICT|MULTI-PASSES|PASSE |fin de passe|NON émis|capteur (:|au repos|après fin)|fin de série|STOP" "$LOG/sbiod_run.out" 2>/dev/null | cut -c1-260 | sed 's/^/  /' || true
echo "--- 6. VERDICTS 0x09 (noyau : TAG, longueur, uid +0x00 si 0xca2 o, reste = longueur + sha256/8 ; TAG 0xff = code à OOL +0x10) ---"
grep -E "VERDICT 0x09 :|sbio relais > handleMatch|attente du verdict|SILENCE au 0x09|REFUSÉE, rien envoyé|PASSES FERMÉES|0x21 NON émis|TAG 0xff : erreur GT" "$K" | kl | sed 's/^/  /' || true
VL=$(grep "VERDICT 0x09 :" "$K" | tail -1 | kl || true)
N_VERDICT=$(grep -c "VERDICT 0x09 :" "$K" || true)
N_MATCH=$(grep -c "VERDICT 0x09 :.*MATCH uid 501" "$K" || true)
N_REFUS=$(grep -c "VERDICT 0x09 :.*doigt NON reconnu" "$K" || true)
echo "--- 6bis. PASSES : une ligne par passe (sbiod : doigt, verdict, fin de passe, durée ; noyau : SAVE reçus/acquittés entre le 0x23 de la passe et le suivant) ---"
# SAVE par passe : comptés dans le journal noyau entre deux lignes « PASSE k/N : 0x23 admis » (0 = avant la 1re passe = login).
PASS_SAVES=$(kl < "$K" | awk '
    BEGIN { cur = 0; max = 0 }
    /^PASSE [0-9]+\/[0-9]+ : 0x23 admis/ { split($2, a, "/"); cur = a[1] + 0; if (cur > max) max = cur }
    /SAVE xART REÇU #/ { rx[cur]++ }
    /SAVE acquitté #[0-9]+ détail/ { ack[cur]++ }
    END { for (i = 0; i <= max; i++) printf "%d %d %d\n", i, rx[i] + 0, ack[i] + 0 }' || true)
echo "  avant la 1re passe (login keybag) : SAVE reçus $(awk '$1 == 0 { print $2 }' <<<"$PASS_SAVES") / acquittés $(awk '$1 == 0 { print $3 }' <<<"$PASS_SAVES")"
N_PASS_LINES=0
for k in $(seq 1 "$PASSES"); do
    PL=$(grep -E "^[0-9.]+ PASSE $k/$PASSES : doigt " "$LOG/sbiod_run.out" 2>/dev/null | tail -1 | sed -E 's/^[0-9.]+ //' || true)
    SV=$(awk -v k="$k" '$1 == k { printf "SAVE reçus %d / acquittés %d", $2, $3 }' <<<"$PASS_SAVES")
    if [ -n "$PL" ]; then
        N_PASS_LINES=$((N_PASS_LINES + 1))
        echo "  $PL ; ${SV:-SAVE : passe non vue par le noyau}" | cut -c1-420
    else
        echo "  PASSE $k/$PASSES : NON jouée${SV:+ (noyau : $SV)}"
    fi
done
grep -E "MULTI-PASSES fin :" "$LOG/sbiod_run.out" 2>/dev/null | tail -1 | sed -E 's/^[0-9.]+ /  /' || true
grep -E "PASSE [0-9]+/[0-9]+ REFUSÉE|PASSES FERMÉES" "$K" | kl | sed 's/^/  noyau : /' || true
echo "  => $N_VERDICT réponse(s) au 0x09 : $N_MATCH match, $N_REFUS refus ; $(grep -c "sbio relais > asyncCapture (0x23)" "$K" || true) 0x23 envoyé(s), $(grep -c "sbio relais > saveBioLockoutRecord (0x70)" "$K" || true) 0x70 envoyé(s)"
SENT09=$(grep -c "sbio relais > handleMatch (0x09)" "$K" || true)
echo "  0x70 : $(grep -E "0x70 SaveBioLockoutRecord" "$LOG/sbiod_run.out" 2>/dev/null | tail -1 || true)"
grep -E "SILENCE au 0x70|0x70 SaveBioLockoutRecord REFUSÉ" "$K" | kl | sed 's/^/  /' || true
echo "--- 7. état final ---"
if grep -q "HALTED :" "$K"; then
    echo "  ÉTAT FINAL : Halted — $(grep "HALTED :" "$K" | head -1 | kl)"
    echo "  derniers mots avant le Halted :"
    grep -B6 "HALTED :" "$K" | head -7 | kl | cut -c1-220 | sed 's/^/    /' || true
else
    echo "  ÉTAT FINAL : NON Halted (noyau toujours Running à la collecte du journal)"
fi
echo "--- 8. stores ---"
BHV_OK=1
if ( cd "$STORE_BHV" && sha256sum --quiet -c SHA256SUMS ); then echo "  sha256sum -c $STORE_BHV/SHA256SUMS : OK"; else BHV_OK=0; echo "  !!! sha256sum -c $STORE_BHV/SHA256SUMS : ÉCHEC"; fi
bhv_print > "$LOG/store_bhv.apres.sha256"
if cmp -s "$LOG/store_bhv.avant.sha256" "$LOG/store_bhv.apres.sha256"; then echo "  store-bhv : INCHANGÉ (mêmes fichiers, mêmes sha256, sepd.log compris)"; else BHV_OK=0; echo "  !!! store-bhv A CHANGÉ pendant le run :"; diff "$LOG/store_bhv.avant.sha256" "$LOG/store_bhv.apres.sha256" | sed 's/^/    /' || true; fi
src_print > "$LOG/store_source.apres.sha256"
if cmp -s "$LOG/store_source.avant.sha256" "$LOG/store_source.apres.sha256"; then echo "  store source $STORE : INCHANGÉ"; else BHV_OK=0; echo "  !!! store source $STORE A CHANGÉ :"; diff "$LOG/store_source.avant.sha256" "$LOG/store_source.apres.sha256" | sed 's/^/    /' || true; fi
echo "  store de travail $WORK — fichiers qui diffèrent de $STORE_BHV :"
N_DIFF=0
while IFS= read -r f; do
    a=$(sha_of "$WORK/$f"); b=$([ -f "$STORE_BHV/$f" ] && sha_of "$STORE_BHV/$f" || echo absent)
    if [ "$a" != "$b" ]; then N_DIFF=$((N_DIFF + 1)); echo "    $f : $(stat -c %s "$WORK/$f") o sha256 $a (store-bhv : ${b:0:16})"; fi
done < <(cd "$WORK" && find . -maxdepth 1 -type f ! -name sepd.log ! -name PROVENANCE.txt ! -name 'SHA256SUMS*' -printf '%f\n' | sort)
while IFS= read -r f; do [ -e "$WORK/$f" ] || { N_DIFF=$((N_DIFF + 1)); echo "    $f : ABSENT du store de travail (présent dans store-bhv)"; }; done < <(cd "$STORE_BHV" && find . -maxdepth 1 -type f ! -name sepd.log ! -name 'SHA256SUMS*' -printf '%f\n' | sort)
[ "$N_DIFF" != 0 ] || echo "    aucun (0 SAVE persisté : l'époque n'a pas avancé par ce run)"
# Scellement : nouveau SHA256SUMS du store de travail (blobs servis + os_uuid + HRLB), l'ancien reste en SHA256SUMS.depart.
( cd "$WORK" && find . -maxdepth 1 -type f \( -name '*.bin' -o -name os_uuid \) -printf '%f\n' | sort | xargs -d '\n' sha256sum > SHA256SUMS.nouveau && mv SHA256SUMS.nouveau SHA256SUMS )
[ ! -e "$WORK/biolockout_after.bin.tmp" ] || echo "  !!! $WORK/biolockout_after.bin.tmp présent : sbiod a été interrompu pendant le remplacement du HRLB (biolockout_after.bin = celui de la passe précédente, complet)"
echo "scellé : $(date -Iseconds) ; mk29 $PASSES passe(s) demandée(s), $N_VERDICT réponse(s) au 0x09 ($N_MATCH match, $N_REFUS refus) ; SAVE reçus $N_RX acquittés $N_ACK persistés $N_PERS ; sepd en attente $SEPD_PENDING ; dernier verdict : ${VL:-aucun}" >> "$WORK/PROVENANCE.txt"
sync
echo "  store de travail scellé : $WORK/SHA256SUMS ($(wc -l < "$WORK/SHA256SUMS") fichiers), sha256 $(sha_of "$WORK/SHA256SUMS")"
[ ! -e "$WORK/biolockout_after.bin" ] || echo "  HRLB du DERNIER 0x70 : $WORK/biolockout_after.bin ($(stat -c %s "$WORK/biolockout_after.bin") o, sha256 $(sha_of "$WORK/biolockout_after.bin")) — à servir au 0x71 du boot suivant (FROM_STORE le prend seul)"
echo "--------------------------------------------------------"
echo "LECTURE (PASSES=$PASSES INTERPASS=$INTERPASS SENSOR_STOP=$SENSOR_STOP ; variantes = ${ACTIVE[*]:-aucune} ; SAVE reçus/acquittés/persistés = $N_RX/$N_ACK/$N_PERS) :"
if [ "$N_VERDICT" -ge 2 ]; then
    echo "  (i) $N_VERDICT VERDICTS dans la MÊME session ($N_MATCH match, $N_REFUS refus) : le SEP accepte plusieurs matchs sans reboot avec la fin de passe « $INTERPASS »."
elif [ "$N_VERDICT" = 1 ]; then
    if [ "$PASSES" = 1 ]; then echo "  1 verdict pour 1 passe demandée (comme mk27, avec la fin de passe « $INTERPASS »)."
    else echo "  (ii)/(iii)/(iv) UN seul verdict pour $PASSES passes demandées : lire le bloc 6bis (ligne « MULTI-PASSES fin », refus du noyau) et le bloc 7 (mot du Halt éventuel). Si le 2e 0x23 ou 0x09 est refusé par le SEP : essayer INTERPASS=$([ "$INTERPASS" = macos ] && echo mk27 || echo macos)."; fi
elif [ "$SENT09" = 0 ]; then echo "  0x09 JAMAIS envoyé : lire l'état final (bloc 7) — SAVE hors fenêtre, chaîne arrêtée, doigt non lu, mot 0x13 inconnu…"
else echo "  0x09 envoyé, AUCUN verdict : silence de 60 s ou Halt pendant l'attente — lire les blocs 3 (dernier SAVE) et 7 (dernier mot)."
fi
[ "$N_REFUS" = 0 ] || echo "  ATTENTION : $N_REFUS refus pendant ce run (plus ceux des boots précédents depuis le dernier match) ; 5 refus => verrouillage biométrique."
[ "$KEYBAG_CHAIN" = 0 ] || echo "  chaîne C : LOCKSTATE T3 attendu 0x0228 ; sans lui la fenêtre d'ACK ne s'ouvre pas."
[ "$BHV_OK" = 1 ] && echo "  store-bhv : intact (référence de l'époque B_hv d'AVANT le run)." || echo "  !!! store-bhv ou la source a changé (bloc 8) — prévenir Albert, ne rien resservir."
if [ "$N_ACK" != 0 ]; then
    echo "RAPPEL : $N_ACK SAVE ACQUITTÉS => l'époque a AVANCÉ côté SEP. macOS et l'hyperviseur sont probablement DÉSYNCHRONISÉS (DFU pour"
    echo "  les retrouver, docs/dfu.md). state/store-bhv est PÉRIMÉ. $WORK est désormais"
    echo "  L'UNIQUE copie valable de l'époque : NE PAS le perdre, NE PAS l'éditer. À FAIRE MAINTENANT (Albert) : le dupliquer HORS du Mac"
    echo "  (ex. scp -r $WORK <PC>:… puis sha256sum -c SHA256SUMS sur la copie). Run suivant : reboot, puis"
    echo "  sudo env FROM_STORE=$WORK pending/mk29_reduced_go.sh   (ou pending/mk28_multipass_go.sh)"
else
    echo "RAPPEL : 0 SAVE acquitté => l'époque n'a pas avancé par ce run ; $STORE reste le store valable (supprimer $WORK s'il est identique)."
fi
echo "journaux : $LOG. SEP chargé : reboot (Albert) avant tout autre run."
