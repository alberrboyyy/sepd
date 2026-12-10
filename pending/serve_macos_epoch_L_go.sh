#!/usr/bin/env bash
# BUT : Route B / "verrou 2" (docs/route_b_xart.md §5, docs/reuse_enrolement_index.md Q5 / J30) : servir au SEP natif
#       l'ÉPOQUE xART de macOS (enrôlement Touch ID du 2026-12-10, époque L) extraite du disque en lecture seule, et
#       OBSERVER, SANS poser de doigt, SANS déverrouiller le keybag, si le SEP la CHARGE-ET-L'UTILISE, l'IGNORE en
#       silence (tourne sur un état interne frais), ou la REFUSE (re-seal => Halt). Le signal décisif est sur EP 0x13
#       (les FETCH master/locker que le SEP émet), PAS sur le keystore (getcap/set_env sont des constantes, aucun
#       signal d'époque — reverseur 2026-12-09).
#
# RUN PRINCIPAL (défaut) = PUR allow_xart, le test le plus minimal et décisif du verrou 2 :
#       insmod allow_boot=1 allow_xart=1 allow_xart_save_ack=0 allow_sbio=0.
#       allow_xart_save_ack=0 est LE point : sep_native.rs:2174/2175 => un SAVE xART reçu sans ACK autorisé => HALTED
#       propre (aucun envoi, le compteur scellé N'AVANCE PAS, l'époque L du disque reste intacte). NE JAMAIS mettre
#       allow_xart_save_ack=1 dans ce script.
#
# ADD-ON SBIO (SBIO=1, désactivé par défaut) : bascule les params en allow_boot=1 allow_xart=1 allow_xart_save_ack=0
#       allow_sbio=1 allow_sbio_relay=0 sbio_open=1 allow_sks=3 et lance sks_setenv (handshake sbio nu + getcap/set_env,
#       bénin, pattern J27/J29). Confirme "sbio VIVANT au 0x73" + keystore OK SOUS l'époque macOS. CET ADD-ON
#       N'AJOUTE AUCUN SIGNAL D'ÉPOQUE (getcap/set_env sont des constantes) : juste la confirmation sbio. Le verdict
#       d'acceptation reste jugé sur EP 0x13.
#
# CE QU'ON SERT (store /home/albert/mac-store-L, servi VERBATIM par sepd sur EP 0x13) :
#       master_1.bin (USER-xART, charge seule ; sepd préfixe 0x11 au FETCH), master_2.bin (SEP-xART, idem),
#       9 x locker_<uuid>.bin (PAS locker_save_ : servis VERBATIM au FETCH 0x05, keyés par UUID).
#       os_uuid = apfs-preboot-uuid macOS = volume_group_id System+Data (71d6e897a3724895bcf8f2434c2d8c2d), relu en RO
#       le 2026-12-10 après DFU+ré-enrôlement. Les 11 .bin + os_uuid sont vérifiés contre $STORE/SHA256SUMS
#       (12 entrées). NE TOUCHE PAS /etc/sepd/os_uuid (UUID LINUX du service).
#
# ENDPOINTS TOUCHÉS : 0xFF/0xFE (boot SEPOS), 0x00 (CNTL : SECMODE + tampons), 0x13 (xART, store servi ; SAVE JAMAIS
#       acquitté => Halt). En mode SBIO=1 seulement : 0x08 (UN mot 0x73, handshake nu) + 0x12 (get_capabilities puis
#       set_env, A12 contrôlé par les portes noyau). AUCUN mot à 0x17/0x0a. Pas de relais, pas de bio, pas de 0x03,
#       pas de catacombe (0x6d), pas de create/load/unlock keybag, PAS DE DOIGT.
#
# RISQUE : écriture SEP, CLASSE NEUVE = servir à un SEP natif une époque d'ORIGINE macOS (JAMAIS testé — trou
#       décisif). Effet attendu nul côté scellé : aucun SAVE acquitté (Halt sinon), aucun keybag ouvert, aucun secret,
#       aucun doigt. En mode SBIO=1 : keystore getcap/set_env = classe ÉPROUVÉE (J9b, J27/J29) ; set_env ne stocke
#       rien. Filet : image disque OS alarm_p5.img + backup perso d'Albert + DFU (ipsw) ; macOS SACRIFIABLE (Albert
#       2026-11-22). Power-cycle physique = Albert. Fail-closed partout : la moindre incohérence => exit AVANT tout
#       envoi au SEP.
#
# RÉSULTAT ATTENDU — VERDICT À 3 CAS, CENTRÉ EP 0x13 (l'analyse tranche ; le script classe et journalise) :
#       - ACCEPTÉ-ET-UTILISÉ = 0 SAVE (aucun "SAVE acquitté", aucun "HALTED … SAVE") ET le SEP a FETCH >=1 master
#         (SERVED) + >=1 locker d'un UUID de la liste macOS (SERVED, pas ABSENT) ET annonce EP 0x12 et/ou 0x08.
#       - REFUSÉ = >=1 SAVE-xART (0x01/0x06) => "HALTED … SAVE … allow_xart_save_ack=0" (sep_native.rs:2175). Le
#         script EXTRAIT alors la DERNIÈRE transaction/op avant le Halt (kernel.log + sepd.log) pour départager, au
#         re-run, "notre emballage faux" vs "refus de fraîcheur".
#       - IGNORÉ/INDÉTERMINÉ = 0 SAVE mais PAS de FETCH locker d'un UUID macOS (ABSENT ou non demandés), ou pas
#         d'annonce 0x12/0x08 => le SEP tourne sur un état interne frais, il n'a pas chargé l'époque servie.
#       RÉSERVE (rappelée dans la sortie) : l'acceptation d'une époque d'ORIGINE macOS n'a JAMAIS été testée (trou
#       décisif) ; un REFUSÉ est AMBIGU (emballage vs fraîcheur), départageable via la transaction de divergence loggée.
#
# PRÉPARÉ PAR : session ALARM, 2026-12-10 (dérivé du launcher K, époque L fraîche post-DFU). JAMAIS LANCÉ. 1er run = « go » d'Albert.
#
# Usage :
#   SELFTEST (ne touche RIEN) :                 pending/serve_macos_epoch_L_go.sh --selftest
#   RÉEL pur allow_xart (root, après go) :      pending/serve_macos_epoch_L_go.sh
#   RÉEL avec add-on sbio :                      SBIO=1 pending/serve_macos_epoch_L_go.sh
#   Binaires sous $J5 (défaut /home/albert/kbuild/j5) : sep_native.ko (sha ÉPINGLÉ, overridable J5_KO_SHA),
#   sep_native_ovl.ko, sep-native.dtbo, sepd ; + sks_setenv et le support allow_sks=3 UNIQUEMENT si SBIO=1.
set -euo pipefail

J5=${J5:-/home/albert/kbuild/j5}
# sha du .ko assemblé dans $J5 le 2026-12-09 depuis la source courante (sep_native.rs, vermagic 7.3.7-1-1-ARCH =
# noyau courant), strings-check OK (chaînes "SAVE xART reçu et allow_xart_save_ack=0" / "HALTED :" présentes).
# Build plus récent que l'ancien binaire relu j7a (ff799c11…) : niveaux allow_sks jusqu'à 18, non exercés en run pur.
WANT_KO_SHA=${J5_KO_SHA:-2d350fb5e411cb22f918caa407325308f9c79e27817df8bb4771514b9cf3f456}
STORE=/home/albert/mac-store-L
OS_UUID_FILE="$STORE/os_uuid"
LINUX_SERVICE_UUID=4c494e55580000000000000000000000   # /etc/sepd/os_uuid : NE doit PAS être l'UUID servi ici
REPO=/home/albert/Desktop/sep-touchid
SBIO=${SBIO:-0}

# sha256 ÉPINGLÉS des 2 masters (du brief) — double garde en plus de $STORE/SHA256SUMS.
WANT_M1_SHA=47fb55fdf09e7d31ff5a101a18b50a93435c2819f63e01bb8a9334e055b74f18
WANT_M2_SHA=5e2936cd02b784c4eebc150d5e271702e78552819c78e993d1f9b510b010df89

# DISCRIMINANT EP 0x13. Les UUID de locker sont DEVICE-STABLES : 4 d'entre eux (407e94c4, e01e3b5e, 2438821b,
# 9133c5d5) existent AUSSI dans le store natif /var/lib/sepd-run-20261122-230441 — un FETCH de ceux-là NE PROUVE
# RIEN (identique macOS ou natif). Seuls comptent les 6 UUID présents dans le .gl macOS mais ABSENTS du store natif
# ("macOS-only") : un FETCH SERVED de l'un d'eux prouve que le SEP charge bien l'époque macOS servie.
MACOS_ONLY_UUIDS=(
    9af32c69e0ddb2f7d209280d5edbf51d 8624497a8c2ff2582625a036fab3b8e3 c1de4b219dde7ad3bfd028ff7741809a
    276377ed2009be0562de50954a060ad7 21c3e35af1bfac4c14ae10b3112daa06
)

SELFTEST=0
[ "${1:-}" = "--selftest" ] && { SELFTEST=1; shift; }
[ $# -eq 0 ] || { echo "usage: $0 [--selftest]  (env SBIO=1 pour l'add-on sbio)"; exit 64; }

fail() { echo "REFUS (fail-closed) : $*" >&2; exit 1; }
sha_of() { sha256sum "$1" | cut -d' ' -f1; }

if [ "$SBIO" = 1 ]; then
    INSMOD_ARGS="allow_boot=1 allow_xart=1 allow_xart_save_ack=0 allow_sbio=1 allow_sbio_relay=0 sbio_open=1 allow_sks=3"
    NEED_SKS=1
else
    INSMOD_ARGS="allow_boot=1 allow_xart=1 allow_xart_save_ack=0 allow_sbio=0"
    NEED_SKS=0
fi

# ---- validation du store (commune aux deux modes ; AUCUN contact SEP) -------------------------------------------
REAL_STORE=$(readlink -f "$STORE" 2>/dev/null || echo "$STORE")
[ "$REAL_STORE" = "$STORE" ] || fail "le store se résout ailleurs ($REAL_STORE) : attendu exactement $STORE"
case "$REAL_STORE" in
    /var/lib/sepd|/var/lib/sepd/*|*sepd-run*) fail "store interdit (service sepd) : $REAL_STORE" ;;
esac
[ -d "$STORE" ] || fail "store $STORE absent"

validate_store() {
    ls "$STORE"/locker_save_*.bin >/dev/null 2>&1 && fail "le store contient des locker_save_*.bin : incompatible avec une époque macOS verbatim"
    local n; n=$(ls "$STORE"/*.bin 2>/dev/null | wc -l)
    [ "$n" -eq 11 ] || fail "$n fichier(s) .bin dans le store, 11 attendus (2 masters + 9 lockers)"
    [ -s "$STORE/SHA256SUMS" ] || fail "$STORE/SHA256SUMS absent (manifeste des 11 .bin + os_uuid requis)"
    [ "$(wc -l < "$STORE/SHA256SUMS")" -eq 12 ] || fail "$STORE/SHA256SUMS : 12 entrées attendues (11 .bin + os_uuid)"
    ( cd "$STORE" && sha256sum -c SHA256SUMS >/dev/null ) || fail "SHA256SUMS : un fichier du store ne correspond pas"
    # Double garde sur les masters (sha du brief).
    [ "$(sha_of "$STORE/master_1.bin")" = "$WANT_M1_SHA" ] || fail "master_1.bin : sha256 != $WANT_M1_SHA"
    [ "$(sha_of "$STORE/master_2.bin")" = "$WANT_M2_SHA" ] || fail "master_2.bin : sha256 != $WANT_M2_SHA"
    # os_uuid : 32 hex, et surtout PAS l'UUID LINUX du service.
    [ -s "$OS_UUID_FILE" ] || fail "$OS_UUID_FILE absent/vide"
    local u; u=$(tr -d '[:space:]' < "$OS_UUID_FILE" | tr 'A-F' 'a-f')
    [[ "$u" =~ ^[0-9a-f]{32}$ ]] || fail "$OS_UUID_FILE mal formé ('$u') : 32 hex attendus"
    { [ "$u" != "$LINUX_SERVICE_UUID" ] && [ "$u" != "0" ]; } || fail "os_uuid = UUID LINUX du service ou zéro : pas l'UUID macOS attendu"
    OS_UUID_VALUE=$u
}

show_store() {
    echo "store = $STORE (servi VERBATIM par sepd, EP 0x13) :"
    ls -l "$STORE"/*.bin
    echo "--- SHA256SUMS vérifié (11 .bin + os_uuid) ; os_uuid servi (apfs-preboot-uuid macOS) = $OS_UUID_VALUE ---"
}

# ---- SELFTEST : montre tout, ne touche RIEN ---------------------------------------------------------------------
if [ "$SELFTEST" = 1 ]; then
    echo "=== SELFTEST : aucun contact SEP, aucun module chargé, aucun fichier écrit ==="
    validate_store
    show_store
    echo
    echo "mode = $([ "$SBIO" = 1 ] && echo 'SBIO=1 (add-on sbio)' || echo 'pur allow_xart (défaut)')"
    echo "séquence qui SERAIT jouée (après ovl + dtbo) :"
    echo "  cp \$J5/sep-native.dtbo /lib/firmware/ ; insmod \$J5/sep_native_ovl.ko"
    echo "  insmod \$J5/sep_native.ko $INSMOD_ARGS     (J5=$J5)"
    echo "  \$J5/sepd --store $STORE --os-uuid-file $OS_UUID_FILE --dev /dev/sep_native"
    [ "$NEED_SKS" = 1 ] && echo "  \$J5/sks_setenv run --dev /dev/sep_sks --wait-s 300 --cpx 2 --out-dir <LOG>"
    echo "UUID macOS-only attendus en FETCH locker (SEUL discriminant ACCEPTÉ vs IGNORÉ) : ${MACOS_ONLY_UUIDS[*]}"
    echo "(les 4 UUID device-stables 407e94c4/e01e3b5e/2438821b/9133c5d5 ne comptent PAS : présents aussi côté natif)"
    if [ -f "$J5/sep_native.ko" ]; then
        got=$(sha_of "$J5/sep_native.ko")
        echo "sep_native.ko présent : sha256 $got  (attendu $WANT_KO_SHA)"
        [ "$got" = "$WANT_KO_SHA" ] && echo "  => .ko sha OK" || echo "  => .ko sha NE CORRESPOND PAS (ajuster J5_KO_SHA si build volontairement différent)"
        if [ "$NEED_SKS" = 1 ]; then
            modinfo -F parm "$J5/sep_native.ko" 2>/dev/null | grep -q "^allow_sks:.*3 (J9b)" \
                && echo "  => .ko supporte allow_sks=3 (porte J9b) : OK" \
                || echo "  => ATTENTION : .ko N'ANNONCE PAS allow_sks=3 (J9b) : SBIO=1 refusera ce build"
        fi
    else
        echo "sep_native.ko ABSENT sous $J5 (sera requis au run réel)."
    fi
    [ "$NEED_SKS" = 1 ] && { [ -x "$J5/sks_setenv" ] && echo "sks_setenv présent : sha256 $(sha_of "$J5/sks_setenv")" || echo "sks_setenv ABSENT/non exécutable sous $J5 (requis si SBIO=1)."; }
    echo "=== SELFTEST OK : store cohérent (11 fichiers + os_uuid épinglés). Rien n'a été envoyé au SEP. ==="
    exit 0
fi

# ---- RÉEL : garde-fous matériel + service -----------------------------------------------------------------------
[ "$(id -u)" = 0 ] || fail "à lancer en root"
[ -e /etc/sep-touchid/disabled ] || fail "/etc/sep-touchid/disabled absent : désactiver le service (touch) puis reboot d'abord"
systemctl is-active --quiet sep-touchid 2>/dev/null && fail "service sep-touchid actif : refus"
pgrep -x sepd >/dev/null && fail "un sepd tourne déjà : refus"
lsmod | grep -q "^sep_native " && fail "sep_native déjà chargé (SEP déjà touché depuis ce boot) : power-cycle d'abord"
[ -e /dev/sep_native ] && fail "/dev/sep_native existe déjà : refus"

for b in sep_native.ko sep_native_ovl.ko sep-native.dtbo sepd; do [ -e "$J5/$b" ] || fail "$J5/$b absent"; done
[ "$(sha_of "$J5/sep_native.ko")" = "$WANT_KO_SHA" ] || fail "$J5/sep_native.ko : sha256 != $WANT_KO_SHA (ajuster J5_KO_SHA si build volontairement différent)"
modinfo -F parm "$J5/sep_native.ko" | grep -q "^allow_xart_save_ack:" || fail "$J5/sep_native.ko sans paramètre allow_xart_save_ack"
if [ "$NEED_SKS" = 1 ]; then
    [ -x "$J5/sks_setenv" ] || fail "SBIO=1 : $J5/sks_setenv absent/non exécutable"
    modinfo -F parm "$J5/sep_native.ko" | grep -q "^allow_sks:.*3 (J9b)" || fail "SBIO=1 : $J5/sep_native.ko ne supporte pas allow_sks=3 (porte J9b)"
fi
[ -f "$J5/SHA256SUMS.j5" ] && { ( cd "$J5" && sha256sum -c SHA256SUMS.j5 >/dev/null ) || fail "SHA256SUMS.j5 : un binaire J5 ne correspond pas"; }
validate_store

# Mailbox et DART du SEP liées avant l'insmod (sinon probe différé), comme le service.
bound() { basename "$(readlink -f "$1/driver" 2>/dev/null)" 2>/dev/null || true; }
for i in $(seq 1 600); do
    [ "$(bound /sys/bus/platform/devices/396408000.mbox)" = apple-mailbox ] \
        && [ "$(bound /sys/bus/platform/devices/3952c0000.iommu)" = apple-dart ] && break
    sleep 0.1
done
[ "$(bound /sys/bus/platform/devices/396408000.mbox)" = apple-mailbox ] || fail "mailbox SEP non liée"
[ "$(bound /sys/bus/platform/devices/3952c0000.iommu)" = apple-dart ] || fail "DART SEP non liée"

LOG="$REPO/logs/$(date +%Y%m%d-%H%M%S)_serve-macos-epoch"
mkdir -p "$LOG"
{
    echo "époque macOS L servie — $(date -Iseconds) — mode $([ "$SBIO" = 1 ] && echo SBIO=1 || echo 'pur allow_xart')"
    echo "os_uuid (apfs-preboot-uuid macOS) = $OS_UUID_VALUE"
    echo "insmod : $INSMOD_ARGS (AUCUN ACK de SAVE)"
    show_store
} > "$LOG/store.txt"
cat "$LOG/store.txt"
BAK="$STORE.avant-serve-$(date +%Y%m%d-%H%M%S)"; cp -a "$STORE" "$BAK"; echo "copie du store avant run : $BAK" | tee -a "$LOG/store.txt"
for b in sep_native.ko sep_native_ovl.ko sep-native.dtbo sepd; do sha256sum "$J5/$b"; done > "$LOG/binaires.sha256"
[ "$NEED_SKS" = 1 ] && sha256sum "$J5/sks_setenv" >> "$LOG/binaires.sha256"

cp "$J5/sep-native.dtbo" /lib/firmware/
insmod "$J5/sep_native_ovl.ko"
insmod "$J5/sep_native.ko" $INSMOD_ARGS &

for i in $(seq 1 300); do [ -e /dev/sep_native ] && break; sleep 0.1; done
if [ ! -e /dev/sep_native ]; then
    echo "/dev/sep_native absent après 30 s"
    journalctl -k -b --no-pager | grep sep_native > "$LOG/kernel.log" 2>/dev/null || true
    fail "boot SEPOS / probe échoué (voir $LOG/kernel.log)"
fi

"$J5/sepd" --store "$STORE" --os-uuid-file "$OS_UUID_FILE" --dev /dev/sep_native 2> "$LOG/sepd.log" &
SEPD=$!

if [ "$NEED_SKS" = 1 ]; then
    set +e
    "$J5/sks_setenv" run --dev /dev/sep_sks --wait-s 300 --cpx 2 --out-dir "$LOG" > "$LOG/sks_setenv.out" 2> "$LOG/sks_setenv.log"
    echo "sks_setenv rc=$? (confirmation sbio/keystore seulement ; AUCUN signal d'époque)" | tee -a "$LOG/sks_setenv.log"
    set -e
fi

for i in $(seq 1 1800); do
    journalctl -k -b --no-pager | grep -qE "sep_native.*(table de découverte|HALTED :)" && break
    sleep 0.1
done
sleep 2
journalctl -k -b --no-pager | grep -E "sep_native" > "$LOG/kernel.log" 2>/dev/null || true
[ -f "$STORE/sepd.log" ] && cp "$STORE/sepd.log" "$LOG/sepd-store.log" || true
# sepd journalise à la fois sur stderr ($LOG/sepd.log) ET dans $STORE/sepd.log (main.rs:20-25) : on grep les DEUX
# sources pour le discriminant SERVED (sinon un VRAI ACCEPTÉ pourrait être lu IGNORÉ — faux négatif, relecture pair).
SEPD_LOGS=("$LOG/sepd.log"); [ -f "$LOG/sepd-store.log" ] && SEPD_LOGS+=("$LOG/sepd-store.log")

# ---- verdict INDICATIF à 3 cas, centré EP 0x13 ------------------------------------------------------------------
echo "--- lignes clés kernel ($LOG/kernel.log) ---"
grep -E "découverte|table de découverte|SAVE|HALTED|Halted" "$LOG/kernel.log" || true
echo "--- EP 0x13 : FETCH servis au SEP (sepd : master t.. / locker <uuid> SERVED|ABSENT) ---"
grep -hE "master t[0-9]+ (SERVED|ABSENT)|locker [0-9a-f]{32} (SERVED|ABSENT)" "${SEPD_LOGS[@]}" 2>/dev/null | sort -u || true

SAVE_SEEN=0; HALT_SEEN=0; EP12=0; EP08=0; MASTER_SERVED=0
# SAVE au save_ack=0 = chaîne FIXE de sep_native.rs:2175 (via halt()) ; l'état s'appelle "Halted" (casse mixte).
# "SAVE acquitté" = cas save_ack=1 (jamais ici, gardé par sûreté). VÉRITÉ-TERRAIN = le .ko épinglé : au prep du run,
# confirmer par `strings "$J5/sep_native.ko" | grep -iE "save_ack=0|fail-closed|Halted|découverte : EP"` et ajuster
# ces motifs s'ils diffèrent (le .ko j7a/j9b peut avoir des libellés un peu différents de la source actuelle).
grep -qF "SAVE xART reçu et allow_xart_save_ack=0" "$LOG/kernel.log" && SAVE_SEEN=1
grep -qF "SAVE acquitté" "$LOG/kernel.log" && SAVE_SEEN=1
# vrai halt = dev_err "HALTED : …" (maj + deux-points) ; NE PAS matcher la ligne descriptive de démarrage
# "/dev/sep_native prêt … ACK des SAVE : refusé (un SAVE → Halted)" qui contient "Halted" mais n'est PAS un halt.
grep -qF "HALTED :" "$LOG/kernel.log" && HALT_SEEN=1
grep -q "découverte : EP 0x12" "$LOG/kernel.log" && EP12=1
grep -q "découverte : EP 0x08" "$LOG/kernel.log" && EP08=1
MASTER_SERVED=$(grep -hE "master t[0-9]+ SERVED" "${SEPD_LOGS[@]}" 2>/dev/null | wc -l); MASTER_SERVED=${MASTER_SERVED:-0}

# Lockers SERVED d'un UUID macOS-ONLY (seul discriminant ACCEPTÉ vs IGNORÉ ; les device-stables ne comptent pas).
mapfile -t SERVED_UUIDS < <(grep -hoE "locker [0-9a-f]{32} SERVED" "${SEPD_LOGS[@]}" 2>/dev/null | awk '{print $2}' | sort -u)
MACOS_ONLY_SERVED=0; MATCHED=()
for u in "${SERVED_UUIDS[@]:-}"; do
    [ -z "$u" ] && continue
    for m in "${MACOS_ONLY_UUIDS[@]}"; do
        if [ "$u" = "$m" ]; then MACOS_ONLY_SERVED=$((MACOS_ONLY_SERVED+1)); MATCHED+=("$u"); break; fi
    done
done

echo "========================================================"
echo "signaux EP 0x13 : SAVE=$SAVE_SEEN HALT=$HALT_SEEN master_SERVED=$MASTER_SERVED locker_macOS-only_SERVED=$MACOS_ONLY_SERVED | annonces EP0x12=$EP12 EP0x08=$EP08"
[ "$MACOS_ONLY_SERVED" -gt 0 ] && echo "lockers macOS-only fetchés (SERVED, PREUVE de chargement de l'époque macOS) : ${MATCHED[*]}"
[ "${#SERVED_UUIDS[@]}" -gt 0 ] && echo "(tous lockers SERVED, pour info : ${SERVED_UUIDS[*]})"
if [ "$SAVE_SEEN" = 1 ]; then
    echo "VERDICT : REFUSÉ (re-seal) — un SAVE xART reçu. save_ack=0 a PRÉSERVÉ l'époque L (aucun ACK, compteur scellé"
    echo "inchangé). ⚠️ REFUSÉ N'EST PAS TERMINAL : vérifier l'emballage octet-près AVANT de conclure au mur — le refus"
    echo "peut venir (a) de NOTRE emballage faux (préfixe maître 0x11 vs charge gigalocker à offset 0, non tranché"
    echo "octet-près) ou (b) d'un vrai refus de fraîcheur/origine macOS. On peut re-wrapper le store et relancer."
    echo "--- transaction de DIVERGENCE (la dernière avant le Halt, pour départager (a) vs (b)) ---"
    echo "  dernières ops servies avant le Halt (sepd.log) :"
    grep -hE "^[<>]|SERVED|ABSENT|ack|OS UUID" "${SEPD_LOGS[@]}" 2>/dev/null | tail -8 | sed 's/^/    /' || true
    echo "  ligne(s) Halted (kernel.log, contient le mot SAVE qui a divergé) :"
    grep -iE "halted|fail-closed|SAVE xART reçu" "$LOG/kernel.log" | sed 's/^/    /' || true
elif [ "$HALT_SEEN" = 1 ]; then
    echo "VERDICT : INDÉTERMINÉ — HALTED hors SAVE (message inattendu). À analyser dans $LOG/kernel.log."
elif [ "$MACOS_ONLY_SERVED" -ge 1 ] && { [ "$EP12" = 1 ] || [ "$EP08" = 1 ]; }; then
    echo "VERDICT : ACCEPTÉ-ET-UTILISÉ — 0 SAVE + FETCH SERVED d'au moins un locker macOS-only (${MATCHED[*]}) + annonce"
    echo "(EP0x12=$EP12, EP0x08=$EP08). Le SEP charge bien l'époque macOS servie. => Route B verrou 2 OUVERT"
    echo "(reste la passe de match, hors scope ; master_SERVED=$MASTER_SERVED)."
else
    echo "VERDICT : IGNORÉ — 0 SAVE mais AUCUN FETCH SERVED d'un locker macOS-only (macOS-only_SERVED=$MACOS_ONLY_SERVED,"
    echo "EP0x12=$EP12, EP0x08=$EP08) : le SEP tourne sur son état interne frais, il n'a pas chargé l'époque servie."
    echo "À analyser dans $LOG (kernel.log, sepd.log). (Rappel : un FETCH d'un des 4 UUID device-stables ne prouve rien.)"
fi
echo "--- RÉSERVE ---"
echo "L'acceptation d'une époque d'ORIGINE macOS servie par un AP Linux n'a JAMAIS été testée (trou décisif, route_b_xart.md §4)."
echo "REFUSÉ => vérifier l'emballage octet-près AVANT de conclure au mur ; save_ack=0 a préservé l'époque K, on peut"
echo "re-wrapper et relancer. getcap/set_env (mode SBIO) ne portent AUCUN signal d'époque (constantes)."
echo "========================================================"
echo "journaux : $LOG (sepd reste lancé, pid $SEPD). Power-cycle physique = Albert pour finir."
