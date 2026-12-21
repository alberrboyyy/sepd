#!/usr/bin/env bash
# !!! À N'INSTALLER QU'APRÈS UN J42b RÉUSSI (`sudo pending/sepd_go.sh`, puis `sepctl verify` → 0 avec le doigt enrôlé).
#     Au 2026-12-21, J42b n'a JAMAIS été joué. L'installation cherche la preuve dans logs/*_j42-serve et refuse sinon.
#
# BUT : installer sepd.service (Touch ID natif au boot, uid 1000, allow_sks=34) sur ALARM, à la place du lancement à la
#       main de pending/sepd_go.sh : binaires de ~/kbuild/j42 copiés dans /usr/local/lib/sepd-serve, unité systemd.
#       Rien n'est activé sans --enable ; rien n'est jamais démarré tout de suite.
# ENDPOINTS TOUCHÉS : aucun pendant l'installation. Une fois activé, à chaque boot : ceux de sepd_go.sh (0xFF/0xFE, 0x00,
#       0x13 avec SAVE acquittés, 0x12 chaîne de login, 0x08).
# RISQUE : fichiers système (/usr/local/lib/sepd-serve, /etc/systemd/system). Store, enrôlement et passcode : lus, jamais
#       copiés ni modifiés. Script neuf : 1er boot avec le service = go d'Albert. Linux démarre et accepte le mot de
#       passe même si le service échoue.
# RÉSULTAT ATTENDU : « check OK » puis « installation terminée » ; unité « disabled » sans --enable.
# PRÉPARÉ PAR : agent driver (PC), 2026-12-21. JAMAIS LANCÉ (seul --selftest l'a été, sur le PC).
#
# Usage :
#   pending/install_sepd_service.sh --selftest          # ne touche rien, sans root
#   sudo pending/install_sepd_service.sh [--enable]     # installe ; --enable = actif au PROCHAIN boot
#   sudo pending/install_sepd_service.sh --uninstall    # arrête proprement, retire unité et binaires, garde les données
set -euo pipefail
export LC_ALL=C
umask 022
REPO=$(cd "$(dirname "$0")/.." && pwd)
SRC=$REPO/driver/linux/service
BIN=/home/albert/kbuild/j42
LIB=/usr/local/lib/sepd-serve
UNIT=/etc/systemd/system/sepd.service
FILES="sep_native.ko sep_native_ovl.ko sep-native.dtbo mesa_ovl.ko mesa-spi2.dtbo sepd sepctl sks_setenv calib_c12.bin"

die() { echo "STOP : $*" >&2; exit 1; }

check_sources() {
    local f v a b
    for f in "$SRC/sepd-boot.sh" "$SRC/sepd.service" "$REPO/docs/sepd_service_install.md" "$REPO/pending/sepd_go.sh"; do
        [ -s "$f" ] || die "$f absent"
    done
    bash -n "$SRC/sepd-boot.sh" || die "sepd-boot.sh : syntaxe"
    # Le service doit lancer exactement ce que J42b a éprouvé : mêmes constantes que sepd_go.sh.
    for v in WANT_KO_SHA WANT_SEPD_SHA WANT_SEPCTL_SHA WANT_SKS_SHA WANT_CALIB_SHA WANT_MESADTBO EPOCH ENROLL PASSCODE SOCK INSMOD_ARGS; do
        a=$(grep -m1 "^$v=" "$REPO/pending/sepd_go.sh") || die "$v absent de sepd_go.sh"
        b=$(grep -m1 "^$v=" "$SRC/sepd-boot.sh") || die "$v absent de sepd-boot.sh"
        [ "$a" = "$b" ] || die "$v diffère entre sepd_go.sh et sepd-boot.sh : reporter la valeur, puis relire"
    done
    echo "sources OK : syntaxe, constantes identiques à pending/sepd_go.sh"
}
check_bins() {
    local f
    ( cd "$BIN" && sha256sum --quiet -c SHA256SUMS.j42 ) || die "un binaire de $BIN ne correspond pas à SHA256SUMS.j42"
    for f in $FILES; do
        [ "$(grep -cE "^[0-9a-f]{64} [ *]$f\$" "$BIN/SHA256SUMS.j42")" = 1 ] || die "SHA256SUMS.j42 ne liste pas $f"
    done
    echo "binaires de $BIN OK"
}
j42b_reussi() {   # un run de sepd_go.sh avec CE sep_native.ko et CE sepd a rendu « match »
    local l ko sepd
    ko=$(sed -n 's/^WANT_KO_SHA=//p' "$SRC/sepd-boot.sh"); sepd=$(sed -n 's/^WANT_SEPD_SHA=//p' "$SRC/sepd-boot.sh")
    for l in "$REPO"/logs/*_j42-serve; do
        if grep -qs "demande verify → match\$" "$l/sepd.log" && grep -qs "^$ko " "$l/binaires.sha256" \
            && grep -qs "^$sepd " "$l/binaires.sha256"; then
            echo "J42b réussi : $l"; return 0
        fi
    done
    return 1
}

selftest() {
    echo "=== SELFTEST : rien n'est écrit, rien n'est chargé ==="
    check_sources
    if [ -d "$BIN" ]; then check_bins; else echo "NON VÉRIFIÉ : $BIN absent de cette machine"; fi
    j42b_reussi || echo "NON VÉRIFIÉ : pas de J42b réussi dans $REPO/logs (l'installation refuserait)"
    echo "installerait : $FILES"
    echo "               + SHA256SUMS, sepd-boot.sh, sepd_service_install.md dans $LIB ; unité $UNIT"
    echo "=== SELFTEST OK ==="
}

install_service() {   # install_service ENABLE
    local f
    # 1. contrôles, avant toute écriture
    check_sources; check_bins
    j42b_reussi || die "aucun J42b réussi avec ces binaires dans $REPO/logs/*_j42-serve : rien installé"
    if pgrep -x sepd >/dev/null; then die "un sepd tourne (le store peut changer) : reboot d'abord"; fi
    if [ -e "$UNIT" ] || [ -e "$LIB" ]; then die "déjà installé ($UNIT ou $LIB) : --uninstall d'abord"; fi
    if [ "$1" = 1 ] && systemctl is-enabled --quiet sep-touchid.service 2>/dev/null; then
        die "sep-touchid.service est activé et les deux services sont en conflit : « systemctl disable sep-touchid.service » d'abord"
    fi
    # 2. fichiers
    install -d -m 0755 "$LIB"
    for f in $FILES; do
        install -m 0644 "$BIN/$f" "$LIB/$f"
        grep -E "^[0-9a-f]{64} [ *]$f\$" "$BIN/SHA256SUMS.j42"
    done > "$LIB/SHA256SUMS"
    chmod 0755 "$LIB/sepd" "$LIB/sepctl" "$LIB/sks_setenv"
    install -m 0755 "$SRC/sepd-boot.sh" "$LIB/sepd-boot.sh"
    install -m 0644 "$REPO/docs/sepd_service_install.md" "$LIB/sepd_service_install.md"
    # 3. mêmes contrôles qu'au boot, sur les fichiers installés ; un échec laisse l'unité non installée
    "$LIB/sepd-boot.sh" check || die "contrôles en échec : unité NON installée (--uninstall pour retirer $LIB)"
    install -m 0644 "$SRC/sepd.service" "$UNIT"
    systemd-analyze verify "$UNIT" || die "unité refusée par systemd-analyze : NON activée (--uninstall pour nettoyer)"
    systemctl daemon-reload
    if [ "$1" = 1 ]; then
        systemctl enable sepd.service
        echo "unité ACTIVÉE : prise en compte au PROCHAIN boot"
    else
        echo "unité NON activée (« sudo systemctl enable sepd.service » pour l'activer)"
    fi
    if [ -e /etc/sepd/disabled ]; then echo "note : /etc/sepd/disabled présent, le service ne fera rien"; fi
    echo "installation terminée (rien n'a été démarré)"
}

uninstall_service() {
    # Arrêt AVANT de retirer l'unité : sans elle, systemd oublierait KillMode=mixed et tuerait sepd directement.
    if [ -e "$UNIT" ]; then
        systemctl disable sepd.service
        systemctl stop sepd.service
        if systemctl is-active --quiet sepd.service; then die "sepd.service encore actif : rien retiré"; fi
        rm -f /etc/systemd/system/sepd.service
        systemctl daemon-reload
    fi
    # Liste littérale : seuls les fichiers posés par l'installation, jamais un effacement récursif.
    rm -f /usr/local/lib/sepd-serve/sep_native.ko /usr/local/lib/sepd-serve/sep_native_ovl.ko \
        /usr/local/lib/sepd-serve/sep-native.dtbo /usr/local/lib/sepd-serve/mesa_ovl.ko \
        /usr/local/lib/sepd-serve/mesa-spi2.dtbo /usr/local/lib/sepd-serve/sepd \
        /usr/local/lib/sepd-serve/sepctl /usr/local/lib/sepd-serve/sks_setenv \
        /usr/local/lib/sepd-serve/calib_c12.bin /usr/local/lib/sepd-serve/SHA256SUMS \
        /usr/local/lib/sepd-serve/sepd-boot.sh /usr/local/lib/sepd-serve/sepd_service_install.md
    if [ -d "$LIB" ]; then rmdir "$LIB" || echo "note : $LIB contient d'autres fichiers, gardé"; fi
    echo "service retiré. GARDÉS : /var/lib/sepd-epoch, /var/lib/sepd-enroll, /etc/sepd. Reboot avant pending/sepd_go.sh."
}

[ $# -le 1 ] || die "une seule option : --selftest | --enable | --uninstall"
case "${1:-}" in
    --selftest) selftest; exit 0 ;;
    ''|--enable|--uninstall) ;;
    *) die "option inconnue : $1" ;;
esac
[ "$(id -u)" = 0 ] || die "root requis"
case "${1:-}" in
    '') install_service 0 ;;
    --enable) install_service 1 ;;
    --uninstall) uninstall_service ;;
esac
