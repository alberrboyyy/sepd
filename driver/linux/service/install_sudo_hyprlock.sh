#!/bin/bash
# install_sudo_hyprlock.sh — installe le shim fprintd (hyprlock -> sepd) : script, policy D-Bus, unite systemd.
#
#   sudo driver/linux/service/install_sudo_hyprlock.sh              # installe / met a jour (idempotent)
#   sudo driver/linux/service/install_sudo_hyprlock.sh --uninstall  # retire tout
#
# Ne touche PAS a /etc/pam.d/sudo (edition a la main, shell root ouvert a cote) : la ligne est affichee a la fin.
# Ne touche ni au SEP ni a sepd : le shim ne fait que se connecter a /run/sepd/sock quand hyprlock demande.
set -euo pipefail

HERE=$(cd "$(dirname "$0")" && pwd)
SHIM=/usr/local/lib/sepd/fprintd_shim.py
POLICY=/etc/dbus-1/system.d/net.reactivated.Fprint.conf
UNIT=/etc/systemd/system/sepd-fprintd-shim.service
PAM_LINE='auth		sufficient	pam_exec.so quiet stdout /usr/local/bin/sepctl verify'

[ "$(id -u)" = 0 ] || { echo "a lancer avec sudo" >&2; exit 1; }

reload_dbus() {
    busctl call org.freedesktop.DBus /org/freedesktop/DBus org.freedesktop.DBus ReloadConfig >/dev/null
}

if [ "${1:-}" = "--uninstall" ]; then
    systemctl disable --now sepd-fprintd-shim.service 2>/dev/null || true
    rm -f "$UNIT" "$POLICY" "$SHIM"
    rmdir /usr/local/lib/sepd 2>/dev/null || true
    systemctl daemon-reload
    reload_dbus
    echo "shim retire. Pense a retirer de /etc/pam.d/sudo la ligne :"
    echo "    $PAM_LINE"
    echo "et le bloc auth { fingerprint { ... } } de ~/.config/hypr/hyprlock.conf."
    exit 0
fi
[ -z "${1:-}" ] || { echo "usage : $0 [--uninstall]" >&2; exit 2; }

# Le vrai fprintd prendrait le meme nom : on refuse de cohabiter.
if [ -e /usr/share/dbus-1/system.d/net.reactivated.Fprint.conf ] || pacman -Qq fprintd >/dev/null 2>&1; then
    echo "fprintd est installe : desinstalle-le d'abord (meme nom D-Bus)." >&2
    exit 1
fi
/usr/bin/python3 -I -c 'import dbus, dbus.mainloop.glib, gi; from gi.repository import GLib' \
    || { echo "python-dbus / python-gobject manquants" >&2; exit 1; }

install -D -m 0644 "$HERE/fprintd_shim.py" "$SHIM"
install -D -m 0644 "$HERE/net.reactivated.Fprint.conf" "$POLICY"
install -D -m 0644 "$HERE/sepd-fprintd-shim.service" "$UNIT"
reload_dbus
systemctl daemon-reload
systemctl enable sepd-fprintd-shim.service
systemctl restart sepd-fprintd-shim.service
sleep 1
systemctl --no-pager --lines=5 status sepd-fprintd-shim.service || true
busctl call net.reactivated.Fprint /net/reactivated/Fprint/Manager net.reactivated.Fprint.Manager GetDefaultDevice

cat <<EOF

Shim installe. Reste a faire a la main :
 1. /etc/pam.d/sudo : ajouter EN TETE (juste apres #%PAM-1.0), avec un shell root ouvert a cote :
    $PAM_LINE
 2. ~/.config/hypr/hyprlock.conf : bloc auth { fingerprint { enabled = true } } (voir docs/sudo_hyprlock_install.md).
EOF
