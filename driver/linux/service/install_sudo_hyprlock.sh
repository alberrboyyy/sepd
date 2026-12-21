#!/bin/bash
# install_sudo_hyprlock.sh — installe le shim fprintd (hyprlock -> sepd) : script, policy D-Bus, unite systemd.
#
#   sudo driver/linux/service/install_sudo_hyprlock.sh              # installe / met a jour (idempotent)
#   sudo driver/linux/service/install_sudo_hyprlock.sh --uninstall  # retire le shim
#   sudo driver/linux/service/install_sudo_hyprlock.sh --sudo       # pose ou met a jour la ligne de /etc/pam.d/sudo
#   sudo driver/linux/service/install_sudo_hyprlock.sh --sudo-undo  # remet le fichier d'avant le dernier --sudo
#   driver/linux/service/install_sudo_hyprlock.sh --selftest        # essaie --sudo et --sudo-undo sur des copies, sans root
#
# /etc/pam.d/sudo n'est touche que par --sudo et --sudo-undo, avec un shell root ouvert a cote (« sudo -i »).
# Ne touche ni au SEP ni a sepd : le shim ne fait que se connecter a /run/sepd/sock quand hyprlock demande.
set -euo pipefail

HERE=$(cd "$(dirname "$0")" && pwd)
SHIM=/usr/local/lib/sepd/fprintd_shim.py
POLICY=/etc/dbus-1/system.d/net.reactivated.Fprint.conf
UNIT=/etc/systemd/system/sepd-fprintd-shim.service
PAM_SUDO=/etc/pam.d/sudo
PAM_AVANT=/root/sudo.pam.avant      # sauvegarde ; les precedentes deviennent .~1~, .~2~
SEPCTL=/usr/local/bin/sepctl        # hors de /usr/local/lib/sepd-serve : reste en place si le service est retire
# 12 s au pire si sepd est fige, puis mot de passe (docs/polkit_greetd_plan.md §1).
PAM_LINE="auth		sufficient	pam_exec.so quiet stdout /usr/bin/timeout -k 1 12 $SEPCTL verify --timeout-ms 8000"

# pam_maj FICHIER SAUVEGARDE : remplace la ligne sepctl, ou l'insere avant la 1re ligne « auth ». Tout doute = refus,
# fichier intact. Le mot de passe reste possible : « sufficient », et « auth include system-auth » exige apres la ligne.
pam_maj() {
    local f=$1 avant=$2 new n
    n=$(grep -cE '^[^#]*sepctl' "$f" || true)
    [ "$n" -le 1 ] || { echo "REFUS : $n lignes sepctl dans $f, a corriger a la main" >&2; return 1; }
    if grep -qxF "$PAM_LINE" "$f"; then echo "$f : deja a jour"; return 0; fi
    if [ "$n" = 1 ] && ! grep -qE '^auth[[:space:]]+sufficient[[:space:]]+pam_exec\.so .*sepctl verify' "$f"; then
        echo "REFUS : ligne sepctl inattendue dans $f, a corriger a la main" >&2; return 1
    fi
    new=$(mktemp "$(dirname "$f")/.sepd-pam.XXXXXX")
    awk -v l="$PAM_LINE" -v n="$n" '
        n == 1 && /^[^#]*sepctl/ { print l; next }
        n == 0 && !mis && /^auth[ \t]/ { print l; mis = 1 }
        { print }' "$f" > "$new"
    if ! awk -v l="$PAM_LINE" '$0 == l { vu++ } vu && /^auth[ \t]+include[ \t]+system-auth[ \t]*$/ { ok = 1 } END { exit !(vu == 1 && ok) }' "$new" \
        || ! cmp -s <(grep -vE '^[^#]*sepctl' "$f") <(grep -vE '^[^#]*sepctl' "$new"); then
        rm -f "$new"; echo "REFUS : resultat inattendu (« auth include system-auth » absent ?), $f intact" >&2; return 1
    fi
    cp -a --backup=numbered "$f" "$avant" && chmod --reference="$f" "$new" && chown --reference="$f" "$new" \
        && mv -f "$new" "$f" || { rm -f "$new"; echo "REFUS : ecriture impossible, $f intact" >&2; return 1; }
    echo "$f mis a jour ; avant : $avant"
}
pam_retour() {   # pam_retour FICHIER SAUVEGARDE
    [ -s "$2" ] || { echo "REFUS : pas de sauvegarde $2" >&2; return 1; }
    cp -a "$2" "$1.sepd-retour" && mv -f "$1.sepd-retour" "$1" || return 1
    echo "$1 remis comme avant ($2)"
}
selftest() {
    local d base; d=$(mktemp -d); base='#%PAM-1.0
auth		include		system-auth
account		include		system-auth
session		include		system-auth'
    printf '%s\n' "$base" > "$d/neuf"
    sed '2i auth		sufficient	pam_exec.so quiet stdout /usr/local/bin/sepctl verify' "$d/neuf" > "$d/ancien"
    sed '2i auth sufficient pam_exec.so quiet /usr/local/bin/sepctl verify\nauth sufficient pam_exec.so /opt/sepctl verify' "$d/neuf" > "$d/double"
    grep -v 'auth.*include.*system-auth' "$d/neuf" | sed '1a auth required pam_deny.so' > "$d/sans-mdp"
    sed "2i $PAM_LINE" "$d/neuf" > "$d/attendu"
    local c
    for c in neuf ancien; do
        cp "$d/$c" "$d/$c.0"
        { pam_maj "$d/$c" "$d/$c.avant" >/dev/null && cmp "$d/$c" "$d/attendu" && cmp "$d/$c.avant" "$d/$c.0" \
            && grep -q "deja a jour" <<<"$(pam_maj "$d/$c" "$d/$c.avant")" && [ ! -e "$d/$c.avant.~1~" ] \
            && pam_retour "$d/$c" "$d/$c.avant" >/dev/null && cmp "$d/$c" "$d/$c.0"; } || { echo "ECHEC : $c" >&2; exit 1; }
        echo "ok : $c -> ligne bornee, 2e passage sans effet, retour arriere"
    done
    for c in double sans-mdp; do
        cp "$d/$c" "$d/$c.0"
        if pam_maj "$d/$c" "$d/$c.avant" 2>/dev/null; then echo "ECHEC : $c accepte" >&2; exit 1; fi
        { cmp "$d/$c" "$d/$c.0" && [ ! -e "$d/$c.avant" ]; } || { echo "ECHEC : $c modifie" >&2; exit 1; }
        echo "ok : $c -> refus, fichier intact"
    done
    [ "$(grep -xF "$PAM_LINE" "$HERE/pam.d-sudo.example")" = "$PAM_LINE" ] || { echo "ECHEC : pam.d-sudo.example differe" >&2; exit 1; }
    rm -f "$d"/* && rmdir "$d"
    echo "SELFTEST OK (aucun fichier systeme touche)"
}
if [ "${1:-}" = "--selftest" ]; then selftest; exit 0; fi

[ "$(id -u)" = 0 ] || { echo "a lancer avec sudo" >&2; exit 1; }

reload_dbus() {
    busctl call org.freedesktop.DBus /org/freedesktop/DBus org.freedesktop.DBus ReloadConfig >/dev/null
}

if [ "${1:-}" = "--sudo" ]; then
    [ -x /usr/bin/timeout ] || { echo "REFUS : /usr/bin/timeout absent" >&2; exit 1; }
    [ -x "$SEPCTL" ] && [ "$(stat -Lc %u "$SEPCTL")" = 0 ] || { echo "REFUS : $SEPCTL absent ou pas a root" >&2; exit 1; }
    pam_maj "$PAM_SUDO" "$PAM_AVANT"
    echo "Essayer dans un AUTRE terminal, shell root garde ouvert : sudo -k ; sudo true"
    echo "Retour arriere : $0 --sudo-undo   (ou : cp -a $PAM_AVANT $PAM_SUDO)"
    exit 0
fi
if [ "${1:-}" = "--sudo-undo" ]; then pam_retour "$PAM_SUDO" "$PAM_AVANT"; exit 0; fi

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
[ -z "${1:-}" ] || { echo "usage : $0 [--uninstall | --sudo | --sudo-undo | --selftest]" >&2; exit 2; }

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

Shim installe. Reste a faire :
 1. sudo : « $0 --sudo », avec un shell root ouvert a cote. Ligne posee dans /etc/pam.d/sudo :
    $PAM_LINE
 2. ~/.config/hypr/hyprlock.conf : bloc auth { fingerprint { enabled = true } } (voir docs/sudo_hyprlock_install.md).
EOF
