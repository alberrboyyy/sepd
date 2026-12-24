#!/usr/bin/env bash
# pending/luks_phrase_initramfs.sh — étape 1 : faire saisir la phrase LUKS dans l'initramfs, pour que Linux la reçoive.
#
# BUT : ajouter une entrée de menu GRUB d'ESSAI qui démarre un 2e initramfs SANS /cryptkey.bin. systemd-cryptsetup y demande
#   la phrase et la garde environ 2 min 30 dans le trousseau noyau de root (clé « cryptsetup »). On vérifie seulement qu'elle
#   y est : présente ou absente, jamais sa valeur ni sa longueur.
# ENDPOINTS SEP TOUCHÉS : aucun.
# RISQUE : faible. L'entrée habituelle, son initramfs, BOOTAA64.EFI, m1n1 et les clés LUKS ne sont pas modifiés. Si l'essai ne
#   démarre pas : redémarrer et prendre l'entrée habituelle. Pendant l'essai, la phrase est tapée DEUX fois (GRUB, puis Linux).
# CLAVIER : GRUB lit le clavier en américain. L'initramfs d'essai n'a pas le hook sd-vconsole : clavier noyau par défaut,
#   américain aussi. Mêmes touches que dans GRUB.
# RÉSULTAT ATTENDU : après le démarrage par l'entrée d'essai, `--check` affiche « phrase PRÉSENTE ».
# RETOUR ARRIÈRE : --undo (retire l'entrée et l'image d'essai).
# PRÉPARÉ PAR : Claude (Mac), 2026-12-24. JAMAIS LANCÉ en root.
#
# Usage :
#   pending/luks_phrase_initramfs.sh --selftest   # sans root, rien d'écrit hors d'un dossier temporaire
#   sudo pending/luks_phrase_initramfs.sh         # installe l'entrée d'essai
#   sudo pending/luks_phrase_initramfs.sh --check # moins de 2 min après le démarrage d'essai
#   sudo pending/luks_phrase_initramfs.sh --undo
set -euo pipefail
export LC_ALL=C
umask 077
CONF=/etc/mkinitcpio.conf
KERNEL=/boot/vmlinuz-linux-asahi
IMG=/boot/initramfs-linux-asahi.img
IMG_ESSAI=/boot/initramfs-linux-asahi-phrase.img
GRUBCFG=/boot/grub/grub.cfg
CUSTOM=/boot/grub/custom.cfg
DEBUT="# >>> essai phrase LUKS (luks_phrase_initramfs.sh)"
FIN="# <<< essai phrase LUKS"
fail() { echo "REFUS : $*" >&2; exit 1; }

conf_essai() {   # conf_essai SOURCE DEST : même configuration, sans le fichier de clé ni la disposition clavier
    sed -E '/^FILES=/s#[[:space:]]*/cryptkey\.bin##; /^HOOKS=/s#[[:space:]]sd-vconsole##' "$1" > "$2"
    if grep -qE '^[^#]*(cryptkey|sd-vconsole)' "$2"; then fail "cryptkey.bin ou sd-vconsole encore présent dans la configuration d'essai"; fi
    grep -qE '^HOOKS=.*[ (]systemd .*sd-encrypt' "$2" || fail "hooks systemd / sd-encrypt attendus dans $1"
}
entree_essai() {   # entree_essai GRUBCFG : 1re entrée linux-asahi, sans rd.luks.key, avec l'image d'essai
    local e
    e=$(awk '/^menuentry / { if (fini) next; p = 1; b = "" }
             p { b = b $0 "\n" }
             p && /^}/ { p = 0; if (b ~ /vmlinuz-linux-asahi/) { printf "%s", b; fini = 1 } }' "$1")
    [ -n "$e" ] || { echo "aucune entrée linux-asahi dans $1" >&2; return 1; }
    e=$(sed -E "1s/^menuentry .*/menuentry 'Arch - essai phrase LUKS dans Linux' --class arch --class gnu-linux --class os {/
        /^[[:space:]]*savedefault/d
        /^[[:space:]]*linux[[:space:]]/s/ rd\.luks\.key=[^ ]*//g
        /^[[:space:]]*initrd[[:space:]]/s#initramfs-linux-asahi\.img#initramfs-linux-asahi-phrase.img#" <<<"$e")
    [ "$(grep -cE '^[[:space:]]*linux[[:space:]].*vmlinuz-linux-asahi .*rd\.luks\.name=' <<<"$e")" = 1 ] \
        && [ "$(grep -cE '^[[:space:]]*initrd[[:space:]].*initramfs-linux-asahi-phrase\.img' <<<"$e")" = 1 ] \
        && ! grep -qE 'rd\.luks\.key|initramfs-linux-asahi\.img' <<<"$e" || { echo "entrée d'essai inattendue" >&2; return 1; }
    printf '%s\n' "$e"
}
sans_bloc() { awk -v d="$DEBUT" -v f="$FIN" '$0 == d { s = 1 } !s { print } $0 == f { s = 0 }' "$1"; }
modules() { lsinitcpio -l "$1" | grep -oE '[^/]+\.ko(\.[a-z0-9]+)?$' | sort -u; }
controle_image() {   # controle_image ESSAI
    local l; l=$(lsinitcpio -l "$1") || fail "$1 illisible"
    if grep -q 'cryptkey' <<<"$l"; then fail "$1 contient un fichier de clé"; fi
    grep -q 'systemd-cryptsetup$' <<<"$l" || fail "$1 sans systemd-cryptsetup"
    grep -q 'systemd-ask-password' <<<"$l" || fail "$1 sans systemd-ask-password"
}

case "${1:-}" in
--selftest)
    d=$(mktemp -d); trap 'rm -f "$d"/*; rmdir "$d"' EXIT
    conf_essai "$CONF" "$d/conf"; grep -E '^(FILES|HOOKS)=' "$d/conf"
    cat > "$d/grub.cfg" <<'G'
menuentry 'Arch Linux' --class arch $menuentry_id_option 'gnulinux-simple-x' {
	savedefault
	cryptomount -u 1612
	linux	/@/boot/vmlinuz-linux-asahi root=UUID=x rw rd.luks.name=u=cryptroot rd.luks.key=u=/cryptkey.bin root=/dev/mapper/cryptroot quiet
	initrd	/@/boot/initramfs-linux-asahi.img
}
submenu 'Advanced options' {
	menuentry 'autre' {
		linux	/@/boot/vmlinuz-linux-asahi
	}
}
G
    entree_essai "$d/grub.cfg"
    if entree_essai /dev/null 2>/dev/null; then fail "grub.cfg vide accepté"; fi
    { echo avant; echo "$DEBUT"; echo x; echo "$FIN"; echo apres; } > "$d/c"
    [ "$(sans_bloc "$d/c")" = $'avant\napres' ] || fail "retrait du bloc"
    echo "SELFTEST OK (aucun fichier système touché)"
    exit 0 ;;
''|--check|--undo) ;;
*) echo "usage : $0 [--selftest | --check | --undo]" >&2; exit 64 ;;
esac
[ "$(id -u)" = 0 ] || fail "à lancer avec sudo"

if [ "${1:-}" = "--check" ]; then
    if grep -q 'rd\.luks\.key=' /proc/cmdline; then echo "démarré par l'entrée HABITUELLE : choisir « essai phrase LUKS » dans le menu GRUB"; exit 1; fi
    if keyctl search @u user cryptsetup >/dev/null 2>&1; then echo "phrase PRÉSENTE dans le trousseau de root : Linux la reçoit bien"
    else echo "phrase ABSENTE (le délai est d'environ 2 min 30 après la saisie ; démarré depuis $(cut -d. -f1 /proc/uptime) s)"; exit 1; fi
    exit 0
fi
if [ "${1:-}" = "--undo" ]; then
    if [ -f "$CUSTOM" ]; then t=$(mktemp "$CUSTOM.XXXXXX"); sans_bloc "$CUSTOM" > "$t"; chmod --reference="$CUSTOM" "$t"; mv -f "$t" "$CUSTOM"; fi
    rm -f /boot/initramfs-linux-asahi-phrase.img
    echo "entrée et image d'essai retirées"
    exit 0
fi

# ---- installation : tout est contrôlé avant de toucher au menu ----
for f in "$CONF" "$KERNEL" "$IMG" "$GRUBCFG"; do [ -s "$f" ] || fail "$f absent"; done
grep -q 'custom\.cfg' "$GRUBCFG" || fail "grub.cfg ne lit pas custom.cfg"
E=$(entree_essai "$GRUBCFG") || fail "grub.cfg : forme inattendue, rien modifié"
W=$(mktemp -d); trap 'rm -f "$W"/*; rmdir "$W"' EXIT
conf_essai "$CONF" "$W/conf"
mkinitcpio -c "$W/conf" -k "$KERNEL" -g "$W/essai.img"
controle_image "$W/essai.img"
MANQUE=$(comm -23 <(modules "$IMG") <(modules "$W/essai.img"))
[ -z "$MANQUE" ] || fail "modules absents de l'image d'essai : $MANQUE"
install -m 0600 "$W/essai.img" "$IMG_ESSAI"
cmp -s "$W/essai.img" "$IMG_ESSAI" || fail "copie de l'image différente"
[ -f "$CUSTOM" ] || install -m 0644 /dev/null "$CUSTOM"
cp -a --backup=numbered "$CUSTOM" "$CUSTOM.avant-essai-phrase"
t=$(mktemp "$CUSTOM.XXXXXX")
{ sans_bloc "$CUSTOM"; echo "$DEBUT"; printf '%s\n' "$E"; echo "$FIN"; } > "$t"
if command -v grub-script-check >/dev/null && ! grub-script-check "$t"; then rm -f "$t"; fail "syntaxe GRUB refusée, menu intact"; fi
chmod --reference="$CUSTOM" "$t"; mv -f "$t" "$CUSTOM"
sync
echo "entrée ajoutée : « Arch - essai phrase LUKS dans Linux ». L'entrée habituelle reste celle par défaut."
echo "Suite : redémarrer, choisir cette entrée, retaper la phrase avec les MÊMES touches que dans GRUB, puis dans les 2 min :"
echo "  sudo $0 --check"
