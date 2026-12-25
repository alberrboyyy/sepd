#!/usr/bin/env bash
# pending/luks_phrase_initramfs.sh — étape 1 : faire saisir la phrase LUKS dans l'initramfs, pour que Linux la reçoive.
#
# BUT : ajouter une entrée de menu GRUB d'ESSAI qui démarre un 2e initramfs SANS /cryptkey.bin. systemd-cryptsetup y demande
#   la phrase et la garde environ 2 min 30 dans le trousseau noyau de root (clé « cryptsetup »). On vérifie seulement qu'elle
#   y est : présente ou absente, jamais sa valeur ni sa longueur.
# ENDPOINTS SEP TOUCHÉS : aucun.
# RISQUE : faible. L'entrée habituelle, son initramfs, BOOTAA64.EFI, m1n1 et les clés LUKS ne sont pas modifiés. Si l'essai ne
#   démarre pas : redémarrer et prendre l'entrée habituelle. Pendant l'essai, la phrase est tapée DEUX fois (GRUB, puis Linux).
# CLAVIER : GRUB lit le clavier en américain (inchangé ici) ; l'initramfs d'essai utilise la disposition de /etc/vconsole.conf
#   (hook sd-vconsole), comme la console normale.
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

conf_essai() {   # conf_essai SOURCE DEST : même configuration, sans le fichier de clé
    sed -E '/^FILES=/s#[[:space:]]*/cryptkey\.bin##' "$1" > "$2"
    if grep -qE '^[^#]*cryptkey' "$2"; then fail "cryptkey.bin encore présent dans la configuration d'essai"; fi
    grep -qE '^HOOKS=.*[ (]sd-vconsole[ )]' "$2" || fail "hook sd-vconsole attendu dans $1 (disposition du clavier)"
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
bloc_sain() {   # 0 ou 1 paire DEBUT / FIN, dans cet ordre ; sinon sans_bloc effacerait la fin du fichier
    awk -v d="$DEBUT" -v f="$FIN" '$0 == d { if (o || n) x = 1; o = 1; n++ } $0 == f { if (!o) x = 1; o = 0 } END { exit (x || o) }' "$1"
}
sans_bloc() { awk -v d="$DEBUT" -v f="$FIN" '$0 == d { s = 1 } !s { print } $0 == f { s = 0 }' "$1"; }
fichiers() { lsinitcpio -l "$1" | sort -u; }
modules() { sed -nE 's#^.*/([^/]+)\.ko(\.[a-z0-9]+)?$#\1#p' "$1" | tr - _ | sort -u; }   # modules LISTE
modules_clavier() {   # pilotes chargeables entre chaque clavier physique et la racine du bus ; le reste est dans le noyau
    local i d m
    for i in /sys/class/input/input*; do
        case "$(readlink -f "$i")" in */virtual/*) continue ;; esac
        [[ "$(cat "$i/name")" == *[Kk]eyboard* ]] || continue
        d=$(readlink -f "$i/device")
        while [ "$d" != /sys/devices ] && [ "$d" != / ]; do
            m=$(readlink -f "$d/driver/module" 2>/dev/null || true); m=${m##*/}
            if [ -n "$m" ] && [ -e "/sys/module/$m/initstate" ]; then echo "$m"; fi
            d=$(dirname "$d")
        done
    done | sort -u
    for i in /sys/class/input/input*; do
        case "$(readlink -f "$i")" in */virtual/*) ;; *) if [[ "$(cat "$i/name")" == *[Kk]eyboard* ]]; then return 0; fi ;; esac
    done
    return 1
}
controle_clavier() {   # controle_clavier LISTE
    local c m
    c=$(modules_clavier) || fail "aucun clavier physique trouvé dans /sys/class/input"
    for m in $c; do modules "$1" | grep -qx "$m" || fail "pilote du clavier absent de l'image d'essai : $m"; done
    m=$(sed -nE 's/^KEYMAP="?([^"]+)"?$/\1/p' /etc/vconsole.conf); [ -n "$m" ] || fail "KEYMAP absent de /etc/vconsole.conf"
    grep -qE "/keymaps/.*/$m\.map(\.gz)?$" "$1" && grep -qE 'etc/vconsole\.conf$' "$1" && grep -qE 'bin/loadkeys$' "$1" \
        || fail "disposition $m incomplète dans l'image d'essai"
    echo "disposition du clavier dans l'image d'essai : $m"
    echo "clavier : pilotes chargeables présents dans l'image d'essai (${c//$'\n'/ }) ; les autres sont dans le noyau"
}
controle_sources() {   # ce que « mkinitcpio -c » ignorerait, ou un fichier de clé venu d'ailleurs
    local f
    for f in /etc/mkinitcpio.conf.d/*.conf; do [ ! -e "$f" ] || fail "$f existe : « mkinitcpio -c » l'ignorerait, l'image d'essai serait différente"; done
    [ ! -e /etc/crypttab.initramfs ] || fail "/etc/crypttab.initramfs existe : il serait copié dans l'image"
    command -v keyctl >/dev/null || fail "keyctl absent (paquet keyutils) : le contrôle final serait impossible"
}
controle_image() {   # controle_image LISTE
    local l f; l=$(cat "$1"); [ -n "$l" ] || fail "liste de l'image d'essai vide"
    if grep -qE '(^|/)etc/crypttab$' <<<"$l"; then fail "$1 : l'image contient un crypttab, qui peut désigner un fichier de clé"; fi
    if grep -q 'cryptkey' <<<"$l"; then fail "$1 contient un fichier de clé"; fi
    grep -q 'systemd-cryptsetup$' <<<"$l" || fail "$1 sans systemd-cryptsetup"
    for f in usr/bin/{sh,mkdir,cat,ln,keyctl,cut,date} usr/lib/essai-phrase.sh usr/lib/systemd/system/initrd.target.wants/essai-phrase.service; do
        grep -qxE "\.?/?$f" <<<"$l" || fail "$1 sans $f (sonde)"
    done
    grep -q 'systemd-ask-password' <<<"$l" || fail "$1 sans systemd-ask-password"
}

# Sonde : note PRÉSENTE / ABSENTE (et le message d'erreur de keyctl), jamais la valeur ni la longueur, à deux moments :
# (l'horloge aussi : elle saute de plusieurs jours au switch-root sur ce Mac, ce qui fait expirer la clé, VU le 2026-12-24)
# dans l'initramfs après l'ouverture du disque, puis au début du vrai système (unité posée dans /run, donc perdue au reboot).
sonde() {   # sonde DOSSIER : crochet mkinitcpio « essai-phrase », son script et son unité
    mkdir -p "$1/install"
    cat > "$1/essai-phrase.sh" <<'S'
#!/bin/sh
# essai-phrase.sh initramfs|systeme
d=/run/essai-phrase; mkdir -p $d
# clé factice sans expiration : survit-elle au switch-root, là où « cryptsetup » expire ?
[ "$1" != initramfs ] || keyctl add user essai-sepd factice @u >/dev/null 2>&1
for k in cryptsetup essai-sepd; do for r in @u @s; do
    if m=$(keyctl search $r user $k 2>&1 >/dev/null); then e=PRESENTE; else e="ABSENTE ($m)"; fi
    echo "$1 $k $r a $(cut -d. -f1 /proc/uptime) s, horloge $(date +%s) : $e" >> $d/etat
done; done
[ "$1" = initramfs ] || exit 0
cat /usr/lib/essai-phrase.sh > $d/essai-phrase.sh
u=/run/systemd/system; mkdir -p $u/sysinit.target.wants
printf '%s\n' '[Unit]' 'DefaultDependencies=no' '[Service]' 'Type=oneshot' 'KeyringMode=shared' 'TimeoutStartSec=5' \
    'ExecStart=/bin/sh /run/essai-phrase/essai-phrase.sh systeme' > $u/essai-phrase-systeme.service
ln -sf ../essai-phrase-systeme.service $u/sysinit.target.wants/essai-phrase-systeme.service
S
    cat > "$1/essai-phrase.service" <<'S'
[Unit]
Description=essai : phrase LUKS presente ou absente du trousseau
DefaultDependencies=no
After=systemd-cryptsetup@cryptroot.service
# initrd-cleanup lance « isolate », qui arrêterait une sonde encore en cours : passer avant lui
Before=initrd-cleanup.service initrd-switch-root.target
[Service]
Type=oneshot
KeyringMode=shared
TimeoutStartSec=5
TimeoutStopSec=2
ExecStart=/bin/sh /usr/lib/essai-phrase.sh initramfs
S
    cat > "$1/install/essai-phrase" <<S
build() {
    add_binary keyctl
    add_binary cut
    add_binary date
    add_file "$1/essai-phrase.sh" /usr/lib/essai-phrase.sh 644
    add_file "$1/essai-phrase.service" /usr/lib/systemd/system/essai-phrase.service 644
    add_symlink /usr/lib/systemd/system/initrd.target.wants/essai-phrase.service ../essai-phrase.service
}
S
}
nettoie() {   # nettoie DOSSIER : seulement les fichiers créés ici
    rm -f "$1"/sonde/install/essai-phrase "$1"/sonde/essai-phrase.sh "$1"/sonde/essai-phrase.service
    if [ -d "$1/sonde" ]; then rmdir "$1/sonde/install" "$1/sonde"; fi
    rm -f "$1"/*; rmdir "$1"
}
construire() {   # construire DOSSIER : DOSSIER/conf -> DOSSIER/essai.img, avec la sonde
    sonde "$1/sonde"
    sed -i -E '/^HOOKS=/s/\)[[:space:]]*$/ essai-phrase)/' "$1/conf"
    grep -qE '^HOOKS=.* essai-phrase\)$' "$1/conf" || fail "sonde non ajoutée aux HOOKS"
    mkinitcpio -D "$1/sonde" -D /etc/initcpio -D /usr/lib/initcpio -c "$1/conf" -k "$KERNEL" -g "$1/essai.img"
}

case "${1:-}" in
--selftest)
    d=$(mktemp -d); trap 'nettoie "$d"' EXIT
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
    bloc_sain "$d/c" && bloc_sain /dev/null || fail "bloc sain refusé"
    [ "$(sans_bloc "$d/c")" = $'avant\napres' ] || fail "retrait du bloc"
    grep -vxF "$FIN" "$d/c" > "$d/c2"; if bloc_sain "$d/c2"; then fail "bloc sans FIN accepté"; fi
    grep -vxF "$DEBUT" "$d/c" > "$d/c2"; if bloc_sain "$d/c2"; then fail "bloc sans DEBUT accepté"; fi
    controle_sources
    construire "$d" > "$d/mk.log" 2>&1 || { tail -5 "$d/mk.log" >&2; fail "mkinitcpio"; }
    fichiers "$d/essai.img" > "$d/essai.l"; controle_image "$d/essai.l"; controle_clavier "$d/essai.l"
    echo etc/crypttab >> "$d/essai.l"; if (controle_image "$d/essai.l") 2>/dev/null; then fail "crypttab accepté"; fi
    echo "SELFTEST OK (aucun fichier système touché)"
    exit 0 ;;
''|--check|--undo) ;;
*) echo "usage : $0 [--selftest | --check | --undo]" >&2; exit 64 ;;
esac
[ "$(id -u)" = 0 ] || fail "à lancer avec sudo"

if [ "${1:-}" = "--check" ]; then
    command -v keyctl >/dev/null || { echo "keyctl absent : contrôle IMPOSSIBLE, ce n'est pas « phrase absente »" >&2; exit 2; }
    if grep -q 'rd\.luks\.key=' /proc/cmdline; then echo "démarré par l'entrée HABITUELLE : choisir « essai phrase LUKS » dans le menu GRUB"; exit 1; fi
    echo "--- sonde ---"; cat /run/essai-phrase/etat 2>/dev/null || echo "aucun relevé : la sonde n'a pas tourné"
    if systemd-run --quiet --wait -p KeyringMode=shared keyctl search @s user cryptsetup >/dev/null 2>&1; then echo "service système : PRÉSENTE"; else echo "service système : ABSENTE"; fi
    if keyctl search @u user essai-sepd >/dev/null 2>&1; then echo "clé factice sans expiration : PRÉSENTE"; else echo "clé factice sans expiration : ABSENTE"; fi
    echo "--- maintenant, $(cut -d. -f1 /proc/uptime) s ---"
    if keyctl search @u user cryptsetup >/dev/null 2>&1; then echo "phrase PRÉSENTE dans le trousseau de root : Linux la reçoit bien"
    else echo "phrase ABSENTE (le délai est d'environ 2 min 30 après la saisie ; démarré depuis $(cut -d. -f1 /proc/uptime) s)"; exit 1; fi
    exit 0
fi
if [ "${1:-}" = "--undo" ]; then
    if [ -f "$CUSTOM" ]; then
        bloc_sain "$CUSTOM" || fail "$CUSTOM : lignes de début et de fin de bloc dépareillées, à corriger à la main"
        t=$(mktemp "$CUSTOM.XXXXXX"); sans_bloc "$CUSTOM" > "$t"; chmod --reference="$CUSTOM" "$t"; mv -f "$t" "$CUSTOM"
    fi
    rm -f /boot/initramfs-linux-asahi-phrase.img
    echo "entrée et image d'essai retirées"
    exit 0
fi

# ---- installation : tout est contrôlé avant de toucher au menu ----
for f in "$CONF" "$KERNEL" "$IMG" "$GRUBCFG"; do [ -s "$f" ] || fail "$f absent"; done
grep -q 'custom\.cfg' "$GRUBCFG" || fail "grub.cfg ne lit pas custom.cfg"
controle_sources
if [ -f "$CUSTOM" ]; then bloc_sain "$CUSTOM" || fail "$CUSTOM : lignes de début et de fin de bloc dépareillées, à corriger à la main"; fi
E=$(entree_essai "$GRUBCFG") || fail "grub.cfg : forme inattendue, rien modifié"
W=$(mktemp -d); trap 'nettoie "$W"' EXIT
conf_essai "$CONF" "$W/conf"
construire "$W"
fichiers "$IMG" > "$W/actuelle.l" || fail "$IMG illisible par lsinitcpio"
fichiers "$W/essai.img" > "$W/essai.l" || fail "image d'essai illisible par lsinitcpio"
controle_image "$W/essai.l"
modules "$W/actuelle.l" > "$W/actuelle.m"; modules "$W/essai.l" > "$W/essai.m"
[ -s "$W/actuelle.m" ] && [ -s "$W/essai.m" ] || fail "liste de modules vide : comparaison impossible"
MANQUE=$(comm -23 "$W/actuelle.m" "$W/essai.m")
[ -z "$MANQUE" ] || fail "modules absents de l'image d'essai : $MANQUE"
controle_clavier "$W/essai.l"
ECARTS=$(comm -3 "$W/actuelle.l" "$W/essai.l" | grep -vE 'cryptkey|essai-phrase|usr/bin/(keyctl|cut|date)$|libkeyutils' || true)
if [ -n "$ECARTS" ]; then echo "autres écarts (à gauche : image actuelle seule ; décalé : essai seul), $(wc -l <<<"$ECARTS") lignes :"; head -40 <<<"$ECARTS"; fi
echo "--- entrée qui va être ajoutée au menu ---"; printf '%s\n' "$E"; echo "---"
REP=""; read -r -p "Taper OUI pour l'ajouter (autre chose = abandon, rien n'est modifié) : " REP || true
[ "$REP" = OUI ] || fail "abandon : rien n'a été modifié"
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
echo "Suite : redémarrer et choisir cette entrée. Dans GRUB : comme d'habitude. Dans Linux : attendre 2 s, puis taper les CARACTÈRES"
echo "de la phrase, clavier de /etc/vconsole.conf. Si elle est refusée : redémarrer par l'entrée habituelle. Ensuite :"
echo "  sudo $0 --check"
