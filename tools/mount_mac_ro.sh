#!/usr/bin/env bash
# Exploration LECTURE SEULE des volumes macOS (APFS, /dev/nvme0n1p2) pour localiser /Library/Catacomb.
# STRICTEMENT RO : chaque montage est `-o ro`, aucun `-o rw`, aucun `dd`, aucune écriture sur le disque macOS.
# But : si la Data se monte en clair (FileVault off), extraire la catacombe cohérente avec l'époque L5 SANS HV.
# Démonte tout en sortant. Ne touche NI le SEP NI la boot policy NI m1n1.
set -u
DEV=/dev/nvme0n1p2
BASE=/mnt/mac-ro
[ "$(id -u)" = 0 ] || { echo "à lancer en root : sudo tools/mount_mac_ro.sh"; exit 1; }
command -v mount.apfs >/dev/null 2>&1 || modinfo apfs >/dev/null 2>&1 || echo "NB: module apfs (linux-apfs-rw-dkms) requis"

cleanup() {
    for v in 0 1 2 3 4 5 6 7; do mountpoint -q "$BASE-$v" 2>/dev/null && umount "$BASE-$v" 2>/dev/null; done
    blockdev --setrw "$DEV" 2>/dev/null || true
}
trap cleanup EXIT

# Barrière MATÉRIELLE anti-écriture : device en RO au niveau bloc. Si le module APFS tentait un journal-replay
# (écriture) au montage, il ÉCHOUERAIT au lieu d'écrire. Respecte « RW exclu » quoi qu'il arrive.
blockdev --setro "$DEV" || { echo "impossible de passer $DEV en RO (blockdev) : refus"; exit 1; }
echo "$DEV en lecture seule bloc : $(blockdev --getro "$DEV") (1 = RO)"

found=""
for v in 0 1 2 3 4 5 6 7; do
    mp="$BASE-$v"; mkdir -p "$mp"
    # RO STRICT. redirige les erreurs ; un volume chiffré/absent échoue proprement.
    if mount -t apfs -o ro,vol=$v "$DEV" "$mp" 2>/tmp/mac-ro-err.$v; then
        role=$(ls -a "$mp" 2>/dev/null | grep -c .)
        echo "=== vol $v : MONTÉ RO ==="
        echo "  racine : $(ls "$mp" 2>/dev/null | tr '\n' ' ' | cut -c1-200)"
        # Cherche Library/Catacomb à l'emplacement Data (racine) ET via firmlink System.
        for cat in "$mp/Library/Catacomb" "$mp/System/Volumes/Data/Library/Catacomb"; do
            if [ -d "$cat" ]; then
                echo "  >>> CATACOMBE TROUVÉE : $cat"
                ls -laR "$cat" 2>/dev/null | head -40
                found="$cat"
            fi
        done
        # Balayage par NOM (métadonnées, rapide) : tout 'Catacomb' ou l'UUID catacombe, où qu'il soit sur ce volume.
        hits=$(find "$mp" -maxdepth 7 \( -iname '*atacomb*' -o -iname '74980DEE*' \) 2>/dev/null | head -20)
        if [ -n "$hits" ]; then
            echo "  >>> trouvé(s) par nom sur vol $v :"; echo "$hits" | sed 's/^/      /'
            found="${found:-$hits}"
        fi
        umount "$mp" 2>/dev/null
    else
        echo "=== vol $v : non monté ($(tr -d '\n' </tmp/mac-ro-err.$v | cut -c1-120)) ==="
    fi
    rm -f /tmp/mac-ro-err.$v 2>/dev/null
done
echo "------------------------------------------------------------"
if [ -n "$found" ]; then
    echo "OK : catacombe lisible en RO → $found"
    echo "Dis-le-moi (colle la sortie) : je l'extrais et je bâtis la catacombe cohérente avec L5."
else
    echo "Aucune catacombe lisible en RO (Data probablement chiffrée matériellement) → la voie HV (EP 0x08) reste nécessaire."
fi
