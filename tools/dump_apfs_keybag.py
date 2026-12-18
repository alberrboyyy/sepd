#!/usr/bin/env python3
# tools/dump_apfs_keybag.py — LECTURE SEULE du disque (O_RDONLY + pread), AUCUNE écriture, ne touche NI SEP NI macOS,
# ne monte rien, pas de dd, pas de partition. Porte la même logique APFS RO que tools/dump_apfs_ro.py.
#
# BUT : sortir les octets du/des KEYBAG(S) du conteneur macOS (p2) pour analyse HORS LIGNE — piste 1 « étape 3 »
# (lever bit2 sans HV : retrouver sur disque les blobs media-key que macOS présente au SEP via unwrap_media_key 0x32).
# Le nx_superblock porte deux pranges de keybag :
#   nx_keylocker  @ +0x510  (keybag logiciel du conteneur : enregistrements KEK/VEK enveloppés — déverrouillage FDE)
#   nx_mkb_locker @ +0x570  (media keybag)
# On dumpe les DEUX en brut + l'UUID du conteneur (clé de déchiffrement AES-XTS du keybag, traité offline ensuite).
#
# Ces blocs keybag sont CHIFFRÉS (AES-XTS par l'UUID conteneur) : ce dump v1 NE DÉCHIFFRE PAS (déchiffrement/parse =
# étape offline, hardware-free). Les octets enveloppés (comme le keybag SEP de hv-capture) restent LOCAUX, hors repo.
#
# Usage :  sudo python3 tools/dump_apfs_keybag.py [OUTDIR]
#   OUTDIR par défaut = /home/albert/apfs-keybag-<horodatage>  (chowné à l'appelant, hors repo)
import os, sys, struct, hashlib, time

BS = 4096
NXSB = 0x4253584E   # 'NXSB'
PART = "/dev/nvme0n1p2"   # conteneur macOS (cf. dump_apfs_ro.py / native-gl-read)

U32 = lambda b, o: struct.unpack_from("<I", b, o)[0]
U64 = lambda b, o: struct.unpack_from("<Q", b, o)[0]


class Dev:
    """Accès bloc en LECTURE SEULE (O_RDONLY + pread)."""
    def __init__(self, path):
        self.fd = os.open(path, os.O_RDONLY)

    def rd(self, lba, n=1):
        return os.pread(self.fd, BS * n, lba * BS)

    def close(self):
        os.close(self.fd)


def best_superblock(dev):
    """NXSB le plus récent via l'anneau de checkpoints (identique à dump_apfs_ro.py)."""
    sb = dev.rd(0)
    if U32(sb, 32) != NXSB:
        sys.exit("bloc 0 de %s n'est pas un NXSB (magic=0x%08x)" % (PART, U32(sb, 32)))
    best, bx = sb, U64(sb, 16)
    nchk = min(U32(sb, 104), 64)
    xp_base = U64(sb, 112)
    for i in range(nchk):
        c = dev.rd(xp_base + i)
        if U32(c, 32) == NXSB and U64(c, 16) > bx:
            best, bx = c, U64(c, 16)
    return best


def uuid_str(b16):
    h = b16.hex()
    return "%s-%s-%s-%s-%s" % (h[0:8], h[8:12], h[12:16], h[16:20], h[20:32])


def dump_prange(dev, sb, off, name, outdir):
    paddr = U64(sb, off)
    count = U64(sb, off + 8)
    if paddr == 0 or count == 0 or count > 4096:
        print("  [%s] (prange vide/absent : paddr=0x%x count=%d)" % (name, paddr, count))
        return None
    data = dev.rd(paddr, count)
    dst = os.path.join(outdir, "%s_paddr0x%x_%dblk.bin" % (name, paddr, count))
    with open(dst, "wb") as f:
        f.write(data)
    sh = hashlib.sha256(data).hexdigest()
    print("  [%s] paddr=0x%x, %d bloc(s) = %d o -> %s (sha %s)"
          % (name, paddr, count, len(data), os.path.basename(dst), sh[:16]))
    # aperçu non sensible : 16 premiers octets (en-tête chiffré — pas un secret en clair)
    print("       tête: %s" % data[:16].hex())
    return (name, paddr, count, len(data), sh)


def main():
    out = sys.argv[1] if len(sys.argv) > 1 else "/home/albert/apfs-keybag-%s" % time.strftime("%Y%m%d-%H%M%S")
    os.makedirs(out, exist_ok=True)
    print("sortie :", out)
    print("(LECTURE SEULE — O_RDONLY + pread ; aucune écriture disque, aucun SEP, aucun montage)\n")

    dev = Dev(PART)
    sb = best_superblock(dev)
    nx_uuid = sb[0x48:0x58]
    print("== %s (conteneur macOS) ==" % PART)
    print("  NXSB xid=%d, nx_uuid=%s (= clé AES-XTS du keybag, déchiffrement offline)\n" % (U64(sb, 16), uuid_str(nx_uuid)))

    recs = []
    for off, name in ((0x510, "nx_keylocker"), (0x570, "nx_mkb_locker")):
        r = dump_prange(dev, sb, off, name, out)
        if r:
            recs.append(r)

    # NXSB brut (référence offsets) + manifeste
    with open(os.path.join(out, "nxsb_block0.bin"), "wb") as f:
        f.write(sb)
    with open(os.path.join(out, "provenance.txt"), "w") as f:
        f.write("source: %s (RO pread), NXSB xid=%d\n" % (PART, U64(sb, 16)))
        f.write("nx_uuid (clé AES-XTS keybag): %s\n" % uuid_str(nx_uuid))
        f.write("but: piste 1 etape 3 — blobs media-key (unwrap_media_key 0x32) sur disque\n")
        f.write("NB: keybags CHIFFRES AES-XTS par nx_uuid ; dechiffrement/parse = offline, hors repo.\n")
        for name, paddr, count, ln, sh in recs:
            f.write("%s paddr=0x%x %dblk %do sha256=%s\n" % (name, paddr, count, ln, sh))

    # chown à l'appelant (comme dump_apfs_ro.py)
    uid = int(os.environ.get("SUDO_UID", os.getuid()))
    gid = int(os.environ.get("SUDO_GID", os.getgid()))
    for root, dirs, files in os.walk(out):
        os.chown(root, uid, gid)
        for fn in files:
            os.chown(os.path.join(root, fn), uid, gid)

    dev.close()
    print("\nTerminé (lecture seule). Dumps dans %s/ (chownés %d:%d)." % (out, uid, gid))
    print("Prochain = déchiffrement/parse offline (hardware-free) : localiser le blob media-key (0x32).")


if __name__ == "__main__":
    main()
