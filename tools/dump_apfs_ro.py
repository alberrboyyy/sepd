#!/usr/bin/env python3
# tools/dump_apfs_ro.py — LECTURE SEULE du disque. Porte la logique APFS de tools/read_xart.sh
# (parcours omap -> APSB -> fs-tree -> dir records -> extents) en pread() natif sur /dev/nvme0n1pN,
# SANS m1n1 ni proxy.
#
# Fait DEUX choses, uniquement en lecture (os.open O_RDONLY + os.pread) :
#   1. p1 (iBootSystemContainer) : trouve le volume de rôle xART (0x100), liste ses fichiers racine et
#      dumpe chacun (dont le coffre .gl) dans <out>/xart/.
#   2. p2 (Container macOS) : énumère tous les volumes (APSB), dumpe le bloc superbloc (4096 o) de chacun
#      dans <out>/apsb/ (avec rôle + nom), pour qu'on identifie hors-ligne le volume_group_id (= os_uuid).
#
# N'ÉCRIT RIEN sur le disque, ne touche NI le SEP NI macOS. Ne monte rien. Pas de dd, pas de partition.
# Sortie chownée à l'utilisateur appelant (SUDO_UID) pour relecture sans root.
#
# Usage :  sudo python3 tools/dump_apfs_ro.py [OUTDIR]
#   OUTDIR par défaut = /home/albert/epoch-capture-<horodatage>
import os, sys, struct, hashlib, time

BS = 4096
NXSB = 0x4253584E   # 'NXSB' conteneur
APSB = 0x42535041   # 'APSB' volume
XART = 0x100        # rôle volume xART
TY_DREC, TY_EXTENT = 9, 8
SHIFT = 60
ROOT_INO = 2

U16 = lambda b, o: struct.unpack_from("<H", b, o)[0]
U32 = lambda b, o: struct.unpack_from("<I", b, o)[0]
U64 = lambda b, o: struct.unpack_from("<Q", b, o)[0]


class Dev:
    """Accès bloc en LECTURE SEULE (O_RDONLY + pread). base = bloc de départ du conteneur dans la
    partition (0 quand on lit la partition du conteneur directement)."""
    def __init__(self, path, base=0):
        self.fd = os.open(path, os.O_RDONLY)
        self.base = base

    def rd(self, lba):
        return os.pread(self.fd, BS, (self.base + lba) * BS)

    def close(self):
        os.close(self.fd)


def best_superblock(dev):
    sb = dev.rd(0)
    if U32(sb, 32) != NXSB:
        return None
    bx = U64(sb, 16)
    best = sb
    nchk = min(U32(sb, 104), 64)
    xp_base = U64(sb, 112)
    for i in range(nchk):
        c = dev.rd(xp_base + i)
        if U32(c, 32) == NXSB and U64(c, 16) > bx:
            best, bx = c, U64(c, 16)
    return best


def omap_lookup(node, key):
    fl = U16(node, 32); lvl = U16(node, 34); nk = U32(node, 36)
    if lvl != 0 or not (fl & 4):
        return None
    toc = U16(node, 40) + 56; ks = toc + U16(node, 42); ve = len(node) - (40 if fl & 1 else 0)
    for i in range(nk):
        k = U16(node, toc + i * 4); v = U16(node, toc + i * 4 + 2)
        if U64(node, k + ks) == key:
            vo = ve - v
            return U64(node, vo + 8)  # OmapVal.paddr@8
    return None


def enum_volumes(dev, sb):
    """Renvoie [(fs_oid, apsb_paddr, apsb_block_bytes)] pour chaque volume du conteneur."""
    cont_omap = dev.rd(U64(sb, 160))
    cont_node = dev.rd(U64(cont_omap, 48))
    out = []
    for i in range(100):
        fs = U64(sb, 184 + 8 * i)
        if not fs:
            continue
        pa = omap_lookup(cont_node, fs)
        if pa is None:
            continue
        asb = dev.rd(pa)
        if U32(asb, 32) == APSB:
            out.append((fs, pa, asb))
    return out


def vol_role(asb):
    return U16(asb, 964)


def vol_name(asb):
    # apfs_volname : chaîne C à +0x2C0 (700). Robuste : on coupe au premier NUL.
    raw = asb[700:700 + 256]
    z = raw.find(b"\x00")
    return raw[:z if z >= 0 else len(raw)].decode("utf-8", "replace")


def dump_xart_files(dev, sb, outdir):
    """Trouve le volume xART, liste et dumpe ses fichiers racine (dont .gl). Retourne la liste dumpée."""
    xart_pa = None
    for fs_oid, pa, asb in enum_volumes(dev, sb):
        if vol_role(asb) == XART:
            xart_pa = pa; xart_asb = asb; break
    if xart_pa is None:
        print("  [p1] volume xART introuvable", flush=True)
        return []
    print(f"  [p1] volume xART : APSB @ block {xart_pa:#x} nom='{vol_name(xart_asb)}'", flush=True)
    vol_omap = dev.rd(U64(xart_asb, 128))
    vol_node = dev.rd(U64(vol_omap, 48))
    root_pa = omap_lookup(vol_node, U64(xart_asb, 136))
    if root_pa is None:
        print("  [p1] racine fs introuvable (omap multi-niveaux ?) — STOP", flush=True)
        return []
    fsroot = dev.rd(root_pa)
    fl = U16(fsroot, 32); lvl = U16(fsroot, 34); nk = U32(fsroot, 36)
    print(f"  [p1] fs-root niveau={lvl} nkeys={nk} flags={fl:#x}", flush=True)
    if lvl != 0:
        print("  [p1] fs-tree multi-niveaux (non porté) — STOP, rien écrit", flush=True)
        return []
    toc = U16(fsroot, 40) + 56; ks = toc + U16(fsroot, 42); ve = len(fsroot) - (40 if fl & 1 else 0)
    drecs = []; extents = {}
    for i in range(nk):
        ko = U16(fsroot, toc + i * 8); kl = U16(fsroot, toc + i * 8 + 2)
        vo = U16(fsroot, toc + i * 8 + 4); vl = U16(fsroot, toc + i * 8 + 6)
        key = fsroot[ks + ko:ks + ko + kl]; val = fsroot[ve - vo:ve - vo + vl]
        if len(key) < 8:
            continue
        oid_type = U64(key, 0); ino = oid_type & ((1 << SHIFT) - 1); typ = oid_type >> SHIFT
        if typ == TY_DREC and ino == ROOT_INO and len(key) >= 12:
            nlen = (U32(key, 8) & 0x3ff)
            name = key[12:12 + max(nlen - 1, 0)].decode("utf-8", "replace")
            file_id = U64(val, 0) if len(val) >= 8 else 0
            drecs.append((name, file_id))
        elif typ == TY_EXTENT and len(val) >= 16:
            length = U64(val, 0) & 0x00ffffffffffffff; phys = U64(val, 8)
            extents.setdefault(ino, []).append((U64(key, 8), length, phys))
    dumped = []
    for name, fid in drecs:
        exts = sorted(extents.get(fid, []))
        if not exts:
            continue
        data = bytearray()
        for logical, length, phys in exts:
            n = length; cur = phys
            while n > 0:
                blk = dev.rd(cur); take = min(BS, n); data += blk[:take]; n -= take; cur += 1
        safe = "".join(ch if ch.isalnum() or ch in "._-" else "_" for ch in name) or "file"
        fn = os.path.join(outdir, f"xart__{safe}.bin")
        with open(fn, "wb") as f:
            f.write(data)
        sha = hashlib.sha256(bytes(data)).hexdigest()
        print(f"  [p1] '{name}' -> {os.path.basename(fn)} : {len(data)} o, sha {sha[:16]}", flush=True)
        dumped.append((name, fn, len(data), sha))
    return dumped


def dump_container_apsbs(dev, sb, outdir):
    """Dumpe le bloc APSB de chaque volume du conteneur + un index des rôles/noms."""
    idx = []
    for n, (fs_oid, pa, asb) in enumerate(enum_volumes(dev, sb)):
        role = vol_role(asb); name = vol_name(asb)
        fn = os.path.join(outdir, f"apsb_{n:02d}_role{role:#06x}.bin")
        with open(fn, "wb") as f:
            f.write(asb)
        print(f"  [p2] vol#{n} role={role:#06x} nom='{name}' -> {os.path.basename(fn)}", flush=True)
        idx.append((n, role, name, os.path.basename(fn)))
    with open(os.path.join(outdir, "volumes.txt"), "w") as f:
        for n, role, name, bn in idx:
            f.write(f"{n}\trole={role:#06x}\tname={name}\t{bn}\n")
    return idx


def chown_tree(path, uid, gid):
    for root, dirs, files in os.walk(path):
        os.chown(root, uid, gid)
        for x in dirs + files:
            try:
                os.chown(os.path.join(root, x), uid, gid)
            except OSError:
                pass


def main():
    if os.geteuid() != 0:
        print("root requis (pread sur /dev/nvme0n1pN). Lance : sudo python3 tools/dump_apfs_ro.py")
        sys.exit(1)
    stamp = time.strftime("%Y%m%d-%H%M%S")
    out = sys.argv[1] if len(sys.argv) > 1 else f"/home/albert/epoch-capture-{stamp}"
    xdir = os.path.join(out, "xart"); adir = os.path.join(out, "apsb")
    os.makedirs(xdir, exist_ok=True); os.makedirs(adir, exist_ok=True)
    print(f"sortie : {out}\n(LECTURE SEULE — aucune écriture disque, aucun SEP)\n")

    print("== p1 /dev/nvme0n1p1 (iBootSystemContainer -> xART .gl) ==")
    d1 = Dev("/dev/nvme0n1p1", base=0)
    sb1 = best_superblock(d1)
    if sb1 is None:
        print("  [p1] pas de superbloc NXSB au bloc 0 — STOP")
    else:
        dump_xart_files(d1, sb1, xdir)
    d1.close()

    print("\n== p2 /dev/nvme0n1p2 (Container macOS -> superblocs de volume) ==")
    d2 = Dev("/dev/nvme0n1p2", base=0)
    sb2 = best_superblock(d2)
    if sb2 is None:
        print("  [p2] pas de superbloc NXSB au bloc 0 — STOP")
    else:
        dump_container_apsbs(d2, sb2, adir)
    d2.close()

    uid = int(os.environ.get("SUDO_UID", "1000")); gid = int(os.environ.get("SUDO_GID", "1000"))
    chown_tree(out, uid, gid)
    print(f"\nTerminé (lecture seule). Dumps dans {out}/ (chownés {uid}:{gid}).")


if __name__ == "__main__":
    main()
