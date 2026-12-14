#!/usr/bin/env python3
"""Reconstruit un store d'époque (xART + catacombe) depuis une capture RO, et imprime les sha à épingler.

OFFLINE, lecture seule côté SEP : ne parle à aucun matériel, ne déchiffre rien (corps LTFC/locker opaques,
simplement recopiés). But : fiabiliser la préparation d'un run (J32/J33…) en remplaçant les scripts ad hoc.

Entrées :
  --capture DIR   : un dossier `epoch-capture-*` produit par tools/dump_apfs_ro.py (contient xart/*.gl.bin + apsb/).
  --catacomb DIR  : (optionnel) le dossier copié depuis macOS `/Library/Catacomb/<UUID>/` contenant les .cat
                    (NSKeyedArchiver). Si fourni, on extrait les blobs LTFC/HRLB (CatacombSecureData).
  --out-store DIR : où écrire le store xART (master_1/2.bin, locker_*.bin, os_uuid, SHA256SUMS).
  --out-catacomb DIR : où écrire la catacombe (catacomb_uid_none/501.bin, biolockout.bin, SHA256SUMS, provenance.json).

Sortie : les sha256 à coller dans pending/j3x_*.sh (WANT_M1_SHA, WANT_M2_SHA, WANT_OS_UUID, WANT_CAT_*_SHA,
WANT_BIOLOCKOUT_SHA). Valide les CRC des lockers et les magics LTFC/HRLB (fail si incohérent).

Aucun secret extrait, aucune copie de code Apple. Le corps scellé n'est jamais interprété.
"""
import argparse
import hashlib
import importlib.util
import os
import plistlib
import sys

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
_spec = importlib.util.spec_from_file_location(
    "xart", os.path.join(REPO, "driver", "sepreplay", "xart.py")
)
xart = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(xart)


def sha(b):
    return hashlib.sha256(b).hexdigest()


def build_xart(capture, out):
    xdir = os.path.join(capture, "xart")
    gls = [f for f in os.listdir(xdir) if f.endswith(".gl.bin")]
    if len(gls) != 1:
        sys.exit("attendu 1 .gl.bin dans %s, trouvé %d" % (xdir, len(gls)))
    lockers = xart.parse_coffre(open(os.path.join(xdir, gls[0]), "rb").read())
    bad = [l.slot for l in lockers if not l.crc_ok]
    if bad:
        sys.exit("CRC locker invalide aux slots %s (époque corrompue ?)" % bad)
    os.makedirs(out, exist_ok=True)
    shas = {}
    for l in lockers:
        if l.type == xart.T_USER_MASTER:
            name = "master_1.bin"
        elif l.type == xart.T_SEP_MASTER:
            name = "master_2.bin"
        else:
            name = "locker_%s.bin" % l.uuid.hex()
        open(os.path.join(out, name), "wb").write(l.payload)
        shas[name] = sha(l.payload)
    # os_uuid = volume_group_id (APSB +0x3F0) du volume SYSTEM (role 0x0001)
    apsb = open(os.path.join(capture, "apsb", "apsb_00_role0x0001.bin"), "rb").read()
    os_uuid = apsb[0x3F0:0x400].hex()
    open(os.path.join(out, "os_uuid"), "w").write(os_uuid)
    names = sorted(n for n in os.listdir(out) if n.endswith(".bin")) + ["os_uuid"]
    with open(os.path.join(out, "SHA256SUMS"), "w") as f:
        for n in names:
            f.write("%s  %s\n" % (sha(open(os.path.join(out, n), "rb").read()), n))
    return shas, os_uuid, len(lockers)


def _resolve(objs, v):
    return objs[v.data] if isinstance(v, plistlib.UID) else v


def _secure_blob(path, key):
    d = plistlib.load(open(path, "rb"))
    v = _resolve(d["$objects"], d["$top"][key])
    if isinstance(v, dict) and "NS.data" in v:
        v = v["NS.data"]
    return bytes(v)


def build_catacomb(src, out):
    # Les 3 .cat (NSKeyedArchiver). master.cat/user_*.cat -> CatacombSecureData (LTFC) ;
    # biolockout.cat -> BioLockoutRecordSecureData (HRLB).
    files = os.listdir(src)
    user = next((f for f in files if f.startswith("user_") and f.endswith(".cat")), None)
    jobs = [("master.cat", "CatacombSecureData", "catacomb_uid_none.bin", b"LTFC")]
    if user:
        jobs.append((user, "CatacombSecureData", "catacomb_uid_501.bin", b"LTFC"))
    jobs.append(("biolockout.cat", "BioLockoutRecordSecureData", "biolockout.bin", b"HRLB"))
    os.makedirs(out, exist_ok=True)
    shas = {}
    for fname, key, dst, magic in jobs:
        p = os.path.join(src, fname)
        if not os.path.exists(p):
            sys.exit("catacombe : %s absent dans %s" % (fname, src))
        blob = _secure_blob(p, key)
        if blob[:4] != magic:
            sys.exit("catacombe : %s magic %r attendu %r" % (dst, blob[:4], magic))
        open(os.path.join(out, dst), "wb").write(blob)
        shas[dst] = sha(blob)
    with open(os.path.join(out, "SHA256SUMS"), "w") as f:
        for n in sorted(shas):
            f.write("%s  %s\n" % (shas[n], n))
    return shas


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--capture", required=True)
    ap.add_argument("--catacomb")
    ap.add_argument("--out-store", required=True)
    ap.add_argument("--out-catacomb")
    a = ap.parse_args()

    shas, os_uuid, n = build_xart(a.capture, a.out_store)
    print("=== store xART -> %s (%d lockers) ===" % (a.out_store, n))
    print("WANT_M1_SHA   =", shas["master_1.bin"])
    print("WANT_M2_SHA   =", shas["master_2.bin"])
    print("WANT_OS_UUID  =", os_uuid)
    if a.catacomb:
        if not a.out_catacomb:
            sys.exit("--catacomb fourni sans --out-catacomb")
        cshas = build_catacomb(a.catacomb, a.out_catacomb)
        print("=== catacombe -> %s ===" % a.out_catacomb)
        print("WANT_CAT_NONE_SHA   =", cshas["catacomb_uid_none.bin"])
        print("WANT_CAT_501_SHA    =", cshas.get("catacomb_uid_501.bin", "(absent)"))
        print("WANT_BIOLOCKOUT_SHA =", cshas["biolockout.bin"])


if __name__ == "__main__":
    main()
