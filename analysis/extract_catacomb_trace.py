#!/usr/bin/env python3
"""Extrait les blobs catacombe (LTFC/HRLB) d'une capture HV du boot macOS, pour les rejouer via sbiod --catacomb.

OFFLINE, lecture seule : ne parle a aucun materiel, ne dechiffre rien, n'ecrit que dans --out.
Aucun secret extrait, aucune copie de code Apple : le corps scelle (LTFC/HRLB) est recopie tel quel.

Source = les OOL buf A (dir=> , AP->SEP) des messages EP=0x08 TYPE=0x6d (catacombe, LoadCatacomb) et
TYPE=0x71 (biolockout). macOS les envoie au SEP au boot (LoadCatacomb). Chaque OOL commence par un
en-tete de 0x1c octets ; le corps scelle commence au magic a l'offset 0x1c.

En-tete OOL (little-endian, VU dans la trace L6) :
  0x00  u32  flag/version   (constant 0x00000001 sur les imports observes)
  0x04  u32  longueur TOTALE du blob (tous fragments)
  0x08  u32  offset de CE fragment dans le blob
  0x14  u32  opcode/TYPE    (= TYPE du mot mailbox : 0x6d catacombe, 0x71 biolockout)
  0x18  u32  longueur de CE fragment
  0x1c  ...  corps scelle (magic LTFC ou HRLB), 'longueur de ce fragment' octets

Fragmentation : le buffer OOL fait 0x4000 o. Un blob > (0x4000 - 0x1c) est decoupe en fragments
contigus (offsets 0, puis 0x3fe4, ...). On reassemble par (total, offset, fraglen).

uid : pour LTFC, octets payload[8:12] = uid (0xffffffff = master/uid_none, 0x000001f5 = 501).
HRLB (biolockout) n'a pas de champ uid.
"""
import argparse
import hashlib
import json
import os
import struct
import sys

HDR = 0x1C
BUFSZ = 0x4000


def sha(b):
    return hashlib.sha256(b).hexdigest()


def parse_hdr(d):
    if len(d) < HDR:
        return None
    flag, total, off = struct.unpack("<III", d[0:12])
    typ, fraglen = struct.unpack("<II", d[0x14:0x1C])
    return flag, total, off, typ, fraglen


def collect(ool_dir):
    """Rend la liste ordonnee (par seq) des fragments catacombe des buffers buf A EP=0x08."""
    frags = []
    for fn in sorted(os.listdir(ool_dir)):
        if not fn.endswith("_08_A.bin"):
            continue
        try:
            seq = int(fn.split("_", 1)[0])
        except ValueError:
            continue
        d = open(os.path.join(ool_dir, fn), "rb").read()
        h = parse_hdr(d)
        if not h:
            continue
        flag, total, off, typ, fraglen = h
        if typ not in (0x6D, 0x71):
            continue
        if HDR + fraglen > len(d):
            sys.exit("fragment %s depasse le buffer (fraglen=%d)" % (fn, fraglen))
        payload = d[HDR : HDR + fraglen]
        frags.append(dict(seq=seq, file=fn, typ=typ, total=total, off=off,
                          fraglen=fraglen, payload=payload))
    return frags


def reassemble(frags):
    """Regroupe les fragments en blobs. Un nouveau blob demarre a off==0."""
    blobs = []
    cur = None
    for fr in frags:
        if fr["off"] == 0:
            if cur is not None:
                blobs.append(cur)
            cur = dict(typ=fr["typ"], total=fr["total"], buf=bytearray(fr["total"]),
                       seqs=[], got=0)
        if cur is None:
            sys.exit("fragment de continuation sans debut (seq %d)" % fr["seq"])
        if fr["typ"] != cur["typ"] or fr["total"] != cur["total"]:
            sys.exit("fragment incoherent seq %d (type/total)" % fr["seq"])
        end = fr["off"] + fr["fraglen"]
        if end > cur["total"]:
            sys.exit("fragment seq %d deborde le total (%d > %d)" % (fr["seq"], end, cur["total"]))
        cur["buf"][fr["off"]:end] = fr["payload"]
        cur["got"] += fr["fraglen"]
        cur["seqs"].append(fr["seq"])
    if cur is not None:
        blobs.append(cur)
    for b in blobs:
        if b["got"] != b["total"]:
            sys.exit("blob incomplet (seqs %s): %d/%d octets" % (b["seqs"], b["got"], b["total"]))
    return blobs


def classify(blob):
    body = bytes(blob["buf"])
    magic = body[:4]
    if blob["typ"] == 0x6D and magic == b"LTFC":
        uid = struct.unpack("<I", body[8:12])[0]
        if uid == 0xFFFFFFFF:
            return "catacomb_uid_none.bin", magic, uid
        return "catacomb_uid_%d.bin" % uid, magic, uid
    if blob["typ"] == 0x71 and magic == b"HRLB":
        return "biolockout.bin", magic, None
    sys.exit("blob inattendu type=0x%02x magic=%r" % (blob["typ"], magic))


def main():
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--capture", default=os.path.expanduser("~/hv-capture-l6"),
                    help="dossier de capture HV (contient sep.log.ool/)")
    ap.add_argument("--out", default=os.path.expanduser("~/mac-catacomb-L6"))
    ap.add_argument("--epoch", default="L6", help="etiquette d'epoque pour provenance.json")
    a = ap.parse_args()

    ool_dir = os.path.join(a.capture, "sep.log.ool")
    if not os.path.isdir(ool_dir):
        sys.exit("introuvable : %s" % ool_dir)

    frags = collect(ool_dir)
    if not frags:
        sys.exit("aucun fragment catacombe (0x6d/0x71 buf A) trouve dans %s" % ool_dir)
    blobs = reassemble(frags)

    os.makedirs(a.out, exist_ok=True)
    shas = {}
    order = []
    details = []
    for b in blobs:
        name, magic, uid = classify(b)
        body = bytes(b["buf"])
        open(os.path.join(a.out, name), "wb").write(body)
        shas[name] = sha(body)
        order.append(name)
        details.append(dict(name=name, opcode="0x%02x" % b["typ"], magic=magic.decode("latin1"),
                            uid=("0x%08x" % uid) if uid is not None else None,
                            length=b["total"], frag_seqs=b["seqs"]))
        print("%-24s op=0x%02x magic=%s len=%d uid=%s seqs=%s sha=%s"
              % (name, b["typ"], magic.decode("latin1"), b["total"],
                 ("0x%08x" % uid) if uid is not None else "-", b["seqs"], shas[name]))

    with open(os.path.join(a.out, "SHA256SUMS"), "w") as f:
        for n in sorted(shas):
            f.write("%s  %s\n" % (shas[n], n))

    prov = {
        "source": "%s/sep.log.ool (capture HV du boot macOS, OOL buf A EP=0x08 TYPE=0x6d/0x71)" % a.capture,
        "epoch": a.epoch,
        "extractor": "analysis/extract_catacomb_trace.py",
        "master_uid": "0xffffffff",
        "user_uid": 501,
        "group": "0x08",
        "import_order": [n for n in ["catacomb_uid_none.bin", "catacomb_uid_501.bin"] if n in shas],
        "biolockout_opcode": "0x71",
        "catacomb_opcode": "0x6d",
        "blobs": details,
        "note": "corps scelle LTFC/HRLB recopie octet-pour-octet depuis la trace ; zero crypto, "
                "aucun secret interprete ; AP->SEP (import LoadCatacomb). "
                "Acceptation par le SEP natif NON encore verifiee (experience a faire).",
    }
    with open(os.path.join(a.out, "provenance.json"), "w") as f:
        json.dump(prov, f, indent=2)
        f.write("\n")
    print("-> %s" % a.out)


if __name__ == "__main__":
    main()
