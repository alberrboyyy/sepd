#!/usr/bin/env python3
"""Compare des corps de requête EP 0x12 champ par champ (en-tête IPC + mots), SANS afficher les zones scellées.

Usage : sks_body_diff.py LEN NAME=PATH [NAME=PATH ...] [--secret 0x64:0x8c]

- Ne lit que les LEN premiers octets de chaque fichier (buffer OOL partagé : le reste appartient à d'autres messages).
- Les plages --secret (défaut 0x64:0x8c = blob media-key enveloppée du 0x32) ne sont JAMAIS affichées : seulement
  sha256 tronqué à 8 hex + égalité entre fichiers.
- Grille de champs : sks_protocol.md §1.6 (en-tête 0x00-0x53) + bit2_lift_spec.md §B/§F.1 (corps 0x32).
Lecture seule.
"""
import hashlib
import sys

FIELDS = [
    (0x00, 4, "hdr_len"), (0x04, 16, "digest16"), (0x14, 4, "hdr_version"), (0x18, 8, "usec_time"),
    (0x20, 4, "flags"), (0x24, 8, "ctx+0x20"), (0x2c, 8, "proc_uniqueid"), (0x34, 4, "cred_uid"),
    (0x38, 20, "cdhash"), (0x4c, 4, "ctx+0x48"), (0x50, 4, "word@50"), (0x54, 4, "state@54"),
    (0x58, 8, "u64@58"), (0x60, 4, "blob_len@60"),
]


def le(b):
    return int.from_bytes(b, "little")


def main():
    a = sys.argv[1:]
    secret = [(0x64, 0x8c)]
    if "--secret" in a:
        i = a.index("--secret")
        secret = [tuple(int(x, 16) for x in s.split(":")) for s in a[i + 1].split(",")]
        del a[i:i + 2]
    n = int(a[0], 0)
    bodies = []
    for spec in a[1:]:
        name, path = spec.split("=", 1)
        with open(path, "rb") as f:
            bodies.append((name, f.read(n)))
    fields = list(FIELDS)
    end_hdr = 0x64
    for s, e in secret:
        fields.append((s, e - s, "SCELLÉ(sha8)"))
    last = max(e for _, e in secret)
    o = last
    while o + 4 <= n:
        fields.append((o, 4, "word@%02x" % o))
        o += 4
    print("champ".ljust(20), " | ".join(nm.ljust(26) for nm, _ in bodies))
    for off, ln, fname in fields:
        vals = []
        for nm, b in bodies:
            chunk = b[off:off + ln]
            if len(chunk) < ln:
                vals.append("(absent)")
            elif fname.startswith("SCELLÉ"):
                vals.append("sha8=" + hashlib.sha256(chunk).hexdigest()[:8])
            elif ln in (4, 8):
                vals.append("0x%x" % le(chunk))
            else:
                vals.append(chunk.hex()[:24] + ("…" if ln > 12 else ""))
        same = "=" if len(set(vals)) == 1 else "≠"
        print(("0x%02x+%d %s" % (off, ln, fname)).ljust(20), " | ".join(v.ljust(26) for v in vals), same)
    _ = end_hdr


if __name__ == "__main__":
    main()
