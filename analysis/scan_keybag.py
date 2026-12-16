#!/usr/bin/env python3
"""Scanne EN LECTURE SEULE le conteneur APFS macOS (/dev/nvme0n1p2) pour CONFIRMER la présence
d'un keybag sérialisé (TLV MobileKeyBag) de l'utilisateur uid-501, en clair (volumes non chiffrés).

But : trancher « voie B » (obtenir le keybag macOS sans hyperviseur). Le volume Preboot (role 0x10) est
UNENCRYPTED (VU), donc lisible RO ; le volume Data (0x40) est chiffré (ses blocs = aléatoire, ne matchent
aucun magic ASCII). Ce script DÉTECTE la signature keybag (co-occurrence des tags ASCII VERS/TYPE/UUID/HMCK/
SIGN dans une fenêtre ~2 Ko) et rapporte PRÉSENCE + offset + tags + proximité de l'uid 0x1f5 (=501).

⚠️ DISCIPLINE : lecture seule (O_RDONLY), AUCUN octet de keybag/secret/clé n'est imprimé ni écrit —
seulement offset, taille de fenêtre, liste des tags vus, et oui/non « uid 501 proche ». L'EXTRACTION du
corps (pour load_keybag) est une étape SÉPARÉE de la voie native (go Albert), PAS ce scan.

Usage (root, RO) :  sudo python3 analysis/scan_keybag.py [/dev/nvme0n1p2] [--max-gib N] [--all]
  --max-gib N : s'arrêter après N Gio lus (défaut : tout le conteneur).
  --all       : ne pas s'arrêter au 1er keybag uid-501 trouvé (lister tous les hits).
Ne touche NI le SEP NI le disque en écriture.
"""
import os
import sys

DEV = "/dev/nvme0n1p2"
TAGS = [b"VERS", b"TYPE", b"UUID", b"HMCK", b"SIGN", b"WRAP", b"SALT", b"DATA",
        b"WPKY", b"CLAS", b"ITER", b"KTYP", b"PBKY"]
ANCHOR = b"HMCK"          # tag distinctif du keybag
WINDOW = 0x2000           # fenêtre d'inspection autour de l'ancre (8 Ko — un keybag complet)
UID501 = (501).to_bytes(4, "little")   # f5 01 00 00
CHUNK = 32 << 20          # 32 Mio
OVERLAP = WINDOW          # recouvrement pour ne pas rater une ancre à cheval


def scan(dev, max_bytes, stop_at_501):
    fd = os.open(dev, os.O_RDONLY)
    try:
        size = os.lseek(fd, 0, os.SEEK_END)
        os.lseek(fd, 0, os.SEEK_SET)
        if max_bytes:
            size = min(size, max_bytes)
        print(f"scan RO {dev} : {size/2**30:.1f} Gio, ancre {ANCHOR!r}, fenêtre {WINDOW}o", flush=True)
        hits = 0; hits_501 = 0; pos = 0; tail = b""
        while pos < size:
            n = min(CHUNK, size - pos)
            buf = tail + os.pread(fd, n, pos)
            base = pos - len(tail)
            i = 0
            while True:
                j = buf.find(ANCHOR, i)
                if j < 0:
                    break
                # APFS fragmente les fichiers → on NE regroupe PAS ; on rapporte CHAQUE HMCK avec le
                # contexte de son bloc 4 Ko (contigu sur le disque) : tags présents + uid-501 dans le bloc.
                blk_lo = (j & ~0xFFF); blk = buf[blk_lo:blk_lo + 0x1000]
                present = [t.decode() for t in TAGS if t in blk]
                off = base + j
                near501 = (UID501 in blk) or (b"USID" in blk and UID501 in buf[max(0, j - 0x1000):j + 0x1000])
                hits += 1; hits_501 += bool(near501)
                print(f"  HMCK @ {off:#x} : tags_bloc={present} uid501={bool(near501)}", flush=True)
                if near501 and stop_at_501:
                    print(f"\nCANDIDAT keybag uid-501 en clair vers {off:#x} (corps NON extrait ; à extraire proprement via APFS).")
                    return hits, hits_501
                i = j + 4
            tail = buf[-OVERLAP:]
            pos += n
            if pos % (2**30) < CHUNK:
                print(f"  … {pos/2**30:.0f} Gio lus, {hits} keybag(s), {hits_501} uid-501", flush=True)
        return hits, hits_501
    finally:
        os.close(fd)


def diag(dev, max_bytes):
    """Compte BRUT (sans règle) des marqueurs, pour prouver que la lecture sort du texte clair."""
    fd = os.open(dev, os.O_RDONLY)
    try:
        size = os.lseek(fd, 0, os.SEEK_END); os.lseek(fd, 0, os.SEEK_SET)
        if max_bytes:
            size = min(size, max_bytes)
        marks = [b"com.apple", b"HMCK", b"VERS", b"WPKY", b"plist"]
        cnt = {m: 0 for m in marks}
        pos = 0; tail = b""
        print(f"diag RO {dev} : {size/2**30:.1f} Gio", flush=True)
        while pos < size:
            n = min(CHUNK, size - pos)
            buf = tail + os.pread(fd, n, pos)
            for m in marks:
                cnt[m] += buf.count(m)
            tail = buf[-16:]; pos += n
            if pos % (4 * 2**30) < CHUNK:
                print(f"  … {pos/2**30:.0f} Gio : " + " ".join(f"{m.decode()}={cnt[m]}" for m in marks), flush=True)
        print("=== DIAG : " + " ".join(f"{m.decode()}={cnt[m]}" for m in marks) + " ===")
        if cnt[b"com.apple"] > 100 and cnt[b"HMCK"] == 0:
            print("→ lecture CLAIRE valide ET zéro keybag HMCK en clair → keybag sur Data chiffré → HV nécessaire.")
        elif cnt[b"com.apple"] == 0:
            print("→ AUCUN texte clair lu → scan cassé/mauvais device/tout chiffré → NE PAS conclure.")
        else:
            print("→ voir les comptes ci-dessus.")
    finally:
        os.close(fd)


def main():
    dev = DEV; max_gib = 0; stop = True
    if "--diag" in sys.argv[1:]:
        for a in sys.argv[1:]:
            if a == "--max-gib":
                max_gib = int(sys.argv[sys.argv.index(a) + 1])
            elif a.startswith("/dev/"):
                dev = a
        diag(dev, max_gib * (1 << 30) if max_gib else 0)
        return
    args = sys.argv[1:]
    for a in list(args):
        if a == "--all":
            stop = False
        elif a == "--max-gib" and args.index(a) + 1 < len(args):
            max_gib = int(args[args.index(a) + 1])
        elif a.startswith("/dev/"):
            dev = a
    h, h5 = scan(dev, max_gib * (1 << 30) if max_gib else 0, stop)
    print(f"\n=== BILAN : {h} keybag TLV vus ; {h5} avec uid-501 proche ===")
    if h5:
        print("→ VOIE B PLAUSIBLE : le keybag uid-501 existe EN CLAIR sur un volume lisible RO (sans HV).")
    elif h:
        print("→ keybags vus mais AUCUN uid-501 en clair → probablement sur /var/keybags (Data chiffré) → HV probable.")
    else:
        print("→ AUCUN keybag en clair trouvé → HV probable (ou ajuster l'ancre/fenêtre).")


if __name__ == "__main__":
    main()
