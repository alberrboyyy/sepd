#!/usr/bin/env python3
# tools/build_unwrap_media_key_body.py — reconstruit OFFLINE le corps fil `unwrap_media_key` (0x32, 148 o) de l'install
# COURANT = gabarit l4 (structure VU, pré-DFU) + blob media-key 40 o lu EN CLAIR sur disque (media keybag nx_mkb_locker
# tag 7, via tools/dump_apfs_keybag.py). Idem pour `fv_get_size` (0x44). Hardware-free, aucune écriture SEP/disque.
#
# Le blob media-key est du matériel SCELLÉ : LOCAL uniquement (hors repo). La sortie va à côté du dump keybag.
# L'en-tête IPC (0x00-0x2f) et le compteur seront RÉÉCRITS par le noyau à l'envoi ; on garde ici le corps verbatim
# (gabarit) et on ne substitue QUE le blob @0x64 (le seul champ lié-install).
#
# Usage : python3 tools/build_unwrap_media_key_body.py --keybag-dir ~/apfs-keybag-<ts> \
#            --tmpl-32 ~/hv-capture-l4/000431_12_A.bin [--tmpl-44 ~/hv-capture-l4/000427_12_A.bin] [--out DIR]
import argparse, hashlib, os, struct, sys

BODY32_LEN = 148      # DATA 0x0094
BLOB_OFF = 0x64       # offset du blob media-key dans le corps 0x32 (VU gabarit l4)
BLOB_LEN = 40         # 0x28
LEN_OFF = 0x60        # longueur du blob (doit valoir 0x28)

def sha16(b): return hashlib.sha256(b).hexdigest()[:16]

def media_key_blob(keybag_dir):
    # retrouve le fichier nx_mkb_locker_* et extrait l'entree tag 7 (40 o @ entry+0x18)
    f = None
    for fn in os.listdir(keybag_dir):
        if fn.startswith("nx_mkb_locker") and fn.endswith(".bin"):
            f = os.path.join(keybag_dir, fn); break
    if not f:
        sys.exit("nx_mkb_locker_*.bin introuvable dans %s (lancer dump_apfs_keybag.py)" % keybag_dir)
    b = open(f, "rb").read()
    if b[0x18:0x1c] != b"yekm":
        sys.exit("media keybag : type obj != 'mkey' (@0x18=%r)" % b[0x18:0x1c])
    ver, nk, nb = struct.unpack_from("<HHI", b, 0x20)
    if ver != 2:
        sys.exit("media keybag : version %d != 2" % ver)
    off = 0x30
    for _ in range(nk):
        tag, klen = struct.unpack_from("<HH", b, off + 16)
        if tag == 7:
            if klen != BLOB_LEN:
                sys.exit("entree tag 7 : keylen %d != %d" % (klen, BLOB_LEN))
            return b[off + 24: off + 24 + klen], f
        off += 24 + ((klen + 15) & ~15)
    sys.exit("media keybag : aucune entree tag 7")

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--keybag-dir", required=True)
    ap.add_argument("--tmpl-32", required=True, help="gabarit l4 du corps 0x32 (ex. 000431_12_A.bin)")
    ap.add_argument("--tmpl-44", help="gabarit l4 du corps 0x44 (ex. 000427_12_A.bin) — optionnel")
    ap.add_argument("--out")
    a = ap.parse_args()
    out = a.out or a.keybag_dir
    os.makedirs(out, exist_ok=True)

    blob, src = media_key_blob(os.path.expanduser(a.keybag_dir))
    print("blob media-key (disque, LOCAL) : 40 o, sha256 %s… (depuis %s)" % (sha16(blob), os.path.basename(src)))

    # corps 0x32 : gabarit (148 o) avec le blob substitue @0x64
    tmpl = open(os.path.expanduser(a.tmpl_32), "rb").read(BODY32_LEN)
    if len(tmpl) < BODY32_LEN:
        sys.exit("gabarit 0x32 trop court (%d < %d)" % (len(tmpl), BODY32_LEN))
    lp = struct.unpack_from("<I", tmpl, LEN_OFF)[0]
    if lp != BLOB_LEN:
        sys.exit("gabarit 0x32 : longueur @0x60 = 0x%x != 0x28 (mauvais gabarit/offset ?)" % lp)
    body = bytearray(tmpl)
    body[BLOB_OFF:BLOB_OFF + BLOB_LEN] = blob
    p32 = os.path.join(out, "unwrap_media_key_0x32_body.bin")
    open(p32, "wb").write(body)
    print("corps 0x32 reconstruit : %d o -> %s (sha %s)" % (len(body), p32, sha16(bytes(body))))
    print("  (en-tete 0x00-0x2f + compteur = REECRITS par le noyau a l'envoi ; blob @0x64 = disque courant)")

    if a.tmpl_44:
        t44 = open(os.path.expanduser(a.tmpl_44), "rb").read()
        # fv_get_size ne porte PAS le blob media-key ; corps verbatim (contexte partage 0x30-0x4b). On garde 64 o utiles.
        n = 0x40
        p44 = os.path.join(out, "fv_get_size_0x44_body.bin")
        open(p44, "wb").write(t44[:n])
        print("corps 0x44 (gabarit verbatim, %d o) -> %s (sha %s)" % (n, p44, sha16(t44[:n])))

    print("\nNB sorties LOCALES (hors repo). Le script pending/ les lira au runtime, sha epingle.")

if __name__ == "__main__":
    main()
