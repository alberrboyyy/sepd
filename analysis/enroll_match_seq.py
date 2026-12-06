#!/usr/bin/env python3
"""Séquence ordonnée EP 0x08 (sbio) d'une trace dans une fenêtre marks.txt.
Pour chaque transaction TAG=0xfc : opcode (TYPE), total gt_packet (A req, B resp),
et verdict match_info_t si opcode 0x09. Lecture seule.

Usage: enroll_match_seq.py TRACE_DIR ETIQ1 ETIQ2 [--ep 0x08]
"""
import sys, os, re, struct, glob

def gt_total(path):
    try:
        b = open(path, "rb").read()
        if len(b) < 0x1c: return None, None, None
        kind, tot, off, flg, r10, op, flen = struct.unpack_from("<IIIIIII", b, 0)
        return tot, op, b
    except FileNotFoundError:
        return None, None, None

def load_marks(d):
    m = {}
    for line in open(os.path.join(d, "marks.txt")):
        line=line.strip()
        if not line or line.startswith("#"): continue
        ts, lbl = line.split()
        m.setdefault(lbl, float(ts))
    return m

def main():
    d = sys.argv[1]
    e1, e2 = sys.argv[2], sys.argv[3]
    ep = sys.argv[sys.argv.index("--ep")+1] if "--ep" in sys.argv else "0x08"
    marks = load_marks(d)
    t1, t2 = marks[e1], marks[e2]
    ooldir = os.path.join(d, "sep.log.ool")
    sep = os.path.join(d, "sep.log")
    lines = open(sep).read().splitlines()
    # map: for each data line, the following "# ool" comment gives file
    out = []
    pending = None
    for i, ln in enumerate(lines):
        m = re.match(r"^(\d+\.\d+) ([<>]) EP="+ep+r" TAG=0x(\w+) TYPE=0x(\w+) PARAM=0x(\w+) DATA=0x(\w+)", ln)
        if m:
            ts=float(m.group(1))
            if not (t1 <= ts <= t2):
                pending=None; continue
            d_=m.group(2); tag=m.group(3); typ=m.group(4)
            # look ahead for ool file
            fileref=None
            if i+1 < len(lines):
                fm = re.search(r"file=(\S+)", lines[i+1])
                if fm and lines[i+1].lstrip().startswith("# ool"):
                    fileref=fm.group(1)
            out.append((ts,d_,tag,typ,fileref))
    # print
    print(f"# window {e1}->{e2}  n={len(out)}  ep={ep}")
    for ts,d_,tag,typ,fileref in out:
        tot=op=None; extra=""
        if fileref:
            tot,op,b = gt_total(os.path.join(ooldir,fileref))
            if op is not None and int(typ,16) in (0x09,0x08,0x6c) and b is not None:
                # dump some header bytes after 0x1c
                verdict = struct.unpack_from("<I", b, 0x1c)[0] if len(b)>=0x20 else 0
                ident = b[0x20:0x30].hex() if len(b)>=0x30 else ""
                extra = f" verdict={verdict:#010x} ident={ident}"
        tt = f"tot={tot:#x}" if tot else "tot=?"
        print(f"{ts:.3f} {d_} TAG=0x{tag} TYPE=0x{typ} {tt} {fileref or ''}{extra}")

if __name__=="__main__":
    main()
