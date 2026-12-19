#!/usr/bin/env python3
"""match_verdict_scan.py -- pour chaque `> EP=0x08 TYPE=0x09` (handleMatch) d'une ou plusieurs captures :
réponse du SEP (TAG, total B, verdict match_info_t +0x00, ou code d'erreur GT à OOL+0x10 si TAG=0xff),
et le 0x06 (params image) qui précède : total, matchFlags, uid @+0x67, acmLen @+0x93, jeton @+0x97
(sha256[:8] + longueur SEULEMENT, jamais les octets).

    python3 analysis/match_verdict_scan.py traces/<capture>/ [~/hv-capture-l6/ ...] [--seq]

--seq : imprime aussi la séquence d'ops EP 0x08 (requêtes AP->SEP) entre deux 0x09 / depuis le début.

Reconstitution des buffers OOL : le tracer (hv/trace_sep_filtered.py) n'écrit un .bin que si le contenu
change (`file=` sur la ligne `# ool`) ; sinon (`changed=none`) le buffer est identique au précédent du même
(EP, buf). Un buffer `changed!=none` sans `file=` est marqué inconnu.
Lecture seule (traces/ et ~/hv-capture-*), stdlib, sortie stdout. Aucune donnée scellée imprimée.
"""
import hashlib
import os
import re
import struct
import sys

MSG = re.compile(r"^\s*(?P<ts>[0-9.]+)\s+(?P<dir>[<>])\s+EP=0x(?P<ep>[0-9a-fA-F]+)\s+TAG=0x(?P<tag>[0-9a-fA-F]+)"
                 r"\s+TYPE=0x(?P<type>[0-9a-fA-F]+)\s+PARAM=0x(?P<param>[0-9a-fA-F]+)\s+DATA=0x(?P<data>[0-9a-fA-F]+)")
OOL = re.compile(r"^# ool (?P<ts>[0-9.]+) seq=(?P<seq>\d+) EP=0x(?P<ep>[0-9a-fA-F]+) dir=(?P<dir>.) buf=(?P<buf>\w)"
                 r" sha=(?P<sha>\w+).*?changed=(?P<chg>\S+)(?P<rest>.*)$")


def load(path):
    if os.path.isdir(path):
        path = os.path.join(path, "sep.log")
    d = os.path.dirname(path)
    ooldir = None
    for cand in (path + ".ool", os.path.join(d, "ool")):
        if os.path.isdir(cand):
            ooldir = cand
            break
    msgs = []
    state = {}
    with open(path, errors="replace") as f:
        for ln, line in enumerate(f, 1):
            m = MSG.match(line)
            if m:
                msgs.append(dict(ln=ln, ts=float(m["ts"]), dir=m["dir"], ep=int(m["ep"], 16), tag=int(m["tag"], 16),
                                 type=int(m["type"], 16), param=int(m["param"], 16), data=int(m["data"], 16), bufs={}))
                continue
            o = OOL.match(line)
            if o and msgs:
                key = (int(o["ep"], 16), o["buf"])
                fm = re.search(r"file=(\S+)", o["rest"])
                if fm and ooldir and os.path.exists(os.path.join(ooldir, fm.group(1))):
                    state[key] = open(os.path.join(ooldir, fm.group(1)), "rb").read()
                elif o["chg"] != "none":
                    state[key] = None
                if msgs[-1]["ep"] == key[0]:
                    msgs[-1]["bufs"][key[1]] = state.get(key)
    for m in msgs:  # requête -> buffer A, réponse -> buffer B (certaines captures dumpent A et B à chaque message)
        m["buf"] = m["bufs"].get("A" if m["dir"] == ">" else "B")
    return path, msgs


def u32(b, o):
    return struct.unpack_from("<I", b, o)[0] if b is not None and len(b) >= o + 4 else None


def hx(v):
    return "?" if v is None else "0x%x" % v


def p06(b):
    if b is None or len(b) < 0x1c + 0x97:
        return "0x06 buf ?"
    tot = u32(b, 4)
    p = 0x1c
    mf = u32(b, p)
    uid = u32(b, p + 0x67)
    acm = u32(b, p + 0x93)
    z = b[p + 0x4c:p + 0x93]
    nz = sum(1 for x in z if x)
    tok = ""
    if tot and tot > 0x97 and len(b) >= p + tot:
        t = b[p + 0x97:p + tot]
        tok = " jeton len=0x%x sha8=%s" % (len(t), hashlib.sha256(t).hexdigest()[:8])
    else:
        tok = " jeton absent"
    m12 = b[p + 0x12] if len(b) > p + 0x13 else None
    m13 = b[p + 0x13] if len(b) > p + 0x13 else None
    return ("0x06 total=%s mf=%s(bit3=%s) uid@67=%s acmLen@93=%s +12/13=%s/%s nz(+4c..+92)=%d%s"
            % (hx(tot), hx(mf), (mf >> 3) & 1 if mf is not None else "?", hx(uid), hx(acm), m12, m13, nz, tok))


def resp09(b, tag):
    if b is None:
        return "B ?"
    tot = u32(b, 4)
    op = u32(b, 0x14)
    if tag == 0xff:
        return "B op=%s code@+0x10=%s total=%s" % (hx(op), hx(u32(b, 0x10)), hx(tot))
    v = u32(b, 0x1c)
    gid = b[0x20:0x30]
    return "B op=%s total=%s verdict+0=%s tmplid=%s" % (hx(op), hx(tot), hx(v),
                                                        "nul" if not any(gid) else "non-nul")


def main():
    args = [a for a in sys.argv[1:] if not a.startswith("--")]
    seq = "--seq" in sys.argv
    for a in args:
        path, msgs = load(a)
        print("=" * 100)
        print(path)
        last06 = None
        ops = []
        lock = {}  # uid -> (ln, PARAM<<8|TYPE) : dernière notif lockState EP 0x08 TAG 0x01
        for i, m in enumerate(msgs):
            if m["ep"] != 0x08:
                continue
            if m["dir"] == "<" and m["tag"] == 0x01:
                lock[m["data"]] = (m["ln"], (m["param"] << 8) | m["type"])
            if m["dir"] == ">" and m["tag"] == 0xfc:
                ops.append("%02x" % m["type"])
            if m["dir"] == ">" and m["tag"] == 0xfc and m["type"] == 0x06:
                last06 = m
            if m["dir"] == ">" and m["tag"] == 0xfc and m["type"] == 0x09:
                r = None
                for n in msgs[i + 1:i + 400]:
                    if n["ep"] == 0x08 and n["dir"] == "<" and n["type"] == 0x09:
                        r = n
                        break
                if seq:
                    print("   ops: " + " ".join(ops))
                ops = []
                s06 = p06(last06["buf"]) + " L%d" % last06["ln"] if last06 else "0x06 absent"
                if r:
                    print("L%d t=%.3f 0x09 -> L%d TAG=0x%02x PARAM=0x%02x %s" % (
                        m["ln"], m["ts"], r["ln"], r["tag"], r["param"], resp09(r.get("buf"), r["tag"])))
                else:
                    print("L%d t=%.3f 0x09 -> pas de réponse TYPE=0x09 trouvée" % (m["ln"], m["ts"]))
                print("      " + s06)
                print("      lockState avant 0x09 : " + (", ".join("uid %#x=%#06x (L%d)" % (u, v, l)
                                                              for u, (l, v) in sorted(lock.items())) or "aucune notif"))
                last06 = None
        if seq and ops:
            print("   ops (fin): " + " ".join(ops))


if __name__ == "__main__":
    main()
