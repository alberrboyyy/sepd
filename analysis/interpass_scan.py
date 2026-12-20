#!/usr/bin/env python3
"""interpass_scan.py -- ce que l'AP et le SEP échangent ENTRE deux passes de match d'un même boot.

    python3 analysis/interpass_scan.py <capture>... [--stats]

Pour chaque réponse `< EP=0x08 TYPE=0x09` : verdict (match_info_t +0x00, uid seulement), puis la suite compacte des mots
EP 0x08 (requêtes TAG 0xfc/0xfd, notifications TAG 0x01/0x02/0x03/0x26) et EP 0x13 jusqu'au `> 0x09` suivant, avec le
numéro de ligne du 1er mot et le délai depuis le verdict. `--stats` : tableau de présence par op dans l'intervalle
« verdict -> 0x23 suivant », séparé match / refus. Lecture seule ; aucun contenu de tampon imprimé hors uid du verdict.
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from match_verdict_scan import load, u32  # noqa: E402


def tok(m):
    if m["ep"] == 0x08:
        if m["dir"] == ">":
            if m["tag"] in (0xfc, 0xfd):
                return ">%02x" % m["type"] + ("+" if m["tag"] == 0xfd else "")
            return ">TAG%02x/%02x" % (m["tag"], m["type"])
        if m["tag"] >= 0xfc:
            return None if m["tag"] != 0xff else "<ff/%02x" % m["type"]
        if m["tag"] == 0x01:
            return "<n01:%02x%02x" % (m["param"], m["type"]) + ("" if m["data"] == 0x1f5 else "(uid%x)" % m["data"])
        return "<n%02x:%02x" % (m["tag"], m["type"])
    if m["ep"] == 0x13:
        sel = (m["data"] >> 8) & 0xff
        if m["dir"] == "<":
            return "<13:%02x.s%d" % (m["type"], sel & 1)
        return None
    return None


def main():
    args = [a for a in sys.argv[1:] if not a.startswith("--")]
    stats = "--stats" in sys.argv
    agg = {"match": [], "refus": [], "?": []}
    for a in args:
        path, msgs = load(a)
        name = os.path.basename(os.path.dirname(path))
        has13 = any(m["ep"] == 0x13 for m in msgs)
        print("=" * 110)
        print("%s  (EP 0x13 tracé : %s)" % (path, "oui" if has13 else "NON"))
        idx = [i for i, m in enumerate(msgs) if m["ep"] == 0x08 and m["dir"] == "<" and m["type"] == 0x09 and m["tag"] >= 0xfc]
        for k, i in enumerate(idx):
            r = msgs[i]
            v = u32(r.get("buf"), 0x1c) if r["tag"] == 0xfc else None
            kind = "?" if v is None else ("refus" if v == 0xffffffff else "match")
            end = len(msgs)
            for j in range(i + 1, len(msgs)):
                if msgs[j]["ep"] == 0x08 and msgs[j]["dir"] == ">" and msgs[j]["type"] == 0x09:
                    end = j
                    break
            last = end == len(msgs)
            toks, upto23 = [], []
            seen23 = False
            t23 = None
            for m in msgs[i + 1:end]:
                t = tok(m)
                if t is None:
                    continue
                if t == ">23" and not seen23:
                    seen23 = True
                    t23 = m["ts"] - r["ts"]
                toks.append("%s@L%d+%.2f" % (t, m["ln"], m["ts"] - r["ts"]))
                if not seen23:
                    upto23.append(t)
            # notifs TAG 0x01 entre > 0x09 et < 0x09
            pre = []
            for m in reversed(msgs[:i]):
                if m["ep"] == 0x08 and m["dir"] == ">" and m["type"] == 0x09:
                    break
                t = tok(m)
                if t:
                    pre.append(t)
            pre.reverse()
            print("-- #%d L%d verdict=%s %s ; pendant le 0x09 : %s ; 0x23 suivant : %s%s" % (
                k + 1, r["ln"], kind, "" if v is None else "uid %#x" % v, " ".join(pre) or "-",
                "+%.1f s" % t23 if t23 is not None else "aucun", " (DERNIÈRE passe de la capture)" if last else ""))
            print("   " + " ".join(toks[:60]) + (" …(%d)" % len(toks) if len(toks) > 60 else ""))
            agg[kind].append((name, r["ln"], upto23, seen23, has13, pre))
    if stats:
        for kind in ("match", "refus", "?"):
            rows = agg[kind]
            if not rows:
                continue
            print("=" * 110)
            print("STATS %s : %d verdicts (%d suivis d'un 0x23 dans la capture)" % (kind, len(rows), sum(1 for r in rows if r[3])))
            keys = {}
            for name, ln, up, s23, h13, pre in rows:
                for t in set(x.split("(")[0] for x in up):
                    keys.setdefault(t, []).append(name)
            for t in sorted(keys, key=lambda x: -len(keys[x])):
                print("   %-14s %3d/%d   %s" % (t, len(keys[t]), len(rows), ""))
            seqs = {}
            for name, ln, up, s23, h13, pre in rows:
                s = " ".join(x for x in up if x.startswith(">"))
                seqs.setdefault(s, []).append("%s:L%d" % (name[:22], ln))
            print("   séquences de requêtes AP (verdict -> 0x23 suivant ou fin) :")
            for s in sorted(seqs, key=lambda x: -len(seqs[x])):
                print("     %3d × [%s]  ex. %s" % (len(seqs[s]), s, ", ".join(seqs[s][:3])))


if __name__ == "__main__":
    main()
