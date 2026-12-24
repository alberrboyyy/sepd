#!/usr/bin/env python3
"""Prépare une copie publiable du code dans un dossier NEUF. Ne publie rien, n'écrit rien dans ce dépôt.

usage : tools/export_public.py DOSSIER_NEUF
Lit le commit HEAD. Liste blanche de fichiers, remplacements, puis contrôle : une seule trace interdite = échec.
Ce script contient les valeurs à retirer : il n'est jamais exporté.
"""
import re, subprocess, sys
from pathlib import Path

ALLOW = [
    r"driver/rust/build\.sh",
    r"driver/rust/kmod/(\.gitignore|Makefile|sbio_hello_0x73\.bin|sep_native\.rs|sep_proto_selftest\.rs|sep_hello\.rs)",
    r"driver/rust/(sep-proto|sbiod|sepd|sks-getcap|sks-setenv)/(\.gitignore|Cargo\.(toml|lock)|src/.*\.rs)",
    r"driver/rust/(sepd|sks-getcap|sks-setenv)/tests/.*\.rs",
    r"driver/linux/(Makefile|.*\.[ch]|.*\.dtsi?|patches/.*)",
    r"driver/linux/service/(fprintd_shim\.py|install_sudo_hyprlock\.sh|net\..*\.conf|pam\.d-sudo\.example|sepd-boot\.sh|sepd.*\.service|test/.*\.py)",
]
SER = "02 19 c0 5c 0f d2 aa 34 9a 81 c7 6e 03 02 00 d8".split()
TOK = "8e 99 1d 23 1a ae cf ec 89 42 dc 22 bf 9a 83 f6".split()   # jeton d'enrôlement macOS capturé, périmé
NEW = "11 22 33 44 55 66 77 88 99 aa bb cc dd ee ff 00".split()
CALIB = "d5a6117dc8b5482320ab4d86c94148f190a7b08530c6235735636b9abd23ddda"
SUBS = [
    ("e01e3b5e2c38f5960968a4d52ae2b22b", "00112233445566778899aabbccddeeff"),
    ("375ac68e71094f35a7ec8706c6a59c03", "0123456789abcdef0123456789abcdef"),
    (CALIB, "0" * 64),
    ("/home/albert", "/home/user"),
    ("Albert's go", "the owner's go"), ("Albert's", "the owner's"),
    ("GO ALBERT", "ACCORD DU PROPRIÉTAIRE"), ("go d'Albert", "accord du propriétaire"), ("go Albert", "accord du propriétaire"),
    ("Qu'Albert", "Que le propriétaire"), ("qu'Albert", "que le propriétaire"),
    ("d'Albert", "du propriétaire"),
    ("albert", "tester"),          # nom de compte d'exemple : même longueur, les trames gardent leur taille
]
DENY = [r"c05c0fd2", r"1e572d59", r"e01e3b5e", r"375ac68e", CALIB[:16], r"eff3c698", r"(?i)albert(?! Braimi)", r"\b10\.\d+\.\d+\.\d+\b",
        r"\b192\.168\.", r"[\w.+-]+@[\w-]+\.(com|ch|fr|me|net|org)\b", r"BEGIN [A-Z ]*PRIVATE KEY", r"claude\.ai|session_0"]


def swap(text, old):
    """`old` en tableau Rust/C (sur plusieurs lignes ou non) ou en hexadécimal collé, remplacé par NEW."""
    pat = r"([\s,]*)".join("(0x%s)" % b for b in old)
    text = re.sub(pat, lambda m: "".join(
        ("0x" + NEW[i // 2]) if i % 2 == 0 else (g or "") for i, g in enumerate(m.groups())), text, flags=re.I)
    return text.replace("".join(old), "".join(NEW))


def main():
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    root = Path(__file__).resolve().parent.parent
    out = Path(sys.argv[1]).resolve()
    if out.exists():
        sys.exit(f"REFUS : {out} existe déjà (dossier neuf exigé)")
    if out == root or root in out.parents:
        sys.exit("REFUS : la copie doit être hors de ce dépôt")
    git = lambda *a: subprocess.run(["git", "-C", str(root), *a], check=True, capture_output=True).stdout
    files = [f for f in git("ls-tree", "-r", "--name-only", "-z", "HEAD").decode().split("\0") if any(re.fullmatch(p, f) for p in ALLOW)]
    pub = root / "tools/public"
    bad = []
    items = [(f, git("show", f"HEAD:{f}")) for f in files] + [(p.name, p.read_bytes()) for p in sorted(pub.iterdir())]
    for f, data in items:
        if f.endswith(".bin"):
            if f != "driver/rust/kmod/sbio_hello_0x73.bin" or sum(1 for c in data if c) > 5:
                bad.append(f"{f}: binaire non prévu")
        else:
            t = swap(swap(data.decode(), SER), TOK).replace("token 8e99…83f6", "jeton factice")
            t = t.replace("Albert Braimi", "\0AUTEUR\0")
            for a, b in SUBS:
                t = t.replace(a, b)
            t = re.sub(r"\bAlbert\b", "propriétaire", t).replace("\0AUTEUR\0", "Albert Braimi")
            if f.endswith("sep-proto/src/sensor.rs"):       # trames chiffrées d'un vrai capteur : test non exporté
                t, n = re.subn(r"\n    /// Frames and answers of the macOS capture C19.*?\n    }\n(?=\n    #\[test\]\n    fn identity_frame)", "", t, flags=re.S)
                if n != 1:
                    bad.append(f"{f}: test param_frames_c19 non retiré")
            flat = re.sub(r"0x|[\s,]", "", t).lower()
            if "".join(SER)[4:20] in flat or "".join(TOK)[4:20] in flat:
                bad.append(f"{f}: numéro de série du capteur ou jeton")
            for p in DENY:
                for m in re.finditer(p, t):
                    bad.append(f"{f}:{t.count(chr(10), 0, m.start()) + 1}: motif interdit {p}")
            data = t.encode()
        dst = out / f
        dst.parent.mkdir(parents=True, exist_ok=True)
        dst.write_bytes(data)
        if f.endswith((".sh", ".py")):
            dst.chmod(0o755)
    print(f"{len(items)} fichiers écrits dans {out}")
    if bad:
        print("\n".join(bad))
        sys.exit("ÉCHEC : NE PAS PUBLIER cette copie")
    print("contrôle OK : aucune trace interdite. Relecture humaine et accord requis avant toute publication.")


main()
