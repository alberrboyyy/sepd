#!/usr/bin/env bash
# Compile sur le PC (x86) tout ce qui tourne sur le Mac (ALARM, aarch64) : modules noyau, démons, overlays.
# Ne contacte pas le Mac, n'installe rien, ne charge rien.
#
# Usage : tools/cross_build.sh [commit]     (défaut HEAD ; compile le COMMIT, jamais l'arbre de travail)
#         tools/cross_build.sh --setup DIR  prépare l'arbre noyau (une fois). DIR contient src/linux-asahi-7.3.7
#                                           (sources) et kdir-7.3.7 (.config, Module.symvers, localversion.10-pkgrel
#                                           copiés de /lib/modules/<version>/build du Mac).
# Sortie : ~/kbuild/out/<commit>/ avec SHA256SUMS et BUILD-INFO.
# Les sha diffèrent de ceux d'un build fait sur le Mac (chemins de rustup inscrits dans les messages) : les scripts
# pending/ épinglent des sha, il faut y mettre ceux d'ici pour livrer un build du PC.
set -euo pipefail
KVER=7.3.7; KREL=7.3.7-1-1-ARCH
KDIR=${KDIR:-$HOME/kbuild/src/linux-asahi-$KVER}
RT=aarch64-unknown-linux-gnu
KMAKE=(make -C "$KDIR" ARCH=arm64 CROSS_COMPILE=aarch64-linux-gnu- LOCALVERSION=)
fail() { echo "ÉCHEC : $*" >&2; exit 1; }

if [ "${1:-}" = --setup ]; then
    S=${2:?DIR attendu}
    [ -e "$KDIR" ] && fail "$KDIR existe déjà"
    mkdir -p "$(dirname "$KDIR")"
    cp -a --reflink=auto "$S/src/linux-asahi-$KVER" "$KDIR"
    "${KMAKE[@]}" -s mrproper
    cp "$S/kdir-$KVER"/{.config,Module.symvers,localversion.10-pkgrel} "$KDIR/"
    "${KMAKE[@]}" -s olddefconfig
    "${KMAKE[@]}" -s -j"$(nproc)" modules_prepare
    rustup target add "$RT"
fi
[ -f "$KDIR/rust/libkernel.rmeta" ] || fail "$KDIR absent ou non préparé (--setup)"
[ "$("${KMAKE[@]}" -s --no-print-directory kernelrelease)" = "$KREL" ] || fail "l'arbre n'est pas $KREL"
want=$(sed -n 's/^CONFIG_RUSTC_VERSION_TEXT="\(.*\)"/\1/p' "$KDIR/.config")
[ "$(rustc --version)" = "$want" ] || fail "rustc : $(rustc --version), il faut $want"
[ "${1:-}" = --setup ] && { echo "arbre prêt : $KDIR"; exit 0; }

REPO=$(cd "$(dirname "$0")/.." && pwd)
C=$(git -C "$REPO" rev-parse --short=7 --verify "${1:-HEAD}^{commit}")
OUT=$HOME/kbuild/out/$C
[ -e "$OUT" ] && fail "$OUT existe déjà (build de ce commit déjà fait)"
W=$(mktemp -d "${TMPDIR:-/tmp}/cross_build.XXXXXX")
echo "commit $C, travail dans $W"
git -C "$REPO" archive "$C" driver | tar x -C "$W"
R=$W/driver/rust; L=$W/driver/linux

job() { local n=$1; shift; if "$@" >"$W/$n.log" 2>&1; then echo "ok    $n"; else echo "ÉCHEC $n : $W/$n.log" >&2; return 1; fi; }
rust() { ( cd "$R/$1"; export CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_LINKER=aarch64-linux-gnu-gcc
    cargo build --release --locked --target $RT ); }
tests() { ( cd "$R/$1"; cargo test --locked ); }
kmod() { "${KMAKE[@]}" M="$1" modules; }
dtbo() { dtc -@ -I dts -O dtb -o "$L/$2" "$L/$1"; }
pids=()
job kmod-rust kmod "$R/kmod" & pids+=($!)
job kmod-c kmod "$L" & pids+=($!)
for c in sepd sbiod sks-setenv; do
    job "$c" rust $c & pids+=($!)
    job "tests-$c" tests $c & pids+=($!)
done
job dtbo-sep dtbo sep-native-overlay.dts sep-native.dtbo & pids+=($!)
job dtbo-mesa dtbo mesa-spi2-overlay.dts mesa-spi2.dtbo & pids+=($!)
rc=0; for p in "${pids[@]}"; do wait "$p" || rc=1; done
[ $rc = 0 ] || fail "rien livré"

mkdir -p "$OUT.part"
cp "$R/kmod/sep_native.ko" "$L"/{sep_native_ovl.ko,mesa_ovl.ko,sep-native.dtbo,mesa-spi2.dtbo} \
   "$R/sepd/target/$RT/release"/{sepd,sepctl} "$R/sbiod/target/$RT/release/sbiod" \
   "$R/sks-setenv/target/$RT/release/sks_setenv" "$OUT.part/"
for k in "$OUT.part"/*.ko; do
    [ "$(modinfo -F vermagic "$k" | cut -d' ' -f1)" = "$KREL" ] || fail "$k : vermagic"
done
{ echo "commit $C"; echo "noyau $KREL"; rustc --version; aarch64-linux-gnu-gcc --version | head -1; } > "$OUT.part/BUILD-INFO"
( cd "$OUT.part" && sha256sum -- *.ko *.dtbo sepd sepctl sbiod sks_setenv > SHA256SUMS )
mv "$OUT.part" "$OUT"
echo "livré : $OUT"; cat "$OUT/SHA256SUMS"
