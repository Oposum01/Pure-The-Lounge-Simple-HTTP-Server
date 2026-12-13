#!/bin/sh
# Build a metag (Imagination Meta) cross-assembler/linker from GNU binutils 2.30.
#
# There is no prebuilt metag toolchain to download any more: metag was removed
# from GCC, Buildroot and crosstool-NG around 2018, and Codescape ships MIPS
# only. binutils 2.30 is about the last release that still carries the metag
# backend, and gas + ld from it are all we need (we hand-wrap ELFs ourselves, so
# no libc/gcc is required).
#
#   ./build-toolchain.sh [install-prefix]     # default: $HOME/metag-tc
#
# Afterwards put $PREFIX/bin on PATH, or export
#   TCPREFIX=metag-unknown-linux-uclibc
# so build_meta.sh / build_dumper.py find metag-...-as, -ld, -objcopy, -objdump.
set -e

PREFIX="${1:-$HOME/metag-tc}"
VER=2.30
TARGET=metag-unknown-linux-uclibc
WORK="$(mktemp -d)"
JOBS="$(nproc 2>/dev/null || echo 2)"

echo ">>> building binutils $VER for $TARGET into $PREFIX"
cd "$WORK"
curl -fLO "https://ftp.gnu.org/gnu/binutils/binutils-$VER.tar.xz"
tar xf "binutils-$VER.tar.xz"
mkdir build && cd build

# Minimal configure. Note: do NOT pass --disable-werror here; binutils 2.30
# builds clean on modern gcc with the defaults. (Only gas/ld/binutils are built,
# and MAKEINFO=true skips texinfo so no flex/bison/texinfo are needed from the
# release tarball.)
"../binutils-$VER/configure" \
    --target="$TARGET" \
    --prefix="$PREFIX" \
    --disable-nls \
    --disable-gdb

make -j"$JOBS" all-gas all-ld all-binutils MAKEINFO=true
make install-gas install-ld install-binutils MAKEINFO=true

rm -rf "$WORK"
echo ">>> done. tools at $PREFIX/bin/$TARGET-{as,ld,objcopy,objdump,readelf,nm}"
echo ">>> add to PATH:  export PATH=\"$PREFIX/bin:\$PATH\""
