#!/bin/sh
# Assemble + link + wrap a Meta .s into a binary the Siesta Flow kernel runs.
#
#   build_meta.sh <src.s> <out.tiny> [bss_bytes] [flags]
#
# bss_bytes: zero-filled scratch mapped after the image, backing link.ld's
#            `_buf` (e.g. 4096 for the dump tool's read buffer). Default 0.
# flags:     PT_LOAD p_flags, 7=RWX (default, needed if the kernel writes into
#            your image via read()/recv()), 5=R+X for pure code.
#
# Set TCPREFIX to your metag toolchain prefix, or put its bin/ on PATH.
# Default: metag-unknown-linux-uclibc  (see build-toolchain.sh).
set -e
TCPREFIX="${TCPREFIX:-metag-unknown-linux-uclibc}"
SRC="$1"; OUT="$2"; BSS="${3:-0}"; FLAGS="${4:-7}"
[ -n "$SRC" ] && [ -n "$OUT" ] || { echo "usage: $0 <src.s> <out.tiny> [bss] [flags]" >&2; exit 2; }
HERE="$(cd "$(dirname "$0")" && pwd)"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT
"${TCPREFIX}-as"      -o "$TMP/o.o"   "$SRC"
"${TCPREFIX}-ld"      -T "$HERE/link.ld" -e _start -o "$TMP/o.elf" "$TMP/o.o"
"${TCPREFIX}-objcopy" -O binary "$TMP/o.elf" "$TMP/o.bin"
python3 "$HERE/wrap_elf.py" "$TMP/o.bin" "$OUT" --bss "$BSS" --flags "$FLAGS"
