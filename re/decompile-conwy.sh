#!/usr/bin/env bash
# decompile-conwy.sh -- decompile conwy.app.elf (Imagination META) to readable C.
#
# No decompiled source is committed to this repo: the output is derived from Pure's
# proprietary firmware, so it is .gitignored and produced locally by whoever wants it.
# This script builds the tool and runs it against ./conwy.app.elf.
#
# Tool: unlace (https://github.com/coleleavitt/unlace), an open-source Rust
# decompiler (a port of Ghidra's decompiler) whose META SLEIGH module
# (META:LE:32:default) covers the GP instruction set incl. GETL/SETL/MGET/MSET,
# shifts, FPU and DSP -- enough to decompile conwy cleanly (3435 functions, 0 errors).
#
# Requirements: git, a Rust toolchain (cargo), ~2 GB disk for the build.
#
# Usage:
#   ./re/decompile-conwy.sh                 # build (once) + decompile the whole binary
#   ./re/decompile-conwy.sh 0x101206b4      # decompile a single function to stdout
#
# ELF note: conwy.app.elf carries e_machine = 0x5f (the stale vendor value, which is
# coincidentally Alphamosaic VideoCore's number -- the origin of the old "VideoCore"
# misguess). It is really META (EM_METAG = 174/0xAE). unlace does not auto-detect it,
# so we force the language with --target META:LE:32:default.
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ELF="$HERE/conwy.app.elf"
SRC="$HERE/unlace"
TARGET="META:LE:32:default"
UNLACE="$SRC/target/release/unlace"
REPO="https://github.com/coleleavitt/unlace.git"

[ -f "$ELF" ] || { echo "error: $ELF not found" >&2; exit 1; }
command -v cargo >/dev/null || { echo "error: cargo (Rust) not found" >&2; exit 1; }

if [ ! -d "$SRC" ]; then
    echo ">> cloning unlace into re/unlace (git-ignored) ..."
    git clone --depth 1 "$REPO" "$SRC"
fi
if [ ! -x "$UNLACE" ]; then
    echo ">> building unlace (release; this takes a while) ..."
    ( cd "$SRC" && cargo build --release \
        -p unlace-console -p unlace-harness -p unlace-slacomp -p unlace-cli )
fi

# Single-function mode: ./decompile-conwy.sh 0xADDR
if [ $# -ge 1 ]; then
    exec "$UNLACE" decompile "$ELF" "$1" --addr --target "$TARGET"
fi

OUT="$HERE/decompiled/conwy.unlace"
mkdir -p "$(dirname "$OUT")"
echo ">> decompiling whole binary -> $OUT"
"$UNLACE" decompile-project "$ELF" --target "$TARGET" -o "$OUT" --jobs auto --progress
echo
echo "Done. See:"
echo "  $OUT/conwy.app.elf.c      (all functions)"
echo "  $OUT/conwy.app.elf.h      (types, globals, prototypes)"
echo "  $OUT/index.jsonl          (name -> address -> C span)"
echo
echo "Ground-truth check (should match FIRMWARE-RE-NOTES.md):"
echo "  Blowfish_Init @0x101206b4, key-derivation @0x100a8f00"
