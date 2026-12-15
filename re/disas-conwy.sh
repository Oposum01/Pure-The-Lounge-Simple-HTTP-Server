#!/usr/bin/env python3
"""disas-conwy.sh — reproduce a correct disassembly of conwy.app.elf.

conwy.app.elf is a **META** (Imagination Meta, `EM_METAG`) MIPS-class userland
app, not an "Alphamosaic VideoCore" as the old notes guessed. Its ELF header
carries e_machine = 0x005f (the historical/stale value); modern GNU binutils only
recognises EM_METAG = 174 (0xae). So we patch that one 16-bit field in a *copy*
and disassemble with `metag-linux-gnu-objdump` (contributed by Imagination
Technologies, ships the full META + DaOpPaMe DSP ISA tables).

Usage:
    ./disas-conwy.sh                # writes conwy.dis in the repo, prints summary
    ./disas-conwy.sh --objdump /path/to/metag-linux-gnu-objdump

Needs: podman (Fedora image installs binutils-metag-linux-gnu) or a host
metag-linux-gnu-objdump.
"""
import argparse
import os
import shutil
import struct
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ELF = os.path.join(HERE, 'conwy.app.elf')
PATCHED = os.path.join(HERE, '.conwy_metag.elf')
OUT = os.path.join(HERE, 'conwy.dis')
EM_METAG = 0x00ae


def patch_elf():
    with open(ELF, 'rb') as fh:
        data = bytearray(fh.read())
    cur, = struct.unpack_from('<H', data, 0x12)
    if cur != EM_METAG:
        struct.pack_into('<H', data, 0x12, EM_METAG)
    with open(PATCHED, 'wb') as fh:
        fh.write(data)
    return cur


def run_objdump(objdump, out):
    with open(out, 'w') as fh:
        subprocess.run([objdump, '-D', '-j', '.text', PATCHED],
                       check=True, stdout=fh, stderr=subprocess.DEVNULL)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--objdump', default=shutil.which('metag-linux-gnu-objdump'))
    args = ap.parse_args()

    cur = patch_elf()
    print(f"patched e_machine 0x{cur:04x} -> EM_METAG (0x{EM_METAG:04x})")

    if args.objdump:
        run_objdump(args.objdump, OUT)
    else:
        print("no host objdump; using podman fedora image ...")
        subprocess.run([
            'podman', 'run', '--rm', '--network', 'host',
            '-v', f'{HERE}:/work:Z', 'fedora:latest', 'sh', '-c',
            'dnf install -y -q binutils-metag-linux-gnu >/dev/null 2>&1 && '
            'metag-linux-gnu-objdump -D -j .text /work/.conwy_metag.elf > /work/conwy.dis',
        ], check=True)

    n = sum(1 for _ in open(OUT))
    print(f"wrote {OUT} ({n} lines)")
    # sanity: the entry prologue should decode to MOV/MOVT chains
    with open(OUT) as fh:
        for line in fh:
            if '1000a6c0:' in line:
                print('entry:', line.strip())
                break


if __name__ == '__main__':
    sys.exit(main())
