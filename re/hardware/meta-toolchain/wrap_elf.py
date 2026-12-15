#!/usr/bin/env python3
"""Wrap an objcopy -O binary image into a minimal ELF the Siesta Flow kernel loads.

The vendor Linux 2.4 Meta kernel refuses the e_machine the mainline metag
binutils emit (EM_METAG = 174). Genuine device executables carry a *stale*
e_machine = 95 (0x5f, nominally "Alphamosaic VideoCore") with e_flags = 0, and
that is the only value the loader accepts. So we do NOT reuse the ELF that `ld`
produced; instead we take the raw code+data (`objcopy -O binary`) and bolt on a
hand-made 84-byte ELF prefix:

    52-byte ELF header  +  one 32-byte PT_LOAD program header  +  <image bytes>

Layout (all little-endian):
  * load vaddr/paddr = 0x10000000, so the image proper starts at 0x10000054
    (0x10000000 + 84) — which is exactly what link.ld links to.
  * entry = 0x10000054 (the first instruction, i.e. _start).
  * p_filesz = 84 + len(image); p_memsz = p_filesz + bss (zero-filled tail that
    backs link.ld's `_buf`). p_flags default 7 (RWX) so read() can write into
    `_buf` within the same segment; 5 (R+X) is enough for code-only tools.

Usage:
    wrap_elf.py <image.bin> <out.elf-ish> [--bss N] [--flags 7] [--base 0x10000000]

The reverse direction — disassembling a *device* binary — is the opposite
patch: copy it and set e_machine back to 174 (0xAE) at file offset 0x12, then
`metag-...-objdump -d` decodes it. See the README.
"""
import argparse
import struct

BASE_DEFAULT = 0x10000000
PREFIX_LEN = 84  # 52-byte Ehdr + 32-byte Phdr
EM_LOAD = 95     # e_machine the vendor loader accepts (NOT EM_METAG=174)


def wrap(image: bytes, bss: int = 0, flags: int = 7, base: int = BASE_DEFAULT) -> bytes:
    entry = base + PREFIX_LEN
    ehdr = bytearray(b"\x7fELF\x01\x01\x01\x00" + b"\x00" * 8)  # 32-bit LE, SysV
    # e_type=ET_EXEC(2), e_machine=95, e_version=1, e_entry, e_phoff=52,
    # e_shoff=0, e_flags=0, e_ehsize=52, e_phentsize=32, e_phnum=1, rest 0.
    ehdr += struct.pack(
        "<HHIIIIIHHHHHH", 2, EM_LOAD, 1, entry, 52, 0, 0, 52, 32, 1, 0, 0, 0
    )
    filesz = PREFIX_LEN + len(image)
    memsz = filesz + bss
    # PT_LOAD(1), p_offset=0, p_vaddr, p_paddr, p_filesz, p_memsz, p_flags, align.
    phdr = struct.pack(
        "<IIIIIIII", 1, 0, base, base, filesz, memsz, flags, 0x1000
    )
    return bytes(ehdr) + phdr + image


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("image", help="objcopy -O binary output linked at base+84")
    ap.add_argument("out", help="output file (a loadable device ELF)")
    ap.add_argument("--bss", type=int, default=0, help="extra zero-filled bytes for _buf")
    ap.add_argument("--flags", type=int, default=7, help="PT_LOAD p_flags (7=RWX, 5=R+X)")
    ap.add_argument("--base", type=lambda s: int(s, 0), default=BASE_DEFAULT)
    a = ap.parse_args()
    with open(a.image, "rb") as fh:
        img = fh.read()
    with open(a.out, "wb") as fh:
        fh.write(wrap(img, bss=a.bss, flags=a.flags, base=a.base))
    print(f"{a.out}: {PREFIX_LEN + len(img)} bytes file, memsz +{a.bss} bss, flags {a.flags}")


if __name__ == "__main__":
    main()
