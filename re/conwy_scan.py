#!/usr/bin/env python3
"""conwy_scan.py — small helpers around the META disassembly of conwy.app.elf.

The heavy lifting is done by GNU objdump (see ``disas-conwy.sh``):
conwy.app.elf is an Imagination **META** (`EM_METAG`) binary; only its ELF header
``e_machine`` is a stale 0x5f, so a copy is patched to 0xae before disassembly.

This script provides the facts the RE work relies on and a fast string/pointer
lookup without needing objdump:
    python3 conwy_scan.py strings          # key rodata symbols -> VAs
    python3 conwy_scan.py find <substr>    # locate a rodata string + VA
"""

import os
import struct
import sys

ELF = os.path.join(os.path.dirname(os.path.abspath(__file__)), "conwy.app.elf")
EM_METAG = 0x00AE


class Image:
    def __init__(self, path=ELF):
        with open(path, "rb") as fh:
            self.raw = fh.read()
        if self.raw[:4] != b"\x7fELF":
            raise SystemExit(f"{path}: not an ELF")
        (e_shoff,) = struct.unpack_from("<I", self.raw, 0x20)
        e_shentsize, e_shnum, e_shstrndx = struct.unpack_from("<HHH", self.raw, 0x2E)
        shstr = struct.unpack_from(
            "<IIIIIIIIII", self.raw, e_shoff + e_shstrndx * e_shentsize
        )
        stroff = shstr[4]
        self.secs = {}
        for i in range(e_shnum):
            sh = struct.unpack_from("<IIIIIIIIII", self.raw, e_shoff + i * e_shentsize)
            name = self.raw[
                stroff + sh[0] : self.raw.index(b"\0", stroff + sh[0])
            ].decode()
            self.secs[name] = {"addr": sh[3], "off": sh[4], "size": sh[5]}
        self.text = self.secs[".text"]
        self.rodata = self.secs[".rodata"]

    def va_to_off(self, va):
        for s in self.secs.values():
            if s["addr"] <= va < s["addr"] + s["size"]:
                return s["off"] + (va - s["addr"])
        return None

    def find_string(self, needle):
        idx = self.raw.find(needle.encode())
        if idx < 0:
            return None
        return idx - self.rodata["off"] + self.rodata["addr"]

    def e_machine(self):
        return struct.unpack_from("<H", self.raw, 0x12)[0]


def main(argv):
    img = Image()
    if not argv:
        print(__doc__)
        return 0
    cmd = argv[0]
    if cmd == "strings":
        for needle in [
            "ImaginationKLkey",
            "1234567890abcdef",
            "portal_encryption.c",
            "ilibblowfish.c",
            "xlogin.c",
            "key_encoder.c",
            "action=X_Login",
        ]:
            va = img.find_string(needle)
            if va is not None:
                print(f"{needle:28s} {va:#010x}")
    elif cmd == "find" and len(argv) > 1:
        va = img.find_string(argv[1])
        print(f"{argv[1]!r} -> {va:#010x}" if va is not None else "not found")
    else:
        print(__doc__)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
