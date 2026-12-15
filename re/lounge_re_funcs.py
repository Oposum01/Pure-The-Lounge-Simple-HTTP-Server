#!/usr/bin/env python3
"""lounge_re_funcs.py — locate the Lounge login / crypto routines in conwy.dis.

Reads the META disassembly produced by ``disas-conwy.sh`` and re-identifies the
functions that build the login request and perform the credential/key work, by
matching the canonical META 32-bit address construction
``MOVT Rn,#hi ; ADD Rn,Rn,#lo`` against the target string addresses.

This reproduces the key result: the routines the original author could not
reach (wrong CPU assumed) are at hand and readable.

Usage:
    python3 lounge_re_funcs.py            # expects ./conwy.dis
"""

import os
import re
import sys

_DEFAULT_DIS = os.path.join(os.path.dirname(os.path.abspath(__file__)), "conwy.dis")

STRINGS = {
    "xlogin.c (source name)": 0x10177BB8,
    "action=X_Login request fmt": 0x10177BC4,
    "portal_encryption.c (name)": 0x101783F0,
    "key_encoder.c (name)": 0x1017B7A8,
    "ImaginationKLkey (literal)": 0x1017D7F4,
    "ilibblowfish.c (name)": 0x1017F634,
}

LINE = re.compile(r"\s*([0-9a-f]+):\s+[0-9a-f]+\s+(\S+)\s*(.*)")


def parse(path=_DEFAULT_DIS):
    insns = []
    with open(path) as fh:
        for ln in fh:
            m = LINE.match(ln)
            if m:
                insns.append((int(m.group(1), 16), m.group(2), m.group(3).strip()))
    return insns


def find_refs(insns, targets):
    """Yield (target_name, address) where MOVT #hi + ADD #lo builds the target."""
    out = {name: [] for name in targets}
    for i, (addr, mn, ops) in enumerate(insns):
        if mn != "MOVT":
            continue
        m = re.match(r"([A-Za-z0-9.]+),#0x([0-9a-f]+)", ops)
        if not m:
            continue
        reg, hi = m.group(1), int(m.group(2), 16)
        for j in range(i + 1, min(i + 7, len(insns))):
            _a2, mn2, ops2 = insns[j]
            if mn2 != "ADD":
                continue
            parts = [p.strip() for p in ops2.split(",")]
            if len(parts) == 3 and parts[0] == reg and parts[1] == reg:
                lo = int(parts[2].lstrip("#"), 16)
                va = (hi << 16) | lo
                for name, t in targets.items():
                    if va == t:
                        out[name].append(addr)
    return out


def main():
    try:
        insns = parse()
    except FileNotFoundError:
        sys.exit("run ./disas-conwy.sh first (produces conwy.dis)")
    print(f"parsed {len(insns)} instructions from conwy.dis\n")
    refs = find_refs(insns, STRINGS)
    for name, addrs in refs.items():
        locs = ", ".join(f"{a:#x}" for a in addrs[:6])
        more = "" if len(addrs) <= 6 else f" (+{len(addrs) - 6} more)"
        print(f"{name:30s} {len(addrs):2d} refs  e.g. {locs}{more}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
