#!/usr/bin/env python3
"""Build the modified flash image: take the original DFU dump and replace only
the SQFS slot with a new squashfs.
Usage: assemble.py <orig_dump> <new_squashfs> <out_image>
Everything else (loader/kernel/NVS/FREE) stays byte-for-byte identical."""
import sys, hashlib

# SQFS start inside the DFU-linear dump = raw flash 0x18A740 minus the constant
# 0x665A0 DFU offset; slot length from the NVS partition table.
SQ_OFF  = 0x1241A0
SQ_SLOT = 0x273000

orig, newfs_p, out = sys.argv[1], sys.argv[2], sys.argv[3]
d = bytearray(open(orig, 'rb').read())
nf = open(newfs_p, 'rb').read()
o = bytes(d)

assert nf[:4] == b'hsqs', "new file is not a squashfs ('hsqs' magic missing)"
assert len(nf) <= SQ_SLOT, f"new squashfs {len(nf)} > slot {SQ_SLOT} - does not fit!"
orig_len = len(d)

d[SQ_OFF:SQ_OFF+SQ_SLOT] = b'\x00' * SQ_SLOT
d[SQ_OFF:SQ_OFF+len(nf)] = nf
assert len(d) == orig_len, "total size changed!"
open(out, 'wb').write(d)

print(f"new squashfs: {len(nf)} bytes (slot {SQ_SLOT}, free {SQ_SLOT-len(nf)})")
print(f"image: {out}  {len(d)} bytes  sha256={hashlib.sha256(d).hexdigest()}")
print(f"unchanged before SQFS: {d[:SQ_OFF]==o[:SQ_OFF]} | "
      f"after SQFS (FREE etc.): {d[SQ_OFF+SQ_SLOT:]==o[SQ_OFF+SQ_SLOT:]}")
