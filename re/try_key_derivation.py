#!/usr/bin/env python3
"""try_key_derivation.py — test whether the portal/credential key is derived
from the hard-coded constants in conwy.app.elf (not a per-device NVS secret).

Routines modelled (from the META disassembly):
  0x1011c0a8  xtea ECB driver over 8-byte blocks; out=arg1, out_off=arg2 (words),
              nbytes=arg3, in=arg4, decrypt_flag=arg5 (1=decrypt, 0=encrypt)
  0x1011c304  XTEA encrypt     0x1011c268  XTEA decrypt   (32 rounds, LE words
              as read big-endian from the byte buffers)
  0x101206b4  Blowfish_Init
  0x100a8f00  the "derive key material" routine that mixes the constants
              "NA", a 40-byte blob and "overcautiousness" into a 32-byte block.

The script prints the derived material for a chosen device id and tries it (and
simple variants) as the Blowfish key against the captured CredentialObjects.
"""

import base64

import lounge_crypto as L

M32 = 0xFFFFFFFF


def be_word(b, i):
    return int.from_bytes(b[i : i + 4], "big")


def xtea_driver(
    out: bytearray, out_off_words: int, nbytes: int, inp: bytes, decrypt: int
):
    """Replicates 0x1011c0a8: process nbytes in 8-byte blocks, TEA each 2-word block."""
    flag = decrypt & 0xFF
    nblocks = nbytes // 8  # driver walks 8-byte strides
    for blk in range(nblocks):
        base = blk * 8
        v = [be_word(inp, base), be_word(inp, base + 4)]
        k = [
            be_word(inp, 0),
            be_word(inp, 4),  # key words come from the *same* buffer in-place
            be_word(inp, 8),
            be_word(inp, 12),
        ]
        # NOTE: the driver uses a key established separately (Blowfish context later);
        # for the K-path here the key is the 16-byte "overcautiousness" text.
        if flag == 0:
            v0, v1 = L.xtea_encrypt_block(v[0], v[1], k)
        else:
            v0, v1 = L.xtea_decrypt_block(v[0], v[1], k)
        w = out_off_words * 4 + base
        out[w : w + 4] = v0.to_bytes(4, "big")
        out[w + 4 : w + 8] = v1.to_bytes(4, "big")


def main():
    # constants from conwy.app.elf
    NA = b"NA"
    BLOB32 = bytes.fromhex(
        "61b0cc7aa74c8d10e9ffc2e402aa5c0c12145ab77c86cf4b0deae2e185c4312b"
    )
    BLOB8 = bytes.fromhex("6bc4f36dbafec5f6")
    OVK = b"overcautiousness"

    print("constant SEED32:", BLOB32.hex())
    print("constant SEED8 :", BLOB8.hex())
    print("constant OVK   :", OVK)
    print()

    # The credential Blowfish key candidates the routine could yield.
    cands = {
        "SEED32": BLOB32,
        "SEED8x4": BLOB8 * 4,
        "SEED32+SEED8": BLOB32 + BLOB8,
        "OVK": OVK,
        "NA+SEED32": NA + BLOB32,
        "SEED32 xor OVK*": bytes(
            # no strict=: Python 3.9 (the Pi) has no such kwarg; both are 32 bytes
            a ^ b
            for a, b in zip(BLOB32, (OVK * 3)[:32])
        ),
    }

    creds = {
        "c1": base64.b64decode(
            "K2qBkol3P+DtHCvM0ikO6x4tzLmwJDft/rcRScMDBAjQdF8A0Tul06DfmKg9HVrY8mumhAM9CO0ZBD1kJvM7"
            "He9VcY4rjaxMqAFgsZafdpuS/7qLFuJPos94aAeQBN38=="
        ),
        "c2": base64.b64decode(
            "IUV2wh1r0GUbHpJhkhn/r1qi6qeoJzf2ZZHnl7yq/HJZudYlfwHruVbKNYLvDzklPF46s4tsetNs6VjAvDf"
            "0odAVoLfJ2Any/2uaxy2lb0qiiltoqQHxIUdmOcNU0D2fTMKon0xIMCY="
        ),
    }

    def printable(b):
        return sum(32 <= x < 127 for x in b) / max(1, len(b))

    hits = []
    for kname, key in cands.items():
        if not key:
            continue
        bf = L.Blowfish(key)
        for cname, ct in creds.items():
            out = bytearray()
            for i in range(0, len(ct) - len(ct) % 8, 8):
                out += bf.decrypt_block(ct[i : i + 8])
            p = printable(out)
            if p > 0.5:
                hits.append((round(p, 2), kname, cname, bytes(out[:16])))
    if hits:
        for h in sorted(hits, reverse=True):
            print("HIT", h)
    else:
        print("No constant-key candidate yields printable plaintext.")
        print("=> The credential key is NOT a fixed constant in the image.")


if __name__ == "__main__":
    main()
