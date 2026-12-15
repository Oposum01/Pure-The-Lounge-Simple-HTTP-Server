#!/usr/bin/env python3
"""derive_portal_key.py — reproduce conwy.app.elf `0x100a8f00` faithfully.

`0x100a8f00(D1Ar1=in, D0Ar2=out_key, D1Ar3=*out_len, D0Ar4=out2, D1Ar5=*out2_len)`:

  1. local32 = SEED32            # 0x10177267, 32 bytes
  2. local8  = SEED8             # 0x10177287, 8 bytes
  3. xtea(local32, len=4, key="overcautiousness", decrypt)   # 4-byte transform in place
  4. xtea(local8,  len=1, key="overcautiousness", decrypt)   # 1-byte transform in place
  5. *out_len = 0x20 ; *out2_len = 8
  6. Blowfish_Init(ctx=in, key=out2, keylen=1)  # seeds a Blowfish context AT `in`

Note step 3/4 operate on the *32/8-byte seed buffers* (not on `in`); `in` is
used as the Blowfish context *destination* in step 6.  So the "key" for the
credential is the 32-byte `out_key` buffer (step-3 output over the seed), and
the credential is Blowfish-ECB with a context keyed by `out2` (step-4 output).

Because the XTEA calls use only the constant `"overcautiousness"` key and the
constant seeds, `out_key` and `out2` are **the same for every device** — the
per-device `in` only chooses where the Blowfish context lives and is the key
material for the *context* init, not for these two buffers.

We compute out_key / out2 and try them (and Blowfish keyed by out2, and
Blowfish keyed by the raw serial / seeds) against the captured credential.
"""

import base64

import lounge_crypto as L

SEED32 = bytes.fromhex(
    "61b0cc7aa74c8d10e9ffc2e402aa5c0c12145ab77c86cf4b0deae2e185c4312b"
)
SEED8 = bytes.fromhex("6bc4f36dbafec5f6")
OVK = b"overcautiousness"

M32 = 0xFFFFFFFF


def xtea_inplace(buf: bytearray, nbytes: int, key_bytes: bytes, decrypt: bool):
    """0x1011c0a8: key = BE32 words of key_bytes[0:16]; process `nbytes` (rounded
    up to 8-byte blocks) of `buf` in place.  Matches the two loops in the dump
    (first packs the key words, second runs 8-byte blocks through TEA)."""
    k = [int.from_bytes(key_bytes[i : i + 4], "big") for i in range(0, 16, 4)]
    nblocks = (nbytes + 7) // 8
    for b in range(nblocks):
        o = b * 8
        v0 = int.from_bytes(buf[o : o + 4], "big")
        v1 = int.from_bytes(buf[o + 4 : o + 8], "big")
        if decrypt:
            v0, v1 = L.xtea_decrypt_block(v0, v1, k)
        else:
            v0, v1 = L.xtea_encrypt_block(v0, v1, k)
        buf[o : o + 4] = v0.to_bytes(4, "big")
        buf[o + 4 : o + 8] = v1.to_bytes(4, "big")


def derive():
    out_key = bytearray(SEED32)
    out2 = bytearray(SEED8)
    xtea_inplace(out_key, 4, OVK, decrypt=True)  # step 3: 4 bytes
    xtea_inplace(out2, 1, OVK, decrypt=True)  # step 4: 1 byte
    return bytes(out_key), bytes(out2)


def main():
    import sys

    serial = sys.argv[1] if len(sys.argv) > 1 else "REDACTED-SERIAL"
    out_key, out2 = derive()
    print(f"serial        : {serial}")
    print(f"SEED32        : {SEED32.hex()}")
    print(f"out_key (32B) : {out_key.hex()}")
    print(f"SEED8         : {SEED8.hex()}")
    print(f"out2 (8B)     : {out2.hex()}")
    print()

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

    # Try a broad key set, including Blowfish keying with the serial.
    serial_b = serial.encode()
    keys = {
        "out_key": out_key,
        "out2": out2,
        "out_key+out2": out_key + out2,
        "serial": serial_b,
        "serial+out_key": serial_b + out_key,
    }
    for kname, key in keys.items():
        bf = L.Blowfish(key)
        for cname, ct in creds.items():
            out = b"".join(
                bf.decrypt_block(ct[i : i + 8])
                for i in range(0, len(ct) - len(ct) % 8, 8)
            )
            p = printable(out)
            tag = "  <== printable!" if p > 0.85 else ""
            print(f"{kname:16s} {cname}: printable={p:.2f} {out[:16].hex()}{tag}")


if __name__ == "__main__":
    main()
