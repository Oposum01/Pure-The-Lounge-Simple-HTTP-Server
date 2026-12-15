#!/usr/bin/env python3
"""lounge_crypto.py — verified crypto primitives of conwy.app.elf (META).

Everything here is transcribed from the disassembly (see FIRMWARE-RE-NOTES.md)
and cross-checked against the constants embedded in the binary itself:

* Blowfish  — `ilibblowfish.c`: key schedule @0x101206b4, tables from
              0x1017f648 (P-array, 18 words) + 0x1017f690 (4x256 S-boxes).
              Used for the Lounge CredentialObject (base64 of Blowfish-CBC).
* XTEA      — `ImaginationKLkey` path: encrypt @0x1011c304, decrypt @0x1011c268,
              driver @0x1011c0a8. 32 rounds, delta 0x9E3779B9, key words packed
              big-endian.

Run `python3 lounge_crypto.py --selftest` to verify the Blowfish tables in
conwy.app.elf are the canonical ones and reproduce the published test vector.
"""

from __future__ import annotations  # PEP 604 "X | None" annotations on Python 3.9

import functools
import os
import struct
import sys

# Resolve relative to this module so the server works from any CWD (e.g. systemd).
ELF = os.path.join(os.path.dirname(os.path.abspath(__file__)), "re", "conwy.app.elf")
# The Blowfish P-array + S-boxes are the canonical constants seeded from the
# digits of pi (P[0] == 0x243F6A88). Locate them by that marker instead of a
# hardcoded address, so this works against any conwy.app.elf build — the two
# known firmware images place the table at different offsets (0x1017F648 in the
# bundled binary, 0x1018F14C in the larger v7 image).
_PI_MARKER = struct.pack("<I", 0x243F6A88)
_S0_CANON = 0xD1310BA6  # first S-box word; rejects a stray marker hit


# --------------------------------------------------------------------------
# Load the Blowfish tables straight out of the ELF (ground truth), once.
# --------------------------------------------------------------------------
@functools.lru_cache(maxsize=1)
def _load_blowfish_tables(
    path: str = ELF,
) -> tuple[tuple[int, ...], tuple[tuple[int, ...], ...]]:
    with open(path, "rb") as fh:
        data = fh.read()
    off = data.find(_PI_MARKER)
    if off < 0:
        raise ValueError(f"Blowfish pi-tables (marker 0x243F6A88) not found in {path}")
    # 18 P-array words (72 bytes) directly followed by 4x256 S-box words.
    p = struct.unpack_from("<18I", data, off)
    s = tuple(struct.unpack_from("<256I", data, off + 72 + 1024 * k) for k in range(4))
    if s[0][0] != _S0_CANON:
        raise ValueError(f"Blowfish tables at {off:#x} in {path} are not canonical")
    return p, s


M32 = 0xFFFFFFFF


class Blowfish:
    """Standard Blowfish (16-round Feistel, 64-bit block) as implemented by
    ilibblowfish.c. Tables default to the ones embedded in conwy.app.elf."""

    def __init__(
        self,
        key: bytes,
        P: tuple[int, ...] | list[int] | None = None,
        S: tuple[tuple[int, ...], ...] | list[list[int]] | None = None,
    ) -> None:
        if P is None or S is None:
            P, S = _load_blowfish_tables()
        self.P: list[int] = list(P)
        self.S: list[list[int]] = [list(x) for x in S]
        if key:
            self._key_schedule(key)

    def _f(self, x: int) -> int:
        S = self.S
        a = S[0][(x >> 24) & 0xFF]
        b = S[1][(x >> 16) & 0xFF]
        c = S[2][(x >> 8) & 0xFF]
        d = S[3][x & 0xFF]
        return ((((a + b) & M32) ^ c) + d) & M32

    def _key_schedule(self, key: bytes) -> None:
        # Matches 0x101206b4: load key bytes cyclically, XOR into P, then run
        # the standard P/S permutation loop.
        if not key:
            return
        j = 0
        for i in range(18):
            v = (
                (key[j % len(key)] << 24)
                | (key[(j + 1) % len(key)] << 16)
                | (key[(j + 2) % len(key)] << 8)
                | key[(j + 3) % len(key)]
            )
            self.P[i] ^= v
            j = (j + 4) % len(key)
        left = right = 0
        for i in range(0, 18, 2):
            left, right = self._encrypt_words(left, right)
            self.P[i], self.P[i + 1] = left, right
        for box in self.S:
            for i in range(0, 256, 2):
                left, right = self._encrypt_words(left, right)
                box[i], box[i + 1] = left, right

    def _encrypt_words(self, left: int, right: int) -> tuple[int, int]:
        P = self.P
        for i in range(16):
            left ^= P[i]
            right ^= self._f(left)
            left, right = right, left
        left, right = right, left
        right ^= P[16]
        left ^= P[17]
        return left & M32, right & M32

    def encrypt_block(self, block: bytes) -> bytes:
        left, right = struct.unpack(">II", block)
        left, right = self._encrypt_words(left, right)
        return struct.pack(">II", left, right)

    def decrypt_block(self, block: bytes) -> bytes:
        left, right = struct.unpack(">II", block)
        P = self.P
        for i in range(17, 1, -1):
            left ^= P[i]
            right ^= self._f(left)
            left, right = right, left
        left, right = right, left
        right ^= P[1]
        left ^= P[0]
        return struct.pack(">II", left & M32, right & M32)

    def encrypt_ecb(self, data: bytes) -> bytes:
        out = bytearray()
        for i in range(0, len(data) - len(data) % 8, 8):
            out += self.encrypt_block(data[i : i + 8])
        return bytes(out)

    def encrypt_cbc(self, data: bytes, iv: bytes = b"\x00" * 8) -> bytes:
        """Blowfish-CBC as used by the Lounge credential (0x10120304)."""
        out = bytearray()
        prev = iv
        for i in range(0, len(data) - len(data) % 8, 8):
            blk = bytes(a ^ b for a, b in zip(data[i : i + 8], prev))
            prev = self.encrypt_block(blk)
            out += prev
        return bytes(out)

    def decrypt_cbc(self, data: bytes, iv: bytes = b"\x00" * 8) -> bytes:
        out = bytearray()
        prev = iv
        for i in range(0, len(data) - len(data) % 8, 8):
            blk = self.decrypt_block(data[i : i + 8])
            out += bytes(a ^ b for a, b in zip(blk, prev))
            prev = data[i : i + 8]
        return bytes(out)


# --------------------------------------------------------------------------
# XTEA (ImaginationKLkey path)
# --------------------------------------------------------------------------
DELTA = 0x9E3779B9


def _be_words(b: bytes) -> list[int]:
    return [int.from_bytes(b[i : i + 4], "big") for i in range(0, len(b) - 3, 4)]


def xtea_key_from_bytes(key: bytes) -> list[int]:
    """Key words are packed big-endian (see 0x1011c0a8)."""
    w = _be_words(key + bytes((-len(key)) % 4))
    # pad/trim to exactly 4 words (128-bit key)
    return ([*w, 0, 0, 0, 0])[:4]


def xtea_encrypt_block(
    v0: int, v1: int, k: list[int] | tuple[int, ...]
) -> tuple[int, int]:
    s = 0
    for _ in range(32):
        s = (s + DELTA) & M32
        v0 = (
            v0 + ((((v1 << 4) & M32) + k[0]) ^ (v1 + s) ^ (((v1 >> 5) + k[1]) & M32))
        ) & M32
        v1 = (
            v1 + ((((v0 << 4) & M32) + k[2]) ^ (v0 + s) ^ (((v0 >> 5) + k[3]) & M32))
        ) & M32
    return v0, v1


def xtea_decrypt_block(
    v0: int, v1: int, k: list[int] | tuple[int, ...]
) -> tuple[int, int]:
    s = (DELTA * 32) & M32
    for _ in range(32):
        v1 = (
            v1 - ((((v0 << 4) & M32) + k[2]) ^ (v0 + s) ^ (((v0 >> 5) + k[3]) & M32))
        ) & M32
        v0 = (
            v0 - ((((v1 << 4) & M32) + k[0]) ^ (v1 + s) ^ (((v1 >> 5) + k[1]) & M32))
        ) & M32
        s = (s - DELTA) & M32
    return v0, v1


# --------------------------------------------------------------------------
# Self-test
# --------------------------------------------------------------------------
def selftest() -> int:
    P, S = _load_blowfish_tables()
    canon_p = (0x243F6A88, 0x85A308D3, 0x13198A2E, 0x03707344)
    canon_s0 = (0xD1310BA6, 0x98DFB5AC, 0x2FFD72DB, 0xD01ADFB7)
    if tuple(P[:4]) != canon_p:
        print("FAIL: Blowfish P-array in ELF is not canonical")
        return 1
    if tuple(S[0][:4]) != canon_s0:
        print("FAIL: Blowfish S0 in ELF is not canonical")
        return 1
    print("OK  Blowfish tables embedded in ELF are the canonical constants")

    # Published Blowfish test vector (Eric Young): key + plaintext -> ciphertext.
    bf = Blowfish(b"\x00\x00\x00\x00\x00\x00\x00\x00")
    ct = bf.encrypt_block(b"\x00\x00\x00\x00\x00\x00\x00\x00")
    if ct != bytes.fromhex("4EF997456198DD78"):
        print(f"FAIL: Blowfish test vector got {ct.hex()} (want 4ef997456198dd78)")
        return 1
    print("OK  Blowfish test vector (all-zero key/data -> 4ef997456198dd78)")

    k = xtea_key_from_bytes(b"ImaginationKLkey")
    v0, v1 = _be_words(b"1234567890abcdef")[:2]
    e = xtea_encrypt_block(v0, v1, k)
    d = xtea_decrypt_block(*e, k)
    if d != (v0, v1):
        print("FAIL: XTEA round-trip")
        return 1
    print("OK  XTEA round-trip")
    return 0


if __name__ == "__main__":
    if "--selftest" in sys.argv:
        sys.exit(selftest())
    print(__doc__)
