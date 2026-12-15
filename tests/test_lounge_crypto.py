#!/usr/bin/env python3
"""Tests for lounge_crypto.py — the verified primitives of conwy.app.elf.

Run: python3 -m unittest -v test_lounge_crypto.py
"""

import unittest

import lounge_crypto as L


class BlowfishTests(unittest.TestCase):
    def test_elf_tables_are_canonical(self):
        P, S = L._load_blowfish_tables()
        self.assertEqual(list(P[:4]), [0x243F6A88, 0x85A308D3, 0x13198A2E, 0x03707344])
        self.assertEqual(
            list(S[0][:4]), [0xD1310BA6, 0x98DFB5AC, 0x2FFD72DB, 0xD01ADFB7]
        )

    def test_published_vector(self):
        bf = L.Blowfish(b"\x00" * 8)
        self.assertEqual(
            bf.encrypt_block(b"\x00" * 8), bytes.fromhex("4ef997456198dd78")
        )

    def test_roundtrip(self):
        bf = L.Blowfish(b"ImaginationKLkey")
        pt = b"12345678"
        self.assertEqual(bf.decrypt_block(bf.encrypt_block(pt)), pt)

    def test_ecb_multiblock(self):
        bf = L.Blowfish(b"ImaginationKLkey")
        data = bytes(range(24))
        ct = bf.encrypt_ecb(data)
        self.assertEqual(len(ct), 24)

    def test_cbc_matches_device(self):
        # Vector produced by the actual firmware routine 0x10120970 under
        # qemu-meta (emu-harness/enc2): key + IV=0.
        bf = L.Blowfish(b"super secret key 54321 pure 2007")
        ct = bf.encrypt_cbc(b"0123456789abcdef")
        self.assertEqual(ct.hex(), "903d37b23298eed847aee9851e23cf9c")
        self.assertEqual(bf.decrypt_cbc(ct), b"0123456789abcdef")


class XteaTests(unittest.TestCase):
    def test_roundtrip(self):
        k = L.xtea_key_from_bytes(b"ImaginationKLkey")
        v0, v1 = L._be_words(b"1234567890abcdef")[:2]
        e = L.xtea_encrypt_block(v0, v1, k)
        self.assertEqual(L.xtea_decrypt_block(*e, k), (v0, v1))

    def test_delta_constant(self):
        self.assertEqual(L.DELTA, 0x9E3779B9)


if __name__ == "__main__":
    unittest.main(verbosity=2)
