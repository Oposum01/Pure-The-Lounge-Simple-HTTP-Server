#!/usr/bin/env python3
"""Regression tests for the verified facts about conwy.app.elf (META).

Run: python3 -m unittest -v test_conwy_scan.py
The disassembly-based tests are skipped if conwy.dis is absent (run
./disas-conwy.sh first).
"""

import os
import sys
import unittest

# conwy_scan and lounge_re_funcs live in re/. conftest.py adds it to sys.path
# under pytest, but `python3 -m unittest` does not load conftest, so add it here
# too (mirrors the sys.path insert the other test modules do for the repo root).
sys.path.insert(
    0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "re")
)

import conwy_scan
import lounge_re_funcs


class MetaFacts(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.img = conwy_scan.Image()

    def test_elf_stale_machine_value(self):
        # Header says 0x5f (stale); the true ISA is META (EM_METAG = 0xae).
        self.assertEqual(self.img.e_machine(), 0x005F)

    def test_klkey_and_login_strings(self):
        self.assertEqual(self.img.find_string("ImaginationKLkey"), 0x1017D7F4)
        self.assertEqual(self.img.find_string("../portal_encryption.c"), 0x101783F0)
        self.assertEqual(self.img.find_string("../ilibblowfish.c"), 0x1017F634)
        self.assertEqual(self.img.find_string("../xlogin.c"), 0x10177BB8)


class DisassemblyFacts(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if not os.path.exists(lounge_re_funcs._DEFAULT_DIS):
            raise unittest.SkipTest("conwy.dis not present; run re/disas-conwy.sh")
        cls.insns = lounge_re_funcs.parse()

    def test_entry_is_meta_code(self):
        # __start at 0x1000a6c0 should begin with a META MOV of the frame pointer.
        first = next((i for i in self.insns if i[0] == 0x1000A6C0), None)
        self.assertIsNotNone(first)
        self.assertEqual(first[1], "MOV")

    def test_login_and_crypto_routines_found(self):
        refs = lounge_re_funcs.find_refs(self.insns, lounge_re_funcs.STRINGS)
        self.assertTrue(refs["action=X_Login request fmt"])
        self.assertGreaterEqual(len(refs["portal_encryption.c (name)"]), 10)
        self.assertTrue(refs["ImaginationKLkey (literal)"])
        self.assertTrue(refs["ilibblowfish.c (name)"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
