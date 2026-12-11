# -*- coding: utf-8 -*-
"""
Created on Tue Nov 24 16:38:44 2026

@author: marco
"""
import hashlib
import os
import random
import unittest

from sha256 import padding, sha256, state_from_digest
from mac import hmac_sha256, naive_mac, naive_verify
from forge import forge
from measure import find_collision, truncate


class TestPractice3(unittest.TestCase):
    def test_padding_published_vectors_and_boundaries(self):
        # Boundary lengths required: 0, 55, 56, 64 plus handout table
        cases = [
            (0, 64, "0000000000000000"),
            (3, 61, "0000000000000018"),
            (55, 9, "00000000000001b8"),
            (56, 72, "00000000000001c0"),
            (63, 65, "00000000000001f8"),
            (64, 64, "0000000000000200"),
            (119, 9, "00000000000003b8"),
            (1000, 24, "0000000000001f40"),
        ]
        for msglen, expected_pad_len, expected_tail in cases:
            pad = padding(msglen)
            self.assertEqual(len(pad), expected_pad_len)
            self.assertEqual((msglen + len(pad)) % 64, 0)
            self.assertEqual(pad[0], 0x80)
            self.assertEqual(pad[-8:].hex(), expected_tail)

    def test_sha256_published_vectors(self):
        vectors = [
            (b"", "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"),
            (b"abc", "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"),
            (b"cryptography", "e06554818e902b4ba339f066967c0000da3fcda4fd7eb4ef89c124fa78bda419"),
            (b"Cryptography", "b584eec728548aced5a66c0267dd520a00871b5e7b735b2d8202f86719f61857"),
        ]
        for msg, expected_hex in vectors:
            self.assertEqual(sha256(msg).hex(), expected_hex)

        # Exact 64-byte block and multi-block check
        for length in (64, 150):
            data = b"A" * length
            self.assertEqual(sha256(data), hashlib.sha256(data).digest())

    def test_sha256_100_random_inputs_against_hashlib(self):
        rng = random.Random(2026)
        boundary_lengths = [0, 1, 54, 55, 56, 57, 63, 64, 65, 119, 120, 127, 128, 129]
        random_lengths = [rng.randint(0, 500) for _ in range(100 - len(boundary_lengths))]

        for length in boundary_lengths + random_lengths:
            payload = os.urandom(length)
            self.assertEqual(sha256(payload), hashlib.sha256(payload).digest())

    def test_a3_resumable_state(self):
        base = b"the first part"
        digest_base = sha256(base)
        self.assertEqual(
            digest_base.hex(),
            "d2bba6892bc661a48fd99f726bdf084a4e53e9644d03f06002eb2c1d11ac194d",
        )
        resumed = sha256(b"and the rest", state=state_from_digest(digest_base), already=64)
        direct = sha256(base + padding(len(base)) + b"and the rest")
        self.assertEqual(resumed, direct)
        self.assertEqual(
            resumed.hex(),
            "cb32e653bcd5ed0800832787b264fab57a61f652a391177224fa3cbb1aab740d",
        )

    def test_hmac_rfc_vectors(self):
        vectors = [
            (b"\x0b" * 20, b"Hi There", "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"),
            (b"Jefe", b"what do ya want for nothing?", "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"),
            (b"secret", b"user=student&role=guest", "b4d022e95ee9053940f3514268c414bbc5571d891a3430487fc2e59a07e8039c"),
        ]
        for key, msg, expected in vectors:
            self.assertEqual(hmac_sha256(key, msg).hex(), expected)

    def test_c1_forgery_verifies_under_naive_verify(self):
        key = b"my-18-byte-secret!"
        msg = b"user=student&role=guest&expires=2026-12-31"
        suffix = b"&role=admin"
        tag = naive_mac(key, msg)

        ext_msg, forged_tag = forge(msg, tag, len(key), suffix)
        self.assertTrue(ext_msg.endswith(suffix))
        self.assertTrue(naive_verify(key, ext_msg, forged_tag))

    def test_b2_find_collision(self):
        s1, s2, count = find_collision(16)
        self.assertNotEqual(s1, s2)
        self.assertGreater(count, 1)
        self.assertEqual(
            truncate(sha256(s1.encode("ascii")), 16),
            truncate(sha256(s2.encode("ascii")), 16),
        )


if __name__ == "__main__":
    unittest.main()