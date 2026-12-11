# -*- coding: utf-8 -*-
"""
Created on Tue Nov 24 16:38:38 2026

@author: marco
"""
import hmac
from sha256 import sha256


def naive_mac(key: bytes, msg: bytes) -> bytes:
    #Insecure MAC defined as SHA-256(key || msg)
    return sha256(key + msg)


def naive_verify(key: bytes, msg: bytes, tag: bytes) -> bool:
    #Verify a naive_mac tag in constant time
    computed = naive_mac(key, msg)
    return hmac.compare_digest(computed, tag)


def hmac_sha256(key: bytes, msg: bytes) -> bytes:
    #Compute HMAC-SHA256 following RFC 2104
    block_size = 64

    # If the key is longer than one block, hash it first
    if len(key) > block_size:
        key = sha256(key)

    # Pad key with zero bytes up to 64 bytes
    if len(key) < block_size:
        key = key + (b"\x00" * (block_size - len(key)))

    # Build inner and outer padded keys
    ipad = bytearray(block_size)
    opad = bytearray(block_size)
    for i in range(block_size):
        ipad[i] = key[i] ^ 0x36
        opad[i] = key[i] ^ 0x5C

    inner_digest = sha256(bytes(ipad) + msg)
    return sha256(bytes(opad) + inner_digest)


if __name__ == "__main__":
    # Handout / RFC 4231 test vectors
    test_cases = [
        (b"\x0b" * 20, b"Hi There", "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"),
        (b"Jefe", b"what do ya want for nothing?", "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"),
        (b"secret", b"user=student&role=guest", "b4d022e95ee9053940f3514268c414bbc5571d891a3430487fc2e59a07e8039c"),
    ]
    for k, m, expected in test_cases:
        assert hmac_sha256(k, m).hex() == expected
    print("HMAC-SHA256 vectors OK.")
