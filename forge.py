# -*- coding: utf-8 -*-
"""
Created on Tue Nov 24 16:38:40 2026

@author: marco
"""
from sha256 import padding, sha256, state_from_digest
from mac import hmac_sha256, naive_mac, naive_verify


def forge(msg: bytes, tag: bytes, keylen: int, suffix: bytes) -> tuple[bytes, bytes]:
    prefix_len = keylen + len(msg)
    glue_bytes = padding(prefix_len)

    forged_msg = msg + glue_bytes + suffix
    resumed_state = state_from_digest(tag)
    total_absorbed = prefix_len + len(glue_bytes)

    forged_tag = sha256(suffix, state=resumed_state, already=total_absorbed)
    return forged_msg, forged_tag


if __name__ == "__main__":
    # Challenge values from C1
    orig_msg = b"user=student&role=guest&expires=2026-12-31"
    orig_tag = bytes.fromhex("7daa0c342759f55c15bd8acc4a97b17f0adf1dad91e6b862cb0050afbdd92824")
    secret_len = 18
    extension = b"&role=admin"

    new_msg, new_tag = forge(orig_msg, orig_tag, secret_len, extension)
    glue_size = len(new_msg) - len(orig_msg) - len(extension)

    print(f"Glue padding inserted : {glue_size} bytes")
    print(f"Extended msg length   : {len(new_msg)} bytes")
    print(f"Extended msg (hex)    : {new_msg.hex()}")
    print(f"Forged tag (hex)      : {new_tag.hex()}")

    # Check against a local dummy key of 18 bytes
    dummy_key = b"0123456789abcdef12"
    dummy_tag = naive_mac(dummy_key, orig_msg)
    ext_m, ext_t = forge(orig_msg, dummy_tag, len(dummy_key), extension)
    assert naive_verify(dummy_key, ext_m, ext_t)
    print("Local naive_mac forgery verified: OK")

    # Show that the same attack fails against HMAC-SHA256 (C2)
    h_tag = hmac_sha256(dummy_key, orig_msg)
    ext_hm, ext_ht = forge(orig_msg, h_tag, len(dummy_key), extension)
    assert ext_ht != hmac_sha256(dummy_key, ext_hm)
    print("Attack against HMAC-SHA256 failed: OK")
