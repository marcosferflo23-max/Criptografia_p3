# -*- coding: utf-8 -*-
"""
Created on Tue Nov 24 16:29:36 2026

@author: marco
"""
import struct

#Round constants: 32-bit fractional parts of the cube roots of the first 64 primes
K = [
    0x428A2F98, 0x71374491, 0xB5C0FBCF, 0xE9B5DBA5,
    0x3956C25B, 0x59F111F1, 0x923F82A4, 0xAB1C5ED5,
    0xD807AA98, 0x12835B01, 0x243185BE, 0x550C7DC3,
    0x72BE5D74, 0x80DEB1FE, 0x9BDC06A7, 0xC19BF174,
    0xE49B69C1, 0xEFBE4786, 0x0FC19DC6, 0x240CA1CC,
    0x2DE92C6F, 0x4A7484AA, 0x5CB0A9DC, 0x76F988DA,
    0x983E5152, 0xA831C66D, 0xB00327C8, 0xBF597FC7,
    0xC6E00BF3, 0xD5A79147, 0x06CA6351, 0x14292967,
    0x27B70A85, 0x2E1B2138, 0x4D2C6DFC, 0x53380D13,
    0x650A7354, 0x766A0ABB, 0x81C2C92E, 0x92722C85,
    0xA2BFE8A1, 0xA81A664B, 0xC24B8B70, 0xC76C51A3,
    0xD192E819, 0xD6990624, 0xF40E3585, 0x106AA070,
    0x19A4C116, 0x1E376C08, 0x2748774C, 0x34B0BCB5,
    0x391C0CB3, 0x4ED8AA4A, 0x5B9CCA4F, 0x682E6FF3,
    0x748F82EE, 0x78A5636F, 0x84C87814, 0x8CC70208,
    0x90BEFFFA, 0xA4506CEB, 0xBEF9A3F7, 0xC67178F2,
]

#First 32 fractional bits of the square roots of the first 8 prime numbers
INITIAL_STATE = [
    0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A,
    0x510E527F, 0x9B05688C, 0x1F83D9AB, 0x5BE0CD19,
]

#32 bit mask to enforce modulo 2^32 arithmetic on Python integers
MASK = 0xFFFFFFFF


def _rotr(value: int, shift: int) -> int:
    return ((value >> shift) | (value << (32 - shift))) & MASK


def padding(msglen: int) -> bytes:
    #Build SHA-256 padding for a message of length msglen bytes
    used_in_block = (msglen + 1) % 64
    if used_in_block <= 56:
        zeros_needed = 56 - used_in_block
    else:
        zeros_needed = (64 - used_in_block) + 56

    return b"\x80" + (b"\x00" * zeros_needed) + struct.pack(">Q", msglen * 8)


def compress(state: list[int], block: bytes) -> list[int]:
    #Process a 64-byte block and return the updated 8-word state
    if len(block) != 64:
        raise ValueError("Block must be exactly 64 bytes.")

    # Expand the 16-word block into 64 words (message schedule)
    schedule = list(struct.unpack(">16I", block))
    for t in range(16, 64):
        gamma0 = _rotr(schedule[t - 15], 7) ^ _rotr(schedule[t - 15], 18) ^ (schedule[t - 15] >> 3)
        gamma1 = _rotr(schedule[t - 2], 17) ^ _rotr(schedule[t - 2], 19) ^ (schedule[t - 2] >> 10)
        word = (schedule[t - 16] + gamma0 + schedule[t - 7] + gamma1) & MASK
        schedule.append(word)

    a, b, c, d, e, f, g, h = state

    # 64 compression rounds
    for t in range(64):
        sigma1 = _rotr(e, 6) ^ _rotr(e, 11) ^ _rotr(e, 25)
        choice = (e & f) ^ ((~e) & g)
        temp1 = (h + sigma1 + choice + K[t] + schedule[t]) & MASK

        sigma0 = _rotr(a, 2) ^ _rotr(a, 13) ^ _rotr(a, 22)
        majority = (a & b) ^ (a & c) ^ (b & c)
        temp2 = (sigma0 + majority) & MASK

        h = g
        g = f
        f = e
        e = (d + temp1) & MASK
        d = c
        c = b
        b = a
        a = (temp1 + temp2) & MASK

    # Modular addition with previous state
    working_vars = [a, b, c, d, e, f, g, h]
    return [(state[idx] + working_vars[idx]) & MASK for idx in range(8)]


def state_from_digest(digest: bytes) -> list[int]:
    #Extract the 8 internal 32-bit state words from a 32-byte digest
    if len(digest) != 32:
        raise ValueError("Digest must be 32 bytes.")
    return list(struct.unpack(">8I", digest))


def sha256(data: bytes, state: list[int] | None = None, already: int = 0) -> bytes:
    #Compute SHA-256 digest of data, optionally resuming from a known state
    if already % 64 != 0:
        raise ValueError("already must be a multiple of 64 bytes.")

    current_state = list(INITIAL_STATE) if state is None else list(state)
    full_stream = data + padding(already + len(data))

    for start in range(0, len(full_stream), 64):
        chunk = full_stream[start : start + 64]
        current_state = compress(current_state, chunk)

    return struct.pack(">8I", *current_state)
    
    
    
    
    