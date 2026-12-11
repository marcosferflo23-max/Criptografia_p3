# -*- coding: utf-8 -*-
"""
Created on Tue Nov 24 16:38:35 2026

@author: marco
"""

import itertools
import math
import random
import time
from sha256 import sha256


def truncate(digest: bytes, nbits: int) -> int:
    #Return the nbits most significant bits of digest as an integer
    if not (1 <= nbits <= 256):
        raise ValueError("nbits must be between 1 and 256.")
    return int.from_bytes(digest, byteorder="big") >> (256 - nbits)


def avalanche(trials: int, msglen: int, seed: int) -> list[int]:
    #Flip 1 random bit in a random message and count changed output bits
    rng = random.Random(seed)
    results: list[int] = []

    for _ in range(trials):
        msg = rng.randbytes(msglen)
        flipped = bytearray(msg)

        byte_idx = rng.randrange(msglen)
        bit_idx = rng.randrange(8)
        flipped[byte_idx] ^= 1 << bit_idx

        d1 = sha256(msg)
        d2 = sha256(bytes(flipped))

        diff = sum((b1 ^ b2).bit_count() for b1, b2 in zip(d1, d2))
        results.append(diff)

    return results


def find_collision(nbits: int) -> tuple[str, str, int]:
    #Find a collision on SHA-256 truncated to nbits using '0', '1', '2', ...
    seen: dict[int, str] = {}

    for step in itertools.count():
        candidate = str(step)
        short_digest = truncate(sha256(candidate.encode("ascii")), nbits)

        if short_digest in seen:
            return seen[short_digest], candidate, step + 1

        seen[short_digest] = candidate

    raise RuntimeError("search exceeded limit.")


def fit_slope(xs: list[float], ys: list[float]) -> float:
    mean_x = sum(xs) / len(xs)
    mean_y = sum(ys) / len(ys)
    num = sum((x - mean_x) * (y - mean_y) for x, y in zip(xs, ys))
    den = sum((x - mean_x) ** 2 for x in xs)
    return num / den


def main() -> None:
    # B1: Avalanche effect
    trials = 1000
    counts = avalanche(trials=trials, msglen=64, seed=42)
    mean_val = sum(counts) / len(counts)

    print(f"=== B1: Avalanche Effect ({trials} trials) ===")
    print(f"Mean: {mean_val:.2f} (Theory: 128.00 | Diff: {abs(mean_val - 128):.2f})")
    print(f"Min: {min(counts)} | Max: {max(counts)}\n")

    print("Histogram (8-bit bins):")
    for lo in range(88, 168, 8):
        hi = lo + 7
        freq = sum(1 for c in counts if lo <= c <= hi)
        print(f"  {lo:3d}-{hi:3d}: {freq:4d} {'#' * (freq // 10)}")

    # B2: Birthday bound
    print("\n=== B2: Birthday Bound Collisions ===")
    widths = [16, 20, 24, 28, 32, 36]
    xs: list[float] = []
    ys: list[float] = []

    print(f"{'n':>4} | {'Str 1':>10} | {'Str 2':>10} | {'Hashes':>9} | {'Theory':>10} | {'Ratio':>5} | {'Time':>6}")
    print("-" * 66)

    for n in widths:
        t0 = time.perf_counter()
        s1, s2, hashes = find_collision(n)
        dt = time.perf_counter() - t0

        theory = math.sqrt(math.pi / 2) * (2 ** (n / 2))
        ratio = hashes / theory

        xs.append(float(n))
        ys.append(math.log2(hashes))

        print(f"{n:4d} | {s1:>10} | {s2:>10} | {hashes:9d} | {theory:10.1f} | {ratio:5.2f} | {dt:5.2f}s")

    slope = fit_slope(xs, ys)
    print(f"\nFitted slope log2(hashes) vs n: {slope:.4f} (Theory: 0.5000)")


if __name__ == "__main__":
    main()