# -*- coding: utf-8 -*-
"""
Created on Tue Nov 24 16:38:43 2026

@author: marco
"""

import hashlib
import time

GIVEN_HASHES = [
    "6382deaf1f5dc6e792b76db4a4a7bf2ba468884e000b25e7928e621e27fb23cb",
    "a941a4c4fd0c01cddef61b8be963bf4c1e2b0811c037ce3f1835fddf6ef6c223",
    "203b70b5ae883932161bbd0bded9357e763e63afce98b16230be33f0b94c2cc5",
    "a9c43be948c5cabd56ef2bacffb77cdaa5eec49dd5eb0cc4129cf3eda5f0e74c",
    "e4ad93ca07acb8d908a3aa41e920ea4f4ef4f26e7f86cf8291c5db289780a5ae",
    "65e84be33532fb784c48129675f9eff3a682b27168c0ea744b2cf58ee02337c5",
    "000c285457fc971f862a79b786476c78812c8897063c6fa9c045f579a3b2d63f",
    "1c8bfe8f801d79745c4631d09fff36c82aa37fc4cce4fc946683d7b336b63032",
]


def crack_unsalted(hashes: list[str], dictionary: list[str]) -> dict[str, str]:
    pending = set(hashes)
    recovered: dict[str, str] = {}

    for candidate in dictionary:
        digest_hex = hashlib.sha256(candidate.encode("utf-8")).hexdigest()
        if digest_hex in pending:
            recovered[digest_hex] = candidate
            pending.remove(digest_hex)
            if not pending:
                break

    return recovered


if __name__ == "__main__":
    wordlist_file = "10k-most-common.txt"
    try:
        with open(wordlist_file, "r", encoding="utf-8", errors="ignore") as f:
            wordlist = [line.strip() for line in f if line.strip()]
    except FileNotFoundError:
        wordlist = []
        print(f"File '{wordlist_file}' not found. Add a wordlist to run the benchmark.")

    if wordlist:
        start_time = time.perf_counter()
        matches = crack_unsalted(GIVEN_HASHES, wordlist)
        duration = time.perf_counter() - start_time

        hashes_computed = max(wordlist.index(pwd) for pwd in matches.values()) + 1

        print(f"Wordlist size   : {len(wordlist)}")
        print(f"Hashes computed : {hashes_computed}")
        print(f"Recovered count : {len(matches)}/{len(GIVEN_HASHES)}")
        print(f"Time elapsed    : {duration:.4f} s\n")

        for h in GIVEN_HASHES:
            print(f"{h} -> {matches.get(h, 'NOT FOUND')}")

    sample_pwd = b"123456"
    salt_a = "a3f1c0d94e2b7865"
    salt_b = "7b2e4f81cc09a512"

    print("\n--- Sample DB rows for '123456' ---")
    print("Unsalted :", hashlib.sha256(sample_pwd).hexdigest())
    print("Salt A   :", hashlib.sha256(bytes.fromhex(salt_a) + sample_pwd).hexdigest())
    print("Salt B   :", hashlib.sha256(bytes.fromhex(salt_b) + sample_pwd).hexdigest())
