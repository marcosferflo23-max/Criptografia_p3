# -*- coding: utf-8 -*-
"""
Created on Tue Nov 24 16:38:46 2026

@author: marco
"""

(Section 1 helped by LLM)
## 1. Execution Guide & Verbatim Commands

This repository implements SHA-256 from FIPS 180-4, statistical hash measurements (avalanche effect and birthday bound collisions), a length extension attack against a naive MAC, HMAC-SHA256, and a dictionary attack against unsalted password hashes. The project relies exclusively on the Python 3.11+ Standard Library.

### 1.1 Running the Test Suite
To run all functional validation tests, published vectors, random checks against `hashlib`, and forgery verifications:
```bash
python -m unittest discover -s tests -v
```

### 1.2 Hash Measurements (`measure.py`)
To run the avalanche experiment (1000 trials) and the truncated collision search from 16 to 36 bits:
```bash
python measure.py
```

### 1.3 MAC Forgery and HMAC (`forge.py` and `mac.py`)
To execute the length extension forgery challenge and verify HMAC-SHA256 against the RFC 4231 test vectors:
```bash
python forge.py
python mac.py
```

### 1.4 Password Cracking (`crack.py`)
To recover the eight target password hashes using a local wordlist file (`10k-most-common.txt`):
```bash
python crack.py
```


## 2
A3:
Second and third are consistent as a SHA-256 digest is effectively the serialised version of the 256-bit Merkle-Damgard 
compression state variables (a-h), post processing of the last ‘base’ block with padding. State is initialised from these 
values and the total message length (64+len(b'and the rest')) is encoded into the last padding block by the compression function.

SHA-256 does not conceal its compression state. Anyone can continue to hash additional data if they are told the padded 
byte-length of the initial data, as the digest is in fact simply the compression state.

## 3
B1:
--- Running B1 Task (1000 trials, msglen=64, seed=42) ---
Mean: 127.71 (Theory: 128.00 | Diff: 0.29)
Min: 101 | Max: 156

Histogram (8-bit bins):
   88- 95:    0 
   96-103:    1 
  104-111:   24 ##
  112-119:  120 ############
  120-127:  357 ###################################
  128-135:  324 ################################
  136-143:  148 ##############
  144-151:   23 ##
  152-159:    3 
  160-167:    0 

Ideally, for every input bit that is altered, 128.00 (50.0%) of the output 256 bits should also change. Our mean value of 
127.71 is very close to this theoretical value (only 0.29 bits less), and the distribution is evenly balanced about 128.

## 4
B2:
--- Running B2 Task ---
   n |      Str 1 |      Str 2 |    Hashes |     Theory | Ratio |   Time
------------------------------------------------------------------
  16 |        157 |        251 |       252 |      320.8 |  0.79 |  0.07s
  20 |        270 |       1877 |      1878 |     1283.4 |  1.46 |  0.41s
  24 |       4163 |       8864 |      8865 |     5133.6 |  1.73 |  2.39s
  28 |      16095 |      23815 |     23816 |    20534.3 |  1.16 |  5.51s
  32 |      69235 |      95303 |     95304 |    82137.2 |  1.16 | 37.34s
  36 |      63964 |     393644 |    393645 |   328548.8 |  1.20 | 93.22s

Fitted slope log2(hashes) vs n: 0.5105 (Theory: 0.5000)

The gradient indicates how many collision-resistant bits are gained per output bit. As the birthday bound increases in 
proportion to 2^(n/2), theory suggests a gradient of 0.5000. Our regression analysis for 6 different bit widths produces 0.5105.

Whilst one reading per bit width is insufficient for accurately comparing our gradient with the theoretical value, 
the chance of finding a collision has a highly variable distribution. Thus the ratio of observed 
to theoretical values varies from 0.79 to 1.73. Analysing 6 bit widths (16-36) demonstrates well the linear relationship.

## 5
C1 & C2:
--- Running C1 Forgery ---
Glue padding inserted : 68 bytes
Extended msg length   : 121 bytes
Extended msg (hex)    : 757365723d73747564656e7426726f6c653d677565737426657870697265733d323032362d31322d333180000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000001e026726f6c653d61646d696e
Forged tag (hex)      : b0464fec2a6ca6532b99e20da7f485d4ca0fb3ac10d39e0746d4c243b119d4d0

An 18-byte key and 42-byte message results in 60 bytes being consumed by SHA-256, which exceeds the 55-byte maximum for one block. 
Consequently, double-blocks (128 bytes) of padding are added. 68 bytes of ‘glue’ padding are used. Adding the 11-byte 
role=admin trailer then results in 121 bytes of message. Should the key length not be provided, an attacker could easily 
attempt all reasonable key lengths (for example, 1-64 bytes), and make up to 64 fake requests; the correct key will eventually be accepted.

HMAC thwarts this by hashing twice: SHA-256((K^opad) || SHA-256((K^ipad)||m)). Although an attacker can length-extend the inner hash, 
the outer hash is then generated using a hash initialisation vector based upon the secret key K^opad. As the attacker does not have K, 
they are unable to initialise the outer hash compression state, and so cannot generate a suitable outer tag for the altered message.

## 6
D1:
--- Dictionary Attack Results ---
Wordlist used   : 10k-most-common.txt (10001 passwords)
Hashes computed : 105
Time elapsed    : 0.0001 s

6382deaf1f5dc6e792b76db4a4a7bf2ba468884e000b25e7928e621e27fb23cb -> football
a941a4c4fd0c01cddef61b8be963bf4c1e2b0811c037ce3f1835fddf6ef6c223 -> sunshine
203b70b5ae883932161bbd0bded9357e763e63afce98b16230be33f0b94c2cc5 -> trustno1
a9c43be948c5cabd56ef2bacffb77cdaa5eec49dd5eb0cc4129cf3eda5f0e74c -> dragon
e4ad93ca07acb8d908a3aa41e920ea4f4ef4f26e7f86cf8291c5db289780a5ae -> iloveyou
65e84be33532fb784c48129675f9eff3a682b27168c0ea744b2cf58ee02337c5 -> qwerty
000c285457fc971f862a79b786476c78812c8897063c6fa9c045f579a3b2d63f -> monkey
1c8bfe8f801d79745c4631d09fff36c82aa37fc4cce4fc946683d7b336b63032 -> letmein

Database rows for the password 123456:
Unsalted row         : 8d969eef6ecad3c29a3a629280e686cf0c3f5d5a86aff3ca12020c923adc6c92
Salt a3f1c0d94e2b7865: 3982dc6b270d4efa6654080c616e7001ee31148d48a44a79129ea1ec47052caa
Salt 7b2e4f81cc09a512: 4cfd6301e91c2f90dc044561097abc13a1d5a7d9d7c8534cc5538cd65ce7f887

For a database containing 500 users with individually assigned salts, an attacker would have to re-derive the entire dictionary for 
each user, in the worst case, 500 * 10001 = 5000500 hashes. Contrastingly, here we only needed to derive a dictionary once,
performing 105 hashes. Although a unique salt prevents the use of pre-calculated rainbow tables and enables no inter-user 
dictionary amortisation, it does not prevent a focused brute-force or dictionary search of an individual’s hash.

## 7
Primitive Security vs. Construction Security & Disclosure

Whilst our SHA-256 implementation in part A is accurate and so satisfies all test vectors, in part C we successfully attacked 
a MAC formed by simply concatenating a key and message without even discovering one collision. This illustrates 
that a secure underlying cryptographic tool does not necessarily lead to a secure higher-level application. Although SHA-256’s 
Merkle-Damgard form is collision resistant, its lack of state concealment permits length-extension attacks where keys are prefixed. 
Therefore, a specialised construction such as HMAC must be used for authentication.


I used Google Gemini to help me on some parts of the required codes. It was also used to help on section 1 of the report.