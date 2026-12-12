"""
Presentation demo: break both lattice-based schemes live, one after the other.

    python3 demo.py           # fast (both broken by LLL in about a second)
    python3 demo.py big       # larger parameters (needs BKZ-30, about 35 s each; pre-record this)
"""
import sys

import attack as ntru_attack
import kyber_attack

big = len(sys.argv) > 1 and sys.argv[1] == "big"

print("\n### Part 1: NTRU (1998, NIST PQC round-3 finalist)")
ntru_attack.demo(N=107 if big else 61)

print("\n### Part 2: Kyber / ML-KEM (NIST standard FIPS 203, 2024)")
kyber_attack.demo(n=52 if big else 32, k=2)
