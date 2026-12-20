"""
Presentation demo: break both lattice-based schemes live, one after the other.

    python3 demo.py           # fast: NTRU N=61, Kyber n=32 (LLL only, about 0.5 s each)
    python3 demo.py big       # NTRU N=107, Kyber n=52 (progressive BKZ up to block size
                              #   ~28-32, about 25-35 s each; pre-record this)
    python3 demo.py max       # NTRU N=127, Kyber n=64 (progressive BKZ up to block size
                              #   ~44-48, about 2.5 min for NTRU and up to ~5 min for Kyber;
                              #   pre-record this)

Timings are from the experiment CSVs and from runs of this demo (seed 7, 4 cores); they
vary with the key and the machine.
"""
import sys

# mode -> (NTRU N, Kyber n)
MODES = {"fast": (61, 32), "big": (107, 52), "max": (127, 64)}

mode = sys.argv[1] if len(sys.argv) > 1 else "fast"
if mode not in MODES:
    sys.exit(f"unknown mode {mode!r}; choose one of: {', '.join(MODES)}")
ntru_N, kyber_n = MODES[mode]

import attack as ntru_attack  # noqa: E402  (after the cheap argument check)
import kyber_attack  # noqa: E402

print("\n### Part 1: NTRU (1998, NIST PQC round-3 finalist)")
ntru_attack.demo(N=ntru_N)

print("\n### Part 2: Kyber / ML-KEM (NIST standard FIPS 203, 2024)")
kyber_attack.demo(n=kyber_n, k=2)
