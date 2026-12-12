"""
Parameter-scaling experiment for the primal attack on baby Kyber (k = 2, q = 3329, eta = 2).

For each ring degree n, generate a few independent key pairs and run the attack
(LLL -> BKZ-10 -> BKZ-20 -> BKZ-30). Records method and time. Writes kyber_results.csv.
"""
import csv
import sys

from kyber import BabyKyber
from kyber_attack import attack

K = 2
NS = [8, 16, 24, 32, 36, 40, 44, 48, 52, 56]
TRIALS = int(sys.argv[1]) if len(sys.argv) > 1 else 3

rows = []
for n in NS:
    for t in range(TRIALS):
        kyber = BabyKyber(n=n, k=K, seed=1000 * n + t)
        pk, _ = kyber.keygen()
        res = attack(pk, n, K, kyber.q, kyber.eta, verbose=False)
        row = dict(n=n, k=K, module_dim=n * K, lattice_dim=2 * n * K + 1, trial=t)
        if res is None:
            row.update(method="FAIL", seconds="")
        else:
            s, method, secs = res
            # sanity: recovered key must decrypt a fresh ciphertext
            m = [kyber.rng.getrandbits(1) for _ in range(n)]
            assert kyber.decrypt_bits(kyber.encrypt_bits(m), s) == m
            row.update(method=method, seconds=round(secs, 2))
        rows.append(row)
        print(row, flush=True)

with open("kyber_results.csv", "w", newline="") as fh:
    w = csv.DictWriter(fh, fieldnames=list(rows[0].keys()))
    w.writeheader()
    w.writerows(rows)
print("saved kyber_results.csv")
