"""
Parameter-scaling experiment for the primal attack on baby Kyber (k = 2, q = 3329, eta = 2).

Uses the improved attack: progressive BKZ with pruning strategies (lattice.py).
Writes kyber_results.csv. The earlier, weaker attack (restarting BKZ at fixed block
sizes 10/20/30) produced kyber_results_v1.csv, kept for comparison.
"""
import csv
import sys

from kyber import BabyKyber
from kyber_attack import attack, predicted_block_size

K = 2
NS = [8, 16, 24, 32, 36, 40, 44, 48, 52, 56, 60, 64]
TRIALS = int(sys.argv[1]) if len(sys.argv) > 1 else 3
BUDGET = float(sys.argv[2]) if len(sys.argv) > 2 else 900

rows = []
for n in NS:
    for t in range(TRIALS):
        kyber = BabyKyber(n=n, k=K, seed=1000 * n + t)
        pk, _ = kyber.keygen()
        res = attack(pk, n, K, kyber.q, kyber.eta, time_budget=BUDGET, verbose=False)
        row = dict(n=n, k=K, module_dim=n * K, lattice_dim=2 * n * K + 1, trial=t,
                   predicted_b=predicted_block_size(n, K, kyber.q, kyber.eta) or "<=50")
        if res is None:
            row.update(method="FAIL", seconds="")
        else:
            s, method, secs = res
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
