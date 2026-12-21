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
ALL_NS = [8, 16, 24, 32, 36, 40, 44, 48, 52, 56, 60, 64, 72]
TRIALS = int(sys.argv[1]) if len(sys.argv) > 1 else 3
BUDGET = float(sys.argv[2]) if len(sys.argv) > 2 else 900
# Optional third argument, e.g. "72" or "64,72": run only these n and merge the rows into the
# existing kyber_results.csv (rows for the other n are kept) instead of rewriting the file.
ONLY = [int(x) for x in sys.argv[3].split(",")] if len(sys.argv) > 3 else None
NS = ONLY or ALL_NS

rows = []
for n in NS:
    for t in range(TRIALS):
        kyber = BabyKyber(n=n, k=K, seed=1000 * n + t)
        pk, _ = kyber.keygen()
        info = {}
        res = attack(pk, n, K, kyber.q, kyber.eta, time_budget=BUDGET, verbose=False, info=info)
        row = dict(n=n, k=K, module_dim=n * K, lattice_dim=2 * n * K + 1, trial=t,
                   predicted_b=predicted_block_size(n, K, kyber.q, kyber.eta) or "<=50")
        if res is None:
            row.update(method="FAIL", seconds="")
        else:
            s, method, secs = res
            m = [kyber.rng.getrandbits(1) for _ in range(n)]
            assert kyber.decrypt_bits(kyber.encrypt_bits(m), s) == m
            row.update(method=method, seconds=round(secs, 2))
        # how far the attack got and why it stopped (the budget is only checked between rounds)
        row.update(last_block=info["last_block"], stop=info["stop"],
                   total_seconds=round(info["seconds"], 2))
        rows.append(row)
        print(row, flush=True)

fieldnames = list(rows[0].keys())
if ONLY:
    with open("kyber_results.csv", newline="") as fh:
        old = [r for r in csv.DictReader(fh) if int(r["n"]) not in ONLY]
    rows = sorted(old + rows, key=lambda r: (int(r["n"]), int(r["trial"])))
with open("kyber_results.csv", "w", newline="") as fh:
    w = csv.DictWriter(fh, fieldnames=fieldnames, restval="")
    w.writeheader()
    w.writerows(rows)
print("saved kyber_results.csv")
