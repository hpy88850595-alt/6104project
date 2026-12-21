"""
Parameter-scaling experiment: how does the NTRU lattice attack cost grow with N?

Uses the improved attack: progressive BKZ with pruning strategies (lattice.py).
Writes ntru_results.csv. The earlier, weaker attack (restarting BKZ at fixed block
sizes 10/20/30) produced ntru_results_v1.csv, kept for comparison.
"""
import csv
import sys

from ntru import NTRU, decrypt_with
from attack import attack, predicted_block_size

NS = [31, 41, 53, 61, 71, 79, 89, 97, 107, 113, 127]
TRIALS = int(sys.argv[1]) if len(sys.argv) > 1 else 3
BUDGET = float(sys.argv[2]) if len(sys.argv) > 2 else 900

rows = []
for N in NS:
    for t in range(TRIALS):
        s = NTRU(N=N, seed=1000 * N + t)
        h, _ = s.keygen()
        info = {}
        res = attack(h, N, s.p, s.q, time_budget=BUDGET, verbose=False, info=info)
        row = dict(N=N, q=s.q, d=s.d, lattice_dim=2 * N, trial=t,
                   predicted_b=predicted_block_size(N, s.q, s.d) or "<=50")
        if res is None:
            row.update(method="FAIL", seconds="")
        else:
            f, fp, method, secs = res
            m = s.random_message()
            assert decrypt_with(s.encrypt(m), f, fp, N, s.p, s.q) == m
            row.update(method=method, seconds=round(secs, 2))
        # how far the attack got and why it stopped (the budget is only checked between rounds)
        row.update(last_block=info["last_block"], stop=info["stop"],
                   total_seconds=round(info["seconds"], 2))
        rows.append(row)
        print(row, flush=True)

with open("ntru_results.csv", "w", newline="") as fh:
    w = csv.DictWriter(fh, fieldnames=list(rows[0].keys()))
    w.writeheader()
    w.writerows(rows)
print("saved ntru_results.csv")
