"""
Parameter-scaling experiment: how does lattice-attack cost grow with N?

For each N, generate a few independent key pairs and run the attack
(LLL -> BKZ-10 -> BKZ-20 -> BKZ-30). Records which method succeeded and time.
Writes ntru_results.csv (plot: plot_results.py).
"""
import csv
import sys

from ntru import NTRU
from attack import attack

NS = [31, 41, 53, 61, 71, 79, 89, 97, 107]
TRIALS = int(sys.argv[1]) if len(sys.argv) > 1 else 3

rows = []
for N in NS:
    for t in range(TRIALS):
        s = NTRU(N=N, seed=1000 * N + t)
        h, _ = s.keygen()
        res = attack(h, N, s.p, s.q, verbose=False)
        if res is None:
            rows.append(dict(N=N, q=s.q, trial=t, method="FAIL", seconds=""))
        else:
            f, fp, method, secs = res
            # sanity: recovered key must actually decrypt
            m = s.random_message()
            from ntru import decrypt_with
            assert decrypt_with(s.encrypt(m), f, fp, N, s.p, s.q) == m
            rows.append(dict(N=N, q=s.q, trial=t, method=method, seconds=round(secs, 2)))
        print(rows[-1], flush=True)

with open("ntru_results.csv", "w", newline="") as fh:
    w = csv.DictWriter(fh, fieldnames=["N", "q", "trial", "method", "seconds"])
    w.writeheader()
    w.writerows(rows)

print("saved ntru_results.csv")
