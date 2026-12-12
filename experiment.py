"""
Parameter-scaling experiment: how does lattice-attack cost grow with N?

For each N, generate a few independent key pairs and run the attack
(LLL -> BKZ-10 -> BKZ-20 -> BKZ-30). Records which method succeeded and time.
Writes results.csv and attack_scaling.png.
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

with open("results.csv", "w", newline="") as fh:
    w = csv.DictWriter(fh, fieldnames=["N", "q", "trial", "method", "seconds"])
    w.writeheader()
    w.writerows(rows)

# ---- plot
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt

ok = [r for r in rows if r["method"] != "FAIL"]
colors = {"LLL": "#2a78d6", "BKZ-10": "#1f9e74", "BKZ-20": "#e8a33a", "BKZ-30": "#d4513b"}
fig, ax = plt.subplots(figsize=(7, 4.2))
for meth, c in colors.items():
    pts = [(r["N"], r["seconds"]) for r in ok if r["method"] == meth]
    if pts:
        ax.scatter(*zip(*pts), label=meth, color=c, s=40, zorder=3)
ax.set_yscale("log")
ax.set_xlabel("NTRU parameter N  (lattice dimension = 2N)")
ax.set_ylabel("time to recover private key (s, log scale)")
ax.set_title("Lattice attack on baby NTRU: cost grows exponentially with N")
ax.grid(True, which="both", alpha=0.3)
ax.legend(title="method that succeeded")
fig.tight_layout()
fig.savefig("attack_scaling.png", dpi=150)
print("saved results.csv and attack_scaling.png")
