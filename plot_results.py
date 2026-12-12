"""
Plot attack cost vs lattice dimension for both schemes, comparing the two attack versions.

v1 = restart BKZ at fixed block sizes 10/20/30 (no pruning strategies, hard cap at 30)
v2 = progressive BKZ with pruning strategies (lattice.py)

Reads {ntru,kyber}_results.csv and {ntru,kyber}_results_v1.csv, writes attack_scaling.png.
"""
import csv
import os

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt

FLOOR = 0.005          # so that sub-10ms points stay visible on a log axis
FAIL_Y = 400           # height at which "not broken" crosses are drawn


def load(path):
    rows = []
    if not os.path.exists(path):
        return rows
    for r in csv.DictReader(open(path)):
        dim = int(r["lattice_dim"]) if "lattice_dim" in r else 2 * int(r["N"])
        secs = max(float(r["seconds"]), FLOOR) if r["seconds"] else None
        rows.append((dim, r["method"], secs))
    return rows


def panel(ax, v1, v2, title):
    for data, colour, marker, name in ((v1, "#9aa3ad", "s", "v1: BKZ 10/20/30"),
                                       (v2, "#2a78d6", "o", "v2: progressive BKZ")):
        ok = [(d, s) for d, m, s in data if s is not None]
        if ok:
            ax.scatter(*zip(*ok), color=colour, marker=marker, s=42, zorder=3, label=name)
        fails = sorted({d for d, m, _ in data if m == "FAIL"})
        for d in fails:
            ax.scatter([d], [FAIL_Y], marker="x", color=colour, s=90, zorder=4,
                       label=f"{name.split(':')[0]}: not broken" if d == fails[0] else None)
    ax.set_yscale("log")
    ax.set_xlabel("lattice dimension")
    ax.set_title(title, fontsize=11)
    ax.grid(True, which="both", alpha=0.3)
    ax.axhspan(FAIL_Y / 1.7, FAIL_Y * 1.7, color="#f0f0f0", zorder=0)


fig, axes = plt.subplots(1, 2, figsize=(11.5, 4.6), sharey=True)
panel(axes[0], load("ntru_results_v1.csv"), load("ntru_results.csv"),
      "NTRU  (lattice dim = 2N,  N = 31..127)")
panel(axes[1], load("kyber_results_v1.csv"), load("kyber_results.csv"),
      "Baby Kyber, k=2, q=3329  (dim = 2nk+1,  n = 8..64)")
axes[0].set_ylabel("time to recover private key (s, log scale)")
for ax in axes:
    ax.legend(loc="upper left", fontsize=9)
fig.suptitle("Lattice attacks on baby post-quantum schemes: progressive BKZ extends the reach",
             fontsize=12)
fig.tight_layout()
fig.savefig("attack_scaling.png", dpi=150)
print("saved attack_scaling.png")
