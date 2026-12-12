"""
Plot attack cost vs lattice dimension for both schemes.
Reads ntru_results.csv and kyber_results.csv, writes attack_scaling.png.
"""
import csv

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt

METHOD_COLOR = {"LLL": "#2a78d6", "BKZ-10": "#1f9e74", "BKZ-20": "#e8a33a", "BKZ-30": "#d4513b"}


def load(path, dim_fn):
    out = []
    for r in csv.DictReader(open(path)):
        out.append((dim_fn(r), r["method"], max(float(r["seconds"]), 0.005) if r["seconds"] else None))
    return out


ntru = load("ntru_results.csv", lambda r: 2 * int(r["N"]))
kyber = load("kyber_results.csv", lambda r: int(r["lattice_dim"]))

fig, axes = plt.subplots(1, 2, figsize=(11, 4.4), sharey=True)
for ax, data, title in ((axes[0], ntru, "NTRU  (lattice dim = 2N)"),
                        (axes[1], kyber, "Baby Kyber, k=2, q=3329  (lattice dim = 2nk+1)")):
    for meth, c in METHOD_COLOR.items():
        pts = [(d, s) for d, m, s in data if m == meth]
        if pts:
            ax.scatter(*zip(*pts), color=c, s=42, label=meth, zorder=3)
    fails = sorted({d for d, m, _ in data if m == "FAIL"})
    for d in fails:
        ax.scatter([d], [60], marker="x", color="#444", s=80, zorder=3,
                   label="not broken by BKZ-30" if d == fails[0] else None)
    ax.set_yscale("log")
    ax.set_xlabel("lattice dimension")
    ax.set_title(title, fontsize=11)
    ax.grid(True, which="both", alpha=0.3)
axes[0].set_ylabel("time to recover private key (s, log scale)")
handles, labels = axes[1].get_legend_handles_labels()
axes[1].legend(handles, labels, title="method that succeeded", loc="upper left", fontsize=9)
fig.suptitle("Lattice attacks on baby post-quantum schemes: cost grows exponentially with dimension",
             fontsize=12)
fig.tight_layout()
fig.savefig("attack_scaling.png", dpi=150)
print("saved attack_scaling.png")
