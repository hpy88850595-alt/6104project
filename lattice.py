"""
Shared lattice-reduction driver: progressive BKZ with pruning strategies.

Instead of restarting reduction from scratch for each block size, progressive BKZ keeps
one basis and raises the block size step by step. Each round starts from an already
well-reduced basis, so reaching block size b this way is much cheaper than running
BKZ-b directly, and the solution is usually found at a smaller block size than a
single large call would need.

`check(B)` is called after every round and should return the recovered secret
(anything truthy) or None.
"""
import time

from fpylll import BKZ, LLL, FPLLL, IntegerMatrix

# Pruning strategies ship with fplll; without them fpylll refuses block sizes above ~30.
try:
    FPLLL.set_threads(1)      # several fpylll processes in parallel segfault on 2 cores
except Exception:
    pass

DEFAULT_SCHEDULE = (2, 4, 8, 12, 16, 20, 24, 28, 32, 36, 40, 44, 48, 52, 56, 60)


def choose_float_type(dim):
    """Pick the floating-point type once per attack, from the lattice dimension.

    Never switch type part-way through a run: after fplll aborts a reduction with a
    C++ error the basis is left half-reduced, and retrying the same basis with another
    float type segfaults the interpreter. "double" already fails around dimension 200
    ("infinite loop in babai"), and "long double" fails at large block sizes beyond
    roughly dimension 260, so switch to the (slower) arbitrary-precision mpfr there.
    """
    return ("mpfr", 160) if dim > 260 else ("long double", 0)


def _bkz_round(B, block_size, max_loops, float_type, precision):
    par = BKZ.Param(block_size=block_size,
                    strategies=BKZ.DEFAULT_STRATEGY,
                    max_loops=max_loops,
                    flags=BKZ.AUTO_ABORT | BKZ.MAX_LOOPS)
    try:
        BKZ.reduction(B, par, float_type=float_type, precision=precision)
        return True
    except (RuntimeError, ValueError):
        return False


def progressive_bkz(B, check, schedule=DEFAULT_SCHEDULE, max_loops=6,
                    time_budget=None, verbose=True, label="", info=None):
    """Reduce B progressively, calling check(B) after LLL and after each block size.

    Returns (solution, method, seconds) or None.

    If `info` is a dict it is filled in, also when nothing was found, with:
      last_block  largest block size whose BKZ round completed (0 = only LLL ran)
      stop        "solved", "budget" (time_budget exceeded), "aborted" (fplll error)
                  or "schedule_end"
      seconds     total time spent
    The time budget is only checked between rounds, so a single long round can run well
    past it; last_block says how far the attack really got.
    """
    t0 = time.time()
    float_type, precision = choose_float_type(B.nrows)
    if info is None:
        info = {}
    info.update(last_block=0, stop="schedule_end", seconds=0.0)
    LLL.reduction(B)
    sol = check(B)
    if sol is not None:
        secs = time.time() - t0
        info.update(stop="solved", seconds=secs)
        if verbose:
            print(f"  [+] {label}LLL: solved in {secs:.2f}s")
        return sol, "LLL", secs
    if verbose:
        print(f"  [-] {label}LLL: no solution ({time.time() - t0:.2f}s)")

    for bs in schedule:
        if bs < 4:
            continue
        if not _bkz_round(B, bs, max_loops, float_type, precision):
            # The basis is left half-reduced, so stop rather than continue on it.
            if verbose:
                print(f"  [!] {label}BKZ-{bs}: fplll aborted ({float_type}); stopping")
            info.update(stop="aborted", seconds=time.time() - t0)
            break
        secs = time.time() - t0
        info.update(last_block=bs, seconds=secs)
        sol = check(B)
        if sol is not None:
            info["stop"] = "solved"
            if verbose:
                print(f"  [+] {label}prog-BKZ-{bs}: solved in {secs:.2f}s")
            return sol, f"prog-BKZ-{bs}", secs
        if verbose:
            print(f"  [-] {label}prog-BKZ-{bs}: no solution ({secs:.2f}s)")
        if time_budget is not None and secs > time_budget:
            if verbose:
                print(f"  [!] {label}time budget {time_budget}s exceeded, stopping")
            info["stop"] = "budget"
            break
    return None


def log2_gaussian_heuristic(dim, log_det):
    """log2 of the expected shortest-vector length of a random lattice (Gaussian heuristic)."""
    import math
    return log_det / dim + math.log2(dim / (2 * math.pi * math.e)) / 2


def delta_of(b):
    """Root-Hermite factor reached by BKZ with block size b (Chen's estimate)."""
    import math
    return ((b / (2 * math.pi * math.e)) * (math.pi * b) ** (1.0 / b)) ** (1.0 / (2 * (b - 1)))


def required_block_size(dim, log_det, log_target, lo=50, hi=4000):
    """Smallest BKZ block size predicted to recover a unique short vector.

    "2016 estimate" for primal / unique-SVP: the projection of the target onto the last
    b Gram-Schmidt vectors, of length sqrt(b/dim)*||target||, is detected once it is
    shorter than the (dim-b)-th GS norm, delta^(2b-dim-1) * det^(1/dim).

    dim, log_det, log_target: lattice dimension, log2(determinant), log2(||target||).

    Chen's delta estimate is only reliable for b >= 50, so lo defaults to 50. If b = 50
    already suffices the true required block size is at or below 50 and cannot be
    estimated, so the function returns None (callers report "<=50") instead of a
    misleading 50. Use it for extrapolating to real parameters, not for the tiny block
    sizes measured here.
    """
    import math
    lo = max(lo, 50)
    for b in range(lo, hi):
        lhs = 0.5 * math.log2(b / dim) + log_target
        rhs = (2 * b - dim - 1) * math.log2(delta_of(b)) + log_det / dim
        if lhs <= rhs:
            return None if b == lo else b
    return None
