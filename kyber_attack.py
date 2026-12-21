"""
Primal lattice attack on baby Kyber (Module-LWE) via Kannan's embedding.

1. Unroll the module: each polynomial product a*s in Z_q[x]/(x^n+1) is a matrix-vector
   product with the negacyclic matrix of a. So the public key t = A s + e becomes a plain
   LWE instance  t = A' s + e (mod q)  with A' of size (n*k) x (n*k).

2. Build the embedding lattice (row basis, dimension 2m + 1 with m = n*k):

        [ q*I_m     0     0 ]
        [ -A'^T    I_m    0 ]
        [  t^T      0     1 ]

   The combination  (last row) + sum_j s_j * (row j of the middle block) + (multiples of q rows)
   equals (t - A's mod q, s, 1) = (e, s, 1): a very short vector, because e and s come from CBD.

3. LLL / BKZ finds it. Read s from the middle block, check t - A's is small, decrypt.
"""
import sys
import time

from fpylll import IntegerMatrix

from lattice import progressive_bkz, required_block_size, DEFAULT_SCHEDULE

from kyber import BabyKyber, Q, centre, decrypt_bits_with


def negacyclic_matrix(a, n):
    """M with M @ s == a*s in Z[x]/(x^n+1)."""
    return [[a[i - j] if i >= j else -a[n + i - j] for j in range(n)] for i in range(n)]


def unroll(A, t, n, k):
    """Module-LWE (A, t) -> plain LWE (A', t') with A' of size nk x nk."""
    big = [[0] * (n * k) for _ in range(n * k)]
    for i in range(k):
        for j in range(k):
            M = negacyclic_matrix(A[i][j], n)
            for r in range(n):
                for c in range(n):
                    big[i * n + r][j * n + c] = M[r][c]
    tt = [x for poly in t for x in poly]
    return big, tt


def build_embedding(Ap, tp, q):
    m = len(Ap)          # number of samples
    dim_s = len(Ap[0])   # secret dimension
    d = m + dim_s + 1
    B = IntegerMatrix(d, d)
    for i in range(m):
        B[i, i] = q
    for j in range(dim_s):
        for i in range(m):
            B[m + j, i] = (-Ap[i][j]) % q
        B[m + j, m + j] = 1
    for i in range(m):
        B[d - 1, i] = tp[i] % q
    B[d - 1, d - 1] = 1
    return B


def find_secret(B, Ap, tp, q, eta):
    m, dim_s = len(Ap), len(Ap[0])
    for row in range(B.nrows):
        last = B[row, B.ncols - 1]
        if abs(last) != 1:
            continue
        sgn = last
        s = [sgn * B[row, m + j] for j in range(dim_s)]
        if max(abs(x) for x in s) > eta:
            continue
        # verify: e = t - A's must be small
        e = centre([tp[i] - sum(Ap[i][j] * s[j] for j in range(dim_s)) for i in range(m)], q)
        if max(abs(x) for x in e) <= eta:
            return s
    return None


def attack(pk, n, k, q=Q, eta=2, schedule=DEFAULT_SCHEDULE, time_budget=None, verbose=True,
           info=None):
    """Progressive-BKZ primal attack. Returns (s, method, seconds) or None."""
    A, t = pk
    Ap, tp = unroll(A, t, n, k)
    B = build_embedding(Ap, tp, q)

    def check(basis):
        return find_secret(basis, Ap, tp, q, eta)

    res = progressive_bkz(B, check, schedule=schedule, time_budget=time_budget, verbose=verbose, info=info)
    if res is None:
        return None
    s_flat, method, secs = res
    return [s_flat[i * n:(i + 1) * n] for i in range(k)], method, secs


def predicted_block_size(n, k, q=Q, eta=2):
    """2016-estimate block size for these parameters (None means at or below 50)."""
    import math
    m = ns = n * k
    var = eta / 2.0
    dim = m + ns + 1
    return required_block_size(dim, m * math.log2(q),
                               0.5 * math.log2((m + ns) * var + 1))


def demo(n=16, k=2, seed=7):
    print("=" * 64)
    kyber = BabyKyber(n=n, k=k, seed=seed)
    pk, _ = kyber.keygen()
    print(f"Baby Kyber parameters: n={n}, k={k}, q={kyber.q}, eta={kyber.eta}")
    print(f"Module dimension n*k = {n * k}   (Kyber-512: 512)   lattice dimension = {2 * n * k + 1}")

    secret = "Attack at dawn"
    cts = kyber.encrypt_text(secret)
    print(f"Alice encrypts : {secret!r}  ->  {len(cts)} ciphertext block(s)")
    print(f"Ciphertext v (first 10 coeffs): {cts[0][1][:10]} ...")

    print("\nEve only knows (A, t, q, ciphertext). Running lattice reduction...")
    res = attack(pk, n, k, kyber.q, kyber.eta)
    if res is None:
        print("Attack failed at these parameters.")
        return False
    s_eve, method, secs = res
    same = [centre(p) for p in s_eve] == [centre(p) for p in kyber.s]
    print("Recovered secret key s " + ("== real secret key" if same else "(equivalent)"))
    m_eve = kyber.decrypt_text(cts, s_eve)
    print(f"Eve decrypts   : {m_eve!r}")
    ok = m_eve == secret
    print("SUCCESS: plaintext recovered without the private key" if ok else "decryption mismatch")
    return ok


if __name__ == "__main__":
    n = int(sys.argv[1]) if len(sys.argv) > 1 else 16
    k = int(sys.argv[2]) if len(sys.argv) > 2 else 2
    demo(n, k)
