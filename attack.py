"""
Lattice key-recovery attack on NTRU (Coppersmith & Shamir, 1997).

Because h = f^-1 * g (mod q), we have f * h = g (mod q).
So the vector (f, g) lies in the 2N-dimensional lattice spanned by the rows of

        L = [ I_N   H   ]        H = circulant matrix of h
            [ 0    q*I_N ]

(f, g) is very short (norm ~ sqrt(4d)), far shorter than a typical lattice vector
(Gaussian heuristic ~ sqrt(N*q / (pi*e))). LLL / BKZ lattice reduction finds it
(or one of its N rotations x^k*(f, g), which work equally well) when N is small.
"""
import sys
import time

from fpylll import IntegerMatrix

from lattice import progressive_bkz, required_block_size, DEFAULT_SCHEDULE

from ntru import NTRU, conv, centre, inverse, decrypt_with, text_to_ternary, ternary_to_text


def build_lattice(h, N, q):
    B = IntegerMatrix(2 * N, 2 * N)
    for i in range(N):
        B[i, i] = 1
        for j in range(N):
            B[i, N + j] = h[(j - i) % N]      # row i = x^i * h
        B[N + i, N + i] = q
    return B


def candidate_keys(B, h, N, p, q):
    """Yield (f', fp') from short rows of reduced basis that look like valid NTRU keys."""
    for row in range(B.nrows):
        v = [B[row, j] for j in range(2 * N)]
        f_c = v[:N]
        if all(x == 0 for x in f_c):
            continue
        for sign in (1, -1):
            f_try = [sign * x for x in f_c]
            # check f'*h mod q is short (i.e. it is a genuine "g")
            g_try = centre(conv(f_try, h, N), q)
            if max(abs(x) for x in g_try) > 1 or max(abs(x) for x in f_try) > 1:
                continue
            fp_try = inverse(f_try, N, p)
            if fp_try is None:
                continue
            yield f_try, fp_try


def attack(h, N, p, q, ciphertext=None, schedule=DEFAULT_SCHEDULE, time_budget=None, verbose=True,
           info=None):
    """Progressive-BKZ key recovery. Returns (f, fp, method, seconds) or None."""
    B = build_lattice(h, N, q)

    def check(basis):
        return next(candidate_keys(basis, h, N, p, q), None)

    res = progressive_bkz(B, check, schedule=schedule, time_budget=time_budget, verbose=verbose, info=info)
    if res is None:
        return None
    (f_c, fp_c), method, secs = res
    return f_c, fp_c, method, secs


def predicted_block_size(N, q, d):
    """2016-estimate block size for NTRU with these parameters (None means at or below 50)."""
    import math
    dim = 2 * N
    # determinant q^N; target (f, g) has 4d+1 non-zero ternary coefficients
    return required_block_size(dim, N * math.log2(q), 0.5 * math.log2(4 * d + 1))


def demo(N=61, seed=7):
    print("=" * 64)
    scheme = NTRU(N=N, seed=seed)
    h, _ = scheme.keygen()
    print(f"NTRU parameters: N={scheme.N}, p={scheme.p}, q={scheme.q}, d={scheme.d}")
    print(f"Lattice dimension: {2 * N}")

    secret = "Attack at dawn"[: N // 6]
    m = text_to_ternary(secret, N)
    e = scheme.encrypt(m)
    print(f"Alice encrypts : {secret!r}")
    print(f"Ciphertext (first 12 coeffs): {e[:12]} ...")

    print("\nEve only knows (h, q, N, p, ciphertext). Running lattice reduction...")
    res = attack(h, N, scheme.p, scheme.q)
    if res is None:
        print("Attack failed at these parameters.")
        return False
    f_c, fp_c, method, secs = res
    rotation = None
    for k in range(N):
        rot = scheme.f[N - k:] + scheme.f[:N - k]          # x^k * f
        if f_c == rot or f_c == [-x for x in rot]:
            rotation = k
            break
    print(f"Recovered f' = x^{rotation} * f (a rotation of the real key)" if rotation is not None
          else "Recovered f' (an equivalent short key)")
    m_eve = decrypt_with(e, f_c, fp_c, N, scheme.p, scheme.q)
    print(f"Eve decrypts   : {ternary_to_text(m_eve)!r}")
    ok = m_eve == m
    print("SUCCESS: plaintext recovered without the private key" if ok else "decryption mismatch")
    return ok


if __name__ == "__main__":
    N = int(sys.argv[1]) if len(sys.argv) > 1 else 61
    demo(N)
