"""
NTRUEncrypt (textbook HPS'98 version) in pure Python.

Ring:      R = Z[x] / (x^N - 1)
Params:    N (prime), p = 3, q (power of 2 or prime), d (number of +1/-1 coefficients)
Keys:      f in T(d+1, d)   (d+1 coeffs = +1, d coeffs = -1, rest 0), invertible mod p and q
           g in T(d, d)
           public  h = f_q * g  (mod q)          where f_q = f^-1 mod q
           private (f, f_p)                      where f_p = f^-1 mod p
Encrypt:   e = p * r * h + m  (mod q)            r in T(d, d), m ternary message
Decrypt:   a = f * e (mod q, centred)  ->  m = f_p * a (mod p, centred)
"""
import random

# ---------------------------------------------------------------- polynomial helpers
def conv(a, b, N):
    """Cyclic convolution a*b in Z[x]/(x^N - 1)."""
    c = [0] * N
    for i, ai in enumerate(a):
        if ai == 0:
            continue
        for j, bj in enumerate(b):
            if bj:
                c[(i + j) % N] += ai * bj
    return c


def mod(a, m):
    return [x % m for x in a]


def centre(a, m):
    """Reduce coefficients into (-m/2, m/2]."""
    out = []
    for x in a:
        x %= m
        if x > m // 2:
            x -= m
        out.append(x)
    return out


def _trim(a):
    while len(a) > 1 and a[-1] == 0:
        a.pop()
    return a


def _inverse_mod_prime(f, N, p):
    """Inverse of f in (Z/pZ)[x]/(x^N - 1) via extended Euclid. Returns None if not invertible."""
    # polynomials as coefficient lists, low degree first
    def deg(a):
        for i in range(len(a) - 1, -1, -1):
            if a[i] % p:
                return i
        return -1

    def sub_mul(a, b, c, shift):  # a - c * x^shift * b
        res = a[:] + [0] * max(0, len(b) + shift - len(a))
        for i, bi in enumerate(b):
            res[i + shift] = (res[i + shift] - c * bi) % p
        return res

    r0 = [(-1) % p] + [0] * (N - 1) + [1]     # x^N - 1
    r1 = [x % p for x in f] + [0]
    s0, s1 = [0], [1]
    while deg(r1) > 0:
        d0, d1 = deg(r0), deg(r1)
        if d0 < d1:
            r0, r1, s0, s1 = r1, r0, s1, s0
            continue
        inv_lead = pow(r1[d1], -1, p)
        c = (r0[d0] * inv_lead) % p
        shift = d0 - d1
        r0 = sub_mul(r0, r1, c, shift)
        s0 = sub_mul(s0, s1, c, shift)
        if deg(r0) < deg(r1):
            r0, r1, s0, s1 = r1, r0, s1, s0
    if deg(r1) != 0:
        return None
    inv_c = pow(r1[0], -1, p)
    s = [(x * inv_c) % p for x in s1]
    # reduce s mod x^N - 1
    out = [0] * N
    for i, x in enumerate(s):
        out[i % N] = (out[i % N] + x) % p
    return out


def inverse(f, N, q):
    """Inverse of f mod q, for q prime or q a prime power (Hensel/Newton lifting)."""
    # find prime base
    base = None
    for cand in range(2, q + 1):
        if q % cand == 0:
            base = cand
            break
    k, t = 0, q
    while t % base == 0:
        t //= base
        k += 1
    if t != 1:
        raise ValueError("q must be a prime or prime power")
    b = _inverse_mod_prime(f, N, base)
    if b is None:
        return None
    m = base
    while m < q:                      # Newton: b <- b * (2 - f*b)
        m = min(m * m, q)
        fb = conv(f, b, N)
        two_minus = [(-x) % m for x in fb]
        two_minus[0] = (two_minus[0] + 2) % m
        b = mod(conv(b, two_minus, N), m)
    return mod(b, q)


def random_ternary(N, n_plus, n_minus, rng=random):
    a = [1] * n_plus + [-1] * n_minus + [0] * (N - n_plus - n_minus)
    rng.shuffle(a)
    return a


# ---------------------------------------------------------------- scheme
class NTRU:
    def __init__(self, N, p=3, q=None, d=None, seed=None):
        self.N, self.p = N, p
        self.d = d if d is not None else N // 3
        # pick q so that decryption never fails: |p*r*g + f*m|_inf <= 8d+1 < q/2
        self.q = q if q is not None else 1 << (16 * self.d + 3).bit_length()
        self.rng = random.Random(seed)

    def keygen(self):
        N, p, q, d = self.N, self.p, self.q, self.d
        while True:
            f = random_ternary(N, d + 1, d, self.rng)
            fp = inverse(f, N, p)
            fq = inverse(f, N, q)
            if fp is not None and fq is not None:
                break
        g = random_ternary(N, d, d, self.rng)
        h = mod(conv(fq, g, N), q)
        self.f, self.g, self.fp, self.fq, self.h = f, g, fp, fq, h
        return h, (f, fp)

    def random_message(self):
        return [self.rng.choice((-1, 0, 1)) for _ in range(self.N)]

    def encrypt(self, m, h=None):
        h = h if h is not None else self.h
        r = random_ternary(self.N, self.d, self.d, self.rng)
        e = [self.p * x for x in conv(r, h, self.N)]
        return mod([ei + mi for ei, mi in zip(e, m)], self.q)

    def decrypt(self, e, f=None, fp=None):
        f = f if f is not None else self.f
        fp = fp if fp is not None else self.fp
        return decrypt_with(e, f, fp, self.N, self.p, self.q)


def decrypt_with(e, f, fp, N, p, q):
    a = centre(conv(f, e, N), q)
    return centre(conv(fp, a, N), p)


# ---------------------------------------------------------------- text encoding (for demo)
def text_to_ternary(msg, N):
    """Encode bytes as balanced-ternary digits (6 trits per byte, 3^6 = 729 > 256)."""
    trits = []
    for byte in msg.encode():
        v = byte
        for _ in range(6):
            r = v % 3
            v //= 3
            trits.append(-1 if r == 2 else r)
    if len(trits) > N:
        raise ValueError(f"message too long: needs {len(trits)} trits, N = {N}")
    return trits + [0] * (N - len(trits))


def ternary_to_text(trits):
    out = bytearray()
    for i in range(0, len(trits) - 5, 6):
        chunk = trits[i:i + 6]
        v = sum(((t + 3) % 3) * 3 ** k for k, t in enumerate(chunk))
        if v == 0:
            break
        out.append(v % 256)
    return out.decode(errors="replace")


if __name__ == "__main__":
    scheme = NTRU(N=167, seed=1)
    h, _ = scheme.keygen()
    print(f"N={scheme.N} p={scheme.p} q={scheme.q} d={scheme.d}")
    secret = "Hello NTRU!"
    m = text_to_ternary(secret, scheme.N)
    e = scheme.encrypt(m)
    m2 = scheme.decrypt(e)
    print("plaintext :", secret)
    print("decrypted :", ternary_to_text(m2))
    assert m == m2
    # correctness stress test
    for _ in range(200):
        m = scheme.random_message()
        assert scheme.decrypt(scheme.encrypt(m)) == m
    print("200 random encrypt/decrypt round-trips OK")
