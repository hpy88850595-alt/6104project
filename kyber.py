"""
Baby Kyber: a simplified Kyber / ML-KEM public-key encryption (Kyber.CPAPKE) in pure Python.

Ring:      R_q = Z_q[x] / (x^n + 1),  q = 3329 (same as real Kyber)
Module:    vectors of k polynomials, A is a k x k matrix of polynomials
Noise:     centred binomial distribution CBD(eta), coefficients in [-eta, eta]

KeyGen:    A <- uniform,  s, e <- CBD
           t = A s + e                              public key (A, t), secret key s
Encrypt:   r, e1 <- CBD (vectors), e2 <- CBD (poly), m in {0,1}^n
           u = A^T r + e1
           v = t^T r + e2 + round(q/2) * m
Decrypt:   w = v - s^T u  =  round(q/2) * m + (small noise)
           m_i = 1 if w_i is closer to q/2 than to 0

Real Kyber-512 uses n = 256, k = 2 (module dimension n*k = 512) and also compresses u, v;
this baby version keeps the exact algebra but lets n, k be tiny so the attack is feasible.
"""
import random

Q = 3329


# ---------------------------------------------------------------- ring arithmetic
def poly_mul(a, b, n, q=Q):
    """Negacyclic product in Z_q[x]/(x^n + 1)."""
    c = [0] * n
    for i, ai in enumerate(a):
        if ai == 0:
            continue
        for j, bj in enumerate(b):
            if bj == 0:
                continue
            k = i + j
            if k < n:
                c[k] += ai * bj
            else:
                c[k - n] -= ai * bj        # x^n = -1
    return [x % q for x in c]


def poly_add(a, b, q=Q):
    return [(x + y) % q for x, y in zip(a, b)]


def poly_sub(a, b, q=Q):
    return [(x - y) % q for x, y in zip(a, b)]


def centre(a, q=Q):
    return [x - q if x > q // 2 else x for x in (y % q for y in a)]


def cbd(n, eta, rng):
    """Centred binomial sample: sum of eta coin flips minus sum of eta coin flips."""
    return [sum(rng.getrandbits(1) for _ in range(eta)) - sum(rng.getrandbits(1) for _ in range(eta))
            for _ in range(n)]


# ---------------------------------------------------------------- scheme
class BabyKyber:
    def __init__(self, n=16, k=2, eta=2, q=Q, seed=None):
        self.n, self.k, self.eta, self.q = n, k, eta, q
        self.rng = random.Random(seed)

    def keygen(self):
        n, k, q, rng = self.n, self.k, self.q, self.rng
        self.A = [[[rng.randrange(q) for _ in range(n)] for _ in range(k)] for _ in range(k)]
        self.s = [cbd(n, self.eta, rng) for _ in range(k)]
        e = [cbd(n, self.eta, rng) for _ in range(k)]
        self.t = []
        for i in range(k):
            acc = [x % q for x in e[i]]
            for j in range(k):
                acc = poly_add(acc, poly_mul(self.A[i][j], self.s[j], n, q), q)
            self.t.append(acc)
        return (self.A, self.t), self.s

    def encrypt_bits(self, m, pk=None):
        """m: list of n bits."""
        A, t = pk if pk is not None else (self.A, self.t)
        n, k, q, rng, eta = self.n, self.k, self.q, self.rng, self.eta
        r = [cbd(n, eta, rng) for _ in range(k)]
        e1 = [cbd(n, eta, rng) for _ in range(k)]
        e2 = cbd(n, eta, rng)
        u = []
        for i in range(k):                               # u = A^T r + e1
            acc = [x % q for x in e1[i]]
            for j in range(k):
                acc = poly_add(acc, poly_mul(A[j][i], r[j], n, q), q)
            u.append(acc)
        v = [x % q for x in e2]                          # v = t^T r + e2 + round(q/2) m
        for j in range(k):
            v = poly_add(v, poly_mul(t[j], r[j], n, q), q)
        half = (q + 1) // 2
        v = poly_add(v, [half * b for b in m], q)
        return u, v

    def decrypt_bits(self, ct, s=None):
        return decrypt_bits_with(ct, s if s is not None else self.s, self.n, self.k, self.q)

    # --- text helpers: split message into n-bit blocks
    def encrypt_text(self, text):
        bits = text_to_bits(text)
        blocks = [bits[i:i + self.n] for i in range(0, len(bits), self.n)]
        return [self.encrypt_bits(b + [0] * (self.n - len(b))) for b in blocks]

    def decrypt_text(self, cts, s=None):
        bits = []
        for ct in cts:
            bits += self.decrypt_bits(ct, s)
        return bits_to_text(bits)


def decrypt_bits_with(ct, s, n, k, q=Q):
    u, v = ct
    w = v[:]
    for j in range(k):
        w = poly_sub(w, poly_mul(s[j], u[j], n, q), q)
    return [1 if q // 4 < x < 3 * q // 4 else 0 for x in w]


def text_to_bits(text):
    return [(byte >> i) & 1 for byte in text.encode() for i in range(8)]


def bits_to_text(bits):
    out = bytearray()
    for i in range(0, len(bits) - 7, 8):
        b = sum(bit << j for j, bit in enumerate(bits[i:i + 8]))
        if b == 0:
            break
        out.append(b)
    return out.decode(errors="replace")


if __name__ == "__main__":
    kyber = BabyKyber(n=64, k=2, seed=1)
    kyber.keygen()
    print(f"Baby Kyber: n={kyber.n}, k={kyber.k}, q={kyber.q}, eta={kyber.eta}  "
          f"(module dimension n*k = {kyber.n * kyber.k}; Kyber-512 uses 512)")
    msg = "Hello Kyber!"
    cts = kyber.encrypt_text(msg)
    print("plaintext :", msg)
    print("decrypted :", kyber.decrypt_text(cts))
    assert kyber.decrypt_text(cts) == msg
    for _ in range(200):
        m = [kyber.rng.getrandbits(1) for _ in range(kyber.n)]
        assert kyber.decrypt_bits(kyber.encrypt_bits(m)) == m
    print("200 random encrypt/decrypt round-trips OK")
