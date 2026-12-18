"""
packvm.mlkem - ML-KEM-768 (FIPS 203), in pure Python.

The post-quantum half of the hybrid key exchange of the 2026 hardening
checklist. ML-KEM-768 is the NIST-standardised parameter set: a Module-Lattice
Key-Encapsulation Mechanism over the ring Z_q[X]/(X^256 + 1) with q = 3329,
rank 3, and a 32-byte shared secret.

Pure Python, for the same reason as the cipher: the client runs on a phone
where no native crypto library is installed, and a wheel that only works
where an extension happens to exist breaks on exactly the devices the
scanner is used on. A key agreement happens once per session, so the
milliseconds this costs are irrelevant next to the network round trip.

Correctness is not taken on trust: the implementation is cross-checked
against `cryptography` (OpenSSL 3.5) in tools/test_kex.py - our
encapsulation must be decapsulated by OpenSSL to the same shared secret,
and OpenSSL's encapsulation must be decapsulated by us to the same shared
secret. Both directions exercise the whole standard: key generation, the
matrix rejection sampling, the centred binomial sampling, the NTT, the
bit packing and the compression rounding.

FIPS 203 reference points:
  G  = SHA3-512      H  = SHA3-256      J  = SHAKE256 (32 bytes)
  PRF = SHAKE256     XOF = SHAKE128
"""
import hashlib
import os

__all__ = [
    "MlKemError", "keygen", "encaps", "decaps",
    "PUBLIC_KEY_BYTES", "SECRET_KEY_BYTES", "CIPHERTEXT_BYTES",
    "SEED_BYTES", "SHARED_SECRET_BYTES",
]

# ---------------------------------------------------------------- parameters
Q = 3329
N = 256
K = 3
ETA1 = 2
ETA2 = 2
DU = 10
DV = 4

PUBLIC_KEY_BYTES = 1184      # 3 * 384 (12-bit t) + 32 (rho)
SECRET_KEY_BYTES = 2400      # 3 * 384 (12-bit s) + 1184 (ek) + 32 + 32
CIPHERTEXT_BYTES = 1088      # 3 * 320 (10-bit u) + 128 (4-bit v)
SEED_BYTES = 32
SHARED_SECRET_BYTES = 32

# 128^-1 mod q
_INV_128 = 3303

# zeta = 17, a primitive 256-th root of unity mod q.
_ZETA = 17


class MlKemError(Exception):
    """Raised when a key or ciphertext is malformed."""


# ---------------------------------------------------------------- primitives
def _g(data: bytes) -> bytes:
    """G: SHA3-512."""
    return hashlib.sha3_512(data).digest()


def _h(data: bytes) -> bytes:
    """H: SHA3-256."""
    return hashlib.sha3_256(data).digest()


def _j(data: bytes) -> bytes:
    """J: SHAKE256, 32 bytes out."""
    return hashlib.shake_256(data).digest(32)


def _prf(sigma: bytes, nonce: int, length: int) -> bytes:
    """PRF_eta(sigma, nonce): SHAKE256(sigma || nonce)."""
    return hashlib.shake_256(bytes(sigma) + bytes([nonce & 0xFF])).digest(length)


def _bitrev7(i: int) -> int:
    """BitRev7: reverse the 7 bits of i."""
    r = 0
    for _ in range(7):
        r = (r << 1) | (i & 1)
        i >>= 1
    return r


def _zetas():
    """The 128 NTT twiddle factors, zeta^BitRev7(i)."""
    table = []
    for i in range(128):
        table.append(pow(_ZETA, _bitrev7(i), Q))
    return table


_ZETAS = _zetas()


# ---------------------------------------------------------------- NTT
def _ntt(poly):
    """FIPS 203 Algorithm 9: forward Number Theoretic Transform."""
    f = list(poly)
    i = 1
    length = 128
    while length >= 2:
        start = 0
        while start < N:
            zeta = _ZETAS[i]
            i += 1
            for j in range(start, start + length):
                t = (zeta * f[j + length]) % Q
                f[j + length] = (f[j] - t) % Q
                f[j] = (f[j] + t) % Q
            start += 2 * length
        length //= 2
    return f


def _ntt_inv(poly):
    """FIPS 203 Algorithm 10: inverse NTT."""
    f = list(poly)
    i = 127
    length = 2
    while length <= 128:
        start = 0
        while start < N:
            zeta = _ZETAS[i]
            i -= 1
            for j in range(start, start + length):
                t = f[j]
                f[j] = (t + f[j + length]) % Q
                f[j + length] = (zeta * (f[j + length] - t)) % Q
            start += 2 * length
        length *= 2
    return [(x * _INV_128) % Q for x in f]


def _gammas():
    """The 128 BaseCaseMultiply factors, zeta^(2*BitRev7(i)+1)."""
    return [pow(_ZETA, (2 * _bitrev7(i) + 1), Q) for i in range(128)]


_GAMMAS = _gammas()


def _base_case_multiply(f0, f1, g0, g1, gamma):
    """FIPS 203 Algorithm 12."""
    c0 = (f0 * g0 + f1 * g1 * gamma) % Q
    c1 = (f0 * g1 + f1 * g0) % Q
    return c0, c1


def _multiply_ntts(f, g):
    """FIPS 203 Algorithm 11: multiply two polynomials in the NTT domain."""
    h = [0] * N
    for i in range(128):
        c0, c1 = _base_case_multiply(f[2 * i], f[2 * i + 1],
                                     g[2 * i], g[2 * i + 1], _GAMMAS[i])
        h[2 * i] = c0
        h[2 * i + 1] = c1
    return h


def _polyvec_basemul_acc(acc, a_vec, b_vec):
    """acc += sum(a_vec[i] * b_vec[i]) in the NTT domain."""
    for i in range(K):
        prod = _multiply_ntts(a_vec[i], b_vec[i])
        for j in range(N):
            acc[j] = (acc[j] + prod[j]) % Q
    return acc


# ---------------------------------------------------------------- encoding
def _byte_encode(poly, d):
    """FIPS 203 Algorithm 4: pack 256 coefficients of d bits each."""
    out = bytearray()
    acc = 0
    nbits = 0
    for x in poly:
        acc |= (x & ((1 << d) - 1)) << nbits
        nbits += d
        while nbits >= 8:
            out.append(acc & 0xFF)
            acc >>= 8
            nbits -= 8
    if nbits:
        out.append(acc & 0xFF)
    return bytes(out)


def _byte_decode(data, d):
    """FIPS 203 Algorithm 5: unpack 256 coefficients of d bits each."""
    bits = int.from_bytes(data, "little")
    mask = (1 << d) - 1
    return [(bits >> (i * d)) & mask for i in range(N)]


def _compress(x, d):
    """FIPS 203 Algorithm 1: Compress_d."""
    return (((x << d) + Q // 2) // Q) % (1 << d)


def _decompress(y, d):
    """FIPS 203 Algorithm 2: Decompress_d."""
    return (y * Q + (1 << (d - 1))) >> d


def _compress_poly(poly, d):
    return [_compress(x, d) for x in poly]


def _decompress_poly(poly, d):
    return [_decompress(x, d) for x in poly]


# ---------------------------------------------------------------- sampling
def _sample_ntt(seed: bytes):
    """
    FIPS 203 Algorithm 7: SampleNTT - rejection sampling from a SHAKE128.

    CPython's shake objects restart their output stream on every digest()
    call, so the stream is squeezed in growing blocks instead of three bytes
    at a time. SHAKE output is a prefix: digest(2n) starts with the same
    bytes as digest(n), so re-squeezing a longer block and continuing from
    where the last one ran out produces exactly the same stream.
    """
    out = [0] * N
    j = 0
    consumed = 0
    chunk = 3 * 256
    while j < N:
        buf = hashlib.shake_128(seed).digest(max(chunk, consumed + 3))
        while consumed + 3 <= len(buf) and j < N:
            c0 = buf[consumed]
            c1 = buf[consumed + 1]
            c2 = buf[consumed + 2]
            consumed += 3
            d1 = c0 + 256 * (c1 % 16)
            d2 = (c1 // 16) + 16 * c2
            if d1 < Q:
                out[j] = d1
                j += 1
            if d2 < Q and j < N:
                out[j] = d2
                j += 1
        chunk *= 2
    return out


def _sample_poly_cbd(data: bytes, eta: int):
    """FIPS 203 Algorithm 8: SamplePolyCBD_eta."""
    bits = []
    for byte in data:
        for i in range(8):
            bits.append((byte >> i) & 1)
    out = []
    for i in range(N):
        base = 2 * i * eta
        x = 0
        y = 0
        for j in range(eta):
            x += bits[base + j]
            y += bits[base + eta + j]
        out.append((x - y) % Q)
    return out


def _generate_matrix(rho: bytes):
    """FIPS 203 Algorithm 13, step 3: the public matrix A-hat."""
    matrix = []
    for i in range(K):
        row = []
        for j in range(K):
            row.append(_sample_ntt(rho + bytes([j]) + bytes([i])))
        matrix.append(row)
    return matrix


# ---------------------------------------------------------------- K-PKE
def _k_pke_keygen(d: bytes):
    """FIPS 203 Algorithm 13: K-PKE.KeyGen(d). Returns (ek, dk_pke)."""
    g = _g(bytes(d) + bytes([K]))
    rho = g[:32]
    sigma = g[32:64]

    matrix = _generate_matrix(rho)

    s = []
    e = []
    nonce = 0
    for _ in range(K):
        s.append(_sample_poly_cbd(_prf(sigma, nonce, 64 * ETA1), ETA1))
        nonce += 1
    for _ in range(K):
        e.append(_sample_poly_cbd(_prf(sigma, nonce, 64 * ETA2), ETA2))
        nonce += 1

    s_hat = [_ntt(p) for p in s]
    e_hat = [_ntt(p) for p in e]

    t_hat = []
    for i in range(K):
        acc = [0] * N
        acc = _polyvec_basemul_acc(acc, [matrix[i][j] for j in range(K)],
                                   s_hat)
        t_hat.append([(acc[j] + e_hat[i][j]) % Q for j in range(N)])

    ek = b"".join(_byte_encode(p, 12) for p in t_hat) + rho
    dk_pke = b"".join(_byte_encode(p, 12) for p in s_hat) + ek + _h(ek)
    return ek, dk_pke


def _k_pke_encrypt(ek: bytes, m: bytes, r: bytes) -> bytes:
    """FIPS 203 Algorithm 14: K-PKE.Encrypt(ek, m, r)."""
    t_hat = [_byte_decode(ek[384 * i:384 * (i + 1)], 12) for i in range(K)]
    rho = ek[384 * K:384 * K + 32]

    # A-hat transposed: A^T[i][j] = SampleNTT(rho || i || j) = A[j][i].
    matrix_t = [[_sample_ntt(rho + bytes([i]) + bytes([j])) for j in range(K)]
                for i in range(K)]

    y = []
    e1 = []
    nonce = 0
    for _ in range(K):
        y.append(_sample_poly_cbd(_prf(r, nonce, 64 * ETA1), ETA1))
        nonce += 1
    for _ in range(K):
        e1.append(_sample_poly_cbd(_prf(r, nonce, 64 * ETA2), ETA2))
        nonce += 1
    e2 = _sample_poly_cbd(_prf(r, nonce, 64 * ETA2), ETA2)

    y_hat = [_ntt(p) for p in y]

    u = []
    for i in range(K):
        acc = [0] * N
        acc = _polyvec_basemul_acc(acc, [matrix_t[i][j] for j in range(K)],
                                   y_hat)
        acc = _ntt_inv(acc)
        u.append([(acc[j] + e1[i][j]) % Q for j in range(N)])

    # mu = Decompress_1(ByteDecode_1(m))
    mu = _decompress_poly(_byte_decode(bytes(m), 1), 1)

    v = [0] * N
    v = _polyvec_basemul_acc(v, t_hat, y_hat)
    v = _ntt_inv(v)
    v = [(v[j] + e2[j] + mu[j]) % Q for j in range(N)]

    c1 = b"".join(_byte_encode(_compress_poly(p, DU), DU) for p in u)
    c2 = _byte_encode(_compress_poly(v, DV), DV)
    return c1 + c2


def _k_pke_decrypt(dk_pke: bytes, c: bytes) -> bytes:
    """FIPS 203 Algorithm 15: K-PKE.Decrypt(dk_pke, c)."""
    s_hat = [_byte_decode(dk_pke[384 * i:384 * (i + 1)], 12) for i in range(K)]

    c1 = c[:32 * DU * K]
    c2 = c[32 * DU * K:]
    u = []
    for i in range(K):
        block = c1[32 * DU * i:32 * DU * (i + 1)]
        u.append(_decompress_poly(_byte_decode(block, DU), DU))
    v = _decompress_poly(_byte_decode(c2, DV), DV)

    w = list(v)
    for i in range(K):
        prod = _ntt_inv(_multiply_ntts(s_hat[i], _ntt(u[i])))
        for j in range(N):
            w[j] = (w[j] - prod[j]) % Q
    return _byte_encode(_compress_poly(w, 1), 1)


# ---------------------------------------------------------------- ML-KEM
def keygen(seed: bytes = None) -> tuple:
    """
    Generate an ML-KEM-768 key pair. Returns (public_key, secret_key).

    `seed` is the 64-byte derandomised seed of FIPS 203: the first 32 bytes
    are d and the last 32 are z. With no seed both are random.

    The seed convention matches `cryptography`'s
    MLKEM768PrivateKey.from_seed_bytes(), so a key generated here is the
    same key that OpenSSL generates from the same seed - which is what
    makes the cross-check in tools/test_kex.py meaningful.
    """
    if seed is None:
        seed = os.urandom(64)
    if len(seed) != 64:
        raise MlKemError("seed must be 64 bytes (d || z)")
    d = bytes(seed[:32])
    z = bytes(seed[32:64])
    ek, dk_pke = _k_pke_keygen(d)
    return ek, dk_pke + z


def encaps(public_key: bytes) -> tuple:
    """
    Encapsulate to a public key. Returns (shared_secret, ciphertext).

    The message is random, so two encapsulations to the same key produce
    different ciphertexts and different shared secrets.
    """
    if len(public_key) != PUBLIC_KEY_BYTES:
        raise MlKemError("public key must be %d bytes" % PUBLIC_KEY_BYTES)
    m = os.urandom(32)
    g = _g(m + _h(bytes(public_key)))
    shared = g[:32]
    r = g[32:64]
    return shared, _k_pke_encrypt(bytes(public_key), m, r)


def decaps(secret_key: bytes, ciphertext: bytes) -> bytes:
    """
    Decapsulate a ciphertext with a secret key. Returns the shared secret.

    A ciphertext that does not authenticate is rejected *implicitly*: the
    decapsulation returns a pseudorandom secret derived from the secret
    key's rejection value rather than raising. That is what FIPS 203
    requires - a caller cannot tell a forged ciphertext from a real one,
    so it cannot be used as an oracle.
    """
    if len(secret_key) != SECRET_KEY_BYTES:
        raise MlKemError("secret key must be %d bytes" % SECRET_KEY_BYTES)
    if len(ciphertext) != CIPHERTEXT_BYTES:
        raise MlKemError("ciphertext must be %d bytes" % CIPHERTEXT_BYTES)
    dk_pke = bytes(secret_key[:SECRET_KEY_BYTES - 32])
    z = bytes(secret_key[SECRET_KEY_BYTES - 32:])
    ek = dk_pke[384 * K:384 * K + PUBLIC_KEY_BYTES]
    h = dk_pke[384 * K + PUBLIC_KEY_BYTES:384 * K + PUBLIC_KEY_BYTES + 32]

    m = _k_pke_decrypt(dk_pke, bytes(ciphertext))
    g = _g(m + h)
    shared = g[:32]
    r = g[32:64]

    # Re-encrypt and compare: if it matches, the ciphertext was genuine.
    c2 = _k_pke_encrypt(ek, m, r)
    if bytes(ciphertext) == c2:
        return shared
    # Implicit rejection: a pseudorandom secret, indistinguishable from a
    # real one without the private key.
    return _j(z + bytes(ciphertext))
