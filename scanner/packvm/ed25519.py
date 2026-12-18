"""
Ed25519 (RFC 8032) in pure Python.

WHY THIS EXISTS
---------------
The update channel is the one place where the server hands the client
executable code. A SHA-256 inside the manifest is not enough: the manifest
itself arrives over the same TLS connection, so anybody who can intercept
that connection can replace BOTH the manifest and the wheel. The manifest is
therefore signed with Ed25519 and the client verifies the signature with a
public key that is baked into the wheel at build time. The signature does not
depend on the transport, so it survives a rogue CA, a hostile Wi-Fi or a
compromised edge.

WHY PURE PYTHON
---------------
The client runs in Termux on a phone. `pip install cryptography` there needs
a Rust/NDK toolchain, and `pip install pysodium` needs a C build; both are a
support burden for a wheel that has to install cleanly on a customer's
device with one `pip install` line. A pure-Python verifier needs nothing at
all, and verifying one signature per update check (a few tens of
milliseconds) is not a performance problem.

The SERVER does not have to use this file - `vps_deploy/app/signing.py`
prefers PyCryptodome (an audited implementation that is already in
requirements.txt) and only falls back to this module. The two are
cross-checked against each other by `tools/test_update_signing.py`, so a bug
here cannot silently produce signatures the server cannot verify.

LIMITS (stated plainly, because a crypto file that oversells itself is worse
than no crypto file)
------------------------------------------------------------------------
* This is the reference-style textbook implementation: correct, but not
  constant-time. It is used to VERIFY a signature on a device and to SIGN a
  manifest on a server. Signing a manifest leaks nothing that matters (the
  seed is a server secret and the server never runs attacker-controlled
  data through it), and verifying does not depend on secret data.
* Pure-Python Ed25519 is SLOW. Do not use it in a hot loop. One verify is
  fine; a million verifies are not.
* Ed25519 gives authenticity and integrity. It says nothing about
  confidentiality, and it does not protect the wheel's contents - it proves
  the wheel is the one the server published.
"""

import hashlib

__all__ = [
    "SEED_SIZE", "PUBLIC_KEY_SIZE", "SIGNATURE_SIZE",
    "public_key", "sign", "verify", "is_valid_public_key",
]


# ----------------------------------------------------------------- sizes
SEED_SIZE = 32
PUBLIC_KEY_SIZE = 32
SIGNATURE_SIZE = 64


# ------------------------------------------------------------- parameters
# Curve25519 / edwards25519 group parameters (RFC 8032, section 5.1).
_P = 2 ** 255 - 19
_L = 2 ** 252 + 27742317777372353535851937790883648493
_D = (-121665 * pow(121666, _P - 2, _P)) % _P
# sqrt(-1) mod p
_SQRT_M1 = pow(2, (_P - 1) // 4, _P)


def _sha512(data):
    return hashlib.sha512(data).digest()


def _inv(x):
    return pow(x, _P - 2, _P)


def _recover_x(y, sign_bit):
    """Recover the x coordinate for a given y, or None if there is none."""
    if y >= _P:
        return None
    yy = (y * y) % _P
    u = (yy - 1) % _P
    v = (_D * yy + 1) % _P
    xx = (u * _inv(v)) % _P
    if xx == 0:
        if sign_bit:
            return None
        return 0
    x = pow(xx, (_P + 3) // 8, _P)
    if (x * x - xx) % _P != 0:
        x = (x * _SQRT_M1) % _P
    if (x * x - xx) % _P != 0:
        return None
    if x & 1 != sign_bit:
        x = _P - x
    return x


# Points are kept in extended homogeneous coordinates (X, Y, Z, T) with
# x = X/Z, y = Y/Z and x*y = T/Z. That keeps the group law to a fixed set of
# multiplications instead of one inversion per operation.
_BASE_Y = (4 * _inv(5)) % _P
_BASE_X = _recover_x(_BASE_Y, 0)
_BASE = (_BASE_X, _BASE_Y, 1, (_BASE_X * _BASE_Y) % _P)


def _add(p, q):
    """Add two points (add-2008-hwcd-3 formulas)."""
    x1, y1, z1, t1 = p
    x2, y2, z2, t2 = q
    a = ((y1 - x1) * (y2 - x2)) % _P
    b = ((y1 + x1) * (y2 + x2)) % _P
    c = (2 * _D * t1 * t2) % _P
    dd = (2 * z1 * z2) % _P
    e = (b - a) % _P
    f = (dd - c) % _P
    g = (dd + c) % _P
    h = (b + a) % _P
    return ((e * f) % _P, (g * h) % _P, (f * g) % _P, (e * h) % _P)


def _scalarmult(point, scalar):
    """Double-and-add. Not constant time - see the LIMITS note above."""
    result = (0, 1, 1, 0)          # neutral element
    while scalar > 0:
        if scalar & 1:
            result = _add(result, point)
        point = _add(point, point)
        scalar >>= 1
    return result


def _encode_point(point):
    x, y, z, _t = point
    zi = _inv(z)
    x = (x * zi) % _P
    y = (y * zi) % _P
    return ((y | ((x & 1) << 255)).to_bytes(32, "little"))


def _decode_point(data):
    """Decode 32 bytes into a point, or None if the encoding is invalid."""
    if len(data) != 32:
        return None
    value = int.from_bytes(data, "little")
    sign_bit = value >> 255
    y = value & ((1 << 255) - 1)
    x = _recover_x(y, sign_bit)
    if x is None:
        return None
    return (x, y, 1, (x * y) % _P)


def _points_equal(p, q):
    """Compare two points without inverting (cross-multiply the Zs)."""
    x1, y1, z1, _t1 = p
    x2, y2, z2, _t2 = q
    if (x1 * z2 - x2 * z1) % _P != 0:
        return False
    if (y1 * z2 - y2 * z1) % _P != 0:
        return False
    return True


def _clamp(h):
    """The RFC 8032 clamping of the SHA-512 output into the secret scalar."""
    a = int.from_bytes(h[:32], "little")
    a &= (1 << 254) - 8
    a |= (1 << 254)
    return a


# ------------------------------------------------------------------ api
def public_key(seed):
    """Derive the 32-byte public key from a 32-byte seed."""
    if len(seed) != SEED_SIZE:
        raise ValueError("ed25519 seed must be %d bytes" % SEED_SIZE)
    h = _sha512(seed)
    a = _clamp(h)
    return _encode_point(_scalarmult(_BASE, a))


def sign(seed, message):
    """Sign `message` (bytes) with a 32-byte seed. Returns 64 bytes."""
    if len(seed) != SEED_SIZE:
        raise ValueError("ed25519 seed must be %d bytes" % SEED_SIZE)
    h = _sha512(seed)
    a = _clamp(h)
    prefix = h[32:]
    pub = _encode_point(_scalarmult(_BASE, a))
    r = int.from_bytes(_sha512(prefix + message), "little") % _L
    big_r = _encode_point(_scalarmult(_BASE, r))
    k = int.from_bytes(_sha512(big_r + pub + message), "little") % _L
    s = (r + k * a) % _L
    return big_r + s.to_bytes(32, "little")


def is_valid_public_key(pub):
    """True if `pub` decodes to a point on the curve."""
    point = _decode_point(pub)
    if point is None:
        return False
    x, y, z, t = point
    # On-curve check: -x^2 + y^2 = 1 + d x^2 y^2
    lhs = (y * y - x * x) % _P
    rhs = (1 + _D * x * x % _P * y * y) % _P
    return lhs == rhs


def verify(pub, message, signature):
    """
    Verify an Ed25519 signature. Returns True/False, never raises.

    `pub` is 32 bytes, `message` is bytes, `signature` is 64 bytes.
    """
    try:
        if not isinstance(pub, (bytes, bytearray)) or len(pub) != PUBLIC_KEY_SIZE:
            return False
        if not isinstance(signature, (bytes, bytearray)) or len(signature) != SIGNATURE_SIZE:
            return False
        if not isinstance(message, (bytes, bytearray)):
            return False
        pub = bytes(pub)
        signature = bytes(signature)
        message = bytes(message)

        point_a = _decode_point(pub)
        if point_a is None:
            return False
        point_r = _decode_point(signature[:32])
        if point_r is None:
            return False
        s = int.from_bytes(signature[32:], "little")
        if s >= _L:
            return False

        k = int.from_bytes(_sha512(signature[:32] + pub + message), "little") % _L
        # Cofactorless comparison: [S]B == R + [k]A
        left = _scalarmult(_BASE, s)
        right = _add(point_r, _scalarmult(point_a, k))
        return _points_equal(left, right)
    except Exception:
        return False
