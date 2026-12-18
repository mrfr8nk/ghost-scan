"""
packvm.x25519 - X25519 key agreement (RFC 7748), in pure Python.

Part of the "hybrid X25519 + ML-KEM-768" key exchange of the 2026
hardening checklist. Pure Python for the same reason as the cipher: the
client has to run on a phone where no native crypto library is installed,
and a wheel that only works where an extension happens to exist is a wheel
that breaks on the devices the scanner is used on.

X25519 is used for the classical half of the hybrid exchange: it gives
forward secrecy (an ephemeral key per session) and, combined with
ML-KEM-768, protects the session against a future break of the classical
part alone.
"""
import hashlib
import os

__all__ = ["X25519Error", "public_key", "shared_secret", "keypair",
           "KEY_BYTES", "PUBLIC_BYTES"]

KEY_BYTES = 32
PUBLIC_BYTES = 32

# Field arithmetic mod 2^255 - 19.
P = (1 << 255) - 19
A24 = 121665


class X25519Error(Exception):
    """Raised when a key agreement cannot be performed."""


def _clamp(raw: bytes) -> int:
    """RFC 7748 clamping of the scalar."""
    if len(raw) != KEY_BYTES:
        raise X25519Error("scalar must be 32 bytes")
    k = bytearray(raw)
    k[0] &= 248
    k[31] &= 127
    k[31] |= 64
    return int.from_bytes(k, "little")


def _decode_u_coordinate(raw: bytes) -> int:
    """RFC 7748 decodeUCoordinate: little-endian, MSB masked."""
    if len(raw) != PUBLIC_BYTES:
        raise X25519Error("u-coordinate must be 32 bytes")
    u = int.from_bytes(raw, "little")
    u &= (1 << 255) - 1
    return u % P


def _montgomery_ladder(scalar: int, u: int) -> int:
    """The RFC 7748 ladder, in the x-coordinate (projective) form."""
    x1 = u
    x2, z2 = 1, 0
    x3, z3 = u, 1
    swap = 0
    for t in range(254, -1, -1):
        kt = (scalar >> t) & 1
        swap ^= kt
        if swap:
            x2, x3 = x3, x2
            z2, z3 = z3, z2
        swap = kt

        a = (x2 + z2) % P
        aa = (a * a) % P
        b = (x2 - z2) % P
        bb = (b * b) % P
        e = (aa - bb) % P
        c = (x3 + z3) % P
        d = (x3 - z3) % P
        da = (d * a) % P
        cb = (c * b) % P
        x3 = ((da + cb) ** 2) % P
        z3 = (x1 * ((da - cb) ** 2)) % P
        x2 = (aa * bb) % P
        z2 = (e * ((aa + A24 * e) % P)) % P

    if swap:
        x2, x3 = x3, x2
        z2, z3 = z3, z2
    return (x2 * pow(z2, P - 2, P)) % P


def public_key(private: bytes) -> bytes:
    """The public key for a private scalar (the base point is u = 9)."""
    scalar = _clamp(private)
    return _montgomery_ladder(scalar, 9).to_bytes(PUBLIC_BYTES, "little")


def shared_secret(private: bytes, peer_public: bytes) -> bytes:
    """
    The X25519 shared secret.

    RFC 7748 requires an all-zero output to be rejected: it means the peer
    sent a low-order point and the "shared secret" would be predictable.
    """
    scalar = _clamp(private)
    u = _decode_u_coordinate(peer_public)
    result = _montgomery_ladder(scalar, u)
    if result == 0:
        raise X25519Error("degenerate X25519 shared secret (low-order point)")
    return result.to_bytes(PUBLIC_BYTES, "little")


def keypair(seed: bytes = None) -> tuple:
    """Generate an ephemeral key pair. Returns (private, public)."""
    if seed is None:
        seed = os.urandom(KEY_BYTES)
    if len(seed) != KEY_BYTES:
        raise X25519Error("seed must be 32 bytes")
    # A raw random scalar is clamped inside public_key()/shared_secret(),
    # so the same bytes can be used directly as the private key.
    return seed, public_key(seed)


def derive_key(private: bytes, peer_public: bytes, info: bytes = b"",
               salt: bytes = b"") -> bytes:
    """
    Derive a session key from an X25519 shared secret.

    The raw X25519 output is never used directly as a key: it is fed
    through HKDF with a caller-supplied context, so the same agreement can
    be reused for different purposes without the keys colliding.
    """
    from .aead import hkdf

    ss = shared_secret(private, peer_public)
    return hkdf(ss, salt, info, 32)
