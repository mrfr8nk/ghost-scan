"""
packvm.aead - XChaCha20-Poly1305 and HKDF-SHA256, in pure Python.

This is the "Algorithm Layer" of the hardening checklist.

Why not AES-256-GCM: a native implementation means a native extension
(pycryptodome / cryptography). A wheel built on a machine that happens to
have that extension cannot then be installed on a phone that does not, so the
payload would fail to decrypt at runtime on exactly the devices the scanner
is used on. The cipher has to behave identically everywhere, so it is
implemented here in pure Python: no build step, no optional dependency,
byte-identical output on every platform, and fast enough for a payload of a
few kilobytes.

Why XChaCha20-Poly1305 rather than plain ChaCha20-Poly1305: the extended
nonce is 192 bits, so a nonce collision needs 2^96 random nonces instead of
2^48. The payload is re-encrypted on every build, and a future that adds
several encrypted blobs to the same client cannot accidentally reuse a
nonce. Poly1305 gives the AEAD a single primitive that authenticates both
the ciphertext and the header, which removes the encrypt-then-MAC ordering
mistake entirely.

Everything here is verified against the RFC 8439 vectors and cross-checked
against libsodium (via PyNaCl) in tools/test_aead.py.
"""
import hashlib
import hmac
import os
import struct

__all__ = [
    "AeadError",
    "CHACHA_KEY_BYTES", "CHACHA_NONCE_BYTES", "XCHACHA_NONCE_BYTES",
    "POLY1305_KEY_BYTES", "POLY1305_TAG_BYTES",
    "chacha20_block", "chacha20", "hchacha20", "xchacha20",
    "poly1305", "chacha20poly1305_encrypt", "chacha20poly1305_decrypt",
    "xchacha20poly1305_encrypt", "xchacha20poly1305_decrypt",
    "hkdf_extract", "hkdf_expand", "hkdf",
    "header_aad", "derive_payload_key",
]

MASK32 = 0xFFFFFFFF

CHACHA_KEY_BYTES = 32
CHACHA_NONCE_BYTES = 12
XCHACHA_NONCE_BYTES = 24
POLY1305_KEY_BYTES = 32
POLY1305_TAG_BYTES = 16

_SIGMA = (0x61707865, 0x3320646E, 0x79622D32, 0x6B206574)


class AeadError(Exception):
    """Raised when a ciphertext fails authentication."""


# ---------------------------------------------------------------- ChaCha20
def _rotl32(v, n):
    return ((v << n) & MASK32) | (v >> (32 - n))


def _quarter(state, a, b, c, d):
    state[a] = (state[a] + state[b]) & MASK32
    state[d] = _rotl32(state[d] ^ state[a], 16)
    state[c] = (state[c] + state[d]) & MASK32
    state[b] = _rotl32(state[b] ^ state[c], 12)
    state[a] = (state[a] + state[b]) & MASK32
    state[d] = _rotl32(state[d] ^ state[a], 8)
    state[c] = (state[c] + state[d]) & MASK32
    state[b] = _rotl32(state[b] ^ state[c], 7)


def _rounds(state):
    for _ in range(10):                      # 20 rounds = 10 double-rounds
        _quarter(state, 0, 4, 8, 12)
        _quarter(state, 1, 5, 9, 13)
        _quarter(state, 2, 6, 10, 14)
        _quarter(state, 3, 7, 11, 15)
        _quarter(state, 0, 5, 10, 15)
        _quarter(state, 1, 6, 11, 12)
        _quarter(state, 2, 7, 8, 13)
        _quarter(state, 3, 4, 9, 14)


def chacha20_block(key: bytes, counter: int, nonce: bytes) -> bytes:
    """One 64-byte ChaCha20 keystream block (RFC 8439)."""
    if len(key) != CHACHA_KEY_BYTES:
        raise ValueError("chacha20 key must be 32 bytes")
    if len(nonce) != CHACHA_NONCE_BYTES:
        raise ValueError("chacha20 nonce must be 12 bytes")
    state = list(_SIGMA) + list(struct.unpack("<8I", key))
    state += [counter & MASK32]
    state += list(struct.unpack("<3I", nonce))
    x = list(state)
    _rounds(x)
    out = bytearray(64)
    for i in range(16):
        word = (x[i] + state[i]) & MASK32
        out[4 * i:4 * i + 4] = struct.pack("<I", word)
    return bytes(out)


def chacha20(key: bytes, nonce: bytes, data: bytes, counter: int = 1) -> bytes:
    """ChaCha20 (RFC 8439) keystream applied to `data`."""
    if len(data) == 0:
        return b""
    out = bytearray(len(data))
    for off in range(0, len(data), 64):
        stream = chacha20_block(key, counter + off // 64, nonce)
        chunk = data[off:off + 64]
        for i, b in enumerate(chunk):
            out[off + i] = b ^ stream[i]
    return bytes(out)


def hchacha20(key: bytes, nonce16: bytes) -> bytes:
    """HChaCha20 key derivation (draft-irtf-cfrg-xchacha).

    Turns a 32-byte key and a 16-byte nonce into a 32-byte subkey, which is
    what makes the 192-bit XChaCha20 nonce possible.
    """
    if len(key) != CHACHA_KEY_BYTES:
        raise ValueError("hchacha20 key must be 32 bytes")
    if len(nonce16) != 16:
        raise ValueError("hchacha20 nonce must be 16 bytes")
    state = list(_SIGMA) + list(struct.unpack("<8I", key))
    state += list(struct.unpack("<4I", nonce16))
    x = list(state)
    _rounds(x)
    return struct.pack("<4I", x[0], x[1], x[2], x[3]) + \
        struct.pack("<4I", x[12], x[13], x[14], x[15])


def xchacha20(key: bytes, nonce: bytes, data: bytes, counter: int = 1) -> bytes:
    """XChaCha20 encryption (draft-irtf-cfrg-xchacha)."""
    if len(nonce) != XCHACHA_NONCE_BYTES:
        raise ValueError("xchacha20 nonce must be 24 bytes")
    subkey = hchacha20(key, nonce[:16])
    inner_nonce = b"\x00\x00\x00\x00" + nonce[16:24]
    return chacha20(subkey, inner_nonce, data, counter=counter)


# ---------------------------------------------------------------- Poly1305
def poly1305(key: bytes, msg: bytes) -> bytes:
    """Poly1305 one-time authenticator (RFC 8439 section 2.5)."""
    if len(key) != POLY1305_KEY_BYTES:
        raise ValueError("poly1305 key must be 32 bytes")
    r = int.from_bytes(key[:16], "little") & 0x0FFFFFFC0FFFFFFC0FFFFFFC0FFFFFFF
    s = int.from_bytes(key[16:32], "little")
    p = (1 << 130) - 5
    acc = 0
    for off in range(0, len(msg), 16):
        chunk = msg[off:off + 16]
        if len(chunk) < 16:
            # Partial block: 0x01 pad byte, then zeros to 16 bytes.
            n = int.from_bytes(chunk + b"\x01" + b"\x00" * (15 - len(chunk)), "little")
        else:
            # Full block: the 0x01 is the high bit beyond 128 bits.
            n = int.from_bytes(chunk + b"\x01", "little")
        acc = ((acc + n) * r) % p
    acc = (acc + s) & ((1 << 128) - 1)
    return acc.to_bytes(16, "little")


# ---------------------------------------------------------------- AEAD
def _pad16(data: bytes) -> bytes:
    rem = len(data) % 16
    return b"" if rem == 0 else b"\x00" * (16 - rem)


def _mac_data(aad: bytes, ct: bytes) -> bytes:
    """The Poly1305 input of the RFC 8439 AEAD construction."""
    return (aad + _pad16(aad) + ct + _pad16(ct)
            + struct.pack("<Q", len(aad)) + struct.pack("<Q", len(ct)))


def _poly_key(key: bytes, nonce: bytes) -> bytes:
    """The one-time Poly1305 key: the first keystream block, counter 0."""
    return chacha20_block(key, 0, nonce)[:POLY1305_KEY_BYTES]


def chacha20poly1305_encrypt(key: bytes, nonce: bytes, plaintext: bytes,
                              aad: bytes = b"") -> tuple:
    """Seal with the IETF ChaCha20-Poly1305 construction (12-byte nonce).

    Returns (ciphertext, tag). This is the RFC 8439 AEAD, kept separate from
    the XChaCha20 variant because the two have different nonces and must not
    be confused with one another.
    """
    if len(key) != CHACHA_KEY_BYTES:
        raise ValueError("key must be 32 bytes")
    if len(nonce) != CHACHA_NONCE_BYTES:
        raise ValueError("nonce must be 12 bytes")
    ct = chacha20(key, nonce, plaintext, counter=1)
    tag = poly1305(_poly_key(key, nonce), _mac_data(aad, ct))
    return ct, tag


def chacha20poly1305_decrypt(key: bytes, nonce: bytes, ciphertext: bytes,
                              tag: bytes, aad: bytes = b"") -> bytes:
    """Open an IETF ChaCha20-Poly1305 message. Raises AeadError if altered."""
    if len(key) != CHACHA_KEY_BYTES:
        raise ValueError("key must be 32 bytes")
    if len(nonce) != CHACHA_NONCE_BYTES:
        raise ValueError("nonce must be 12 bytes")
    if len(tag) != POLY1305_TAG_BYTES:
        raise AeadError("authentication tag has the wrong length")
    want = poly1305(_poly_key(key, nonce), _mac_data(aad, ciphertext))
    if not hmac.compare_digest(want, tag):
        raise AeadError("authentication failed")
    return chacha20(key, nonce, ciphertext, counter=1)


def xchacha20poly1305_encrypt(key: bytes, nonce: bytes, plaintext: bytes,
                               aad: bytes = b"") -> tuple:
    """Seal `plaintext` with XChaCha20-Poly1305. Returns (ciphertext, tag)."""
    if len(key) != CHACHA_KEY_BYTES:
        raise ValueError("key must be 32 bytes")
    if len(nonce) != XCHACHA_NONCE_BYTES:
        raise ValueError("nonce must be 24 bytes")
    subkey = hchacha20(key, nonce[:16])
    inner_nonce = b"\x00\x00\x00\x00" + nonce[16:24]
    return chacha20poly1305_encrypt(subkey, inner_nonce, plaintext, aad)


def xchacha20poly1305_decrypt(key: bytes, nonce: bytes, ciphertext: bytes,
                               tag: bytes, aad: bytes = b"") -> bytes:
    """Open a sealed message. Raises AeadError if anything was altered."""
    if len(key) != CHACHA_KEY_BYTES:
        raise ValueError("key must be 32 bytes")
    if len(nonce) != XCHACHA_NONCE_BYTES:
        raise ValueError("nonce must be 24 bytes")
    if len(tag) != POLY1305_TAG_BYTES:
        raise AeadError("authentication tag has the wrong length")
    subkey = hchacha20(key, nonce[:16])
    inner_nonce = b"\x00\x00\x00\x00" + nonce[16:24]
    return chacha20poly1305_decrypt(subkey, inner_nonce, ciphertext, tag, aad)


# ---------------------------------------------------------------- HKDF
def hkdf_extract(salt: bytes, ikm: bytes) -> bytes:
    """RFC 5869 extract step."""
    if not salt:
        salt = b"\x00" * 32
    return hmac.new(salt, ikm, hashlib.sha256).digest()


def hkdf_expand(prk: bytes, info: bytes, length: int) -> bytes:
    """RFC 5869 expand step."""
    if length < 0:
        raise ValueError("length must not be negative")
    out = bytearray()
    block = b""
    counter = 1
    while len(out) < length:
        block = hmac.new(prk, block + info + bytes([counter]),
                         hashlib.sha256).digest()
        out += block
        counter += 1
    return bytes(out[:length])


def hkdf(ikm: bytes, salt: bytes, info: bytes, length: int = 32) -> bytes:
    """RFC 5869 HKDF."""
    return hkdf_expand(hkdf_extract(salt, ikm), info, length)


# ---------------------------------------------------------------- payload glue
HEADER_AAD_INFO = b"packvm/xchacha20-poly1305/v3"


def header_aad(magic: bytes, version: int, salt: bytes, nonce: bytes) -> bytes:
    """
    The authenticated header of a payload.

    Binding the header into the AEAD's additional data means the magic,
    the format version, the key-derivation salt and the nonce cannot be
    swapped or rolled back without the tag failing. Without this, an
    attacker could replay an older nonce/salt pair with a different
    ciphertext and the tag would still verify.
    """
    return b"".join([
        bytes(magic),
        bytes([version & 0xFF]),
        bytes(salt),
        bytes(nonce),
    ])


def derive_payload_key(master: bytes, salt: bytes, length: int = 32) -> bytes:
    """
    Derive the payload's AEAD key from the master key and the build salt.

    The master key never touches the cipher directly: HKDF binds it to the
    per-build salt and to a domain label, so the same master used for a
    different purpose (or a different salt) yields a completely unrelated
    key. That keeps the key hierarchy flat and explicit - one master, one
    derived AEAD key, one direction.
    """
    return hkdf(master, salt, HEADER_AAD_INFO, length)
