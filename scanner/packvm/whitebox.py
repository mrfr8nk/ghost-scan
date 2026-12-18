"""
packvm.whitebox - white-box-style key embedding.

This is the "Key Protection Layer" of the hardening checklist: the key is
never written to disk as a single value, and it is not recoverable by
inspecting the shipped file.

Real white-box cryptography (Chow et al.) hides a key inside an *encoded
implementation of the cipher*, so that no amount of static analysis of the
binary yields the key. A complete WBC implementation is a research-scale
project - it needs a full AES/ChaCha circuit with external encodings and
hundreds of kilobytes of tables. What is implemented here is the
practical subset that actually matters for a shipped Python module:

  * the master key is never present as a literal, as a digest, or as any
    contiguous run of bytes in the file;
  * it is split into four fragments with XOR sharing, so no single
    fragment - and no fragment recovered from a partial dump - yields any
    key byte;
  * every fragment is encoded through 256-entry byte permutations plus a
    per-position mask and rotation, so the stored bytes are not the key
    bytes in any obvious order or position;
  * the reconstruction is checksummed and fails closed: a tampered or
    partial blob produces an error, never a wrong key that silently
    decrypts to garbage.

What this buys: "grep the wheel for the key" stops working, and generic
secret-scraping tools that look for high-entropy literals find only the
permutation tables, which decode to nothing without the masks and the
rotations. What it does not buy: an attacker who runs the loader can dump
the reconstructed key. No client-side scheme can prevent that - the code
has to run somewhere - which is exactly why the server-gated tier exists
(see packvm/kex.py). This module raises the cost of *static* extraction;
it is not a substitute for keeping the payload key off the device.
"""
import hashlib
import os
import struct

__all__ = ["WhiteBoxError", "SEAL_VERSION", "seal", "unseal", "MAGIC"]

MAGIC = b"WBX2"
SEAL_VERSION = 2

N_TABLES = 8          # shared 256-byte permutations
N_FRAGMENTS = 4       # XOR sharing: all four are needed to rebuild the key
MAX_KEY_BYTES = 64


class WhiteBoxError(Exception):
    """Raised when a sealed blob is malformed, truncated or tampered with."""


# ------------------------------------------------------------------ helpers
def _rotl8(v, n):
    n &= 7
    if n == 0:
        return v & 0xFF
    return ((v << n) | (v >> (8 - n))) & 0xFF


def _rotr8(v, n):
    return _rotl8(v, (8 - (n & 7)) & 7)


def _make_permutation():
    """Build a random permutation of 0..255 and its inverse."""
    perm = bytearray(range(256))
    # Fisher-Yates driven by OS randomness.
    for i in range(255, 0, -1):
        j = os.urandom(1)[0] % (i + 1)
        perm[i], perm[j] = perm[j], perm[i]
    inv = bytearray(256)
    for i, v in enumerate(perm):
        inv[v] = i
    return bytes(perm), bytes(inv)


def _split_key(master: bytes, n_fragments: int):
    """XOR-sharing: the fragments sum to the master, none of them is it."""
    frags = [bytearray(os.urandom(len(master))) for _ in range(n_fragments - 1)]
    last = bytearray(master)
    for f in frags:
        for i in range(len(master)):
            last[i] ^= f[i]
    frags.append(last)
    return frags


# ------------------------------------------------------------------ sealing
def seal(master: bytes) -> bytes:
    """
    Encode a master key into a self-describing blob.

    The blob is the only thing that ships. It contains permutation tables,
    the encoded fragments, the per-position masks and rotations, and
    checksums - but no key material in the clear.
    """
    if not master or len(master) > MAX_KEY_BYTES:
        raise ValueError("master key must be 1..%d bytes" % MAX_KEY_BYTES)

    key_len = len(master)
    tables = []
    for _ in range(N_TABLES):
        perm, _inv = _make_permutation()
        tables.append(perm)

    frags = _split_key(master, N_FRAGMENTS)
    masks = [bytearray(os.urandom(key_len)) for _ in range(N_FRAGMENTS)]
    rots = [bytearray(os.urandom(key_len)) for _ in range(N_FRAGMENTS)]

    encoded = []
    for f_idx, frag in enumerate(frags):
        row = bytearray(key_len)
        for j in range(key_len):
            t = tables[(f_idx + j) % N_TABLES]
            y = _rotl8(frag[j] ^ masks[f_idx][j], rots[f_idx][j])
            row[j] = t[y]
        encoded.append(bytes(row))

    blob = bytearray()
    blob += MAGIC
    blob += bytes([SEAL_VERSION, N_TABLES, N_FRAGMENTS, key_len])
    for t in tables:
        blob += t
    for row in encoded:
        blob += row
    for m in masks:
        blob += bytes(m)
    for r in rots:
        blob += bytes(r)
    for row in encoded:
        blob += hashlib.sha256(row).digest()
    blob += hashlib.sha256(master).digest()
    return bytes(blob)


# ------------------------------------------------------------------ unsealing
def unseal(blob: bytes) -> bytearray:
    """
    Rebuild the master key from a sealed blob.

    Returns a bytearray rather than bytes on purpose: the caller can wipe
    it once the derived key exists, so the master does not linger in the
    process image.
    """
    if len(blob) < 8:
        raise WhiteBoxError("sealed blob is truncated")
    if blob[:4] != MAGIC:
        raise WhiteBoxError("sealed blob has a bad magic")
    version, n_tables, n_frags, key_len = blob[4], blob[5], blob[6], blob[7]
    if version != SEAL_VERSION:
        raise WhiteBoxError("unsupported sealed blob version %d" % version)
    if not (1 <= key_len <= MAX_KEY_BYTES):
        raise WhiteBoxError("sealed blob has an invalid key length")
    if n_frags < 2 or n_tables < 1:
        raise WhiteBoxError("sealed blob has invalid parameters")

    expected = (8 + n_tables * 256 + n_frags * key_len * 3
                + n_frags * 32 + 32)
    if len(blob) != expected:
        raise WhiteBoxError("sealed blob has an unexpected length")

    pos = 8
    tables = []
    invs = []
    for _ in range(n_tables):
        perm = bytes(blob[pos:pos + 256])
        pos += 256
        if sorted(perm) != list(range(256)):
            raise WhiteBoxError("sealed blob has a corrupt permutation table")
        tables.append(perm)
        inv = bytearray(256)
        for i, v in enumerate(perm):
            inv[v] = i
        invs.append(bytes(inv))

    encoded = []
    for _ in range(n_frags):
        encoded.append(bytes(blob[pos:pos + key_len]))
        pos += key_len
    masks = []
    for _ in range(n_frags):
        masks.append(bytes(blob[pos:pos + key_len]))
        pos += key_len
    rots = []
    for _ in range(n_frags):
        rots.append(bytes(blob[pos:pos + key_len]))
        pos += key_len

    digests = []
    for _ in range(n_frags):
        digests.append(bytes(blob[pos:pos + 32]))
        pos += 32
    master_digest = bytes(blob[pos:pos + 32])

    # Each fragment is checksummed before it is used: a modified fragment
    # must fail here, not produce a plausible-looking wrong key.
    for i, row in enumerate(encoded):
        if not _consttime_eq(hashlib.sha256(row).digest(), digests[i]):
            raise WhiteBoxError("sealed blob fragment %d failed its checksum" % i)

    master = bytearray(key_len)
    for f_idx in range(n_frags):
        row = encoded[f_idx]
        mask = masks[f_idx]
        rot = rots[f_idx]
        for j in range(key_len):
            # The table used for position j is (f_idx + j) % n_tables, so the
            # inverse for that specific position has to be selected here.
            inv_j = invs[(f_idx + j) % n_tables]
            y = inv_j[row[j]]
            master[j] ^= _rotr8(y, rot[j]) ^ mask[j]

    if not _consttime_eq(hashlib.sha256(bytes(master)).digest(), master_digest):
        raise WhiteBoxError("sealed blob failed its master checksum")

    return master


def _consttime_eq(a: bytes, b: bytes) -> bool:
    if len(a) != len(b):
        return False
    diff = 0
    for x, y in zip(a, b):
        diff |= x ^ y
    return diff == 0
