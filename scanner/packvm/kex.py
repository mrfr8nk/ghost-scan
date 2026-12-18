"""
packvm.kex - hybrid X25519 + ML-KEM-768 key exchange.

This is the "Key Exchange Layer" of the 2026 hardening checklist.

The design goal is a handshake that stays secure if *either* half of it
breaks, and that keeps working on a phone with no native crypto library
installed. So both halves are implemented in pure Python:

  * X25519 (RFC 7748) gives the classical half. It is broken by a large
    quantum computer, but it is the half everything is audited against
    today and the half a downgrade attempt would have to fake.
  * ML-KEM-768 (FIPS 203) gives the post-quantum half. It is safe against
    a quantum computer, but it is new enough that it has had less
    operational scrutiny.

The two shared secrets are combined the way TLS 1.3 hybrid key exchange
combines them: concatenated into a single input keying material and run
through HKDF-SHA256. The combiner is not "the weaker of the two" - if one
half is broken the other half still carries the key, and a wrong or
forged half contributes only noise.

Two properties matter as much as the maths:

  * **Transcript binding.** The session key is derived with a salt that is
    the hash of the complete handshake transcript, so both sides are
    committed to every byte exchanged. An attacker cannot substitute a
    public key or replay an old message without the derived key changing.
  * **Key confirmation.** After the key agreement both sides can MAC the
    transcript with a separate confirmation key. That turns "the payload
    failed to decrypt" into "this handshake was not completed with the
    peer we think we are talking to", which is a far easier failure to
    diagnose in the field.

Everything is verified against OpenSSL in tools/test_kex.py: our X25519
against RFC 7748, our ML-KEM against the `cryptography` package, and the
combined handshake against a hand-rolled reference.
"""
import hashlib
import hmac
import os
import struct

from . import mlkem
from . import x25519
from .aead import (hkdf, xchacha20poly1305_encrypt,
                    xchacha20poly1305_decrypt)

__all__ = [
    "KexError", "Session",
    "CLIENT_HELLO_BYTES", "SERVER_HELLO_BYTES",
    "client_hello", "server_hello", "decode_client_hello",
    "decode_server_hello", "derive_session_keys", "combine_shared_secrets",
    "seal_master", "open_master",
]

# Wire-format constants.
_MAGIC = b"PKX1"
_VERSION = 1

_ROLE_CLIENT = 0x01
_ROLE_SERVER = 0x02

_RANDOM_BYTES = 32

_X25519_PUB_BYTES = 32
_MLKEM_PUB_BYTES = mlkem.PUBLIC_KEY_BYTES
_MLKEM_CT_BYTES = mlkem.CIPHERTEXT_BYTES

# hello header: magic(4) version(1) role(1)
_HEADER = struct.Struct(">4sBB")
_HEADER_BYTES = _HEADER.size

CLIENT_HELLO_BYTES = (_HEADER_BYTES + _X25519_PUB_BYTES
                       + _MLKEM_PUB_BYTES + _RANDOM_BYTES)
SERVER_HELLO_BYTES = (_HEADER_BYTES + _X25519_PUB_BYTES
                       + _MLKEM_CT_BYTES + _RANDOM_BYTES)

# Domain separation labels. The version suffix means a future protocol
# revision cannot accidentally reuse a key derived by this one.
KEX_INFO = b"packvm/kex/hybrid/v1"
_SESSION_INFO = KEX_INFO + b"/session"
_CONFIRM_INFO = KEX_INFO + b"/confirm"
_FINISHED_LABEL = KEX_INFO + b"/finished"
_MASTER_LABEL = KEX_INFO + b"/master"


class KexError(Exception):
    """Raised when a handshake message is malformed or fails confirmation."""


# ---------------------------------------------------------------- transcript
def _transcript_hash(transcript: bytes) -> bytes:
    return hashlib.sha256(transcript).digest()


def combine_shared_secrets(x25519_shared: bytes, mlkem_shared: bytes) -> bytes:
    """
    Combine the two shared secrets into one input keying material.

    Concatenation into a KDF is the combiner TLS 1.3 uses for hybrid key
    exchange, and it has the property that matters here: the result stays
    unpredictable as long as *one* of the two inputs is unpredictable.
    """
    if len(x25519_shared) != 32:
        raise KexError("x25519 shared secret must be 32 bytes")
    if len(mlkem_shared) != mlkem.SHARED_SECRET_BYTES:
        raise KexError("ml-kem shared secret must be %d bytes"
                       % mlkem.SHARED_SECRET_BYTES)
    return bytes(x25519_shared) + bytes(mlkem_shared)


def derive_session_keys(x25519_shared: bytes, mlkem_shared: bytes,
                        transcript: bytes, length: int = 32) -> tuple:
    """
    Derive the session key and the confirmation key from a handshake.

    Returns (session_key, confirm_key).

    The salt is the hash of the whole transcript, so both peers agree on
    the key only if they saw exactly the same conversation. The two
    outputs are separated by their info labels, so the confirmation key
    can never be mistaken for the key that protects the payload.
    """
    ikm = combine_shared_secrets(x25519_shared, mlkem_shared)
    salt = _transcript_hash(transcript)
    session = hkdf(ikm, salt, _SESSION_INFO, length)
    confirm = hkdf(ikm, salt, _CONFIRM_INFO, 32)
    return session, confirm


# ---------------------------------------------------------------- encoding
def _encode(role: int, body: bytes) -> bytes:
    return _HEADER.pack(_MAGIC, _VERSION, role) + body


def _decode(raw: bytes, role: int, expected_len: int) -> bytes:
    if not isinstance(raw, (bytes, bytearray)):
        raise KexError("handshake message must be bytes")
    raw = bytes(raw)
    if len(raw) != expected_len:
        raise KexError("handshake message has the wrong length")
    magic, version, got_role = _HEADER.unpack(raw[:_HEADER_BYTES])
    if magic != _MAGIC:
        raise KexError("not a packvm handshake message")
    if version != _VERSION:
        raise KexError("unsupported handshake version %d" % version)
    if got_role != role:
        raise KexError("handshake message has the wrong role")
    return raw[_HEADER_BYTES:]


def decode_client_hello(raw: bytes) -> dict:
    """Parse a client hello. Returns its fields as a dict."""
    body = _decode(raw, _ROLE_CLIENT, CLIENT_HELLO_BYTES)
    off = 0
    x_pub = body[off:off + _X25519_PUB_BYTES]
    off += _X25519_PUB_BYTES
    m_pub = body[off:off + _MLKEM_PUB_BYTES]
    off += _MLKEM_PUB_BYTES
    random = body[off:off + _RANDOM_BYTES]
    return {"x25519_public": x_pub, "mlkem_public": m_pub, "random": random}


def decode_server_hello(raw: bytes) -> dict:
    """Parse a server hello. Returns its fields as a dict."""
    body = _decode(raw, _ROLE_SERVER, SERVER_HELLO_BYTES)
    off = 0
    x_pub = body[off:off + _X25519_PUB_BYTES]
    off += _X25519_PUB_BYTES
    m_ct = body[off:off + _MLKEM_CT_BYTES]
    off += _MLKEM_CT_BYTES
    random = body[off:off + _RANDOM_BYTES]
    return {"x25519_public": x_pub, "mlkem_ciphertext": m_ct, "random": random}


# ---------------------------------------------------------------- session
class Session(object):
    """
    The outcome of a completed handshake.

    `session_key` protects the payload. `confirm_key` is only used to MAC
    the transcript, so it never protects data directly. `transcript` is
    kept so a failure can be diagnosed after the fact.
    """

    __slots__ = ("session_key", "confirm_key", "transcript")

    def __init__(self, session_key: bytes, confirm_key: bytes,
                 transcript: bytes):
        self.session_key = bytes(session_key)
        self.confirm_key = bytes(confirm_key)
        self.transcript = bytes(transcript)

    def finished_tag(self, role: str = "client") -> bytes:
        """
        The key-confirmation tag for this session.

        Both sides MAC the same transcript with the same key but different
        role labels, so a tag from one side can never be replayed as the
        other's.
        """
        if role not in ("client", "server"):
            raise KexError("role must be 'client' or 'server'")
        return hmac.new(self.confirm_key,
                        role.encode("ascii") + b"|" + _FINISHED_LABEL
                        + self.transcript,
                        hashlib.sha256).digest()

    def verify_finished(self, tag: bytes, role: str = "client") -> bool:
        """Check a key-confirmation tag. Returns True when it matches."""
        if not isinstance(tag, (bytes, bytearray)) or len(tag) != 32:
            return False
        return hmac.compare_digest(self.finished_tag(role), bytes(tag))

    def __repr__(self):
        # Never let a key end up in a log line.
        return "<packvm.kex.Session transcript=%d bytes>" % len(self.transcript)


# ---------------------------------------------------------------- client
class _ClientState(object):
    __slots__ = ("_x_sk", "_x_pk", "_m_pk", "_m_sk", "hello")

    def __init__(self):
        self._x_sk, self._x_pk = x25519.keypair()
        self._m_pk, self._m_sk = mlkem.keygen()
        body = (self._x_pk + self._m_pk + os.urandom(_RANDOM_BYTES))
        self.hello = _encode(_ROLE_CLIENT, body)

    def finish(self, server_hello: bytes) -> Session:
        """
        Complete the handshake against a server hello.

        Returns the Session. A tampered server hello does not raise here:
        ML-KEM's implicit rejection turns it into a different key, which
        the confirmation tag then catches. Raising a clear error is better
        than a confusing decryption failure later on.
        """
        fields = decode_server_hello(server_hello)
        x_shared = x25519.shared_secret(self._x_sk, fields["x25519_public"])
        m_shared = mlkem.decaps(self._m_sk, fields["mlkem_ciphertext"])
        transcript = self.hello + bytes(server_hello)
        session_key, confirm_key = derive_session_keys(
            x_shared, m_shared, transcript)
        return Session(session_key, confirm_key, transcript)


def client_hello() -> tuple:
    """
    Start a handshake. Returns (hello_bytes, state).

    The state object holds the private keys; keep it until `finish()` is
    called and then drop it.
    """
    state = _ClientState()
    return state.hello, state


# ---------------------------------------------------------------- server
class _ServerState(object):
    __slots__ = ("_x_sk", "_x_pk")

    def __init__(self):
        self._x_sk, self._x_pk = x25519.keypair()

    def respond(self, client_hello_raw: bytes) -> tuple:
        """
        Answer a client hello. Returns (server_hello_bytes, session).

        The server only has to encapsulate to the client's ML-KEM public
        key, so it needs no ML-KEM key pair of its own.
        """
        fields = decode_client_hello(client_hello_raw)
        x_shared = x25519.shared_secret(self._x_sk, fields["x25519_public"])
        m_shared, m_ct = mlkem.encaps(fields["mlkem_public"])
        body = self._x_pk + m_ct + os.urandom(_RANDOM_BYTES)
        hello = _encode(_ROLE_SERVER, body)
        transcript = bytes(client_hello_raw) + hello
        session_key, confirm_key = derive_session_keys(
            x_shared, m_shared, transcript)
        return hello, Session(session_key, confirm_key, transcript)


def server_hello(client_hello_raw: bytes) -> tuple:
    """
    One-shot server side of the handshake.

    Returns (server_hello_bytes, session). Use the `_ServerState` class
    instead when several handshakes are served from one process and the
    ephemeral key should be reused - it is not, but keeping the object
    alive makes the lifetime obvious.
    """
    return _ServerState().respond(client_hello_raw)


# ---------------------------------------------------------------- master key
def seal_master(session_key: bytes, master: bytes, transcript: bytes) -> tuple:
    """
    Seal the payload's master key under the session key.

    Returns (nonce, tag, ciphertext).

    The master is bound to the transcript as additional data, so a sealed
    blob from one handshake cannot be replayed into another: the receiver
    derives a different session key and the tag fails.

    This is the server side of the server-gated mode: the key is never
    written to the device, only opened there, and only by a client that
    completed the handshake.
    """
    nonce = os.urandom(24)
    aad = _MASTER_LABEL + bytes(transcript)
    ct, tag = xchacha20poly1305_encrypt(session_key, nonce, bytes(master), aad)
    return nonce, tag, ct


def open_master(session_key: bytes, nonce: bytes, tag: bytes, ct: bytes,
                transcript: bytes) -> bytes:
    """
    Open a sealed master key. Raises AeadError if anything was altered.

    A wrong session key - which is what a replayed or substituted handshake
    produces - fails the tag rather than returning a wrong key.
    """
    aad = _MASTER_LABEL + bytes(transcript)
    return xchacha20poly1305_decrypt(session_key, nonce, bytes(ct), bytes(tag),
                                     aad)
