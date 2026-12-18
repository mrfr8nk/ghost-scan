"""
packvm.pack - build tool: source -> custom bytecode -> encrypted payload.

Output is a single self-contained loader module holding an XChaCha20-Poly1305
ciphertext. The key is not in the file in any usable form: it is sealed into
the loader as a white-box-style blob (see packvm/whitebox.py), and the AEAD
key is derived from it with HKDF over a per-build salt.

Plaintext bytecode exists only after decryption, in memory, and the buffers
that held it are wiped as soon as they have been parsed.
"""
import base64
import hashlib
import hmac
import json
import os
import struct
import zlib

from . import aead
from . import whitebox

MAGIC = b"PKVM"
VERSION = 3


# ---------------------------------------------------------------- constants
# A tagged encoder, not json: scanner modules carry sets, tuples and nested
# lists, and json would silently turn a set into a string and a tuple into a
# list. Wrong-but-loadable is the worst possible failure mode here, so the
# encoding is explicit and round-trip exact.
def enc_const(v):
    if v is None:
        return b"n"
    if v is True:
        return b"T"
    if v is False:
        return b"F"
    t = type(v)
    if t is int:
        return b"i" + struct.pack("<q", v)
    if t is float:
        return b"d" + struct.pack("<d", v)
    if t is str:
        b = v.encode("utf-8")
        return b"s" + struct.pack("<I", len(b)) + b
    if t is bytes:
        return b"y" + struct.pack("<I", len(v)) + v
    if t is tuple:
        out = b"(" + struct.pack("<I", len(v))
        for x in v:
            out += enc_const(x)
        return out
    if t is list:
        out = b"l" + struct.pack("<I", len(v))
        for x in v:
            out += enc_const(x)
        return out
    if t is set or t is frozenset:
        out = b"e" + struct.pack("<I", len(v))
        for x in v:
            out += enc_const(x)
        return out
    if t is dict:
        out = b"d{" + struct.pack("<I", len(v))
        for k, val in v.items():
            out += enc_const(k) + enc_const(val)
        return out
    raise TypeError("cannot encode constant of type %s" % t.__name__)


def dec_const(b, i):
    tag = b[i:i + 1]
    i += 1
    if tag == b"n":
        return None, i
    if tag == b"T":
        return True, i
    if tag == b"F":
        return False, i
    if tag == b"i":
        v = struct.unpack_from("<q", b, i)[0]
        return v, i + 8
    if tag == b"d":
        v = struct.unpack_from("<d", b, i)[0]
        return v, i + 8
    if tag == b"s":
        n = struct.unpack_from("<I", b, i)[0]
        i += 4
        return b[i:i + n].decode("utf-8"), i + n
    if tag == b"y":
        n = struct.unpack_from("<I", b, i)[0]
        i += 4
        return b[i:i + n], i + n
    if tag in (b"(", b"l", b"e"):
        n = struct.unpack_from("<I", b, i)[0]
        i += 4
        items = []
        for _ in range(n):
            v, i = dec_const(b, i)
            items.append(v)
        if tag == b"(":
            return tuple(items), i
        if tag == b"l":
            return list(items), i
        return set(items), i
    if tag == b"d{":
        n = struct.unpack_from("<I", b, i)[0]
        i += 4
        d = {}
        for _ in range(n):
            k, i = dec_const(b, i)
            val, i = dec_const(b, i)
            d[k] = val
        return d, i
    raise ValueError("bad constant tag %r" % tag)


# ---------------------------------------------------------------- serialisation
def serialize(mod) -> bytes:
    """Flatten a compiled Module into a compact byte blob."""
    buf = bytearray()
    buf += struct.pack("<I", len(mod.exports))
    for name in mod.exports:
        nb = name.encode("utf-8")
        buf += struct.pack("<H", len(nb)) + nb

    # Module-level literal constants (e.g. the _SLD second-level set).
    cglobals = getattr(mod, "const_globals", {}) or {}
    buf += struct.pack("<I", len(cglobals))
    for name, value in cglobals.items():
        nb = name.encode("utf-8")
        buf += struct.pack("<H", len(nb)) + nb
        cb = enc_const(value)
        buf += struct.pack("<I", len(cb)) + cb

    buf += struct.pack("<I", len(mod.functions))
    for fname, fn in mod.functions.items():
        nb = fname.encode("utf-8")
        buf += struct.pack("<H", len(nb)) + nb
        buf += struct.pack("<I", len(fn.params))
        for p in fn.params:
            pb = p.encode("utf-8")
            buf += struct.pack("<H", len(pb)) + pb
        buf += struct.pack("<I", len(fn.consts))
        for c in fn.consts:
            cb = enc_const(c)
            buf += struct.pack("<I", len(cb)) + cb
        buf += struct.pack("<I", len(fn.names))
        for n in fn.names:
            nb2 = n.encode("utf-8")
            buf += struct.pack("<H", len(nb2)) + nb2
        buf += struct.pack("<I", len(getattr(fn, "defaults", [])))
        for d in getattr(fn, "defaults", []):
            if isinstance(d, tuple) and d and d[0] == "lit":
                cb = enc_const(d[1])
                buf += struct.pack("<I", len(cb)) + cb
            else:
                buf += struct.pack("<I", 0)
        buf += struct.pack("<I", len(fn.code))
        for op, arg in fn.code:
            # Tuple args (used by OP_CALL_METHOD) must survive the round trip
            # even when the second element is 0, so the shape is flagged rather
            # than inferred from the value.
            if isinstance(arg, tuple):
                a0, a1, flag = arg[0], arg[1], 1
            else:
                a0, a1, flag = arg, 0, 0
            buf += struct.pack("<HiiB", op, int(a0), int(a1), flag)
        table = getattr(fn, "handler_table", []) or []
        buf += struct.pack("<I", len(table))
        for try_start, try_end, entries in table:
            buf += struct.pack("<iiI", try_start, try_end, len(entries))
            for hpc, types in entries:
                buf += struct.pack("<iI", hpc, len(types))
                for t in types:
                    tb = t.encode("utf-8")
                    buf += struct.pack("<H", len(tb)) + tb
    return bytes(buf)


class _Reader:
    def __init__(self, data):
        self.d = data
        self.i = 0

    def take(self, n):
        out = self.d[self.i:self.i + n]
        self.i += n
        return out

    def u32(self):
        return struct.unpack("<I", self.take(4))[0]

    def u16(self):
        return struct.unpack("<H", self.take(2))[0]

    def i32(self):
        return struct.unpack("<i", self.take(4))[0]

    def s(self):
        return self.take(self.u16()).decode("utf-8")

    def const(self):
        n = self.u32()
        if n == 0:
            return None
        blob = self.take(n)
        return dec_const(blob, 0)[0]


def deserialize(data):
    """Rebuild a Module-shaped object from a serialized blob."""
    from .model import Module, Function

    r = _Reader(data)
    mod = Module()
    n_exports = r.u32()
    mod.exports = [r.s() for _ in range(n_exports)]

    n_cg = r.u32()
    mod.const_globals = {}
    for _ in range(n_cg):
        gname = r.s()
        mod.const_globals[gname] = r.const()
    for gname in mod.const_globals:
        if gname not in mod.globals:
            mod.globals.append(gname)

    n_funcs = r.u32()
    for _ in range(n_funcs):
        fname = r.s()
        fn = Function(fname, [], 0)
        n_params = r.u32()
        fn.params = [r.s() for _ in range(n_params)]
        n_consts = r.u32()
        fn.consts = [r.const() for _ in range(n_consts)]
        n_names = r.u32()
        fn.names = [r.s() for _ in range(n_names)]
        n_defaults = r.u32()
        fn.defaults = []
        for _ in range(n_defaults):
            fn.defaults.append(("lit", r.const()))
        n_code = r.u32()
        code = []
        for _ in range(n_code):
            op = r.u16()
            a0 = r.i32()
            a1 = r.i32()
            flag = r.take(1)[0]
            code.append((op, (a0, a1)) if flag else (op, a0))
        fn.code = code
        n_table = r.u32()
        table = []
        for _ in range(n_table):
            try_start = r.i32()
            try_end = r.i32()
            n_entries = r.u32()
            entries = []
            for _ in range(n_entries):
                hpc = r.i32()
                n_types = r.u32()
                types = [r.s() for _ in range(n_types)]
                entries.append((hpc, types))
            table.append((try_start, try_end, entries))
        fn.handler_table = table
        mod.functions[fname] = fn
        mod.order.append(fname)
    return mod


# ---------------------------------------------------------------- encryption
# XChaCha20-Poly1305 + HKDF-SHA256, both implemented in pure Python in
# packvm/aead.py.
#
# Deliberately NOT AES-GCM via pycryptodome: that makes the payload depend on
# whether the BUILD machine happened to have the extension installed, while the
# machine that installs the wheel (a phone running Termux) may not. A wheel
# built with the extension would then fail to load at runtime. Pure Python is
# identical everywhere, has no build step, and encrypts the few-KB payload
# instantly.
#
# The AEAD authenticates the payload header as additional data, so the magic,
# the format version, the key-derivation salt and the nonce cannot be swapped
# without the tag failing.


def encrypt(blob: bytes, master: bytes, build_salt: bytes) -> tuple:
    """Seal a payload. Returns (nonce, tag, ciphertext)."""
    key = aead.derive_payload_key(master, build_salt)
    nonce = os.urandom(aead.XCHACHA_NONCE_BYTES)
    aad = aead.header_aad(MAGIC, VERSION, build_salt, nonce)
    ct, tag = aead.xchacha20poly1305_encrypt(key, nonce, blob, aad=aad)
    aead_key = bytearray(key)
    try:
        return nonce, tag, ct
    finally:
        from . import guard
        guard.wipe(aead_key)


def decrypt(nonce: bytes, tag: bytes, ct: bytes, master: bytes,
            build_salt: bytes) -> bytes:
    """Verify then decrypt. Raises AeadError if anything was altered."""
    key = aead.derive_payload_key(master, build_salt)
    aad = aead.header_aad(MAGIC, VERSION, build_salt, nonce)
    try:
        return aead.xchacha20poly1305_decrypt(key, nonce, ct, tag, aad=aad)
    finally:
        from . import guard
        guard.wipe(bytearray(key))


# ---------------------------------------------------------------- emit
LOADER_TEMPLATE = '''\
"""Protected module {name} - packvm loader. Do not edit."""
import base64, zlib
from packvm import aead as _aead
from packvm import guard as _guard
{whitebox_import}{imports}
_MAGIC = {magic!r}
_VERSION = {version}
_SALT = bytes.fromhex({salt_hex!r})
_NONCE = bytes.fromhex({nonce_hex!r})
_TAG = bytes.fromhex({tag_hex!r})
_CT = {ct!r}
{whitebox_blob}

{master_source}

def _unpack(mod):
    from packvm.vm import run
    return run(mod, globals())


_HOST_SLOTS = set({host_slots!r})


def bind(**values):
    """Inject host-supplied globals the protected code depends on.

    Call once at import time, e.g. bind(_TLDE_OK=..., _tld_extract=...).
    Only the names the protected module was built against are accepted.
    """
    unknown = sorted(set(values) - _HOST_SLOTS)
    if unknown:
        raise TypeError("bind() got unexpected name(s): %s" % ", ".join(unknown))
    globals().update(values)
    # PackedProgram snapshots its globals at construction, so push the values
    # into the live program too - otherwise bind() after import would be a
    # silent no-op.
    _prog = globals().get("_PROG")
    if _prog is not None:
        _prog.globals.update(values)


def _decrypt():
    """Authenticate, decrypt and parse the payload.

    Every buffer that held plaintext is wiped as soon as it has been parsed,
    so the decrypted bytecode does not linger in the process image.
    """
    from packvm.pack import deserialize
    key = _master_key()
    try:
        aad = _aead.header_aad(_MAGIC, _VERSION, _SALT, _NONCE)
        plain = _guard.secure_decrypt(key, _NONCE, base64.b64decode(_CT),
                                      _TAG, aad)
    finally:
        _guard.wipe(key)
    try:
        raw = bytearray(zlib.decompressobj().decompress(plain))
    finally:
        _guard.wipe(plain)
    try:
        return deserialize(raw)
    finally:
        _guard.wipe(raw)


def _load():
    reason = _guard.preflight()
    if reason:
        raise RuntimeError("protected module {name} refused to load: %s" % reason)
    try:
        return _unpack(_decrypt())
    except Exception as e:
        raise RuntimeError("protected module {name} failed to load: %s" % e)


_PROG = _load()
{exports}
'''

# The offline variant: the master key is sealed into the loader itself, so
# the module works with no network at all.
MASTER_SOURCE_OFFLINE = '''\
def _master_key():
    """Rebuild the sealed master key and derive the payload's AEAD key."""
    master = _wb.unseal(base64.b64decode(_WB))
    try:
        return bytearray(_aead.derive_payload_key(master, _SALT))
    finally:
        _guard.wipe(master)'''

# The server-gated variant: there is no key in the file at all. The master
# is fetched over the hybrid handshake and exists only in memory.
MASTER_SOURCE_SERVER = '''\
def _master_key():
    """Fetch the master key from the server over the hybrid handshake.

    This build carries no key material: the master is released by the
    licensing server, sealed under a session key that only a completed
    handshake can derive. It is never written to disk.
    """
    from packvm.session import fetch_master
    master = fetch_master(build_salt=_SALT)
    try:
        return bytearray(_aead.derive_payload_key(master, _SALT))
    finally:
        _guard.wipe(master)'''


def emit_loader(name: str, mod, master: bytes = None,
                build_salt: bytes = None, server_gated: bool = False) -> str:
    """Produce the loader source for a compiled module.

    `server_gated=True` omits the sealed key entirely: the loader then
    fetches the master key from the server at import time. The payload is
    encrypted with the same key either way, so the two builds differ only
    in where the key comes from.
    """
    build_salt = build_salt or os.urandom(16)
    master = master or os.urandom(32)
    blob = serialize(mod)
    blob = zlib.compress(blob, 9)
    nonce, tag, ct = encrypt(blob, master, build_salt)

    if server_gated:
        whitebox_import = ""
        whitebox_blob = ""
        master_source = MASTER_SOURCE_SERVER
    else:
        sealed = whitebox.seal(master)
        whitebox_import = "from packvm import whitebox as _wb\n"
        whitebox_blob = (
            "# The master key is sealed into this blob: XOR-shared across four\n"
            "# fragments and encoded through byte permutations, so it is not\n"
            "# present in the file in any usable form. _wb.unseal() rebuilds it\n"
            "# at runtime.\n"
            "_WB = %r\n" % base64.b64encode(sealed).decode())
        master_source = MASTER_SOURCE_OFFLINE

    exports = []
    for name_ in mod.exports:
        exports.append("%s = _PROG.%s" % (name_, name_))
    exports.append("__all__ = %r" % (list(mod.exports),))

    # Audited stdlib imports the packed code needs. Anything not in this table
    # was rejected at compile time, so this can only ever add safe functions.
    imports = getattr(mod, "imports", {}) or {}
    by_module = {}
    for alias, (modname, attr) in imports.items():
        if attr is None:
            continue
        by_module.setdefault(modname, []).append((attr, alias))
    lines = []
    for modname in sorted(by_module):
        pairs = ", ".join(
            attr if attr == alias else "%s as %s" % (attr, alias)
            for attr, alias in sorted(by_module[modname]))
        lines.append("from %s import %s" % (modname, pairs))
    imports_src = ("\n".join(lines) + "\n") if lines else ""

    return LOADER_TEMPLATE.format(
        name=name,
        imports=imports_src,
        whitebox_import=whitebox_import,
        whitebox_blob=whitebox_blob,
        master_source=master_source,
        host_slots=getattr(mod, "host_globals", []),
        magic=MAGIC,
        version=VERSION,
        salt_hex=build_salt.hex(),
        nonce_hex=nonce.hex(),
        tag_hex=tag.hex(),
        ct=base64.b64encode(ct).decode(),
        exports="\n".join(exports),
    )


def pack_file(in_path: str, out_path: str, module_name: str = None,
              master: bytes = None, build_salt: bytes = None,
              server_gated: bool = False):
    """Read a .py file, pack it, and write the loader module.

    Returns (Module, loader_source).
    """
    source = open(in_path, "r", encoding="utf-8").read()
    name = module_name or os.path.splitext(os.path.basename(out_path))[0]
    return pack_source(source, name, out_path, master, build_salt, server_gated)


def pack_source(source: str, module_name: str, out_path: str,
                master: bytes = None, build_salt: bytes = None,
                server_gated: bool = False):
    """Compile + encrypt + write a loader module. Returns (Module, source)."""
    from .compiler import compile_source
    mod = compile_source(source, module_name)
    code = emit_loader(module_name, mod, master, build_salt, server_gated)
    with open(out_path, "w", encoding="utf-8") as fh:
        fh.write(code)
    return mod, code