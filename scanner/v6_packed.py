"""Protected module v6_packed - packvm loader. Do not edit."""
import base64, zlib
from packvm import aead as _aead
from packvm import guard as _guard
from packvm import whitebox as _wb
from urllib.parse import urlparse

_MAGIC = b'PKVM'
_VERSION = 3
_SALT = bytes.fromhex('5f4e532bd1cb22ca5c8ac2a799c1232a')
_NONCE = bytes.fromhex('c2c44ba1d619b01b3c6798a89cd4836151685725f5c0bd71')
_TAG = bytes.fromhex('39a4a8ec1fd1a2d3e727207259c985d3')
_CT = 'WsquooSM4kyYE94TVDoPzUcQyJ1QCzt0YJUJKw8Pmj1IBKmqeCxWRx3j76skmMBNCUIY/RqYqiLJFJP78g9j68j9rqEEmCBms4hDz/29TIi0pDiksM5T4b291v+WaVB/pBY0gSP0EXoOl06WRi7RAK6q7VEyWDyCV2TVqn5RuY97XJ6RpfQ4FTLStwq139k0cfo/27bhgoqALUEZ3VNfmxYTdOo8OGd7VGfGywj2wZ89aKyZGEh0/JEs14UuNbJPn+OYOCR+CjLjs0+c2OqSPiPlKE4vrcHi881xWzOiVmjP8u1vEdVqmiXuOK+T9qO6tYYVnvqvZQz8+B82DtIuJ3jHVp/q/wJRtmPo+xu2WBBZjdFtHmtOmtFni2AeJurVK7Zvi9Nym1arXiMl2noXYeaYpolYRQlN0qYfWbK6aofJG9p0P9r4INJv9RGks/PdgSk3ohhzv1gFz1npg3vRLk8e7xGkbcj8nMqL9AcuSmxFu8UMQbBBr/JXsS5ZOtTbvB440LhWj1KvCe3LV5/R+k2H4van53/77IKvzSllK7/wPQJhan3/SmFJb+g7CelkMNXM8Tp/F+SqzDC8lmG/gnbUa4oQi1evrLjW1dKjM5nBJ/398L//MZzb81Jm4vfNqJj+g3zYekPZXKEuFpuTAKks5PzyFs6JJ3J23kxIVxvq1Mt92UpzDTTkQulLiMqDdn/bYWzIuitqwPdm43M8LFtqTauB1i9R9bdyTbPoVf9fQ4GrdbC1mAdiyLnTo6ZoaMlTZ1USeX5k6KuMfNI1ydUoBNG9SxJE/+teR9/kfIWIfRoiE4ygnRqxxmkxntGOC+dwm+gxJliujzupirFRpK4n6nDHZyW8wtGu36annEvQlQgZod/8Myx9UaKoY2yat6d7kT/8xyHufynz65O8mfbDpv2gZ+J6+ysauJgp6Frt/94a7ytrUK8ktf+gGNlvUwpn7kGzBhU4olJLZVWYUDfETK3d83jO+UAloCF//OnG79We7JIxIsEwNy1HtExoXTllgR1T8+oSksy1dNMGefoFKyxWlOxhUtWhGaUpQnWMSiKhzLK1OnBbhXOnY0U7Y7DXuGt+BMgDQ2F5gdrVO+RrJdLvWP/x6kPn5aCYmuh8dH1fyJEZMAtcj7ww7cdOzNu/SM8lPu/0GBk9PhH3l5Q+3pA1H/jG1fy3tsqlraSM+ZnU+YcwGSDYllShG+XCCm50GdeieCEdECKV05fagn2asSOgo7SmXu1+5nZWrsoB2gQ0IeUin8CY4mS/WUbJUpekTJpt63DjgYrc6SoNe8jPH4UgwJniX5FqePGqLqcF08/OAmAd8RtOt9SHH+pEAXIv4Q/jgyc9/I9eoDKO9hRGhtb0aeJcFYZhsNyt7+IAN7705sKSJXrxPhhKk4eGyqmRMRLIpu7PwatUnMUlNwIKsJunApOBj2ATnxiKzZLK4EY2xJkiEgNHWcDgUkIIFEF96SOt7aIjwPD639M0Q4TlEQ0OV9dy8VpMhNFvFKRblKdY3ed0Xtf4of3RuhfLVNExihhBibVMwhMbMFZYe6alNC7FBlJxjmIeB6VF7Ym1vqRUgypNYWpR7clX0AeToBxwqQnc28ItQHFGpdXFYFLze6v+RdHqB4CKPk5LJzu5Ut43wolM/ujz65Yp3TeNtzTvexAC8Ah5HVc1byFzqc2c3qny9T+UqaO9bLTxpW7JzSiwH79g31KA1ISeTgr9pw/lobKfEYggk97yqqp5dSp/VklZ+0PssiEvkEMTRU8li8eSKIw='
# The master key is sealed into this blob: XOR-shared across four
# fragments and encoded through byte permutations, so it is not
# present in the file in any usable form. _wb.unseal() rebuilds it
# at runtime.
_WB = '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'


def _master_key():
    """Rebuild the sealed master key and derive the payload's AEAD key."""
    master = _wb.unseal(base64.b64decode(_WB))
    try:
        return bytearray(_aead.derive_payload_key(master, _SALT))
    finally:
        _guard.wipe(master)

def _unpack(mod):
    from packvm.vm import run
    return run(mod, globals())


_HOST_SLOTS = set(['_TLDE_OK', '_tld_extract'])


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
        raise RuntimeError("protected module v6_packed refused to load: %s" % reason)
    try:
        return _unpack(_decrypt())
    except Exception as e:
        raise RuntimeError("protected module v6_packed failed to load: %s" % e)


_PROG = _load()
_to_registrable = _PROG._to_registrable
thc_normalize_domain = _PROG.thc_normalize_domain
thc_is_valid_input_domain = _PROG.thc_is_valid_input_domain
thc_clean_sub = _PROG.thc_clean_sub
thc_collapse_to_registrable = _PROG.thc_collapse_to_registrable
__all__ = ['_to_registrable', 'thc_normalize_domain', 'thc_is_valid_input_domain', 'thc_clean_sub', 'thc_collapse_to_registrable']
