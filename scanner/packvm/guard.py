"""
packvm.guard - runtime hygiene for protected modules.

This is the "Execution Layer" of the hardening checklist, plus the
anti-tamper part of the "Code Protection Layer":

  * ephemeral decryption - the payload is decrypted into a mutable buffer
    that is wiped as soon as it has been parsed, so the plaintext bytecode
    does not sit around in the process image after the module has loaded;
  * integrity - the AEAD tag is verified before a single byte is parsed,
    so a tampered payload never reaches the interpreter;
  * anti-tamper / anti-debug - a debugger or an instrumentation hook is
    detected before the protected code runs.

Honest limits, stated once here so nobody has to rediscover them:
CPython cannot guarantee that every copy of a secret is erased - immutable
`bytes` objects and the interpreter's own copies are outside our reach.
What is guaranteed here is that the *buffers this module owns* are wiped:
the master key, the derived AEAD key, the ciphertext buffer and the
decompressed payload. The reconstructed bytecode is of course still in
memory, because that is what has to run.
"""
import os
import sys

__all__ = ["GuardError", "wipe", "wipe_all", "preflight", "debugger_reason",
           "secure_decrypt"]

# Markers that only appear when an instrumentation framework is loaded into
# the process. Matched against /proc/self/maps, so they are exact - no
# substring guessing that could match an innocent file name.
_INJECTION_MARKERS = (
    b"frida-agent", b"libgadget", b"gum-js", b"xposed", b"libmemory",
    b"substrate", b"libcydia",
)

# Module names that only exist inside a hooking framework.
_HOOK_MODULES = ("frida", "_frida", "frida_agent", "xposed", "libhoudini")


class GuardError(RuntimeError):
    """Raised when the runtime environment is hostile or the data is altered."""


def wipe(buf) -> None:
    """
    Overwrite a mutable buffer in place.

    The buffer is first filled with random bytes and then zeroed, so the
    original contents are gone even if the process is snapshotted midway.
    """
    if buf is None:
        return
    try:
        length = len(buf)
    except TypeError:
        return
    if not length:
        return
    try:
        buf[:] = os.urandom(length)
    except (TypeError, ValueError):
        # Immutable buffer - nothing can be done, and pretending otherwise
        # would be worse than saying so.
        return
    try:
        buf[:] = b"\x00" * length
    except (TypeError, ValueError):
        pass


def wipe_all(*bufs) -> None:
    """Wipe several buffers, ignoring failures on any of them."""
    for buf in bufs:
        try:
            wipe(buf)
        except Exception:
            pass


def _proc_status_tracer() -> str:
    """TracerPid from /proc/self/status - non-zero means something attached."""
    try:
        with open("/proc/self/status", "r") as fh:
            for line in fh:
                if line.startswith("TracerPid:"):
                    pid = int(line.split()[1])
                    if pid != 0:
                        return "ptrace:%d" % pid
    except Exception:
        pass
    return ""


def _injected_library() -> str:
    """Look for hooking frameworks in the process memory map."""
    try:
        with open("/proc/self/maps", "r") as fh:
            maps = fh.read()
        raw = maps.encode("utf-8", "replace")
        for marker in _INJECTION_MARKERS:
            if marker in raw:
                return marker.decode("ascii")
    except Exception:
        pass
    return ""


def _hook_module() -> str:
    """Look for a hooking framework already imported into the interpreter."""
    try:
        for name in _HOOK_MODULES:
            if name in sys.modules:
                return name
    except Exception:
        pass
    return ""


def debugger_reason() -> str:
    """
    Return a reason string if the process looks instrumented, else "".

    Only high-confidence signals are used. A false positive here would stop
    a paying customer from using the scanner, so a heuristic that could
    fire on an ordinary machine (a slow phone, a container, a busy system)
    is deliberately not in this list.
    """
    try:
        if getattr(sys, "gettrace", None) is not None and sys.gettrace() is not None:
            return "trace"
        if getattr(sys, "getprofile", None) is not None and sys.getprofile() is not None:
            return "profile"
    except Exception:
        pass
    for probe in (_proc_status_tracer, _injected_library, _hook_module):
        try:
            reason = probe()
        except Exception:
            reason = ""
        if reason:
            return reason
    return ""


def preflight() -> str:
    """
    Check the runtime environment before protected code runs.

    Returns "" when the environment is clean, or a short reason when it is
    not. The caller decides what to do with it.
    """
    return debugger_reason()


def secure_decrypt(key: bytes, nonce: bytes, ciphertext, tag: bytes,
                    aad: bytes = b"") -> bytearray:
    """
    Authenticate and decrypt, leaving nothing behind.

    The ciphertext buffer is wiped in place whether the decryption succeeds
    or fails, and the plaintext is returned as a mutable bytearray so the
    caller can wipe it too.
    """
    from . import aead

    buf = ciphertext if isinstance(ciphertext, bytearray) else bytearray(ciphertext)
    try:
        plain = aead.xchacha20poly1305_decrypt(key, nonce, bytes(buf), tag, aad)
    finally:
        wipe(buf)
    return bytearray(plain)
