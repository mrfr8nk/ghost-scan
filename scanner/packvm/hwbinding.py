"""
packvm.hwbinding - optional hardware-bound split key.

This is the "Hardware Layer" of the 2026 hardening checklist, and it is
deliberately the weakest of the guarantees in this package. Read this
before relying on it.

What it actually provides:

  * A **split key**. A master key is split into an escrow half and a
    device half. The escrow half lives on the server; the device half is
    derived on the device from a device-bound secret that never leaves
    it. The payload key is the HKDF of both halves, so neither a stolen
    server nor a stolen device file is enough on its own.

  * A **provider** abstraction. On a phone with an Android Keystore the
    device secret can live in hardware. Everywhere else it is derived
    from a stable device identifier, which is *not* the same thing: it
    stops someone copying a config file to another machine, and it stops
    nothing else.

What it does not provide:

  * It is **not** a TEE attestation. There is no remote attestation, no
    measurement chain, no proof that the code running is the code that was
    signed. Anyone with code execution on the device can call the same
    functions and get the same secret.
  * It is **not** DRM. It does not stop a determined attacker who owns the
    device.

The honest summary: this raises the cost of the "attacker steals the
server" and "attacker copies the install directory" cases. It does not
stop an attacker who has the device in hand.

Two rules this module follows without exception:

  1. **It never locks a user out.** If no device secret can be produced,
     the caller gets `None` and is expected to fall back to the unbound
     mode. A user whose phone lost a keystore entry keeps working.
  2. **It never invents a secret.** If the device identifier cannot be
     read, the result is "unavailable", not "some other value". A
     constant fallback would be a constant key.
"""
import hashlib
import hmac
import os
import platform
import subprocess

from .aead import hkdf

__all__ = [
    "HwbindingError", "device_secret", "split_key", "combine_halves",
    "device_binding_id", "available",
]

_ESCROW_LABEL = b"packvm/hwbinding/escrow/v1"
_DEVICE_LABEL = b"packvm/hwbinding/device/v1"
_COMBINE_LABEL = b"packvm/hwbinding/combine/v1"

# The secret is derived from the device identity with this label so that a
# different purpose can never reuse the same derivation.
_DEVICE_SECRET_LABEL = b"packvm/hwbinding/device-secret/v1"


class HwbindingError(Exception):
    """Raised when a hardware binding operation cannot be performed."""


# ---------------------------------------------------------------- identity
def _android_id():
    """The Android Settings.Secure.ANDROID_ID, if this is Android."""
    if platform.system().lower() != "android":
        return None
    # `adb shell settings get secure android_id` is the only way to read it
    # without a JNI dependency, and it is not available on the device
    # itself. On a real device this path stays unused: the caller supplies
    # the value from the app's own API instead.
    return None


def _linux_machine_id():
    """/etc/machine-id on Linux (and on Termux, where it is per-install)."""
    for path in ("/etc/machine-id", "/var/lib/dbus/machine-id"):
        try:
            with open(path, "r") as fh:
                value = fh.read().strip()
            if value:
                return value.encode("utf-8")
        except OSError:
            continue
    return None


def _windows_machine_guid():
    """The Windows MachineGuid from the registry."""
    if platform.system().lower() != "windows":
        return None
    try:
        import winreg
    except ImportError:
        return None
    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE,
                             r"SOFTWARE\Microsoft\Cryptography") as key:
            value, _ = winreg.QueryValueEx(key, "MachineGuid")
        return value.encode("utf-8")
    except OSError:
        return None


def _mac_machine_id():
    """IOPlatformUUID on macOS."""
    if platform.system().lower() != "darwin":
        return None
    try:
        out = subprocess.run(
            ["ioreg", "-rd1", "-c", "IOPlatformExpertDevice"],
            capture_output=True, timeout=5)
    except (OSError, subprocess.SubprocessError):
        return None
    for line in out.stdout.decode("utf-8", "replace").splitlines():
        if "IOPlatformUUID" in line and '"' in line:
            value = line.split('"')[3] if len(line.split('"')) > 3 else ""
            if value:
                return value.encode("utf-8")
    return None


def _raw_identity():
    """The raw device identifier, or None when it cannot be read."""
    for probe in (_android_id, _linux_machine_id, _windows_machine_guid,
                  _mac_machine_id):
        try:
            value = probe()
        except Exception:
            value = None
        if value:
            return value
    return None


def device_binding_id() -> bytes:
    """
    A stable, non-secret identifier for this device.

    Raises HwbindingError when no identifier can be read. Callers should
    treat that as "hardware binding unavailable", not as a failure.
    """
    raw = _raw_identity()
    if not raw:
        raise HwbindingError("no device identifier is available")
    return hashlib.sha256(_DEVICE_SECRET_LABEL + raw).digest()


def device_secret(extra: bytes = None) -> bytes:
    """
    The device-bound secret, or None when none can be produced.

    `extra` is optional additional entropy - a per-install random value
    stored alongside the client configuration. Mixing it in means the
    secret changes if the install is re-created, which is what stops a
    copied configuration file from producing the same secret on another
    machine.
    """
    raw = _raw_identity()
    if not raw:
        return None
    material = raw if extra is None else raw + b"\x00" + bytes(extra)
    return hashlib.sha256(_DEVICE_SECRET_LABEL + b"secret/v1"
                          + material).digest()


def available() -> bool:
    """True when a device secret can be produced on this machine."""
    return _raw_identity() is not None


# ---------------------------------------------------------------- split key
def split_key(master: bytes, secret: bytes = None) -> tuple:
    """
    Split a master key into an escrow half and a device half.

    Returns (escrow_half, device_half).

    The escrow half is what goes to the server. The device half stays on
    the device and is recomputed from the device secret when the payload
    is needed, so it is never stored.

    Both halves are HMACs of the master under different labels, keyed by
    the device secret. The device half is therefore useless without the
    device, and the escrow half is useless without the device: an
    attacker holding only the server's copy still cannot derive the
    master.

    If no device secret is available, `secret` may be passed explicitly
    (for example one derived inside a hardware keystore). If neither is
    available the function raises HwbindingError, and the caller is
    expected to fall back to the unbound mode.
    """
    if len(master) < 16:
        raise HwbindingError("master key is too short to split")
    if secret is None:
        secret = device_secret()
    if not secret:
        raise HwbindingError(
            "no device secret is available; hardware binding is unavailable")
    secret = bytes(secret)
    escrow = hmac.new(secret, _ESCROW_LABEL + bytes(master),
                      hashlib.sha256).digest()
    device = hmac.new(secret, _DEVICE_LABEL + bytes(master),
                      hashlib.sha256).digest()
    return escrow, device


def combine_halves(escrow_half: bytes, device_half: bytes,
                   context: bytes = b"") -> bytes:
    """
    Recombine the two halves into the key that protects the payload.

    `context` binds the result to a purpose - the build salt, the device
    id, the session - so the same halves cannot be reused for a different
    key.
    """
    if not escrow_half or not device_half:
        raise HwbindingError("both halves are required")
    ikm = bytes(escrow_half) + bytes(device_half)
    salt = hashlib.sha256(bytes(context)).digest() if context else b"\x00" * 32
    return hkdf(ikm, salt, _COMBINE_LABEL, 32)


def escrow_for_device(master: bytes, device_id: bytes,
                       secret: bytes = None) -> bytes:
    """
    The value the server stores for one device.

    The device id is mixed in so two devices with the same master never
    share an escrow half, and so a server-side database of escrow halves
    does not become a database of master keys.
    """
    escrow, _ = split_key(master, secret)
    return hmac.new(bytes(device_id), _ESCROW_LABEL + escrow,
                    hashlib.sha256).digest()


def device_half_for_device(master: bytes, device_id: bytes,
                           secret: bytes = None) -> bytes:
    """
    The value the device recomputes to pair with the server's escrow half.
    """
    _, device = split_key(master, secret)
    return hmac.new(bytes(device_id), _DEVICE_LABEL + device,
                    hashlib.sha256).digest()


def random_install_salt() -> bytes:
    """A per-install random value to mix into the device secret."""
    return os.urandom(32)
