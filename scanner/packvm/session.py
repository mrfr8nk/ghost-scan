"""
packvm.session - client side of the server-gated payload session.

This is the "server-gated" mode of the protection scheme, and it is
**off by default**. In the default build the payload key is sealed into the
loader and everything works with no network at all. In the server-gated
build the loader carries no key at all: it runs a hybrid handshake
(packvm/kex.py) against the licensing server, and the server releases the
master key sealed under the session key that only the two of them can
derive.

What that buys: the payload key is not in the wheel, so extracting it from
the shipped files is impossible - there is nothing to extract. What it
costs: the scanner needs the server to start. That trade is why the mode
is opt-in and off by default; the existing build keeps working offline.

The credentials come from the client's own saved activation
(`security/license.py`), which already holds the server URL, the device id
and the session token. Nothing new is stored, and no part of the licensing
model changes: the server applies exactly the same token and device checks
it applies to every other request.
"""
import base64
import json
import os

from . import kex
from .aead import AeadError

__all__ = ["SessionError", "credentials", "fetch_master"]

DEFAULT_TIMEOUT = 20
MAX_ATTEMPTS = 2


class SessionError(Exception):
    """Raised when the payload session cannot be established."""


# The licence handler is built once and reused: constructing it derives a
# hardware fingerprint, which is not free.
_UNSET = object()
_HANDLER_CACHE = _UNSET


# ---------------------------------------------------------------- credentials
def _license_handler():
    """The client's licence handler, or None when it is not importable."""
    for module in ("security.license", "client.security.license"):
        try:
            mod = __import__(module, fromlist=["LicenseHandler"])
        except Exception:
            continue
        try:
            return mod.LicenseHandler()
        except Exception:
            return None
    return None


def credentials():
    """
    The (server_url, device_id, token) to use for the session.

    Environment variables win, so a test or a custom deployment can point
    the client somewhere else without touching the saved activation.
    """
    return _config()["credentials"]


def _config():
    """
    Everything the session needs, gathered once.

    The licence handler is constructed at most once per process: building
    it derives a hardware fingerprint, which is not free.
    """
    global _HANDLER_CACHE
    url = os.environ.get("PACKVM_SERVER_URL", "").strip()
    device = os.environ.get("PACKVM_DEVICE_ID", "").strip()
    token = os.environ.get("PACKVM_TOKEN", "").strip()
    fingerprint = ""

    if not (url and device and token):
        if _HANDLER_CACHE is _UNSET:
            _HANDLER_CACHE = _license_handler()
        handler = _HANDLER_CACHE
        if handler is not None:
            try:
                url = url or handler.get_server_url()
                device = device or getattr(handler, "device_id", "")
                token = token or handler.get_token()
                fingerprint = getattr(handler, "hw_fingerprint", "") or ""
            except Exception:
                pass

    return {"credentials": (url, device, token),
            "hw_fingerprint": fingerprint}


def _hw_fingerprint():
    return _config()["hw_fingerprint"]


# ---------------------------------------------------------------- request
def _endpoint(server_url: str) -> str:
    base = server_url.strip().rstrip("/")
    if not base:
        raise SessionError("no server URL is configured")
    if not base.startswith(("http://", "https://")):
        base = "https://" + base
    return base + "/api/v1/payload-session"


def _post(url: str, payload: dict, headers: dict, timeout: int) -> dict:
    import urllib.error
    import urllib.request

    body = json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(url, data=body, headers=headers,
                                 method="POST")
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read()
    except urllib.error.HTTPError as exc:
        detail = ""
        try:
            detail = exc.read().decode("utf-8", "replace")[:300]
        except Exception:
            pass
        raise SessionError("server refused the session (HTTP %s) %s"
                           % (exc.code, detail))
    except Exception as exc:
        raise SessionError("could not reach the server: %s" % exc)
    try:
        return json.loads(raw.decode("utf-8"))
    except Exception as exc:
        raise SessionError("malformed server response: %s" % exc)


def _b64(value, label):
    try:
        return base64.b64decode(value, validate=True)
    except Exception:
        raise SessionError("malformed %s in the server response" % label)


def fetch_master(server_url: str = None, device_id: str = None,
                 token: str = None, timeout: int = DEFAULT_TIMEOUT,
                 build_salt: bytes = None, attempts: int = MAX_ATTEMPTS):
    """
    Run the handshake and return the payload's master key.

    The key exists only in this process, only for as long as it takes to
    derive the payload's AEAD key, and is wiped by the caller.

    Raises SessionError if the session cannot be established.
    """
    if server_url is None or device_id is None or token is None:
        url, dev, tok = credentials()
        server_url = server_url or url
        device_id = device_id or dev
        token = token or tok
    if not server_url:
        raise SessionError("no server URL is configured")
    if not device_id:
        raise SessionError("no device id is available")
    if not token:
        raise SessionError("no session token is available - activate first")

    endpoint = _endpoint(server_url)
    headers = {
        "Content-Type": "application/json",
        "Authorization": "Bearer " + token,
        "X-Device-ID": device_id,
    }
    fingerprint = _hw_fingerprint()
    if fingerprint:
        headers["X-HW-Fingerprint"] = fingerprint

    last_error = None
    for _ in range(max(1, attempts)):
        try:
            return _fetch_master_once(endpoint, device_id, headers, timeout,
                                       build_salt)
        except SessionError as exc:
            last_error = exc
    raise last_error


def _fetch_master_once(endpoint, device_id, headers, timeout, build_salt):
    hello, state = kex.client_hello()
    payload = {"hello": base64.b64encode(hello).decode("ascii"),
               "device_id": device_id}
    if build_salt:
        payload["salt"] = build_salt.hex()

    result = _post(endpoint, payload, headers, timeout)
    if not result.get("ok"):
        raise SessionError(result.get("error") or "the server refused")

    server_hello = _b64(result.get("hello", ""), "server hello")
    session = state.finish(server_hello)

    # Key confirmation: the server proves it holds the escrow half by
    # MACing the transcript. A party that only relayed the handshake
    # cannot produce this.
    finished = _b64(result.get("finished", ""), "confirmation tag")
    if not session.verify_finished(finished, "server"):
        raise SessionError("the server failed key confirmation")

    nonce = _b64(result.get("nonce", ""), "nonce")
    tag = _b64(result.get("tag", ""), "tag")
    blob = _b64(result.get("blob", ""), "blob")
    try:
        return kex.open_master(session.session_key, nonce, tag, blob,
                                session.transcript)
    except AeadError:
        raise SessionError("the sealed key could not be opened")
