
pass
import json
UPDATE_SIGNING_PUBKEY = '33d58db7b7f24a03b049bee0794b2f206556fdff69b528b86c1fd577e4324b77'
UPDATE_SIGNING_BACKUP_PUBKEY = ''
UPDATE_SIGNING_REQUIRED = True
SIGNED_FIELDS = ('enabled', 'interval_hours', 'max_bytes', 'channel', 'installed_version', 'channels', 'target', 'update_available', 'forced')
SIG_ALG = 'ed25519'

def canonical_manifest_bytes(body, fields=None):
    pass
    fields = fields or SIGNED_FIELDS
    subset = {}
    for name in fields:
        if name in body:
            subset[name] = body[name]
    return json.dumps(subset, sort_keys=True, separators=(',', ':'), ensure_ascii=True).encode('utf-8')

def _verifier():
    pass
    try:
        from packvm.ed25519 import verify
        return verify
    except Exception:
        pass
    try:
        from tools.packvm.ed25519 import verify
        return verify
    except Exception:
        return None

def _pinned_keys():
    pass
    keys = []
    for raw in (UPDATE_SIGNING_PUBKEY, UPDATE_SIGNING_BACKUP_PUBKEY):
        raw = (raw or '').strip()
        if not raw:
            continue
        try:
            data = bytes.fromhex(raw)
        except ValueError:
            continue
        if len(data) == 32:
            keys.append(data)
    return keys

def has_pinned_key():
    pass
    return bool(_pinned_keys())

def verify_detached(payload, signature_hex, alg=SIG_ALG):
    pass
    keys = _pinned_keys()
    if not keys:
        return (False, 'no server key is baked into this build')
    if not signature_hex:
        return (False, 'not signed')
    if (alg or SIG_ALG).lower() != SIG_ALG:
        return (False, 'unsupported signature algorithm: %s' % alg)
    try:
        sig = bytes.fromhex(str(signature_hex).strip())
    except ValueError:
        return (False, 'signature is not hex')
    if len(sig) != 64:
        return (False, 'signature has the wrong length')
    verify = _verifier()
    if verify is None:
        return (False, 'signature verification is unavailable on this device')
    for key in keys:
        try:
            if verify(key, payload, sig):
                return (True, '')
        except Exception:
            continue
    return (False, 'signature does not match the pinned server key')

def verify_manifest(body):
    pass
    if not isinstance(body, dict):
        return (False, 'manifest is not an object')
    keys = _pinned_keys()
    if not keys:
        if UPDATE_SIGNING_REQUIRED:
            return (False, 'no update-signing key is baked into this build')
        return (True, 'no key baked in and unsigned updates are allowed')
    signature = body.get('signature') or ''
    if not signature:
        if UPDATE_SIGNING_REQUIRED:
            return (False, 'manifest is not signed')
        return (True, 'manifest is not signed but unsigned updates are allowed')
    alg = (body.get('sig_alg') or SIG_ALG).lower()
    if alg != SIG_ALG:
        return (False, 'unsupported signature algorithm: %s' % alg)
    try:
        sig = bytes.fromhex(str(signature).strip())
    except ValueError:
        return (False, 'signature is not hex')
    if len(sig) != 64:
        return (False, 'signature has the wrong length')
    verify = _verifier()
    if verify is None:
        return (False, 'signature verification is unavailable on this device')
    payload = canonical_manifest_bytes(body)
    for key in keys:
        try:
            if verify(key, payload, sig):
                return (True, '')
        except Exception:
            continue
    return (False, 'signature does not match the pinned update key')
