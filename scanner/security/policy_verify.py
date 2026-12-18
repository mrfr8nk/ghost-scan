
pass
import json
POLICY_SIGNED_FIELDS = ('issued_at', 'grace_seconds', 'version')
SIG_ALG = 'ed25519'

def _verifier_api():
    pass
    try:
        from security import update_verify
        return update_verify
    except ImportError:
        pass
    try:
        from client.security import update_verify
        return update_verify
    except ImportError:
        return None

def canonical_policy_bytes(policy, fields=None):
    pass
    fields = fields or POLICY_SIGNED_FIELDS
    subset = {}
    if isinstance(policy, dict):
        for name in fields:
            if name in policy:
                subset[name] = policy[name]
    return json.dumps(subset, sort_keys=True, separators=(',', ':'), ensure_ascii=True).encode('utf-8')

def verify_policy(policy, signature_hex, alg=None):
    pass
    if not isinstance(policy, dict) or not policy:
        return (False, 'no policy in the response')
    api = _verifier_api()
    if api is None:
        return (False, 'signature verification is unavailable on this device')
    payload = canonical_policy_bytes(policy)
    return api.verify_detached(payload, signature_hex, alg or SIG_ALG)

def verify_policy_response(result):
    pass
    if not isinstance(result, dict):
        return (False, 'response is not an object')
    policy = result.get('policy')
    if not policy:
        return (False, 'no policy in the response')
    signature = result.get('policy_sig') or ''
    if not signature:
        return (False, 'the server did not sign the policy')
    return verify_policy(policy, signature, result.get('policy_sig_alg'))
