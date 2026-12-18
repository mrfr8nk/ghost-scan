
pass
import os
import sys
import time
import json
import base64
import hashlib
import threading
from datetime import datetime
from .core import config_encrypt, config_decrypt, config_hmac, verify_config_hmac, config_is_current, get_device_id, get_hw_fingerprint, run_security_init, start_security_monitor, check_timing_anomaly
CLIENT_BUILD = '1.2.41'
NO_EXPIRY_DATE = '9999-12-31 23:59:59'

class LicenseError(Exception):
    pass

def _looks_like_token(value) -> bool:
    pass
    if not isinstance(value, str):
        return False
    value = value.strip()
    if len(value) != 64:
        return False
    try:
        int(value, 16)
    except ValueError:
        return False
    return True

def _looks_like_timestamp(value) -> bool:
    pass
    if not isinstance(value, str):
        return False
    try:
        datetime.strptime(value.strip(), '%Y-%m-%d %H:%M:%S')
        return True
    except Exception:
        return False

def _parse_expiry(value):
    pass
    if not isinstance(value, str):
        return None
    text = value.strip()
    if not text:
        return None
    for fmt in ('%Y-%m-%d %H:%M:%S', '%Y-%m-%dT%H:%M:%S', '%Y-%m-%d %H:%M:%S.%f', '%Y-%m-%dT%H:%M:%S.%f', '%Y-%m-%d'):
        try:
            return datetime.strptime(text, fmt)
        except ValueError:
            continue
    return None

def _looks_like_expiry(value) -> bool:
    pass
    if not isinstance(value, str):
        return False
    value = value.strip()
    if not value:
        return False
    return value == NO_EXPIRY_DATE or _looks_like_timestamp(value)
POLICY_MAX_GRACE_SECONDS = 366 * 24 * 3600

def _policy_shape_ok(policy) -> bool:
    pass
    if not isinstance(policy, dict):
        return False
    if not _looks_like_timestamp(policy.get('issued_at')):
        return False
    grace = policy.get('grace_seconds')
    if isinstance(grace, bool) or not isinstance(grace, int):
        return False
    if grace < 0 or grace > POLICY_MAX_GRACE_SECONDS:
        return False
    version = policy.get('version')
    if not isinstance(version, str) or not version.strip():
        return False
    return True

class LicenseHandler:

    def __init__(self, config_dir=None):
        self.config_dir = config_dir or self._default_config_dir()
        self.device_id = get_device_id()
        self.hw_fingerprint = self._stable_hw_fingerprint()
        self.config_path = os.path.join(self.config_dir, 'config.enc')
        self.breach_queue_path = os.path.join(self.config_dir, 'breach_queue.json')
        self.lock = threading.Lock()
        self.stop_event = threading.Event()
        self.monitor = None
        self.breach_callback = None
        self._secret = None
        self._key_lost = False
        self.last_server_error = ''
        self.last_server_code = ''
        self.last_server_status = 0

    def _default_config_dir(self):
        if 'SHELL' in os.environ and 'termux' in os.environ.get('PREFIX', ''):
            return os.path.join(os.environ.get('PREFIX', '~'), '..', 'files', 'home', '.v5')
        home = os.path.expanduser('~')
        return os.path.join(home, '.v5')

    def _stable_hw_fingerprint(self):
        pass
        path = os.path.join(self.config_dir, 'hw.fp')
        try:
            with open(path, 'r', encoding='utf-8') as fh:
                saved = fh.read().strip()
            if saved:
                return saved
        except Exception:
            pass
        fp = get_hw_fingerprint()
        try:
            self.ensure_dirs()
            with open(path, 'w', encoding='utf-8') as fh:
                fh.write(fp)
        except Exception:
            pass
        return fp

    def ensure_dirs(self):
        os.makedirs(self.config_dir, exist_ok=True)

    def _device_secret(self) -> bytes:
        pass
        if self._secret is not None:
            return self._secret
        path = os.path.join(self.config_dir, 'device.key')
        data = b''
        try:
            with open(path, 'rb') as f:
                data = f.read()
        except Exception:
            data = b''
        if len(data) > 32:
            data = data[:32]
        if len(data) < 32:
            data = os.urandom(32)
            self._key_lost = True
            try:
                self.ensure_dirs()
                fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 384)
                with os.fdopen(fd, 'wb') as f:
                    f.write(data)
                try:
                    os.chmod(path, 384)
                except Exception:
                    pass
            except Exception:
                pass
        self._secret = data[:32] if len(data) >= 32 else b''
        return self._secret

    def _save_config(self, data: dict):
        pass
        self.ensure_dirs()
        payload = json.dumps(data).encode()
        encrypted = config_encrypt(payload, self.device_id, self.hw_fingerprint, self._device_secret())
        if config_is_current(encrypted):
            blob = encrypted
        else:
            signature = config_hmac(encrypted, self.device_id)
            blob = encrypted + b'|SIG|' + signature
        try:
            with open(self.config_path, 'wb') as f:
                f.write(blob)
        except Exception as e:
            raise LicenseError(f'Failed to save config: {e}')
        self._write_device_info()

    def _load_config(self) -> dict:
        pass
        if not os.path.exists(self.config_path):
            return {}
        legacy = False
        try:
            with open(self.config_path, 'rb') as f:
                content = f.read()
            if b'|SIG|' in content:
                legacy = True
                encrypted, signature = content.split(b'|SIG|', 1)
                if not verify_config_hmac(encrypted, signature, self.device_id):
                    raise LicenseError('Config integrity check failed')
            else:
                encrypted = content
            payload = config_decrypt(encrypted, self.device_id, self.hw_fingerprint, self._device_secret())
            data = json.loads(payload)
        except LicenseError:
            raise
        except Exception as e:
            raise LicenseError(f'Failed to load config: {e}')
        if legacy:
            try:
                self._save_config(data)
            except Exception:
                pass
        return self._repair_signing_state(data)

    def _device_info_path(self):
        return os.path.join(self.config_dir, 'device.info')

    def _write_device_info(self):
        pass
        try:
            self.ensure_dirs()
            with open(self._device_info_path(), 'w', encoding='utf-8') as fh:
                json.dump({'device_id': self.device_id, 'hw_fingerprint': self.hw_fingerprint}, fh)
        except Exception:
            pass

    def _device_changed(self) -> bool:
        pass
        try:
            with open(self._device_info_path(), 'r', encoding='utf-8') as fh:
                info = json.load(fh)
        except Exception:
            return False
        if not isinstance(info, dict):
            return False
        old_id = info.get('device_id') or ''
        old_fp = info.get('hw_fingerprint') or ''
        return bool(old_id and old_id != self.device_id or (old_fp and old_fp != self.hw_fingerprint))

    def is_configured(self) -> bool:
        return os.path.exists(self.config_path)

    def note_degradation(self, reason: str):
        pass
        if not reason:
            return
        if not self.is_configured():
            return
        try:
            cfg = self._load_config()
        except LicenseError:
            return
        if cfg.get('degraded_reason', '') == reason:
            return
        new_cfg = dict(cfg)
        new_cfg['degraded'] = True
        new_cfg['degraded_reason'] = reason
        try:
            self._save_config(new_cfg)
        except Exception:
            pass

    def activate(self, config, use_https=True):
        pass
        server_url = config.get('server_url', '').strip().rstrip('/')
        if not server_url:
            raise LicenseError('Server URL not configured')
        protocol = 'https' if config.get('use_https', True) else 'http'
        port = config.get('port', 8443)
        if server_url.startswith(('http://', 'https://')):
            base = server_url
            default_port = '443' if server_url.startswith('https://') else '80'
            if port and str(port) != default_port and (not base.endswith(f':{port}')):
                base = f'{base}:{port}'
        else:
            base = f'{protocol}://{server_url}:{port}'
        import urllib.request
        import urllib.error
        security_ok, reason = run_security_init(self.device_id)
        if reason:
            self.note_degradation(reason)
        data = json.dumps({'device_id': self.device_id, 'hw_fingerprint': self.hw_fingerprint}).encode()
        req = urllib.request.Request(f'{base}/api/v1/activate', data=data, headers={'Content-Type': 'application/json'}, method='POST')
        try:
            with urllib.request.urlopen(req, timeout=config.get('timeout', 15)) as resp:
                result = json.loads(resp.read().decode())
        except urllib.error.HTTPError as e:
            body = e.read().decode()
            try:
                result = json.loads(body)
            except Exception:
                result = {'error': f'Server error {e.code}'}
            if isinstance(result, dict) and result.get('code'):
                raise LicenseError(self._activation_error(result))
            raise LicenseError(result.get('error', f'HTTP {e.code}'))
        except Exception as e:
            import socket
            host = server_url.split('://')[-1].split('/')[0]
            try:
                socket.getaddrinfo(host.split(':')[0], None)
                dns_status = 'resolves ok'
            except Exception:
                dns_status = 'DNS LOOKUP FAILED (check internet/VPN, or reconnect Wi-Fi)'
            raise LicenseError(f'Connection failed: {e} | tried {req.full_url} | {host}: {dns_status}')
        if not result.get('authorized'):
            raise LicenseError(self._activation_error(result))
        token = result.get('token', '')
        expiry_date_str = result.get('expiry_date', '')
        if not _looks_like_token(token):
            raise LicenseError('Server returned a malformed session token')
        if not _looks_like_expiry(expiry_date_str):
            raise LicenseError('Server returned a malformed licence expiry')
        latest_version = result.get('version', 'v5')
        if latest_version not in ('v5', 'v6'):
            latest_version = 'v5'
        config_to_save = {'device_id': self.device_id, 'hw_fingerprint': self.hw_fingerprint, 'token': token, 'token_expires_at': result.get('expires_at', ''), 'expiry_date': expiry_date_str, 'activated_at': datetime.now().strftime('%Y-%m-%d %H:%M:%S'), 'server': base, 'version': latest_version, 'assigned_version': latest_version}
        if reason:
            config_to_save['degraded'] = True
            config_to_save['degraded_reason'] = reason
        self._save_config(config_to_save)
        return True

    @staticmethod
    def _activation_error(result):
        pass
        code = result.get('code') or ''
        detail = result.get('error') or 'Device not authorized'
        hints = {'not_in_panel': 'This device is not registered yet.\n        Send the DEVICE ID to the owner and ask to activate it.', 'archived': 'This account was DELETED.\n        The owner has to RESTORE it in the admin panel.', 'inactive': 'This account is switched OFF.\n        The owner has to REACTIVATE it in the admin panel.', 'expired': 'This plan has expired.\n        The owner has to renew it in the admin panel.', 'blocked': 'This device is BLOCKED.\n        The owner has to unblock it in the admin panel.'}
        hint = hints.get(code, '')
        if not hint:
            return detail
        return '%s\n        %s' % (detail, hint)

    def _http_json(self, url, headers, method='GET', timeout=10, data=None):
        pass
        import urllib.request
        import urllib.error
        try:
            req = urllib.request.Request(url, headers=headers, method=method, data=data)
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                raw = resp.read().decode()
                code = getattr(resp, 'status', None)
                if not code:
                    try:
                        code = resp.getcode()
                    except Exception:
                        code = 200
                try:
                    return (code, json.loads(raw))
                except Exception:
                    return (code, None)
        except urllib.error.HTTPError as e:
            body = None
            try:
                body = json.loads(e.read().decode())
            except Exception:
                body = None
            return (e.code, body)
        except Exception:
            return (0, None)

    def refresh_session(self, use_https=True, timeout=15):
        pass
        if not self.is_configured():
            return False
        try:
            cfg = self._load_config()
        except LicenseError:
            return False
        token = cfg.get('token', '')
        server = cfg.get('server', '')
        if not token:
            return False
        protocol = 'https' if use_https else 'http'
        host_url = server if server.startswith('http') else f'{protocol}://{server}'
        status, result = self._http_json(f'{host_url}/api/v1/refresh', {'Authorization': f'Bearer {token}', 'X-Device-ID': self.device_id, 'X-HW-Fingerprint': self.hw_fingerprint, 'X-Client-Version': CLIENT_BUILD, 'X-Client-Build': CLIENT_BUILD, 'Content-Type': 'application/json'}, method='POST', timeout=timeout, data=b'{}')
        if status != 200 or not result:
            return False
        new_token = result.get('token', '')
        if not _looks_like_token(new_token):
            return False
        new_cfg = dict(cfg)
        new_cfg['token'] = new_token
        new_cfg['token_expires_at'] = result.get('expires_at', '')
        expiry_date = result.get('expiry_date', '')
        if expiry_date:
            if not _looks_like_expiry(expiry_date):
                return False
            new_cfg['expiry_date'] = expiry_date
        version = result.get('version', '')
        if version in ('v5', 'v6'):
            new_cfg['version'] = version
            new_cfg['assigned_version'] = version
        try:
            self._save_config(new_cfg)
        except Exception:
            return False
        return True

    def _silent_reactivate(self, use_https=True, timeout=15):
        pass
        try:
            cfg = self._load_config()
        except LicenseError:
            return False
        server = cfg.get('server', '')
        if not server:
            return False
        scheme_https = use_https
        host = server
        port = None
        if server.startswith(('http://', 'https://')):
            scheme_https = server.startswith('https://')
            rest = server.split('://', 1)[1].split('/', 1)[0]
            if ':' in rest:
                host, _, port_str = rest.partition(':')
                try:
                    port = int(port_str)
                except ValueError:
                    port = None
            else:
                host = rest
        elif ':' in server:
            host, _, port_str = server.partition(':')
            try:
                port = int(port_str)
            except ValueError:
                port = None
        host = host.strip()
        if not host:
            return False
        if port is None:
            port = 443 if scheme_https else 8443
        keep = {k: cfg.get(k) for k in ('policy_issued_at', 'policy_ok', 'policy_signed', 'policy_verified', 'server_signed', 'signed_evidence', 'signed_verified_at')}
        try:
            self.activate({'server_url': host, 'port': port, 'use_https': scheme_https, 'timeout': timeout}, use_https=scheme_https)
        except Exception:
            return False
        try:
            new_cfg = self._load_config()
            for key, value in keep.items():
                if value is not None:
                    new_cfg[key] = value
            self._save_config(new_cfg)
        except Exception:
            pass
        return True

    def _renew_session(self, use_https=True):
        pass
        if self.refresh_session(use_https):
            return True
        return self._silent_reactivate(use_https)

    def note_server_signed(self, evidence='manifest'):
        pass
        try:
            cfg = self._load_config()
        except LicenseError:
            return False
        if cfg.get('server_signed'):
            return True
        cfg['server_signed'] = True
        cfg['signed_evidence'] = evidence
        try:
            cfg['signed_verified_at'] = datetime.now().strftime('%Y-%m-%d %H:%M:%S')
        except Exception:
            pass
        try:
            self._save_config(cfg)
            return True
        except Exception:
            return False

    def _repair_signing_state(self, data):
        pass
        if not data.get('server_signed'):
            return data
        if data.get('policy_verified') or data.get('signed_evidence'):
            return data
        data.pop('server_signed', None)
        data['signing_state_repaired'] = True
        try:
            self._save_config(data)
        except Exception:
            pass
        return data

    def seen_signed_server(self) -> bool:
        pass
        try:
            cfg = self._load_config()
        except LicenseError:
            return False
        return bool(cfg.get('server_signed'))

    def validate(self):
        pass
        if not self.is_configured():
            return 'not_configured'
        try:
            cfg = self._load_config()
        except LicenseError:
            self._note_unreadable_config()
            return 'device_changed'
        if cfg.get('device_id') != self.device_id:
            return 'device_changed'
        expiry = _parse_expiry(cfg.get('expiry_date', ''))
        if expiry is None:
            self._note_unreadable_config()
            return 'device_changed'
        if datetime.now() > expiry:
            return 'expired'
        if self.monitor is None:
            self.monitor = start_security_monitor(self.stop_event, self.breach_callback)
        if check_timing_anomaly():
            return 'tampered'
        return 'valid'

    def _note_unreadable_config(self):
        pass
        try:
            self.note_degradation('local_config_unreadable')
        except Exception:
            pass

    def needs_reactivation(self) -> bool:
        pass
        if not self.is_configured():
            return False
        try:
            cfg = self._load_config()
        except LicenseError:
            return True
        if not isinstance(cfg, dict):
            return True
        if cfg.get('device_id') != self.device_id:
            return True
        return _parse_expiry(cfg.get('expiry_date', '')) is None

    def get_expiry(self) -> str:
        try:
            cfg = self._load_config()
            return cfg.get('expiry_date', '')
        except Exception:
            return ''

    def get_server_url(self) -> str:
        try:
            cfg = self._load_config()
            return cfg.get('server', '')
        except Exception:
            return ''

    def get_token(self) -> str:
        try:
            cfg = self._load_config()
            return cfg.get('token', '')
        except Exception:
            return ''

    def get_breach_queue_path(self) -> str:
        pass
        return self.breach_queue_path

    def has_pending_breach_report(self) -> bool:
        pass
        return os.path.exists(self.breach_queue_path)

    def flush_pending_breach_queue(self, server_url: str, use_https: bool=True) -> int:
        pass
        from .core import flush_breach_queue
        return flush_breach_queue(server_url, use_https, self.breach_queue_path)

    def get_assigned_version(self) -> str:
        pass
        try:
            cfg = self._load_config()
            version = cfg.get('assigned_version', '') or cfg.get('version', 'v5')
            return version if version in ('v5', 'v6') else 'v5'
        except Exception:
            return 'v5'

    def set_assigned_version(self, version: str):
        pass
        if version not in ('v5', 'v6'):
            return
        try:
            cfg = self._load_config()
        except LicenseError:
            return
        if cfg.get('assigned_version') == version:
            return
        new_cfg = dict(cfg)
        new_cfg['version'] = version
        new_cfg['assigned_version'] = version
        try:
            self._save_config(new_cfg)
        except Exception:
            pass

    def _sync_server_expiry(self, expiry_date):
        pass
        if not expiry_date:
            return
        try:
            cfg = self._load_config()
        except LicenseError:
            return
        if cfg.get('expiry_date') == expiry_date:
            return
        new_cfg = dict(cfg)
        new_cfg['expiry_date'] = expiry_date
        try:
            self._save_config(new_cfg)
        except Exception:
            pass

    def days_remaining(self):
        expiry_str = self.get_expiry()
        if not expiry_str:
            return 0
        try:
            expiry = datetime.strptime(expiry_str, '%Y-%m-%d %H:%M:%S')
            return max(0, (expiry - datetime.now()).days)
        except Exception:
            return 0
    POLICY_MAX_AGE_SECONDS = 7 * 24 * 3600

    def _policy_max_age(self, cfg):
        pass
        if cfg.get('policy_verified'):
            try:
                grace = int(cfg.get('policy_grace_seconds', 0))
            except Exception:
                grace = 0
            if grace > 0:
                return min(grace, POLICY_MAX_GRACE_SECONDS)
        expiry = self._plan_remaining_seconds(cfg)
        if expiry is not None:
            return max(0, min(expiry, POLICY_MAX_GRACE_SECONDS))
        return self.POLICY_MAX_AGE_SECONDS

    def _plan_remaining_seconds(self, cfg):
        pass
        expiry_str = cfg.get('expiry_date', '')
        issued_str = cfg.get('policy_issued_at', '')
        if not expiry_str or not issued_str:
            return None
        try:
            expiry = datetime.strptime(expiry_str, '%Y-%m-%d %H:%M:%S')
            issued = datetime.strptime(issued_str, '%Y-%m-%d %H:%M:%S')
        except Exception:
            return None
        return int((expiry - issued).total_seconds())

    def fetch_policy(self, use_https=True):
        pass
        if not self.is_configured():
            return False
        try:
            cfg = self._load_config()
        except LicenseError:
            return False
        token = cfg.get('token', '')
        server = cfg.get('server', '')
        protocol = 'https' if use_https else 'http'
        host_url = server if server.startswith('http') else f'{protocol}://{server}'
        headers = {'Authorization': f'Bearer {token}', 'X-Device-ID': self.device_id, 'X-HW-Fingerprint': self.hw_fingerprint, 'X-Client-Version': CLIENT_BUILD, 'X-Client-Build': CLIENT_BUILD}
        status, result = self._http_json(f'{host_url}/api/v1/policy', headers, 'GET', 10)
        if status == 401:
            if self._renew_session(use_https):
                try:
                    cfg = self._load_config()
                    headers['Authorization'] = f"Bearer {cfg.get('token', '')}"
                except LicenseError:
                    pass
                status, result = self._http_json(f'{host_url}/api/v1/policy', headers, 'GET', 10)
        if status == 0:
            return None
        if status in (401, 403):
            return False
        if status != 200 or not result:
            return None
        if not result.get('valid'):
            return False
        policy = result.get('policy', {})
        verified, reason = self._verify_policy_response(result)
        signed_mode = bool(cfg.get('server_signed'))
        if not verified and signed_mode:
            self._warn_policy('the server sent an unsigned policy; refusing it')
            return None
        if not verified and result.get('policy_signed'):
            self._warn_policy('the policy signature does not verify; refusing it')
            return None
        if not _policy_shape_ok(policy):
            self._warn_policy('the policy has an unexpected shape; refusing it')
            return None
        new_cfg = dict(cfg)
        new_cfg['policy_issued_at'] = policy.get('issued_at', '')
        new_cfg['policy_verified'] = bool(verified)
        new_cfg['policy_ok'] = True
        new_cfg['policy_signed'] = True
        if verified:
            new_cfg['server_signed'] = True
            new_cfg['signed_evidence'] = 'policy'
            try:
                grace = int(policy.get('grace_seconds', 0))
            except Exception:
                grace = 0
            if grace > 0:
                new_cfg['policy_grace_seconds'] = grace
            else:
                new_cfg.pop('policy_grace_seconds', None)
        else:
            new_cfg.pop('policy_grace_seconds', None)
            if 'offline_unsigned_allowed' in result:
                new_cfg['offline_unsigned_allowed'] = bool(result.get('offline_unsigned_allowed'))
            else:
                new_cfg.pop('offline_unsigned_allowed', None)
        try:
            self._save_config(new_cfg)
        except Exception:
            pass
        return True if policy else None

    @staticmethod
    def _verify_policy_response(result):
        pass
        try:
            from security.policy_verify import verify_policy_response
        except ImportError:
            try:
                from client.security.policy_verify import verify_policy_response
            except ImportError:
                return (False, 'policy verification is unavailable on this device')
        try:
            return verify_policy_response(result)
        except Exception:
            return (False, 'policy verification failed')

    @staticmethod
    def _warn_policy(message):
        pass
        try:
            import sys
            sys.stderr.write('  [!] policy rejected: %s\n' % message)
            sys.stderr.flush()
        except Exception:
            pass

    def has_fresh_policy(self, max_age_seconds=None, require_verified=False):
        pass
        if not self.is_configured():
            return False
        try:
            cfg = self._load_config()
        except LicenseError:
            return False
        if not (cfg.get('policy_ok') or cfg.get('policy_signed')):
            return False
        if require_verified:
            if not cfg.get('policy_verified'):
                if not cfg.get('offline_unsigned_allowed', True):
                    return False
        if cfg.get('server_signed') and (not cfg.get('policy_verified')):
            return False
        issued_str = cfg.get('policy_issued_at', '')
        if not issued_str:
            return False
        try:
            issued = datetime.strptime(issued_str, '%Y-%m-%d %H:%M:%S')
        except Exception:
            return False
        max_age = max_age_seconds if max_age_seconds is not None else self._policy_max_age(cfg)
        return (datetime.now() - issued).total_seconds() <= max_age

    def engine_allowed(self, live_ok=False, policy_ok=False):
        pass
        if live_ok:
            return (True, 'live')
        if self.has_fresh_policy(require_verified=True):
            try:
                cfg = self._load_config()
                real = bool(cfg.get('policy_verified'))
            except Exception:
                real = False
            return (True, 'signed' if real else 'unsigned_allowed')
        try:
            cfg = self._load_config()
        except LicenseError:
            cfg = {}
        legacy_allowed = bool(cfg.get('offline_unsigned_allowed', True))
        if legacy_allowed and self.validate() == 'valid':
            return (True, 'local_activation')
        return (False, 'no_proof')

    def offline_block_reason(self):
        pass
        if not self.is_configured():
            return ''
        try:
            cfg = self._load_config()
        except LicenseError:
            return ''
        if cfg.get('policy_verified'):
            issued = cfg.get('policy_issued_at', '')
            return 'the signed policy expired (%s); the device must connect again' % issued if issued else 'the signed policy expired; the device must connect again'
        if cfg.get('server_signed'):
            return 'the server is signed but this device has no verified policy cached; it must connect again'
        return 'this deployment does not sign the offline policy, so the client has no proof to run with while offline; the server needs V5_UPDATE_SIGNING_KEY (or, for the older behaviour, V5_ALLOW_UNSIGNED_OFFLINE=1)'

    def heartbeat(self, use_https=True):
        pass
        if not self.is_configured():
            return False
        cfg = None
        try:
            cfg = self._load_config()
        except LicenseError:
            return False
        token = cfg.get('token', '')
        server = cfg.get('server', '')
        protocol = 'https' if use_https else 'http'
        host_url = server if server.startswith('http') else f'{protocol}://{server}'
        headers = {'Authorization': f'Bearer {token}', 'X-Device-ID': self.device_id, 'X-HW-Fingerprint': self.hw_fingerprint, 'X-Client-Build': CLIENT_BUILD, 'Content-Type': 'application/json'}
        status, result = self._http_json(f'{host_url}/api/v1/heartbeat', headers, 'GET', 8)
        if status == 401:
            if self._renew_session(use_https):
                try:
                    cfg = self._load_config()
                    headers['Authorization'] = f"Bearer {cfg.get('token', '')}"
                except LicenseError:
                    pass
                status, result = self._http_json(f'{host_url}/api/v1/heartbeat', headers, 'GET', 8)
        self.last_server_status = status
        self.last_server_error = ''
        self.last_server_code = ''
        if isinstance(result, dict):
            self.last_server_error = str(result.get('error') or '')
            self.last_server_code = str(result.get('code') or '')
        if status == 0:
            return None
        if status in (401, 403):
            return False
        if status != 200 or not result:
            return None
        valid = result.get('valid')
        if not isinstance(valid, bool):
            return None
        if valid:
            expiry = result.get('expiry_date')
            if expiry and _looks_like_expiry(expiry):
                self.set_assigned_version(result.get('version'))
                self._sync_server_expiry(expiry)
            else:
                self.set_assigned_version(result.get('version'))
            return True
        return False
