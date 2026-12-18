
pass
import json
import os
import subprocess
import sys
import tempfile
import time
__all__ = ['maybe_auto_update', 'check_and_install', 'is_disabled', 'verify_manifest', 'set_progress', 'NullProgress']

class NullProgress:
    pass

    def step(self, text):
        pass

    def done(self, text):
        pass

    def download(self, done, total):
        pass

    def outcome(self, name, text=''):
        pass

    def finish(self):
        pass
_progress = NullProgress()

def set_progress(reporter):
    pass
    global _progress
    _progress = reporter or NullProgress()
    return _progress

def verify_manifest(manifest):
    pass
    try:
        try:
            from security.update_verify import verify_manifest as _verify
        except ImportError:
            from client.security.update_verify import verify_manifest as _verify
        return _verify(manifest)
    except Exception as exc:
        return (False, 'signature verification unavailable: %s' % exc)
DEFAULT_INTERVAL_HOURS = 6
DEFAULT_MAX_BYTES = 64 * 1024 * 1024
MIN_PY = (3, 6)

def _log(msg):
    try:
        print(msg)
    except Exception:
        pass

def parse_version(value):
    pass
    parts = []
    for chunk in str(value or '0').split('.'):
        digits = ''.join((ch for ch in chunk if ch.isdigit()))
        parts.append(int(digits) if digits else 0)
    while len(parts) < 3:
        parts.append(0)
    return tuple(parts[:3])

def is_disabled():
    pass
    for var in ('ANYISP_NO_AUTOUPDATE', 'SCANNER_NO_AUTOUPDATE'):
        if os.environ.get(var, '').strip().lower() in ('1', 'true', 'yes'):
            return True
    return False

def _state_path(handler):
    base = getattr(handler, 'config_dir', None) or os.path.expanduser('~/.v5')
    return os.path.join(base, 'update_state.json')

def _load_state(handler):
    try:
        with open(_state_path(handler), 'r', encoding='utf-8') as fh:
            data = json.load(fh)
        return data if isinstance(data, dict) else {}
    except Exception:
        return {}

def _save_state(handler, data):
    try:
        path = _state_path(handler)
        parent = os.path.dirname(path)
        if parent:
            os.makedirs(parent, exist_ok=True)
        with open(path, 'w', encoding='utf-8') as fh:
            json.dump(data, fh)
    except Exception:
        pass

def _server_base(handler, use_https):
    pass
    raw = ''
    try:
        raw = handler.get_server_url() or ''
    except Exception:
        raw = ''
    if not raw:
        return ''
    if raw.startswith('http://') or raw.startswith('https://'):
        return raw.rstrip('/')
    scheme = 'https' if use_https else 'http'
    return f"{scheme}://{raw.rstrip('/')}"

def _installed_build():
    pass
    try:
        from security.license import CLIENT_BUILD
        return str(CLIENT_BUILD or '0.0.0')
    except Exception:
        try:
            from client.security.license import CLIENT_BUILD
            return str(CLIENT_BUILD or '0.0.0')
        except Exception:
            return '0.0.0'

def fetch_manifest(handler, use_https=True, timeout=10):
    pass
    base = _server_base(handler, use_https)
    if not base:
        return None
    import urllib.error
    import urllib.request
    headers = {'Accept': 'application/json'}
    for key, getter in (('Authorization', 'get_token'),):
        try:
            token = getattr(handler, getter)() or ''
            if token:
                headers[key] = f'Bearer {token}'
        except Exception:
            pass
    try:
        headers['X-Device-ID'] = handler.device_id
        headers['X-HW-Fingerprint'] = handler.hw_fingerprint
        headers['X-Client-Build'] = _installed_build()
        headers['X-Client-Version'] = _installed_build()
        headers['X-Client-Channel'] = _client_channel()
    except Exception:
        pass
    try:
        req = urllib.request.Request(f'{base}/api/v1/update/manifest', headers=headers, method='GET')
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            data = json.loads(resp.read().decode())
        return data if isinstance(data, dict) else None
    except urllib.error.HTTPError as e:
        if e.code in (401, 403, 404, 426, 501):
            return None
        return None
    except Exception:
        return None

def _download(url, dest, expected_sha, max_bytes, timeout=90, progress=None, expected_size=0):
    pass
    import urllib.request
    import hashlib
    h = hashlib.sha256()
    total = 0
    with urllib.request.urlopen(url, timeout=timeout) as resp:
        try:
            advertised = int(resp.headers.get('Content-Length') or 0)
        except Exception:
            advertised = 0
        if not advertised:
            advertised = int(expected_size or 0)
        if progress is not None:
            try:
                progress(0, advertised)
            except Exception:
                pass
        while True:
            chunk = resp.read(256 * 1024)
            if not chunk:
                break
            total += len(chunk)
            if total > max_bytes:
                raise ValueError('wheel larger than the advertised cap')
            h.update(chunk)
            with open(dest, 'ab') as fh:
                fh.write(chunk)
            if progress is not None:
                try:
                    progress(total, advertised)
                except Exception:
                    pass
    if total == 0:
        raise ValueError('empty wheel')
    if expected_sha and h.hexdigest() != expected_sha:
        raise ValueError('checksum mismatch')

def _pip_install(wheel_path):
    pass
    cmd = [sys.executable, '-m', 'pip', 'install', '--force-reinstall', '--no-cache-dir', '--no-deps', '--disable-pip-version-check', wheel_path]
    env = dict(os.environ)
    env['PIP_DISABLE_PIP_VERSION_CHECK'] = '1'
    try:
        proc = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=600, env=env)
    except Exception as e:
        return (False, f'pip could not be run: {e}')
    if proc.returncode != 0:
        tail = ''
        try:
            tail = (proc.stdout or b'').decode(errors='replace').strip().splitlines()[-1]
        except Exception:
            pass
        tail = (tail or f'pip exited {proc.returncode}').strip()
        if len(tail) > 160:
            tail = tail[:157] + '...'
        return (False, tail or f'pip exited {proc.returncode}')
    return (True, '')

def check_and_install(handler, target, use_https=True, quiet=False, manifest=None):
    pass
    if not isinstance(target, dict):
        return (False, 'no target')
    if manifest is not None:
        ok, reason = verify_manifest(manifest)
        if not ok:
            seen_signed = False
            try:
                seen_signed = bool(handler.seen_signed_server())
            except Exception:
                seen_signed = False
            if seen_signed:
                if not quiet:
                    _log('  [update] skipped (unsigned or invalid manifest: %s)' % reason)
                if _progress is not None:
                    _progress.outcome('rejected', 'the manifest signature was rejected')
                return (False, reason)
    url = target.get('url') or ''
    version = str(target.get('version') or '')
    expected_sha = (target.get('sha256') or '').strip().lower()
    try:
        max_bytes = int(target.get('size') or 0) or DEFAULT_MAX_BYTES
        max_bytes = min(max_bytes + 1024 * 1024, DEFAULT_MAX_BYTES)
    except Exception:
        max_bytes = DEFAULT_MAX_BYTES
    if not url:
        return (False, 'manifest had no url')
    tmpdir = None
    try:
        tmpdir = tempfile.mkdtemp(prefix='scanner_update_')
        safe_name = os.path.basename(str(target.get('filename') or 'update.whl'))
        if not safe_name.endswith('.whl'):
            safe_name = 'update.whl'
        wheel_path = os.path.join(tmpdir, safe_name)
        try:
            expected_size = int(target.get('size') or 0)
        except Exception:
            expected_size = 0
        if _progress is not None:
            _progress.step('downloading build %s' % (version or '?'))
        _download(url, wheel_path, expected_sha, max_bytes, progress=_progress.download if _progress is not None else None, expected_size=expected_size)
        if _progress is not None:
            _progress.done('download complete')
            _progress.step('installing (pip - this can take a minute)')
        ok, err = _pip_install(wheel_path)
        if not ok:
            if not quiet:
                _log(f'  [update] skipped ({err})')
            if _progress is not None:
                _progress.outcome('failed', 'the install did not finish')
            return (False, err)
        if not quiet:
            _log(f'  [update] installed build {version}')
        return (True, version)
    except Exception as e:
        if not quiet:
            _log(f'  [update] skipped ({e})')
        return (False, str(e))
    finally:
        if _progress is not None:
            _progress.finish()
        if tmpdir:
            try:
                for name in os.listdir(tmpdir):
                    os.remove(os.path.join(tmpdir, name))
                os.rmdir(tmpdir)
            except Exception:
                pass

def verify_install():
    pass
    code = 'import json,sys\ntry:\n    from security.core import check_bundle_integrity\nexcept Exception as e:\n    print(json.dumps({\'ok\': False, \'reason\': \'import:\'+str(e)})); sys.exit(0)\ntry:\n    r = check_bundle_integrity()\nexcept Exception as e:\n    print(json.dumps({\'ok\': False, \'reason\': \'check:\'+str(e)})); sys.exit(0)\nprint(json.dumps({\'ok\': (r == \'\'), \'reason\': r}))\n'
    try:
        proc = subprocess.run([sys.executable, '-c', code], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=120)
        out = (proc.stdout or b'').decode(errors='replace').strip().splitlines()
        for line in reversed(out):
            line = line.strip()
            if line.startswith('{'):
                data = json.loads(line)
                return (bool(data.get('ok')), str(data.get('reason') or ''))
        return (True, '')
    except Exception:
        return (True, '')

def maybe_auto_update(handler, use_healthcheck=None, use_https=True, force=False):
    pass
    try:
        if is_disabled():
            if _progress is not None:
                _progress.outcome('disabled_on_device', 'automatic updates are switched off on this device')
            return None
        if sys.version_info < MIN_PY:
            if _progress is not None:
                _progress.outcome('too_old', 'this Python is too old to update')
            return None
        if _progress is not None:
            _progress.step('contacting the server for the update manifest')
        manifest = fetch_manifest(handler, use_https)
        if not manifest:
            if _progress is not None:
                _progress.done('no manifest - the server did not answer')
                _progress.outcome('offline', 'the server did not answer')
            return None
        if not manifest.get('enabled', True):
            if _progress is not None:
                _progress.done('updates are switched off on the server')
                _progress.outcome('disabled', 'updates are switched off on the server')
            return None
        if _progress is not None:
            _progress.step('checking the manifest signature')
        signed_ok, reason = verify_manifest(manifest)
        if not signed_ok:
            seen_signed = False
            try:
                seen_signed = bool(handler.seen_signed_server())
            except Exception:
                seen_signed = False
            if seen_signed:
                _log('  [update] skipped (manifest signature rejected: %s)' % reason)
                if _progress is not None:
                    _progress.done('the manifest signature was REJECTED - nothing was installed')
                    _progress.outcome('rejected', 'the manifest signature was rejected')
                return None
            _log('  [update] note: this server does not sign its updates - the update was fetched over TLS only')
            if _progress is not None:
                _progress.done('this server does not SIGN its updates - the update was fetched over TLS only')
        elif _progress is not None:
            _progress.done('the manifest signature is valid')
        if signed_ok:
            try:
                handler.note_server_signed('manifest')
            except Exception:
                pass
        installed = str(manifest.get('installed_version') or _installed_build())
        target = manifest.get('target') or {}
        latest = str(target.get('version') or '')
        if not latest:
            if _progress is not None:
                _progress.outcome('no_target', 'the server did not advertise a build for this channel')
            return None
        if parse_version(installed) >= parse_version(latest):
            state = _load_state(handler)
            state['last_check'] = time.time()
            state['last_version'] = latest
            _save_state(handler, state)
            if _progress is not None:
                _progress.done('you already have the newest build (%s)' % latest)
                _progress.outcome('current', 'you already have the newest build')
            return None
        interval_hours = manifest.get('interval_hours') or DEFAULT_INTERVAL_HOURS
        try:
            interval_hours = max(0, float(interval_hours))
        except Exception:
            interval_hours = DEFAULT_INTERVAL_HOURS
        state = _load_state(handler)
        last_check = float(state.get('last_check') or 0)
        if not force and interval_hours > 0:
            if time.time() - last_check < interval_hours * 3600:
                if _progress is not None:
                    _progress.outcome('throttled', 'the check was done recently')
                return None
        _log(f'  [update] new build {latest} available (you have {installed}) - updating...')
        if _progress is not None:
            _progress.step('a newer build is available: %s (you have %s)' % (latest, installed))
        applied, _note = check_and_install(handler, target, use_https, manifest=manifest)
        healthy, reason = (True, '')
        if applied:
            if _progress is not None:
                _progress.step('verifying the new build')
            healthy, reason = verify_install()
            if not healthy:
                _log(f'  [update] post-install check reported: {reason}')
                if reason.startswith('self_integrity:mixed_install'):
                    _log('  [update] cleaning up leftover files from another client version...')
                    ok2, _ = _purge_foreign_modules()
                    if ok2:
                        healthy, reason = verify_install()
                        _log('  [update] re-verified: ' + ('clean' if healthy else reason))
            if _progress is not None:
                _progress.done('the new build checks out' if healthy else 'the new build did not verify cleanly')
        state['last_check'] = time.time()
        state['last_version'] = latest
        state['last_applied'] = bool(applied)
        state['last_healthy'] = bool(healthy)
        _save_state(handler, state)
        if applied:
            if _progress is not None:
                _progress.done('installed build %s' % latest)
                _progress.outcome('updated', 'build %s was installed' % latest)
            return latest
        if _progress is not None:
            _progress.done('nothing was installed - the current build still works')
            _progress.outcome('failed', 'the update did not finish')
        return None
    except Exception:
        return None

def _client_channel():
    pass
    for module, family in (('scanner', 'universal'), ('scanner_v6', 'v6'), ('scanner_v5', 'v5')):
        try:
            __import__(module)
            return family
        except Exception:
            continue
    return 'universal'

def _module_dir():
    pass
    try:
        import scanner
        return os.path.dirname(os.path.abspath(scanner.__file__))
    except Exception:
        pass
    try:
        import scanner_v6
        return os.path.dirname(os.path.abspath(scanner_v6.__file__))
    except Exception:
        pass
    try:
        import scanner_v5
        return os.path.dirname(os.path.abspath(scanner_v5.__file__))
    except Exception:
        return ''

def _purge_foreign_modules():
    pass
    removed = 0
    try:
        import importlib.metadata as md
        try:
            active = md.version('scanner_v6')
            active_pkg = 'scanner_v6'
        except Exception:
            try:
                active = md.version('scanner_v5')
                active_pkg = 'scanner_v5'
            except Exception:
                active = md.version('scanner_universal')
                active_pkg = 'scanner_universal'
    except Exception:
        return (False, 0)
    keep = {'scanner_v6': {'scanner_v6.py', 'v6_engine.py', 'auto_update.py'}, 'scanner_v5': {'scanner_v5.py', 'v5_engine.py', 'auto_update.py'}, 'scanner_universal': {'scanner.py', 'v5_engine.py', 'v6_engine.py', 'auto_update.py'}}.get(active_pkg, set())
    base = _module_dir()
    if not base:
        return (False, 0)
    candidates = ['scanner.py', 'scanner_v5.py', 'scanner_v6.py', 'v5_engine.py', 'v6_engine.py', 'auto_update.py']
    for name in candidates:
        if name in keep:
            continue
        path = os.path.join(base, name)
        try:
            if os.path.isfile(path):
                os.remove(path)
                removed += 1
        except Exception:
            pass
    try:
        import glob
        for cache in glob.glob(os.path.join(base, '__pycache__', '*.pyc')):
            mod = os.path.basename(cache).split('.')[0]
            if mod in ('scanner', 'scanner_v5', 'scanner_v6', 'v5_engine', 'v6_engine') and mod + '.py' not in keep:
                try:
                    os.remove(cache)
                except Exception:
                    pass
    except Exception:
        pass
    return (True, removed)
