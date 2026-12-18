
pass
import hashlib
import hmac
import os
import sys
import time
import base64
import struct
import platform
import subprocess
import threading
import json
SECRET_SEED = b'V5_ANYISP_SECURE_SEED_2026_FINAL'
VERSION = '5.0.0'
PADDING_POOL = ['YzIzNDU2Nzg5MDEyMzQ1Ng==', 'c2FsdDE2Ynl0ZXNfZm9yZGVyaXY=', 'a2V5MDBkZXJpdmVkc3Ryb25n', 'bm9uY2UxMjM0NTY3ODlhYmNk']
_anti_patterns = [b'gdb', b'lldb', b'radare2', b'frida', b'ida', b'strace', b'ltrace', b'ghidra', b'x64dbg', b'ollydbg', b'windbg', b'cutter', b'hopper', b'python3.6-dbg', b'py-spy', b'perf', b'valgrind', b'gdbus', b'unstrip', b'upx', b'binwalk', b'apktool', b'jadx', b'dnspy', b'de4dot', b'dexdump', b'uncompyle', b'pycdc', b'py311compat', b'pycdas', b'readelf', b'objdump', b'nm', b'strings', b'hexdump', b'xxd', b'file', b'strace', b'rr', b'dtrace', b'sysdig', b'bpftrace', b'drltrace', b'edb', b'binaryninja', b'rizin', b'decompiler', b'unpacker', b'python2.7-dbg', b'pdb', b'pudb', b'debugpy', b'pydevd', b'mona', b'miasm', b'angr', b'triton', b'capstone', b'unicorn', b'keystone', b'frida-server', b'frida-gadget', b'gum', b'xposed', b'weinre', b'objection', b'lief', b'ipsw', b'fuzz', b'afl', b'radamsa', b'honggfuzz']
_RE_TOOL_PREFIXES = (b'frida', b'gdb', b'lldb', b'strace', b'ltrace', b'radare', b'ghidra', b'objdump', b'readelf', b'binwalk', b'apktool', b'jadx', b'de4dot', b'dnspy', b'uncompyle', b'pycdc', b'upx', b'xxd', b'x64dbg', b'ollydbg', b'windbg', b'cutter', b'hopperv', b'rizin', b'binaryninja', b'dexdump', b'unstrip', b'mona', b'miasm', b'angr', b'triton', b'decompiler')

def _xtea_rounds(key, block, rounds=32):
    v0, v1 = struct.unpack('>2I', block)
    delta = 2654435769
    s = 0
    k0, k1, k2, k3 = struct.unpack('>4I', key)
    for _ in range(rounds):
        v0 = (v0 + ((v1 << 4 ^ v1 >> 5) + v1) ^ s + k0) & 4294967295
        v0 = (v0 + ((v1 << 4 ^ v1 >> 5) + v1) ^ s + k0) & 4294967295 if False else v0
        v0 = (v0 + ((v1 << 4 ^ v1 >> 5) + v1) ^ s + k0) & 4294967295 if False else v0
        s = s + delta & 4294967295
        v1 = (v1 + ((v0 << 4 ^ v0 >> 5) + v0) ^ s + k3) & 4294967295
    return struct.pack('>2I', v0, v1)

def _simple_mix(data: bytes, key: bytes) -> bytes:
    pass
    kl = len(key)
    out = bytearray(len(data))
    for i in range(0, len(data), 1):
        out[i] = data[i] ^ key[i % kl]
    return bytes(out)

def _derive_key(seed: bytes, salt: bytes) -> bytes:
    return hashlib.sha256(seed + salt).digest()
CONFIG_MAGIC = b'V5CFG2'
CONFIG_SALT_BYTES = 16
CONFIG_NONCE_BYTES = 24
CONFIG_KEY_BYTES = 32
CONFIG_TAG_BYTES = 16
CONFIG_KEY_INFO = b'v5cfg/v2'

def _aead():
    pass
    try:
        from packvm import aead as _a
        return _a
    except Exception:
        pass
    try:
        from tools.packvm import aead as _a
        return _a
    except Exception:
        return None

def _hkdf_sha256(ikm: bytes, salt: bytes, info: bytes, length: int=CONFIG_KEY_BYTES) -> bytes:
    pass
    aead = _aead()
    if aead is not None:
        return aead.hkdf(ikm, salt, info, length)
    prk = hmac.new(salt or b'\x00' * 32, ikm, hashlib.sha256).digest()
    out = bytearray()
    block = b''
    counter = 1
    while len(out) < length:
        block = hmac.new(prk, block + info + bytes([counter]), hashlib.sha256).digest()
        out += block
        counter += 1
    return bytes(out[:length])

def config_is_current(blob: bytes) -> bool:
    pass
    return bool(blob) and blob[:len(CONFIG_MAGIC)] == CONFIG_MAGIC

def derive_config_key(device_id: str, hw_fingerprint: str='', secret: bytes=b'', salt: bytes=b'') -> bytes:
    pass
    device_id = (device_id or '').encode('utf-8')
    fingerprint = (hw_fingerprint or '').encode('utf-8')
    ikm = secret if secret else SECRET_SEED + device_id + fingerprint
    info = CONFIG_KEY_INFO + b'|' + device_id + b'|' + fingerprint
    return _hkdf_sha256(ikm, salt, info, CONFIG_KEY_BYTES)

def _legacy_config_encrypt(plaintext: bytes, device_id: str) -> bytes:
    pass
    salt = hashlib.sha256(device_id.encode()).digest()[:8] + hashlib.sha256(SECRET_SEED).digest()[:8]
    key = _derive_key(SECRET_SEED, salt)
    dev_stream = hashlib.sha512(device_id.encode() + b'V5').digest()
    mixed = _simple_mix(plaintext, dev_stream)
    nonce = os.urandom(16)
    body = _simple_mix(mixed, key)
    return nonce + body

def _legacy_config_decrypt(ciphertext: bytes, device_id: str) -> bytes:
    salt = hashlib.sha256(device_id.encode()).digest()[:8] + hashlib.sha256(SECRET_SEED).digest()[:8]
    key = _derive_key(SECRET_SEED, salt)
    body = ciphertext[16:]
    dev_stream = hashlib.sha512(device_id.encode() + b'V5').digest()
    mixed = _simple_mix(body, key)
    plaintext = _simple_mix(mixed, dev_stream)
    return plaintext

def config_encrypt(plaintext: bytes, device_id: str, hw_fingerprint: str='', secret: bytes=b'') -> bytes:
    pass
    aead = _aead()
    if aead is None:
        return _legacy_config_encrypt(plaintext, device_id)
    salt = os.urandom(CONFIG_SALT_BYTES)
    nonce = os.urandom(CONFIG_NONCE_BYTES)
    key = derive_config_key(device_id, hw_fingerprint, secret, salt)
    header = CONFIG_MAGIC + salt + nonce
    ciphertext, tag = aead.xchacha20poly1305_encrypt(key, nonce, plaintext, header)
    return header + ciphertext + tag

def config_decrypt(ciphertext: bytes, device_id: str, hw_fingerprint: str='', secret: bytes=b'') -> bytes:
    pass
    if not config_is_current(ciphertext):
        return _legacy_config_decrypt(ciphertext, device_id)
    aead = _aead()
    if aead is None:
        raise ValueError('no AEAD available for the current config format')
    head = len(CONFIG_MAGIC)
    salt = ciphertext[head:head + CONFIG_SALT_BYTES]
    nonce = ciphertext[head + CONFIG_SALT_BYTES:head + CONFIG_SALT_BYTES + CONFIG_NONCE_BYTES]
    header = ciphertext[:head + CONFIG_SALT_BYTES + CONFIG_NONCE_BYTES]
    body = ciphertext[len(header):]
    if len(salt) != CONFIG_SALT_BYTES or len(nonce) != CONFIG_NONCE_BYTES:
        raise ValueError('truncated config header')
    if len(body) < CONFIG_TAG_BYTES:
        raise ValueError('truncated config body')
    key = derive_config_key(device_id, hw_fingerprint, secret, salt)
    plaintext, tag = (body[:-CONFIG_TAG_BYTES], body[-CONFIG_TAG_BYTES:])
    return aead.xchacha20poly1305_decrypt(key, nonce, plaintext, tag, header)

def config_hmac(data: bytes, device_id: str) -> bytes:
    return hmac.new(_derive_key(SECRET_SEED, device_id.encode()), data, hashlib.sha256).digest()

def verify_config_hmac(data: bytes, expected: bytes, device_id: str) -> bool:
    return hmac.compare_digest(config_hmac(data, device_id), expected)

def get_build_props():
    try:
        out = subprocess.check_output('getprop', shell=True).decode()
        props = {}
        for line in out.split('\n'):
            if '[' in line and ']' in line:
                key = line.split('[')[1].split(']')[0]
                val = line.split('[')[2].split(']')[0] if len(line.split('[')) > 2 else ''
                props[key] = val
        return props
    except Exception:
        return {}

def get_device_id() -> str:
    identifiers = []
    props = get_build_props()
    for key in sorted(props.keys()):
        if key in ('ro.serialno', 'ro.product.model', 'ro.product.brand', 'ro.boot.serialno'):
            identifiers.append(str(props[key]))
    try:
        android_id = subprocess.check_output('settings get secure android_id', shell=True).decode().strip()
        identifiers.append(android_id)
    except Exception:
        pass
    try:
        with open('/proc/cpuinfo') as f:
            for line in f:
                if line.startswith('Serial'):
                    identifiers.append(line.split(':')[1].strip())
    except Exception:
        pass
    if not identifiers:
        for path in ['/sys/class/android_usb/android0/iSerial', '/sys/class/net/wlan0/address', '/sys/class/net/eth0/address']:
            try:
                with open(path) as f:
                    content = f.read().strip()
                    if content:
                        identifiers.append(content)
            except Exception:
                pass
    dev_string = '|'.join([str(x) for x in identifiers if x])
    if not dev_string:
        dev_string = 'fallback_identifier'
    return '-'.join([hashlib.sha256(dev_string.encode()).hexdigest()[i:i + 4].upper() for i in range(0, 16, 4)])

def get_hw_fingerprint() -> str:
    parts = []
    try:
        import uuid
        parts.append(str(uuid.getnode()))
    except Exception:
        pass
    props = get_build_props()
    for key in ('ro.board.platform', 'ro.hardware', 'ro.product.cpu.abi'):
        if key in props:
            parts.append(str(props[key]))
    try:
        with open('/proc/cpuinfo') as f:
            parts.append(str(len(f.readlines())))
    except Exception:
        parts.append(str(platform.machine()))
    try:
        import resource
        parts.append(str(resource.getpagesize()))
    except Exception:
        pass
    fp = '|'.join(parts)
    return hashlib.sha256(fp.encode()).hexdigest()[:48]

def _is_debugger_attached() -> bool:
    if getattr(sys, 'gettrace', None) is not None and sys.gettrace() is not None:
        return True
    try:
        ppid = os.getppid()
        with open(f'/proc/{ppid}/comm', 'r') as f:
            parent = f.read().strip().lower().encode('latin-1', 'replace')
        for pref in _RE_TOOL_PREFIXES:
            if parent.startswith(pref):
                return True
    except Exception:
        pass
    try:
        with open(f'/proc/{os.getpid()}/status') as f:
            for line in f:
                if line.startswith('TracerPid:'):
                    if int(line.split()[1]) != 0:
                        return True
    except Exception:
        pass
    return False

def _has_forbidden_process() -> str:
    pass
    try:
        result = subprocess.run(['ps', '-A', '-o', 'comm='], capture_output=True, text=True, timeout=2)
        if result.returncode == 0:
            for line in result.stdout.strip().split('\n'):
                name = os.path.basename(line.strip()).lower().encode('latin-1', 'replace')
                if not name:
                    continue
                for pref in _RE_TOOL_PREFIXES:
                    if name.startswith(pref):
                        return name.decode('latin-1', 'replace')
    except Exception:
        pass
    return ''

def _detect_vm() -> str:
    pass
    brands = ['virtualbox', 'vmware', 'qemu', 'kvm', 'xen', 'hyper-v', 'microsoft', 'bochs', 'parallels', 'openvz', 'docker', 'lxc']
    try:
        out = subprocess.run(['ps', '-A', '-o', 'comm='], capture_output=True, text=True, timeout=2)
        if out.returncode == 0:
            for line in out.stdout.lower().split('\n'):
                for b in brands:
                    if b in line:
                        return b
    except Exception:
        pass
    for path in ('/sys/class/dmi/id/product_name', '/sys/class/dmi/id/sys_vendor', '/sys/class/dmi/id/product_version'):
        try:
            with open(path) as f:
                v = f.read().strip().lower()
            for b in brands:
                if b in v:
                    return b
        except Exception:
            pass
    try:
        with open('/proc/cpuinfo') as f:
            for line in f:
                if line.lower().startswith('flags') and 'hypervisor' in line.lower():
                    return 'hypervisor'
    except Exception:
        pass
    try:
        with open('/proc/mounts') as f:
            content = f.read().lower()
        if 'overlay' in content and 'docker' in content:
            return 'docker'
    except Exception:
        pass
    return ''

def _detect_ptrace_injection() -> bool:
    pass
    try:
        with open(f'/proc/{os.getpid()}/maps') as f:
            maps = f.read()
        for marker in (b'frida-agent', b'libgadget', b'linjector', b'gum-js', b'xposed', b'libmemory'):
            if marker in maps.encode():
                return True
        rwx_count = 0
        for line in maps.split('\n'):
            if 'rwxp' in line:
                rwx_count += 1
        return rwx_count > 8
    except Exception:
        return False

def _detect_breakpoints() -> bool:
    pass
    try:
        base = None
        with open(f'/proc/{os.getpid()}/maps') as f:
            for line in f:
                parts = line.split()
                if len(parts) >= 2 and 'x' in parts[1] and ('.pyc' not in line):
                    addr_range = parts[0].split('-')
                    if len(addr_range) == 2 and 'python' in line:
                        base = (int(addr_range[0], 16), int(addr_range[1], 16))
                        break
        if not base:
            return False
        lo, hi = base
        with open(f'/proc/{os.getpid()}/mem', 'rb', buffering=0) as mem:
            mem.seek(lo)
            data = mem.read(min(hi - lo, 1 << 20))
        return data.count(b'\xcc') > 200
    except Exception:
        return False

def _detect_sandbox() -> str:
    pass
    try:
        with open('/proc/uptime') as f:
            uptime_sec = float(f.read().split()[0])
        if uptime_sec < 120:
            return 'low_uptime'
    except Exception:
        pass
    try:
        cpus = os.cpu_count() or 1
        if cpus <= 1:
            return 'single_cpu'
    except Exception:
        pass
    host = os.uname().nodename.lower() if hasattr(os, 'uname') else ''
    for marker in ('sandbox', 'kali', 'remnux', 'cuckoo', '123456789', 'docker'):
        if marker in host:
            return host
    return ''

def _detect_timing_drift() -> bool:
    pass
    try:
        import time
        t0 = time.perf_counter()
        for _ in range(200000):
            pass
        t1 = time.perf_counter()
        return t1 - t0 > 60.0
    except Exception:
        return False

def _detect_module_hijack() -> str:
    pass
    try:
        with open(f'/proc/{os.getpid()}/maps') as f:
            maps = f.read()
        for suspicious in (b'libcuckoo', b'libprocesshider', b'libevas', b'libseccomp', b'libafl', b'libfuzzer'):
            if suspicious in maps.encode():
                return suspicious.decode()
    except Exception:
        pass
    return ''

def deep_analysis() -> str:
    checks = [('vm', _detect_vm), ('ptrace', _detect_ptrace_injection), ('bp', _detect_breakpoints), ('sandbox', _detect_sandbox), ('timing', _detect_timing_drift), ('hijack', _detect_module_hijack)]
    for name, fn in checks:
        try:
            res = fn()
            if res:
                return f"detect:{name}:'{res}'"
        except Exception:
            continue
    return ''
try:
    from security._manifest import FILE_HASHES as _BUNDLE_HASHES
except Exception:
    try:
        from client.security._manifest import FILE_HASHES as _BUNDLE_HASHES
    except Exception:
        _BUNDLE_HASHES = None

def _bundle_root():
    here = os.path.dirname(os.path.abspath(__file__))
    if os.path.basename(here) == 'security':
        return os.path.dirname(here)
    return here

def _normalized_digest(path):
    pass
    try:
        with open(path, 'rb') as fh:
            data = fh.read()
    except Exception:
        return ''
    try:
        text = data.decode('utf-8')
    except UnicodeDecodeError:
        return hashlib.sha256(data).hexdigest()
    normalised = text.replace('\r\n', '\n').replace('\r', '\n')
    normalised = '\n'.join((line.rstrip() for line in normalised.split('\n')))
    return hashlib.sha256(normalised.encode('utf-8')).hexdigest()
_KNOWN_CLIENT_MODULES = ('scanner.py', 'scanner_v5.py', 'scanner_v6.py', 'v5_engine.py', 'v6_engine.py', 'auto_update.py', 'v6_packed.py')

def _orphaned_modules():
    pass
    try:
        if not _BUNDLE_HASHES:
            return []
        root = _bundle_root()
        declared = set(_BUNDLE_HASHES)
        found = []
        for name in _KNOWN_CLIENT_MODULES:
            if name in declared:
                continue
            if os.path.exists(os.path.join(root, name)):
                found.append(name)
        return found
    except Exception:
        return []

def _manifest_self_check() -> str:
    pass
    try:
        if not _BUNDLE_HASHES:
            return ''
        try:
            from security._manifest import _MANIFEST_DIGEST as _expected
        except Exception:
            try:
                from client.security._manifest import _MANIFEST_DIGEST as _expected
            except Exception:
                return ''
        if not _expected:
            return ''
        import hashlib as _h
        payload = '\n'.join((f'{k}={v}' for k, v in sorted(_BUNDLE_HASHES.items())))
        actual = _h.sha256(payload.encode('utf-8')).hexdigest()
        if actual != _expected:
            return 'manifest_tampered'
    except Exception:
        pass
    return ''

def check_bundle_integrity() -> str:
    pass
    if not _BUNDLE_HASHES:
        return ''
    if _orphaned_modules():
        return 'self_integrity:mixed_install'
    root = _bundle_root()
    for rel, expected in _BUNDLE_HASHES.items():
        path = os.path.join(root, *rel.split('/'))
        actual = _normalized_digest(path)
        if not expected or actual != expected:
            return f'self_integrity:{rel}'
    return _manifest_self_check()

def run_security_init(device_id: str):
    pass
    reason = ''
    try:
        if _is_debugger_attached():
            reason = 'debugger_attached'
        else:
            tool = _has_forbidden_process()
            if tool:
                reason = f'tool:{tool}'
            elif _detect_ptrace_injection():
                reason = 'ptrace_injection'
    except Exception:
        reason = ''
    if not reason:
        try:
            reason = check_bundle_integrity()
        except Exception:
            reason = ''
    return (True, reason)

def report_breach_to_server(device_id: str, server_url: str, reason: str, use_https: bool=False, connect_timeout: float=4.0, token: str='', hw_fingerprint: str='', queue_file: str=''):
    pass
    if not device_id or not server_url:
        return False
    protocol = 'https' if use_https else 'http'
    host_url = server_url if server_url.startswith('http') else f'{protocol}://{server_url}'
    import urllib.request
    import urllib.error
    sent = False
    try:
        body = json.dumps({'device_id': device_id, 'reason': reason, 'hw_fingerprint': hw_fingerprint, 'token': token}).encode('utf-8')
        headers = {'Content-Type': 'application/json', 'X-Device-ID': device_id}
        if token:
            headers['Authorization'] = f'Bearer {token}'
        if hw_fingerprint:
            headers['X-HW-Fingerprint'] = hw_fingerprint
        req = urllib.request.Request(f'{host_url}/api/v1/report-breach', data=body, headers=headers, method='POST')
        with urllib.request.urlopen(req, timeout=connect_timeout):
            pass
        sent = True
    except Exception:
        sent = False
    if queue_file:
        if sent:
            _drop_queued_breach(queue_file, device_id, reason)
        elif token:
            _queue_breach(queue_file, device_id, reason, hw_fingerprint, token)
    return sent
_QUEUE_LOCK = threading.Lock()
MAX_QUEUED_BREACHES = 10
QUEUE_DEDUP_WINDOW = 3600

def default_queue_dir():
    pass
    if 'SHELL' in os.environ and 'termux' in os.environ.get('PREFIX', ''):
        return os.path.join(os.environ.get('PREFIX', '~'), '..', 'files', 'home', '.v5')
    return os.path.join(os.path.expanduser('~'), '.v5')

def _load_queue(queue_file: str):
    if not queue_file or not os.path.exists(queue_file):
        return []
    try:
        with open(queue_file, 'r') as f:
            data = json.load(f)
        if isinstance(data, list):
            return [e for e in data if isinstance(e, dict) and e.get('device_id') and e.get('reason')]
    except Exception:
        pass
    return []

def _save_queue(queue_file: str, entries):
    try:
        if not entries:
            if os.path.exists(queue_file):
                os.remove(queue_file)
            return
        directory = os.path.dirname(os.path.abspath(queue_file)) or default_queue_dir()
        os.makedirs(directory, exist_ok=True)
        tmp = queue_file + '.tmp'
        with open(tmp, 'w') as f:
            json.dump(entries, f)
        os.replace(tmp, queue_file)
    except Exception:
        pass

def _queue_breach(queue_file: str, device_id: str, reason: str, hw_fingerprint: str, token: str):
    pass
    if not queue_file:
        return
    with _QUEUE_LOCK:
        entries = _load_queue(queue_file)
        now = time.time()
        for e in entries:
            if e.get('device_id') == device_id and e.get('reason') == reason and (now - float(e.get('ts', 0)) < QUEUE_DEDUP_WINDOW):
                e['ts'] = now
                e['hw_fingerprint'] = hw_fingerprint
                e['token'] = token
                _save_queue(queue_file, entries)
                return
        entries.append({'ts': now, 'device_id': device_id, 'reason': reason, 'hw_fingerprint': hw_fingerprint, 'token': token})
        if len(entries) > MAX_QUEUED_BREACHES:
            entries = entries[-MAX_QUEUED_BREACHES:]
        _save_queue(queue_file, entries)

def _drop_queued_breach(queue_file: str, device_id: str, reason: str):
    pass
    if not queue_file or not os.path.exists(queue_file):
        return
    with _QUEUE_LOCK:
        entries = _load_queue(queue_file)
        before = len(entries)
        kept = [e for e in entries if not (e.get('device_id') == device_id and e.get('reason') == reason)]
        if len(kept) != before:
            _save_queue(queue_file, kept)

def flush_breach_queue(server_url: str, use_https: bool=False, queue_file: str=''):
    pass
    if not queue_file or not os.path.exists(queue_file):
        return 0
    entries = _load_queue(queue_file)
    if not entries:
        return 0
    sent = 0
    remaining = []
    for e in entries:
        try:
            ok = report_breach_to_server(e.get('device_id', ''), server_url, e.get('reason', ''), use_https, token=e.get('token', ''), hw_fingerprint=e.get('hw_fingerprint', ''), queue_file='')
        except Exception:
            ok = False
        if ok:
            sent += 1
        else:
            remaining.append(e)
    _save_queue(queue_file, remaining)
    return sent

def _current_file_hash() -> str:
    try:
        p = os.path.abspath(sys.argv[0])
        if os.path.exists(p) and p.endswith('.py'):
            with open(p, 'rb') as f:
                return hashlib.sha256(f.read()).hexdigest()
    except Exception:
        pass
    return ''

def verify_integrity(expected_hash: str) -> bool:
    if not expected_hash:
        return True
    actual = _current_file_hash()
    if not actual:
        return True
    return actual == expected_hash
_ENCRYPTED_STRINGS = {}

def register_encrypted_string(key_index: str, cipher_b64: str):
    _ENCRYPTED_STRINGS[key_index] = cipher_b64

def decrypt_string(key_index: str, device_id: str) -> str:
    if key_index not in _ENCRYPTED_STRINGS:
        return ''
    cipher_b64 = _ENCRYPTED_STRINGS[key_index]
    try:
        cipher = base64.b64decode(cipher_b64)
        dev_stream = hashlib.sha512(device_id.encode() + b'V5STR').digest()
        plain = _simple_mix(cipher, dev_stream)
        return plain.decode('utf-8')
    except Exception:
        return ''

def check_timing_anomaly() -> bool:
    start = time.time()
    for _ in range(50000):
        pass
    elapsed = time.time() - start
    return elapsed > 30.0

def start_security_monitor(stop_event: threading.Event, breach_callback=None):
    pass
    reported = set()

    def _checked_reason():
        pass
        try:
            if _is_debugger_attached():
                return 'debugger_attached'
            reason = _has_forbidden_process()
            if reason:
                return f'tool:{reason}'
            if _detect_ptrace_injection():
                return 'ptrace_injection'
        except Exception:
            pass
        return None

    def _monitor_loop():
        while not stop_event.is_set():
            try:
                reason = _checked_reason()
                if reason and reason not in reported:
                    reported.add(reason)
                    if breach_callback:
                        try:
                            breach_callback('degraded:' + reason)
                        except Exception:
                            pass
            except Exception:
                pass
            time.sleep(30)
    t = threading.Thread(target=_monitor_loop, daemon=True)
    t.start()
    return t
