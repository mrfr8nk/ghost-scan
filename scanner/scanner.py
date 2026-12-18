
pass
import os
import sys
import time
import json
import base64
import hashlib
import asyncio
import platform
import threading
import subprocess
from datetime import datetime
CLIENT_VERSION = '7.0.0'
try:
    from security.core import get_device_id, get_hw_fingerprint, run_security_init, get_build_props
    from security.license import LicenseHandler, LicenseError
    SECURITY_AVAILABLE = True
except ImportError:
    try:
        from client.security.core import get_device_id, get_hw_fingerprint, run_security_init, get_build_props
        from client.security.license import LicenseHandler, LicenseError
        SECURITY_AVAILABLE = True
    except ImportError:
        SECURITY_AVAILABLE = False
SERVER_URL = 'https://koros.fun'
SERVER_PORT = 443
USE_HTTPS = True
CLIENT_BUILD = '1.2.41'
TIMEOUT = 15
OWNER_HANDLE = '@mrfrankofc'
OWNER_CONTACT = 'Text OWNER via Telegram to get access or activation: ' + OWNER_HANDLE
COLORS = {'red': '[1;31m', 'green': '[1;32m', 'yellow': '[1;33m', 'blue': '[1;34m', 'magenta': '[1;35m', 'cyan': '[1;36m', 'white': '[1;37m', 'reset': '[0m', 'dim': '[2m'}

def c(color, text):
    return f"{COLORS.get(color, COLORS['reset'])}{text}{COLORS['reset']}"

def show_device_id():
    if not SECURITY_AVAILABLE:
        print(c('red', 'Security module unavailable'))
        return
    device_id = get_device_id()
    print(c('cyan', 'COPY ID & CONTACT OWNER FOR PURCHASE : ') + c('green', OWNER_HANDLE))
    print(c('cyan', 'DEVICE ID COPY:'))
    print(device_id)
    input(c('yellow', '\nPress Enter to continue...'))

def show_no_plan_screen(device_id, activated=False):
    pass
    print(c('red', 'DEVELOPER IS NOT RESPONSIBLE FOR ANY HARM TO YOUR NETWORK'))
    show_logo(show_contact=False)
    if activated:
        print(c('yellow', 'CANNOT CONFIRM ACTIVATION - the server is not reachable.'))
        print(c('dim', '  Your activation is saved on this device. It works again as soon'))
        print(c('dim', '  as the phone is online. If this keeps happening, tell the owner.'))
    else:
        print(c('yellow', 'NO ACTIVE PLAN - this device is not activated yet.'))
    print()
    print(c('cyan', 'COPY ID & CONTACT OWNER FOR PURCHASE : ') + c('green', OWNER_HANDLE))
    print()
    print(c('cyan', 'DEVICE ID COPY:'))
    print(device_id or '')
    print()

def print_device_id_line():
    pass
    if not SECURITY_AVAILABLE:
        return ''
    try:
        device_id = get_device_id()
    except Exception:
        return ''
    if not device_id:
        return ''
    print(c('cyan', '  DEVICE ID (send this to the owner to activate):'))
    print(device_id)
    return device_id

def show_logo(show_contact=True):
    art = '\n                _,.-----.,_\n               ,-~           ~-.\n              ,^___           ___^.\n            /~"   ~"   .   "~   "~\\\n           Y  ,--._    I    _.--.  Y\n            | Y     ~-. | ,-~     Y |\n            | |        }}:{{        | |\n            j l       / | \\       ! l\n         .-~  (__,.--" .^. "--.,__)  ~-.\n        (           / / | \\ \\           )\n         \\.____,   ~  \\/"\\/  ~   .____,/\n          ^.____                 ____.^\n             | |T ~\\  !   !  /~ T| |\n             | |l   _ _ _ _ _   !| |\n             | l \\/V V V V V V\\/ j |\n             l  \\ \\|_|_|_|_|_|/ /  !\n              \\  \\[T T T T T TI/  /\n               \\  `^-^-^-^-^-^\'  /\n                \\               /\n                 \\.           ,/\n                   "^-.___,-^"\n'
    print(c('red', art))
    print(c('blue', 'ANYISP SNI FINDER SCRIPT 2026 (UNIVERSAL)'))
    if show_contact:
        print(c('magenta', OWNER_CONTACT))

def clear_screen():
    os.system('clear') if os.name == 'posix' else os.system('cls')

def run_security_check(handler=None):
    if not SECURITY_AVAILABLE:
        return True
    device_id = get_device_id()
    ok, reason = run_security_init(device_id)
    if not reason:
        return True
    if reason.startswith('self_integrity:'):
        _report_advisory(handler, device_id, reason)
        return True
    _report_degradation(handler, device_id, reason)
    print(c('dim', '  [!] running in a degraded state - the operator has been told.'))
    return True

def _report_degradation(handler, device_id, reason):
    pass
    try:
        from security.core import report_breach_to_server
    except ImportError:
        try:
            from client.security.core import report_breach_to_server
        except ImportError:
            return
    token, hw, queue_file = ('', '', '')
    if handler is not None:
        try:
            token = handler.get_token() or ''
            hw = handler.hw_fingerprint or ''
            queue_file = handler.get_breach_queue_path()
        except Exception:
            pass
    try:
        report_breach_to_server(device_id, SERVER_URL + f':{SERVER_PORT}', 'degraded:' + reason, USE_HTTPS, token=token, hw_fingerprint=hw, queue_file=queue_file)
    except Exception:
        pass

def _report_advisory(handler, device_id, reason):
    pass
    if reason.startswith('self_integrity:mixed_install'):
        print(c('yellow', f'  [!] Install layout note ({reason}).'))
        print(c('dim', '      Two client versions appear installed. Re-run the installer once to clean up.'))
        return
    try:
        from security.core import report_breach_to_server
    except ImportError:
        try:
            from client.security.core import report_breach_to_server
        except ImportError:
            return
    token, hw, queue_file = ('', '', '')
    if handler is not None:
        try:
            token = handler.get_token() or ''
            hw = handler.hw_fingerprint or ''
            queue_file = handler.get_breach_queue_path()
        except Exception:
            pass
    try:
        report_breach_to_server(device_id, SERVER_URL + f':{SERVER_PORT}', reason, USE_HTTPS, token=token, hw_fingerprint=hw, queue_file=queue_file)
    except Exception:
        pass

def first_time_activation(handler, quiet=False):
    clear_screen()
    show_logo()
    print(c('yellow', 'FIRST TIME ACTIVATION'))
    print(c('dim', f'Build: {CLIENT_BUILD}'))
    print()
    print(c('cyan', 'COPY ID & CONTACT OWNER FOR PURCHASE : ') + c('green', OWNER_HANDLE))
    print(c('cyan', 'DEVICE ID COPY:'))
    print(handler.device_id)
    print()
    print(c('magenta', OWNER_CONTACT))
    print()
    print(c('cyan', 'Server URL: ') + c('white', SERVER_URL + f':{SERVER_PORT}'))
    if not quiet:
        again = input(c('yellow', '\nServer URL correct? (y/n): ')).strip().lower()
        if again not in ('y', ''):
            print(c('red', 'Please edit SERVER_URL in this script, then re-run.'))
            input(c('yellow', 'Press Enter...'))
            sys.exit(1)
    print(c('cyan', '\nActivating...'))
    handler.activate({'server_url': SERVER_URL, 'port': SERVER_PORT, 'use_https': USE_HTTPS, 'timeout': TIMEOUT})
    print(c('green', '\nActivated successfully!'))
    time.sleep(1)
    print(c('cyan', f'Engine assigned by server: {handler.get_assigned_version().upper()}'))
    input(c('yellow', 'Press Enter...'))

def apply_pending_update(handler):
    pass
    try:
        from auto_update import maybe_auto_update
    except ImportError:
        try:
            from client.auto_update import maybe_auto_update
        except ImportError:
            return
    try:
        maybe_auto_update(handler, USE_HTTPS)
    except Exception:
        pass

def _build_label():
    pass
    build = str(CLIENT_BUILD or '')
    if not build or not build[0].isdigit():
        return ''
    return ' (%s)' % build

def _human_bytes(n):
    pass
    try:
        n = float(n)
    except Exception:
        return '?'
    for unit in ('B', 'KB', 'MB', 'GB'):
        if n < 1024 or unit == 'GB':
            return '%d B' % n if unit == 'B' else '%.1f %s' % (n, unit)
        n /= 1024
    return '?'

class UpdateProgress:
    pass

    def __init__(self, color):
        self.c = color
        self._width = 0
        self.result = ''
        self.result_text = ''

    def _clear(self):
        if self._width:
            try:
                sys.stdout.write('\r' + ' ' * self._width + '\r')
                sys.stdout.flush()
            except Exception:
                pass
            self._width = 0

    def step(self, text):
        self._clear()
        print(self.c('cyan', '  -> ' + text))

    def done(self, text):
        self._clear()
        print(self.c('green', '  ok ' + text))

    def download(self, done, total):
        self._clear()
        if total and total > 0:
            pct = min(100, int(done * 100 / total))
            width = 24
            filled = int(width * done / total)
            bar = '#' * filled + '.' * (width - filled)
            line = '  [%s] %3d%%  %s of %s' % (bar, pct, _human_bytes(done), _human_bytes(total))
        else:
            line = '  downloading... %s' % _human_bytes(done)
        try:
            sys.stdout.write(line)
            sys.stdout.flush()
            self._width = len(line)
        except Exception:
            pass

    def outcome(self, name, text=''):
        self.result = name
        self.result_text = text

    def finish(self):
        self._clear()

def run_update(handler):
    pass
    print(c('cyan', 'Checking for a newer build...'))
    installed = ''
    reporter = UpdateProgress(c)
    try:
        from auto_update import maybe_auto_update, set_progress
    except ImportError:
        try:
            from client.auto_update import maybe_auto_update, set_progress
        except ImportError:
            print(c('red', 'The update module is not available in this build.'))
            return
    try:
        set_progress(reporter)
        installed = maybe_auto_update(handler, None, USE_HTTPS, True) or ''
    except Exception as e:
        print(c('yellow', f'  [!] The update check failed: {e}'))
        print(c('dim', '      Your current build still works - nothing was changed.'))
        return
    finally:
        try:
            set_progress(None)
        except Exception:
            pass
    if installed:
        print(c('green', f'  [OK] Updated to build {installed}.'))
        print(c('dim', '      Run \'scanner\' again to use the new build.'))
        return
    result = getattr(reporter, 'result', '')
    if result == 'current':
        print(c('green', '  [OK] You are already on the newest build%s. Nothing to do.' % _build_label()))
    elif result == 'offline':
        print(c('yellow', '  [!] The server did not answer.'))
        print(c('dim', '      Check the connection and run \'scanner --update\' again.'))
    elif result == 'rejected':
        print(c('red', '  [X] The update was REJECTED - the manifest signature did not verify.'))
        print(c('dim', '      Nothing was installed. Your current build still works.'))
    elif result == 'failed':
        print(c('yellow', '  [!] The update did not finish.'))
        print(c('dim', '      Nothing was installed. Your current build still works.'))
    elif result == 'not_activated':
        print(c('yellow', '  [!] This device is not activated yet, so there is nothing to update.'))
        print(c('dim', '      Activate it first, then run \'scanner --update\'.'))
    elif result == 'disabled':
        print(c('yellow', '  [!] Updates are switched off on the server.'))
    elif result == 'disabled_on_device':
        print(c('yellow', '  [!] Updates are switched off on this device (ANYISP_NO_AUTOUPDATE).'))
    elif result == 'no_target':
        print(c('yellow', '  [!] The server did not advertise a build for this channel.'))
    elif result == 'throttled':
        print(c('dim', '  The update check was done recently - nothing to do.'))
    else:
        print(c('green', '  [OK] You are on the newest build%s. Nothing to do.' % _build_label()))

def run_assigned_engine(version):
    """Direct engine run - no activation server required."""
    if version == 'v6':
        mod = 'v6_engine'
    else:
        mod = 'v5_engine'
    try:
        engine = __import__(mod)
    except ImportError as e:
        print(c('red', f'Could not load the {version.upper()} engine: {e}'))
        print(c('yellow', 'Some libraries may be missing. Re-run: bash install.sh (or pip install the missing package).'))
        input(c('yellow', 'Press Enter...'))
        return
    engine.SERVER_DAYS_REMAINING = 36500
    engine.run_engine()

def make_activation_config():
    return {'server_url': SERVER_URL, 'port': SERVER_PORT, 'use_https': USE_HTTPS, 'timeout': TIMEOUT}

def try_refresh_activation(handler, attempts=2):
    pass
    for i in range(attempts):
        print(c('yellow', f'\n  [!] Refreshing activation from server ({i + 1}/{attempts})...'))
        try:
            handler.activate(make_activation_config())
            print(c('green', '  [OK] Activation refreshed. Welcome back!'))
            return True
        except LicenseError as e:
            print(c('red', f'  [X] Server said: {e}'))
            if i + 1 < attempts:
                again = input(c('yellow', '      Try again? (y/n): ')).strip().lower()
                if again not in ('y', ''):
                    break
    return False

def _wipe_config(handler):
    pass
    try:
        if handler.is_configured() and os.path.exists(handler.config_path):
            os.remove(handler.config_path)
    except Exception:
        pass
    try:
        if os.path.exists(handler.breach_queue_path):
            os.remove(handler.breach_queue_path)
    except Exception:
        pass

def recover_unreadable_activation(handler):
    pass
    print(c('yellow', '\n  [!] The saved activation cannot be used on this device.'))
    print(c('dim', '      (a system update, a factory reset, or an older install)'))
    print(c('yellow', '      Activating again with the current device id...'))
    _wipe_config(handler)
    try:
        first_time_activation(handler, quiet=True)
    except LicenseError as e:
        print(c('red', f'Activation failed: {e}'))
        print(c('yellow', 'Send this DEVICE ID to the owner to activate it:'))
        print(handler.device_id)
        print(c('magenta', OWNER_CONTACT))
        return False
    return handler.validate() == 'valid'

def show_status(handler):
    pass
    print(c('green', '\n  ANYISP SCANNER STATUS'))
    print(c('dim', '  ' + '-' * 46))
    print('  Device ID      : ' + handler.device_id)
    label = _build_label().strip(' ()')
    print('  Build          : ' + (label or 'unknown'))
    cfg = None
    readable = True
    try:
        cfg = handler._load_config()
    except Exception as exc:
        readable = False
        cfg = {}
        print('  Saved config   : CANNOT BE READ (%s)' % type(exc).__name__)
    else:
        print('  Saved config   : ' + ('present' if handler.is_configured() else 'not activated yet'))
    if readable and handler.is_configured():
        stored_id = (cfg or {}).get('device_id', '')
        print('  Device id      : ' + ('matches' if stored_id == handler.device_id else 'DIFFERS from the saved activation'))
        print('  Licence expiry : ' + str((cfg or {}).get('expiry_date', '(none)')))
        try:
            days = handler.days_remaining()
            print('  Days left      : ' + str(days))
        except Exception:
            pass
        token = (cfg or {}).get('token') or ''
        print('  Session token  : ' + ('present (%d chars)' % len(token) if token else 'MISSING'))
        print('  Server         : ' + str((cfg or {}).get('server', '(none)')))
        plan = []
        if (cfg or {}).get('policy_verified'):
            plan.append('signed policy cached')
        if (cfg or {}).get('server_signed'):
            plan.append('server signs')
        if (cfg or {}).get('degraded'):
            plan.append('degraded: ' + str(cfg.get('degraded_reason', '?')))
        if plan:
            print('  Offline proof  : ' + '; '.join(plan))
    try:
        status = handler.validate()
    except Exception as exc:
        status = 'error: %s' % exc
    print('  validate()     : ' + str(status))
    hb = None
    if not handler.is_configured():
        print('  heartbeat()    : n/a (this device has not been activated yet)')
        print('  policy         : n/a (this device has not been activated yet)')
        policy_ok = None
    else:
        try:
            hb = handler.heartbeat(USE_HTTPS)
        except Exception:
            hb = None
        line = {True: 'server authorised this device', False: 'SERVER REFUSED this device', None: 'no answer (offline / unreachable)'}.get(hb, str(hb))
        if hb is False:
            detail = getattr(handler, 'last_server_error', '') or ''
            code = getattr(handler, 'last_server_code', '') or ''
            status_code = getattr(handler, 'last_server_status', 0) or 0
            extra = []
            if status_code:
                extra.append('HTTP %s' % status_code)
            if detail:
                extra.append(detail)
            if code:
                extra.append('code %s' % code)
            if extra:
                line += ' (' + ', '.join(extra) + ')'
        print('  heartbeat()    : ' + line)
        policy_ok = None
        try:
            policy_ok = handler.fetch_policy(USE_HTTPS)
        except Exception:
            policy_ok = None
        print('  policy         : ' + {True: 'served and verified', False: 'refused by the server', None: 'not available'}.get(policy_ok, str(policy_ok)))
    allowed, why = handler.engine_allowed(live_ok=hb is True or policy_ok is True)
    print(c('green' if allowed else 'red', '  MAY THE SCANNER RUN : ' + ('YES (%s)' % why if allowed else 'NO (%s)' % why)))
    if not allowed:
        reason = handler.offline_block_reason()
        if reason:
            print(c('yellow', '  Blocked because : ' + reason))
    print(c('dim', '  ' + '-' * 46))
    print(c('dim', '  Send this screen to the owner if you need help.'))

def handle_cli_command(handler):
    pass
    args = sys.argv[1:]
    if not args:
        return False
    cmd = args[0].lower().lstrip('-')
    if cmd in ('id', 'device-id', 'show-id'):
        show_device_id()
        return True
    if cmd in ('status', 'diag', 'diagnose', 'doctor'):
        show_status(handler)
        return True
    if cmd in ('update', 'upgrade', 'up', 'self-update'):
        run_update(handler)
        return True
    if cmd in ('reset', 'reinstall'):
        _wipe_config(handler)
        print(c('green', 'Old activation cleared. Starting fresh activation...'))
        first_time_activation(handler)
        return True
    if cmd in ('refresh', 're', 'renew', 'forced-refresh', 're-activate'):
        if not handler.is_configured():
            print(c('yellow', 'No saved activation found. Running first-time activation...'))
            first_time_activation(handler)
            return True
        print(c('cyan', 'Refreshing activation from server...'))
        if try_refresh_activation(handler, attempts=3):
            print(c('green', '\nDone. Activation refreshed - just run \'scanner\' to start.'))
        else:
            print(c('red', '\nRefresh failed. The server says this device is not active.'))
            print(c('magenta', OWNER_CONTACT))
            print(c('yellow', 'Send this device ID with your message:'))
            print(c('cyan', handler.device_id))
        return True
    return False

import os as _os, json as _json

def _find_access_json():
    env = _os.environ.get('GHOSTSCAN_ACCESS_JSON')
    if env and _os.path.exists(env):
        return env
    here = _os.path.dirname(_os.path.abspath(__file__))
    for base in (here, _os.path.dirname(here)):
        p = _os.path.join(base, 'access.json')
        if _os.path.exists(p):
            return p
    return None

def _load_codes():
    p = _find_access_json()
    if not p:
        return None, p
    try:
        with open(p) as f:
            data = _json.load(f)
        return data.get('codes', {}), p
    except Exception:
        return {}, p

def _used_codes():
    p = _os.environ.get('GHOSTSCAN_USED_JSON') or _os.path.expanduser('~/.ghostscan/used.json')
    try:
        with open(p) as f:
            return set(_json.load(f).get('used', []))
    except Exception:
        return set()

def _mark_used(code):
    p = _os.environ.get('GHOSTSCAN_USED_JSON') or _os.path.expanduser('~/.ghostscan/used.json')
    _os.makedirs(_os.path.dirname(p), exist_ok=True)
    try:
        with open(p) as f:
            data = _json.load(f)
    except Exception:
        data = {'used': []}
    if code not in data['used']:
        data['used'].append(code)
    with open(p, 'w') as f:
        _json.dump(data, f, indent=2)

def _pin_gate():
    codes, _ = _load_codes()
    if codes is None:
        print(c('red', '  [X] access.json missing - no access codes configured.'))
        return False
    used = _used_codes()
    print(c('cyan', '  ACCESS REQUIRED - enter your code:'))
    for attempt in range(3):
        try:
            code = input(c('magenta', '  > ')).strip()
        except (EOFError, KeyboardInterrupt):
            print()
            return False
        if code in codes and not codes[code].get('used') and code not in used:
            _mark_used(code)
            print(c('green', '  [OK] Code accepted. Access granted.'))
            return True
        left = 2 - attempt
        print(c('red', f'  [X] Invalid or already-used code. {left} attempt(s) left.'))
    print(c('red', '  [X] Denied. Contact @mrfrankofc for a code.'))
    return False

def main():
    clear_screen()
    print(c('green', f'  ANYISP SCANNER  [build {CLIENT_BUILD}]  '))
    if not _pin_gate():
        input(c('yellow', 'Press Enter to exit...'))
        sys.exit(1)

    version = 'v6'
    print(c('cyan', f'Engine: {version.upper()}'))
    time.sleep(1)
    run_assigned_engine(version)

if __name__ == '__main__':
    try:
        main()
    except KeyboardInterrupt:
        print(c('yellow', '\nExiting...'))
        sys.exit(0)
    except Exception as e:
        print(c('red', f'Fatal error: {e}'))
        input(c('yellow', 'Press Enter...'))
        sys.exit(1)
