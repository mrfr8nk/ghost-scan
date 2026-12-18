
"""
V6 ANYISP SNI FINDER SCRIPT 2026 PREMIUM
- Auto-adjusts to terminal width (zoom in/out safe)
- Universal back-to-main-menu on every prompt
- Menu renumbered uniformly 1-10
- Hybrid scanning (file-IP → DNS fallback)
- Exhaustive server name detection
"""
import asyncio
import aiohttp
import ipaddress
import ssl
import socket
import re
import shutil
import time
import sys
import json
from colorama import init, Fore, Style
from tqdm import tqdm
import hashlib
import datetime
import requests
from bs4 import BeautifulSoup
import os
import subprocess
import signal
from concurrent.futures import ThreadPoolExecutor, as_completed, wait, FIRST_COMPLETED
import urllib.parse
from urllib.parse import urlparse
from collections import OrderedDict, deque
import threading
import queue
import select
from dataclasses import dataclass, field
try:
    import dns.resolver
    DNS_AVAILABLE = True
except ImportError:
    DNS_AVAILABLE = False
try:
    import tldextract
    _tld_extract = tldextract.TLDExtract(suffix_list_urls=())
    _TLDE_OK = True
except ImportError:
    _TLDE_OK = False
    _tld_extract = None
init(autoreset=True)
RESULTS_FILE = 'V6.txt'
STATE_FILE = 'scan_state.json'
BACK_TOKENS = ('back', 'exit', 'quit', 'q', 'menu', 'main')
RESET_C = '[0m'
FIRE_1 = (255, 40, 0)
FIRE_2 = (255, 200, 40)
CYAN_1 = (0, 200, 255)
CYAN_2 = (0, 100, 200)
PINK_1 = (255, 60, 150)
PINK_2 = (200, 20, 100)
SOFT_CYAN = '[38;2;150;230;255m'
GOLD = '[38;2;255;200;40m'
WHITE_B = '[1;37m'
DIM_GRAY = '[38;2;120;120;120m'
ORANGE = '[38;2;255;140;0m'
HOT_PINK = '[38;2;255;80;180m'

def grad(text, c1, c2):
    if not text:
        return ''
    n = len(text)
    out = []
    for i, ch in enumerate(text):
        t = i / max(n - 1, 1)
        r = int(c1[0] + (c2[0] - c1[0]) * t)
        g = int(c1[1] + (c2[1] - c1[1]) * t)
        b = int(c1[2] + (c2[2] - c1[2]) * t)
        out.append(f'\x1b[38;2;{r};{g};{b}m{ch}')
    return ''.join(out) + RESET_C

def is_back(text):
    return isinstance(text, str) and text.strip().lower() in BACK_TOKENS

def ask(prompt, allow_back=True):
    try:
        val = input(prompt).strip()
    except (EOFError, KeyboardInterrupt):
        print()
        return None
    if allow_back and is_back(val):
        return None
    return val

def term_width(default=100):
    try:
        return shutil.get_terminal_size().columns
    except Exception:
        return default

def term_lines(default=30):
    try:
        return shutil.get_terminal_size().lines
    except Exception:
        return default

def center_block(text, width=None):
    if width is None:
        width = term_width()
    width = max(40, width)
    if len(text) > width - 2:
        text = text[:max(0, width - 5)] + '...'
    return text.center(width)

def print_art(art_lines, color=''):
    if not art_lines:
        return
    w = max(40, term_width())
    reset = '[0m'
    art_w = max((len(l) for l in art_lines))
    if art_w > w - 2:
        art_w = w - 2
        art_lines = [l[:art_w] for l in art_lines]
    pad = max(0, (w - art_w) // 2)
    prefix = ' ' * pad
    for line in art_lines:
        print(prefix + color + line.ljust(art_w) + reset)

def handle_sigint(signal, frame):
    print(f'{Fore.RED}\nProgram interrupted. Exiting gracefully...{Style.RESET_ALL}')
    sys.exit(0)
signal.signal(signal.SIGINT, handle_sigint)

def get_build_prop_info():
    try:
        cmd = 'getprop'
        output = subprocess.check_output(cmd, shell=True).decode()
        props = {}
        for line in output.split('\n'):
            if '[ro.serialno]' in line or '[ro.product.model]' in line or '[ro.product.brand]' in line:
                key = line.split('[')[1].split(']')[0]
                value = line.split('[')[2].split(']')[0]
                props[key] = value
        return props
    except:
        return {}

def get_cpu_serial():
    try:
        with open('/proc/cpuinfo', 'r') as f:
            for line in f:
                if line.startswith('Serial'):
                    return line.split(':')[1].strip()
    except:
        return ''

def get_device_id():
    identifiers = []
    build_props = get_build_prop_info()
    for key in sorted(build_props.keys()):
        identifiers.append(str(build_props[key]))
    try:
        cmd = 'settings get secure android_id'
        android_id = subprocess.check_output(cmd, shell=True).decode().strip()
        identifiers.append(android_id)
    except:
        pass
    cpu_serial = get_cpu_serial()
    if cpu_serial:
        identifiers.append(cpu_serial)
    if not identifiers:
        system_files = ['/sys/class/android_usb/android0/iSerial', '/sys/class/net/wlan0/address', '/sys/class/net/eth0/address']
        for file_path in system_files:
            try:
                with open(file_path, 'r') as f:
                    content = f.read().strip()
                    if content:
                        identifiers.append(content)
            except:
                continue
    device_string = '|'.join([str(x) for x in identifiers if x])
    if not device_string:
        device_string = 'fallback_identifier'
    device_hash = hashlib.sha256(device_string.encode()).hexdigest()
    formatted_id = '-'.join([device_hash[i:i + 4] for i in range(0, 16, 4)])
    return formatted_id.upper()

def check_device_id():
    allowed_device_ids = ['1BE6-B38D-4664-0C1E', 'B89A-5D6B-CD3C-7A4B', '959F-CA7B-F736-E3A0', 'B5AC-E9DD-E7B2-777F', '042F-E0DA-5A87-7ECC', '924E-625D-D286-6DED']
    device_id = get_device_id()
    if device_id in allowed_device_ids:
        print(f'{Fore.CYAN}DEVICE IS ALLOWED TO RUN SCRIPT{Style.RESET_ALL}')
    else:
        print(f'{Fore.RED}DEVICE IS NOT ALLOWED CONTACT OWNER TO PURCHASE https://t.me/mrfrankofc {Style.RESET_ALL}')
        sys.exit(1)
EXPIRY_DATE = datetime.datetime(3026, 4, 8)
LAST_RUN_FILE = 'last_run.json'

def is_expired():
    return datetime.datetime.now() > EXPIRY_DATE

def detect_date_tampering():
    if os.path.exists(LAST_RUN_FILE):
        with open(LAST_RUN_FILE, 'r') as file:
            data = json.load(file)
            last_run_date = datetime.datetime.strptime(data['last_run'], '%Y-%m-%d %H:%M:%S')
            if datetime.datetime.now() < last_run_date:
                return True
    return False

def update_last_run_date():
    with open(LAST_RUN_FILE, 'w') as file:
        data = {'last_run': datetime.datetime.now().strftime('%Y-%m-%d %H:%M:%S')}
        json.dump(data, file)
SERVER_DAYS_REMAINING = 0

def days_remaining():
    return SERVER_DAYS_REMAINING

def self_destruct():
    print('[91m[1mThis program has expired and will now self-destruct. RENEW https://t.me/mrfrankofc[0m')
    script_path = os.path.abspath(sys.argv[0])
    try:
        os.remove(script_path)
    except Exception as e:
        print(f'Error during self-destruction: {e}')
    sys.exit(1)

def license_check():
    if is_expired():
        self_destruct()
    if detect_date_tampering():
        print('[91mDate tampering detected WARNING. Exiting...[0m')
        sys.exit(1)
    print('[96m[1mACTIVE ACCOUNT . Days remaining until expiry: {}[0m'.format(days_remaining()))
    update_last_run_date()
if __name__ == '__main__':
    license_check()

def clear_screen():
    os.system('cls' if os.name == 'nt' else 'clear')

def append_to_v4(content):
    try:
        with open(RESULTS_FILE, 'a', encoding='utf-8') as f:
            f.write(content + '\n')
    except Exception as e:
        print(f'{Fore.RED}Error writing to {RESULTS_FILE}: {e}{Style.RESET_ALL}')
SNI_SSH_HOST = 'ssh.cold-play.xyz'
SNI_SSH_PORT = 443
SNI_DEFAULT_THREADS = 60
SNI_DEFAULT_TIMEOUT = 8.0
SNI_DOMAIN_RE = re.compile('^[A-Za-z0-9._\\-]+$')
SNI_CLIENT_IDENT = b'SSH-2.0-OpenSSH_8.9\r\n'

def raise_file_limit(target=65535):
    try:
        import resource
    except ImportError:
        return None
    try:
        soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
        if hard < target:
            try:
                resource.setrlimit(resource.RLIMIT_NOFILE, (hard, target))
                soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
            except (ValueError, PermissionError, OSError):
                pass
        new_soft = min(target, hard)
        if soft < new_soft:
            try:
                resource.setrlimit(resource.RLIMIT_NOFILE, (new_soft, hard))
            except (ValueError, PermissionError, OSError):
                pass
        return resource.getrlimit(resource.RLIMIT_NOFILE)
    except Exception:
        return None

def _sni_count_valid(path, start_line):
    total = 0
    skipped = 0
    try:
        with open(path, 'r', encoding='utf-8', errors='ignore') as f:
            for i, line in enumerate(f):
                if i < start_line:
                    continue
                d = line.strip()
                if not d or d.startswith('#'):
                    continue
                if SNI_DOMAIN_RE.match(d):
                    total += 1
                else:
                    skipped += 1
    except Exception:
        return (0, 0)
    return (total, skipped)

def _sni_iter_valid(path, start_line):
    with open(path, 'r', encoding='utf-8', errors='ignore') as f:
        for i, line in enumerate(f):
            if i < start_line:
                continue
            d = line.strip()
            if not d or d.startswith('#'):
                continue
            if SNI_DOMAIN_RE.match(d):
                yield d

def _sni_ssl_ctx():
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    try:
        ctx.set_ciphers('DEFAULT@SECLEVEL=1')
    except Exception:
        pass
    return ctx

def _sni_check(domain, timeout):
    raw = None
    tls = None
    try:
        raw = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        raw.settimeout(timeout)
        raw.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        raw.connect((SNI_SSH_HOST, SNI_SSH_PORT))
        tls = _sni_ssl_ctx().wrap_socket(raw, server_hostname=domain)
        tls.settimeout(timeout)
        try:
            tls.sendall(SNI_CLIENT_IDENT)
        except Exception:
            pass
        buf = b''
        deadline = time.time() + timeout
        while time.time() < deadline:
            try:
                chunk = tls.recv(512)
            except socket.timeout:
                break
            except Exception:
                break
            if not chunk:
                break
            buf += chunk
            if b'\n' in buf or len(buf) >= 256:
                break
        if buf.startswith(b'SSH-'):
            return True
        if buf and (b'<' in buf[:200] or b'cold-play' in buf.lower()):
            return True
        return False
    except ssl.SSLError:
        return False
    except (socket.timeout, ConnectionRefusedError, OSError):
        return False
    except Exception:
        return False
    finally:
        for s in (tls, raw):
            try:
                if s:
                    s.close()
            except Exception:
                pass

def _sni_run_scan(input_path, start_line, results_file, timeout, threads, total):
    found = 0
    v6_handle = None
    try:
        try:
            v6_handle = open(RESULTS_FILE, 'a', encoding='utf-8')
        except Exception:
            v6_handle = None
        with open(results_file, 'w', encoding='utf-8') as outfile, ThreadPoolExecutor(max_workers=threads) as executor:
            it = _sni_iter_valid(input_path, start_line)
            futures = {}
            for _ in range(threads):
                try:
                    d = next(it)
                    futures[executor.submit(_sni_check, d, timeout)] = d
                except StopIteration:
                    break
            with tqdm(total=total, desc=f'{Fore.CYAN}Probing SNIs{Style.RESET_ALL}', unit='sni', dynamic_ncols=True, bar_format='{l_bar}{bar}| {n_fmt}/{total_fmt} [{elapsed}<{remaining}, {rate_fmt}] {postfix}') as pbar:
                while futures:
                    done, _ = wait(futures.keys(), return_when=FIRST_COMPLETED)
                    for fut in done:
                        domain = futures.pop(fut, None)
                        if domain is None:
                            continue
                        try:
                            alive = fut.result()
                        except Exception:
                            alive = False
                        if alive:
                            found += 1
                            outfile.write(f'{domain}\n')
                            outfile.flush()
                            if v6_handle:
                                try:
                                    v6_handle.write(domain + '\n')
                                    v6_handle.flush()
                                except Exception:
                                    pass
                            tqdm.write(f'{Fore.GREEN}[+]{Style.RESET_ALL} {Fore.CYAN}{domain}{Style.RESET_ALL} {Fore.GREEN}ALIVE{Style.RESET_ALL}')
                        pbar.update(1)
                        pbar.set_postfix_str(f'found={found}')
                        try:
                            d = next(it)
                            futures[executor.submit(_sni_check, d, timeout)] = d
                        except StopIteration:
                            pass
    except KeyboardInterrupt:
        print(f'\n{Fore.YELLOW}Scan interrupted by user.{Style.RESET_ALL}')
    except Exception as e:
        print(f'\n{Fore.RED}Scan error: {e}{Style.RESET_ALL}')
    finally:
        if v6_handle:
            try:
                v6_handle.close()
            except Exception:
                pass
    return found

async def ssh_sni_direct_scanner():
    limits = raise_file_limit(65535)
    if limits:
        soft, hard = limits
        print(f'{Fore.CYAN}[i] Open file limit: soft={soft} hard={hard}{Style.RESET_ALL}')
    while True:
        try:
            clear_screen()
            w = term_width()
            print()
            print(f"{Fore.RED}{Style.BRIGHT}{center_block('SSH+SNI DIRECT HOSTNAME PORT 443 SCANNER', w)}{Style.RESET_ALL}")
            print(f"{Fore.CYAN}{center_block('Telegram: @Hacker254prime', w)}{Style.RESET_ALL}")
            print(f"{Fore.YELLOW}{center_block(chr(34) + 'Type back at any time to return to main menu' + chr(34), w)}{Style.RESET_ALL}")
            print()
            while True:
                input_file = ask(f"\n{Fore.CYAN}Path to SNI/domain list (or 'back'): {Style.RESET_ALL}")
                if input_file is None:
                    return
                if not input_file:
                    print(f'{Fore.YELLOW}Enter a file path.{Style.RESET_ALL}')
                    continue
                if not os.path.isfile(input_file):
                    print(f'{Fore.RED}File not found: {input_file}{Style.RESET_ALL}')
                    continue
                break
            try:
                size_mb = os.path.getsize(input_file) / (1024 * 1024)
                print(f'{Fore.CYAN}File size: {size_mb:.1f} MB{Style.RESET_ALL}')
            except Exception:
                pass
            while True:
                results_file = ask(f"{Fore.CYAN}Output file (default: sni_alive.txt, or 'back'): {Style.RESET_ALL}")
                if results_file is None:
                    return
                if not results_file:
                    results_file = 'sni_alive.txt'
                    break
                if not re.match('^[\\w\\-. ]+$', results_file):
                    print(f'{Fore.RED}Invalid file name.{Style.RESET_ALL}')
                    continue
                break
            while True:
                v = ask(f"{Fore.CYAN}Start from line (default 0, or 'back'): {Style.RESET_ALL}")
                if v is None:
                    return
                if not v:
                    start_line = 0
                    break
                if v.isdigit():
                    start_line = int(v)
                    break
                print(f'{Fore.RED}Invalid number.{Style.RESET_ALL}')
            print(f'{Fore.CYAN}Counting valid domains...{Style.RESET_ALL}')
            total, skipped = _sni_count_valid(input_file, start_line)
            if total == 0:
                print(f'{Fore.RED}No valid hostnames found after line {start_line}.{Style.RESET_ALL}')
                input('Press Enter to continue...')
                continue
            note = f' ({skipped} invalid skipped)' if skipped else ''
            print(f'{Fore.GREEN}Will scan {total} valid domains{note}{Style.RESET_ALL}')
            while True:
                v = ask(f"{Fore.CYAN}Timeout seconds (default {SNI_DEFAULT_TIMEOUT:g}, or 'back'): {Style.RESET_ALL}")
                if v is None:
                    return
                if not v:
                    timeout = SNI_DEFAULT_TIMEOUT
                    break
                try:
                    timeout = float(v)
                    if timeout > 0:
                        break
                    print(f'{Fore.RED}Must be > 0.{Style.RESET_ALL}')
                except ValueError:
                    print(f'{Fore.RED}Invalid number.{Style.RESET_ALL}')
            while True:
                v = ask(f"{Fore.CYAN}Threads (default {SNI_DEFAULT_THREADS}, or 'back'): {Style.RESET_ALL}")
                if v is None:
                    return
                if not v:
                    threads = SNI_DEFAULT_THREADS
                    break
                try:
                    threads = int(v)
                    if threads >= 1:
                        break
                    print(f'{Fore.RED}Must be >= 1.{Style.RESET_ALL}')
                except ValueError:
                    print(f'{Fore.RED}Invalid number.{Style.RESET_ALL}')
            sep = '─' * min(60, term_width() - 2)
            print()
            print(f'{Fore.CYAN}{sep}{Style.RESET_ALL}')
            print(f'  File    : {input_file}')
            print(f'  Domains : {total}')
            print(f'  Output  : {results_file}')
            print(f'  Timeout : {timeout:g}s')
            print(f'  Threads : {threads}')
            print(f'  Target  : {SNI_SSH_HOST}:{SNI_SSH_PORT}')
            print(f'{Fore.CYAN}{sep}{Style.RESET_ALL}')
            go = ask(f"{Fore.YELLOW}Press Enter to start (or 'back'): {Style.RESET_ALL}")
            if go is None:
                return
            start_time = time.time()
            found = _sni_run_scan(input_file, start_line, results_file, timeout, threads, total)
            elapsed = time.time() - start_time
            sep2 = '═' * min(60, term_width() - 2)
            print()
            print(f'{Fore.GREEN}{sep2}{Style.RESET_ALL}')
            print(f'{Fore.GREEN}SCAN COMPLETE{Style.RESET_ALL}')
            print(f'  Tested : {total}')
            print(f'  Alive  : {found}')
            print(f'  Time   : {elapsed:.1f}s')
            if elapsed > 0:
                print(f'  Speed  : {total / elapsed:.1f} SNI/s')
            print(f'  Saved  : {results_file}')
            print(f'{Fore.GREEN}{sep2}{Style.RESET_ALL}')
            while True:
                c = ask(f'\n{Fore.CYAN}1. Scan another file\n2. Back to main menu\nChoose (1-2): {Style.RESET_ALL}')
                if c is None or c == '2':
                    return
                if c == '1':
                    break
                print(f'{Fore.RED}Invalid choice.{Style.RESET_ALL}')
        except KeyboardInterrupt:
            print(f'\n{Fore.YELLOW}Cancelled.{Style.RESET_ALL}')
            return
        except Exception as e:
            print(f'{Fore.RED}Unexpected error: {e}{Style.RESET_ALL}')
            input('Press Enter to continue...')
DEFAULT_THREADS = 300
DEFAULT_TIMEOUT = 2.0
DEFAULT_PORT = 80
DEFAULT_OUTPUT = 'alive_results.txt'
CHUNK_SIZE = 1000
scan_state = {'total_cidrs': 0, 'done_cidrs': 0, 'total_ips': 0, 'scanned_ips': 0, 'found': 0, 'start_time': 0.0, 'out_file': None, 'show_live': True, 'threads': DEFAULT_THREADS}
_last_progress_len = 0

def host_count(net):
    if net.version != 4:
        return 0
    if net.prefixlen == 32:
        return 1
    if net.prefixlen == 31:
        return 2
    return net.num_addresses - 2

def _clear_progress_line():
    global _last_progress_len
    if _last_progress_len > 0:
        sys.stdout.write('\r' + ' ' * _last_progress_len + '\r')
        sys.stdout.flush()
        _last_progress_len = 0

def _write_progress():
    global _last_progress_len
    s = scan_state
    elapsed = time.time() - s['start_time']
    speed = s['scanned_ips'] / elapsed if elapsed > 0 else 0
    remaining = s['total_ips'] - s['scanned_ips']
    line = f"[CIDRs {s['done_cidrs']}/{s['total_cidrs']}] [IPs {s['scanned_ips']:,}/{s['total_ips']:,} | Left {remaining:,}] [Found {s['found']}] [{speed:,.0f} IP/s]"
    w = term_width()
    if len(line) > w - 1:
        line = line[:w - 4] + '...'
    sys.stdout.write('\r' + line)
    sys.stdout.flush()
    _last_progress_len = len(line)

async def fetch_status_custom_port(session, url, semaphore, timeout):
    try:
        async with semaphore:
            async with session.get(url, timeout=timeout) as response:
                server = response.headers.get('Server', 'Unknown')
                return (response.status, server)
    except asyncio.TimeoutError:
        return (None, 'Timeout')
    except Exception as e:
        return (None, f'Error: {e}')

async def scan_ip_custom_port(ip, port, semaphore, timeout):
    url = f'http://{ip}:{port}'
    async with aiohttp.ClientSession() as session:
        status, server = await fetch_status_custom_port(session, url, semaphore, timeout)
        if status and status != 302 and ('Error' not in server):
            out_f = scan_state['out_file']
            if out_f:
                try:
                    out_f.write(f'{ip}:{port} {status} {server}\n')
                    out_f.flush()
                except Exception:
                    pass
            scan_state['found'] += 1
            if scan_state['show_live']:
                _clear_progress_line()
                line = f'{Fore.GREEN}{ip}:{port}: {Fore.CYAN}{status} {Fore.MAGENTA}{server}'
                w = term_width()
                if len(line) > w - 1:
                    line = line[:w - 4] + '...'
                print(line)
        scan_state['scanned_ips'] += 1
        _write_progress()

async def scan_cidr_block_custom_port(cidr_block, port, timeout):
    network = ipaddress.ip_network(cidr_block, strict=False)
    ips = network.hosts()
    semaphore = asyncio.Semaphore(scan_state['threads'])
    ip_list = list(ips)
    if scan_state['show_live']:
        _clear_progress_line()
        print(f"{Fore.RED}{Style.BRIGHT}{center_block(f'SCANNING {cidr_block} ON PORT {port}')}{Style.RESET_ALL}")
    for i in range(0, len(ip_list), CHUNK_SIZE):
        chunk = ip_list[i:i + CHUNK_SIZE]
        tasks = [scan_ip_custom_port(str(ip), port, semaphore, timeout) for ip in chunk]
        await asyncio.gather(*tasks)
    scan_state['done_cidrs'] += 1
    _write_progress()

async def custom_port_scanner():
    global _last_progress_len
    while True:
        clear_screen()
        title = 'IP CIDR SCANNER CUSTOM PORT SCAN V6'
        subtitle = 'CREATOR TELEGRAM: @mrfrankofc'
        art_lines = ['░░░░░▄▄▄▄▀▀▀▀▀▀▀▀▄▄▄▄▄▄░░░░░░░', '░░░░░█░░░░▒▒▒▒▒▒▒▒▒▒▒▒░░▀▀▄░░░░', '░░░░█░░░▒▒▒▒▒▒░░░░░░░░▒▒▒░░█░░░', '░░░█░░░░░░▄██▀▄▄░░░░░▄▄▄░░░░█░░', '░▄▀▒▄▄▄▒░█▀▀▀▀▄▄█░░░██▄▄█░░░░█░', '█░▒█▒▄░▀▄▄▄▀░░░░░░░░█░░░▒▒▒▒▒░█', '█░▒█░█▀▄▄░░░░░█▀░░░░▀▄░░▄▀▀▀▄▒█', '░█░▀▄░█▄░█▀▄▄░▀░▀▀░▄▄▀░░░░█░░█░', '░░█░░░▀▄▀█▄▄░█▀▀▀▄▄▄▄▀▀█▀██░█░░', '░░░█░░░░██░░▀█▄▄▄█▄▄█▄████░█░░░', '░░░░█░░░░▀▀▄░█░░░█░█▀██████░█░░', '░░░░░▀▄░░░░░▀▀▄▄▄█▄█▄█▄█▄▀░░█░░', '░░░░░░░▀▄▄░▒▒▒▒░░░░░░░░░░▒░░░█░', '░░░░░░░░░░▀▀▄▄░▒▒▒▒▒▒▒▒▒▒░░░░█░', '░░░░░░░░░░░░░░▀▄▄▄▄▄░░░░░░░░█░░']
        print(f'{Fore.RED}{Style.BRIGHT}{center_block(title)}{Style.RESET_ALL}')
        print(f'{Fore.CYAN}{center_block(subtitle)}{Style.RESET_ALL}')
        print(f"{Fore.RED}{Style.BRIGHT}{center_block('DEVELOPER IS NOT RESPONSIBLE FOR ANY HARM TO YOUR NETWORK')}{Style.RESET_ALL}")
        print_art(art_lines, Fore.RED + Style.BRIGHT)
        print()
        print(f'{Fore.YELLOW}Enter a single CIDR  OR  path to a .txt file of CIDRs{Style.RESET_ALL}')
        src = ask('Input (or \'back\'): ')
        if src is None:
            return
        if not src:
            print(f'{Fore.RED}No input given.{Style.RESET_ALL}')
            input('Press Enter to continue...')
            continue
        if os.path.isfile(src):
            mode = 'file'
            try:
                with open(src, 'r', encoding='utf-8', errors='ignore') as f:
                    cidr_list = [l.strip() for l in f if l.strip() and (not l.strip().startswith('#'))]
            except Exception as e:
                print(f'{Fore.RED}Error reading file: {e}{Style.RESET_ALL}')
                input('Press Enter to continue...')
                continue
            if not cidr_list:
                print(f'{Fore.RED}No CIDRs found in file.{Style.RESET_ALL}')
                input('Press Enter to continue...')
                continue
        else:
            mode = 'single'
            cidr_list = [c.strip() for c in src.split(',') if c.strip()]
        valid_nets = []
        total_ips = 0
        for c in cidr_list:
            try:
                net = ipaddress.ip_network(c, strict=False)
                if net.version != 4:
                    print(f'{Fore.YELLOW}Skipping non-IPv4: {c}{Style.RESET_ALL}')
                    continue
                valid_nets.append(net)
                total_ips += host_count(net)
            except ValueError:
                print(f'{Fore.YELLOW}Skipping invalid CIDR: {c}{Style.RESET_ALL}')
        if not valid_nets:
            print(f'{Fore.RED}No valid CIDRs to scan.{Style.RESET_ALL}')
            input('Press Enter to continue...')
            continue
        port = DEFAULT_PORT
        while True:
            v = ask(f"Port [{DEFAULT_PORT}] (or 'back'): ")
            if v is None:
                return
            if not v:
                port = DEFAULT_PORT
                break
            try:
                port = int(v)
                if 1 <= port <= 65535:
                    break
                print(f'{Fore.RED}Port must be 1-65535.{Style.RESET_ALL}')
            except ValueError:
                print(f'{Fore.RED}Invalid port input.{Style.RESET_ALL}')
        threads = DEFAULT_THREADS
        while True:
            v = ask(f"Threads [{DEFAULT_THREADS}] (or 'back'): ")
            if v is None:
                return
            if not v:
                threads = DEFAULT_THREADS
                break
            try:
                threads = int(v)
                if threads >= 1:
                    break
                print(f'{Fore.RED}Threads must be >= 1.{Style.RESET_ALL}')
            except ValueError:
                print(f'{Fore.RED}Invalid number.{Style.RESET_ALL}')
        timeout = DEFAULT_TIMEOUT
        while True:
            v = ask(f"Timeout seconds [{DEFAULT_TIMEOUT}] (or 'back'): ")
            if v is None:
                return
            if not v:
                timeout = DEFAULT_TIMEOUT
                break
            try:
                timeout = float(v)
                if timeout > 0:
                    break
                print(f'{Fore.RED}Timeout must be > 0.{Style.RESET_ALL}')
            except ValueError:
                print(f'{Fore.RED}Invalid number.{Style.RESET_ALL}')
        v = ask(f"Output file [{DEFAULT_OUTPUT}] (or 'back'): ")
        if v is None:
            return
        out_path = v if v else DEFAULT_OUTPUT
        if not out_path.endswith('.txt'):
            out_path += '.txt'
        if mode == 'single':
            show_live = True
            print(f'{Fore.GREEN}Live results enabled (single CIDR mode).{Style.RESET_ALL}')
        else:
            show_live = False
            while True:
                ans = ask('Show live results on screen? (y/N) (or \'back\'): ')
                if ans is None:
                    return
                ans = ans.lower()
                if ans in ('', 'n', 'no'):
                    show_live = False
                    break
                if ans in ('y', 'yes'):
                    show_live = True
                    break
                print(f'{Fore.RED}Answer y or n.{Style.RESET_ALL}')
        print()
        print(f"{Fore.CYAN}{'─' * min(60, term_width() - 2)}{Style.RESET_ALL}")
        print(f'  Source       : {mode.upper()} ({src})')
        print(f'  CIDRs        : {len(valid_nets):,}')
        print(f'  Total IPs    : {total_ips:,}')
        print(f'  Port         : {port}')
        print(f'  Threads      : {threads}')
        print(f'  Timeout      : {timeout}s')
        print(f'  Output       : {out_path}')
        print(f"  Live results : {('YES' if show_live else 'NO (file only)')}")
        print(f"{Fore.CYAN}{'─' * min(60, term_width() - 2)}{Style.RESET_ALL}")
        go = ask(f"{Fore.YELLOW}Press Enter to start scan (or 'back'): {Style.RESET_ALL}")
        if go is None:
            return
        clear_screen()
        print(f'{Fore.RED}{Style.BRIGHT}{center_block(title)}{Style.RESET_ALL}')
        print(f'{Fore.CYAN}{center_block(subtitle)}{Style.RESET_ALL}')
        print()
        scan_state['total_cidrs'] = len(valid_nets)
        scan_state['done_cidrs'] = 0
        scan_state['total_ips'] = total_ips
        scan_state['scanned_ips'] = 0
        scan_state['found'] = 0
        scan_state['start_time'] = time.time()
        scan_state['show_live'] = show_live
        scan_state['threads'] = threads
        _last_progress_len = 0
        try:
            with open(out_path, 'w', encoding='utf-8') as out_f:
                scan_state['out_file'] = out_f
                try:
                    for net in valid_nets:
                        await scan_cidr_block_custom_port(str(net), port, timeout)
                finally:
                    scan_state['out_file'] = None
        except KeyboardInterrupt:
            print(f'\n{Fore.YELLOW}Scan interrupted by user.{Style.RESET_ALL}')
        except Exception as e:
            print(f'\n{Fore.RED}Scan error: {e}{Style.RESET_ALL}')
        _clear_progress_line()
        elapsed = time.time() - scan_state['start_time']
        print()
        print(f"{Fore.GREEN}{'═' * min(60, term_width() - 2)}{Style.RESET_ALL}")
        print(f'{Fore.GREEN}SCAN COMPLETE{Style.RESET_ALL}')
        print(f"  CIDRs : {scan_state['done_cidrs']}/{scan_state['total_cidrs']}")
        print(f"  IPs   : {scan_state['scanned_ips']:,}/{scan_state['total_ips']:,}")
        print(f"  Found : {scan_state['found']:,}")
        print(f'  Time  : {elapsed:.1f}s')
        if elapsed > 0:
            print(f"  Speed : {scan_state['scanned_ips'] / elapsed:,.0f} IP/s")
        print(f'  Saved : {out_path}')
        print(f"{Fore.GREEN}{'═' * min(60, term_width() - 2)}{Style.RESET_ALL}")
        while True:
            c = ask(f'{Fore.CYAN}1. Scan again  |  2. Back to main menu : {Style.RESET_ALL}')
            if c is None or c == '2':
                return
            if c == '1':
                break
            print(f'{Fore.RED}Invalid choice.{Style.RESET_ALL}')

class HostnameTracker:

    def __init__(self):
        self.hostnames = OrderedDict()
        self.count = 0
        self.lock = threading.Lock()

    def add(self, hostname):
        h = hashlib.md5(hostname.encode()).hexdigest()
        with self.lock:
            if h not in self.hostnames:
                self.hostnames[h] = hostname
                self.count += 1
                return True
            return False

    def get_hostnames(self):
        return list(self.hostnames.values())

class RateLimiter:

    def __init__(self, max_workers):
        self.last_request_time = 0
        self.lock = threading.Lock()
        self.semaphore = threading.Semaphore(max_workers)

    def wait(self):
        with self.semaphore:
            with self.lock:
                elapsed = time.time() - self.last_request_time
                if elapsed < 1.0:
                    time.sleep(1.0 - elapsed)
                self.last_request_time = time.time()

class ReverseIPScannerV2:

    def __init__(self):
        self.session = self._create_session()
        self.rate_limiter = RateLimiter(5)
        self.results = {}
        self.failed_ips = {}
        self.hostname_tracker = HostnameTracker()
        self.scanned_ips = 0
        self.lock = threading.Lock()
        self.progress = 0
        self.running = False
        self.error_log = None

    def _create_session(self):
        session = requests.Session()
        session.headers.update({'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/91.0.4472.124 Safari/537.36', 'Accept-Language': 'en-US,en;q=0.9'})
        adapter = requests.adapters.HTTPAdapter(max_retries=10, pool_connections=5, pool_maxsize=5)
        session.mount('https://', adapter)
        return session

    def scan_ip(self, ip):
        retries = 10
        backoff = 1
        ip_str = str(ip)
        while retries > 0:
            try:
                self.rate_limiter.wait()
                url = f'https://rapiddns.io/sameip/{urllib.parse.quote(ip_str)}'
                response = self.session.get(url, timeout=20)
                response.raise_for_status()
                if 'blocked' in response.text.lower() or 'captcha' in response.text.lower():
                    with self.lock:
                        if self.error_log:
                            self.error_log.write(f'[{datetime.datetime.now()}] Warning: Blocked/captcha for {ip_str}, retries left: {retries}\n')
                    retries -= 1
                    backoff = min(backoff * 2, 16)
                    time.sleep(2 * backoff)
                    continue
                soup = BeautifulSoup(response.text, 'html.parser')
                table = soup.find('table', {'id': 'table'})
                if not table:
                    return []
                hostnames = []
                rows = table.find_all('tr')[1:]
                for row in rows:
                    cols = row.find_all('td')
                    if len(cols) >= 2:
                        hostname = cols[0].get_text(strip=True)
                        if hostname:
                            hostnames.append(hostname)
                return hostnames
            except requests.exceptions.HTTPError as e:
                if response.status_code == 429:
                    backoff = min(backoff * 2, 16)
                    with self.lock:
                        if self.error_log:
                            self.error_log.write(f'[{datetime.datetime.now()}] Rate limit hit for {ip_str}\n')
                else:
                    with self.lock:
                        if self.error_log:
                            self.error_log.write(f'[{datetime.datetime.now()}] HTTP Error for {ip_str}: {str(e)}\n')
            except Exception as e:
                with self.lock:
                    if self.error_log:
                        self.error_log.write(f'[{datetime.datetime.now()}] Error for {ip_str}: {str(e)}\n')
            retries -= 1
            if retries > 0:
                backoff = min(backoff * 2, 16)
                time.sleep(2 * backoff)
        with self.lock:
            if ip_str not in self.failed_ips:
                self.failed_ips[ip_str] = 0
            self.failed_ips[ip_str] += 1
        return []

    def scan_batch(self, ip_list, output_file, start_idx):
        with ThreadPoolExecutor(max_workers=5) as executor:
            future_to_ip = {executor.submit(self.scan_ip, ip): ip for ip in ip_list}
            for future in as_completed(future_to_ip):
                ip = future_to_ip[future]
                try:
                    hostnames = future.result()
                    ip_str = str(ip)
                    if hostnames:
                        with self.lock:
                            self.results[ip_str] = hostnames
                        with open(output_file, 'a', encoding='utf-8') as f:
                            for hostname in hostnames:
                                if self.hostname_tracker.add(hostname):
                                    f.write(f'{hostname}\n')
                    with self.lock:
                        self.scanned_ips += 1
                        self.progress = start_idx + ip_list.index(ip) + 1
                        if ip_str in self.failed_ips and hostnames:
                            del self.failed_ips[ip_str]
                except Exception:
                    ip_str = str(ip)
                    with self.lock:
                        if ip_str not in self.failed_ips:
                            self.failed_ips[ip_str] = 0
                        self.failed_ips[ip_str] += 1

    def start_scan(self, ip_or_cidr, output_file):
        self.running = True
        try:
            self.error_log = open('scan_errors.log', 'a')
            ip_inputs = [x.strip() for x in ip_or_cidr.split(',')]
            ip_list = []
            for input_item in ip_inputs:
                try:
                    network = ipaddress.ip_network(input_item, strict=False)
                    if network.num_addresses > 1:
                        ip_list.extend(list(network.hosts()))
                    else:
                        ip_list.append(network.network_address)
                except ValueError:
                    ip_list.append(ipaddress.ip_address(input_item))
            total_ips = len(ip_list)
            attempt = 1
            MAX_TOTAL_ATTEMPTS = 3
            BATCH_SIZE = 256
            while ip_list and attempt <= MAX_TOTAL_ATTEMPTS:
                current_ip_list = ip_list[:]
                ip_list = []
                for i in range(0, len(current_ip_list), BATCH_SIZE):
                    batch = current_ip_list[i:i + BATCH_SIZE]
                    self.scan_batch(batch, output_file, i)
                    if not self.running:
                        break
                with self.lock:
                    ip_list = [ipaddress.ip_address(ip) for ip, count in self.failed_ips.items() if count < 10 * MAX_TOTAL_ATTEMPTS]
                attempt += 1
                time.sleep(2)
            return total_ips
        except Exception as e:
            print(f'{Fore.RED}Scan error: {str(e)}{Style.RESET_ALL}')
            return 0
        finally:
            self.running = False
            if self.error_log:
                self.error_log.close()

async def reverse_ip_scanner_v2():
    clear_screen()
    print(f"{Fore.YELLOW}{center_block('V6 REVERSE IP Scanner')}{Style.RESET_ALL}")
    print(f"{Fore.CYAN}{center_block('Telegram: @Hacker254prime')}{Style.RESET_ALL}")
    print()
    while True:
        ip_input = ask(f"{Fore.CYAN}Enter IP or CIDR block (or 'back'): {Style.RESET_ALL}")
        if ip_input is None:
            return
        if not ip_input:
            continue
        output_file = ask(f"{Fore.CYAN}Enter output file name (or 'back'): {Style.RESET_ALL}")
        if output_file is None:
            return
        if not output_file:
            output_file = 'reverse_results.txt'
        if os.path.exists(output_file):
            os.remove(output_file)
        if os.path.exists('scan_errors.log'):
            os.remove('scan_errors.log')
        print(f'\n{Fore.GREEN}Starting scan...{Style.RESET_ALL}')
        scanner = ReverseIPScannerV2()
        start_time = time.time()
        scan_thread = threading.Thread(target=scanner.start_scan, args=(ip_input, output_file))
        scan_thread.daemon = True
        scan_thread.start()
        total_ips = 0
        try:
            ip_inputs = [x.strip() for x in ip_input.split(',')]
            for input_item in ip_inputs:
                try:
                    network = ipaddress.ip_network(input_item, strict=False)
                    total_ips += len(list(network.hosts())) if network.num_addresses > 1 else 1
                except ValueError:
                    total_ips += 1
        except:
            total_ips = 1
        try:
            with tqdm(total=total_ips, desc=f'{Fore.CYAN}Scanning IPs{Style.RESET_ALL}', bar_format='{l_bar}%s{bar}%s{r_bar}' % (Fore.CYAN, Style.RESET_ALL), dynamic_ncols=True) as pbar:
                last_progress = 0
                while scanner.running or scanner.scanned_ips < total_ips:
                    with scanner.lock:
                        current_progress = scanner.progress
                        failed_count = len(scanner.failed_ips)
                    if current_progress > last_progress:
                        pbar.update(current_progress - last_progress)
                        last_progress = current_progress
                    pbar.set_postfix({'Hostnames': scanner.hostname_tracker.count, 'Failed': failed_count})
                    time.sleep(0.1)
                pbar.update(scanner.scanned_ips - last_progress)
        except Exception as e:
            print(f'{Fore.RED}Progress display error: {e}{Style.RESET_ALL}')
        elapsed = time.time() - start_time
        print(f'{Fore.GREEN}\nScan completed in {elapsed:.2f} seconds{Style.RESET_ALL}')
        print(f'{Fore.GREEN}Total unique hostnames found: {scanner.hostname_tracker.count}{Style.RESET_ALL}')
        if scanner.failed_ips:
            print(f'{Fore.YELLOW}Warning: {len(scanner.failed_ips)} IPs failed to scan{Style.RESET_ALL}')
        while True:
            choice = ask(f'\n{Fore.YELLOW}1. Scan another\n2. Back to main menu\nChoose (1-2): {Style.RESET_ALL}')
            if choice is None or choice == '2':
                return
            if choice == '1':
                break
            print(f'{Fore.RED}Invalid choice.{Style.RESET_ALL}')
_SLD = {'co', 'com', 'net', 'org', 'gov', 'edu', 'ac', 'go', 'or', 'ne', 'mil', 'sch', 'nhs', 'gen', 'firm', 'ind', 'res', 'web', 'info', 'idv', 'asn', 'id', 'per', 'muni', 'gob', 'govt', 'lg', 'ed', 'gr', 'geek', 'school', 'ltd', 'plc', 'me', 'biz', 'nom', 'kh', 'tr', 'tw', 'hk'}

def _to_registrable(d):
    if _TLDE_OK and _tld_extract:
        ext = _tld_extract(d)
        if ext.suffix and ext.domain:
            return f'{ext.domain}.{ext.suffix}'
        return d
    parts = d.split('.')
    if len(parts) <= 2:
        return d
    if len(parts[-1]) == 2 and parts[-2] in _SLD:
        return '.'.join(parts[-3:])
    return '.'.join(parts[-2:])
THC_API_URL = 'https://ip.thc.org/api/v1/lookup/subdomains'
THC_HEADERS = {'Accept': 'application/json', 'Content-Type': 'application/json', 'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36'}
THC_MAX_WORKERS = 20
THC_PARALLEL_PAGES = 15
THC_REQUEST_TIMEOUT = 30
THC_MAX_RETRIES = 3
THC_RETRY_DELAY = 1.2
THC_BATCH_SIZE = 100
THC_OUTPUT_WRITE_INTERVAL = 5.0
THC_DEBUG = True
_thc_session_local = threading.local()
_thc_all_subdomains = set()
_thc_subdomains_lock = threading.Lock()
_thc_last_write_time = 0.0
_thc_live_count = 0
_thc_live_lock = threading.Lock()
_thc_strategy = None
_thc_strategy_lock = threading.Lock()

class THC_C:
    RESET = '[0m'
    BOLD = '[1m'
    DIM = '[2m'
    RED = '[91m'
    GREEN = '[92m'
    YELLOW = '[93m'
    BLUE = '[94m'
    MAGENTA = '[95m'
    CYAN = '[96m'
    WHITE = '[97m'
    GREY = '[90m'

def thc_c(t, col):
    return f'{col}{t}{THC_C.RESET}'

def thc_rule():
    print(thc_c('─' * min(64, term_width() - 2), THC_C.GREY))

def thc_info(m):
    print(f"{thc_c('ℹ', THC_C.BLUE)}  {m}")

def thc_good(m):
    print(f"{thc_c('✔', THC_C.GREEN)}  {m}")

def thc_warn(m):
    print(f"{thc_c('⚠', THC_C.YELLOW)}  {m}")

def thc_bad(m):
    print(f"{thc_c('✖', THC_C.RED)}  {m}")

def thc_banner():
    w = max(40, min(term_width(), 100)) - 2
    line = '═' * w
    t1 = '   🛰  THC SUBDOMAIN ENUMERATOR  –  FAST MODE'
    t2 = '      Auto-parallel • Real-time • Never misses'
    if len(t1) > w:
        t1 = t1[:w - 3] + '...'
    if len(t2) > w:
        t2 = t2[:w - 3] + '...'
    print()
    print(thc_c(f'╔{line}╗', THC_C.CYAN))
    print(thc_c('║', THC_C.CYAN) + thc_c(t1.ljust(w), THC_C.BOLD + THC_C.WHITE) + thc_c('║', THC_C.CYAN))
    print(thc_c('║', THC_C.CYAN) + thc_c(t2.ljust(w), THC_C.GREY) + thc_c('║', THC_C.CYAN))
    print(thc_c(f'╚{line}╝', THC_C.CYAN))
    print()

def thc_ask(prompt, default=None):
    suffix = f" {thc_c('[' + default + ']', THC_C.GREY)}" if default else ''
    full = f"{thc_c('➜', THC_C.MAGENTA)} {prompt}{suffix} (or 'back'): "
    return ask(full)

def thc_pick_mode():
    print(thc_c('  Choose input mode:', THC_C.BOLD))
    print(f"    {thc_c('1', THC_C.CYAN)}  Single domain         {thc_c('(e.g. github.com)', THC_C.GREY)}")
    print(f"    {thc_c('2', THC_C.CYAN)}  File of domains (.txt)")
    print(f"    {thc_c('back', THC_C.YELLOW)}  Return to main menu")
    print()
    while True:
        ch = thc_ask('Enter 1 or 2')
        if ch is None:
            return None
        if ch in ('1', '2'):
            return ch
        thc_warn('Please enter 1 or 2.')

def thc_get_session():
    s = getattr(_thc_session_local, 's', None)
    if s is None:
        s = requests.Session()
        adapter = requests.adapters.HTTPAdapter(pool_connections=THC_MAX_WORKERS + THC_PARALLEL_PAGES, pool_maxsize=(THC_MAX_WORKERS + THC_PARALLEL_PAGES) * 2, max_retries=0)
        s.mount('https://', adapter)
        s.mount('http://', adapter)
        _thc_session_local.s = s
    return s

def thc_normalize_domain(d):
    d = d.strip().lower()
    if '://' in d:
        p = urlparse(d)
        d = p.netloc or p.path.split('/')[0]
    if ':' in d:
        d = d.split(':')[0]
    return d.rstrip('/').rstrip('.')

def thc_is_valid_input_domain(d):
    if not d or len(d) > 253:
        return False
    if d.startswith('.') or d.endswith('.'):
        return False
    if not all((ch in 'abcdefghijklmnopqrstuvwxyz0123456789.-' for ch in d)):
        return False
    if '.' not in d:
        return False
    parts = d.split('.')
    if all((p.isdigit() for p in parts)) and len(parts) == 4:
        return False
    return True

def thc_clean_sub(s):
    if not isinstance(s, str):
        return ''
    s = s.strip().lower()
    if not s:
        return ''
    if '://' in s:
        s = urlparse(s).netloc or s
    if ':' in s and (not s.startswith('[')):
        s = s.split(':')[0]
    return s.rstrip('.')

def thc_collapse_to_registrable(domains):
    mapping = {}
    targets = []
    seen = set()
    for d in domains:
        t = _to_registrable(d)
        if not thc_is_valid_input_domain(t):
            t = d
        mapping[d] = t
        if t not in seen:
            seen.add(t)
            targets.append(t)
    return (targets, mapping)

def thc_extract_subs(data):
    out = set()
    if not isinstance(data, dict):
        return out

    def h(item):
        if isinstance(item, str):
            v = thc_clean_sub(item)
            if v:
                out.add(v)
        elif isinstance(item, dict):
            for k in ('domain', 'name', 'subdomain', 'host', 'fqdn', 'value'):
                v = item.get(k)
                if isinstance(v, str) and v.strip():
                    cv = thc_clean_sub(v)
                    if cv:
                        out.add(cv)
                    return
            for v in item.values():
                if isinstance(v, str) and v.strip():
                    cv = thc_clean_sub(v)
                    if cv:
                        out.add(cv)
                    return
    for key in ('domains', 'subdomains', 'results', 'data', 'items', 'records'):
        val = data.get(key)
        if isinstance(val, list):
            for it in val:
                h(it)
        elif isinstance(val, dict):
            for _, v in val.items():
                if isinstance(v, list):
                    for it in v:
                        h(it)
    return out

def thc_extract_total(data):
    if not isinstance(data, dict):
        return None
    for k in ('total', 'count', 'total_count', 'total_results'):
        v = data.get(k)
        if isinstance(v, int):
            return v
    return None

def thc_page(domain, page_state, limit):
    session = thc_get_session()
    for attempt in range(THC_MAX_RETRIES):
        try:
            body = json.dumps({'domain': domain, 'page_state': page_state, 'limit': limit})
            r = session.post(THC_API_URL, headers=THC_HEADERS, data=body, timeout=THC_REQUEST_TIMEOUT)
            if r.status_code == 429:
                time.sleep(3)
                continue
            if r.status_code != 200:
                raise Exception(f'HTTP {r.status_code}')
            data = r.json()
            return (thc_extract_subs(data), data.get('next_page_state'), thc_extract_total(data))
        except Exception:
            time.sleep(THC_RETRY_DELAY * (attempt + 1))
    return (None, None, None)

def thc_probe_strategy(probe_domain):
    global _thc_strategy
    with _thc_strategy_lock:
        if _thc_strategy is not None:
            return _thc_strategy
    thc_info('Probing API capabilities (one-time)...')
    limit = 100
    for test in (5000, 1000, 200, 100):
        subs, nxt, _ = thc_page(probe_domain, '', test)
        if subs:
            limit = len(subs)
            break
    mode = 'sequential'
    try:
        first_subs, first_next, _ = thc_page(probe_domain, '', limit)
        if first_subs:
            zero_subs, _, _ = thc_page(probe_domain, '0', limit)
            jump_subs, _, _ = thc_page(probe_domain, str(2 * limit), limit)
            zero_ok = bool(zero_subs) and zero_subs == first_subs
            jump_ok = bool(jump_subs) and (not jump_subs & first_subs)
            if zero_ok and jump_ok:
                mode = 'numeric_offsets'
    except Exception:
        pass
    _thc_strategy = {'limit': limit, 'mode': mode}
    thc_good(f'Probe: page_size={limit}, mode={thc_c(mode, THC_C.CYAN + THC_C.BOLD)}')
    return _thc_strategy

def thc_fetch_parallel_offsets(domain, page_size):
    global _thc_live_count
    all_subs = set()
    subs0, _, api_total = thc_page(domain, '', page_size)
    if subs0 is None:
        subs0 = set()
    all_subs |= subs0
    with _thc_live_lock:
        _thc_live_count += len(subs0)
    upper = api_total + page_size * 2 if api_total else None
    offset = page_size
    empty_batches_in_a_row = 0
    while True:
        if upper is not None and offset >= upper:
            break
        offsets = [offset + i * page_size for i in range(THC_PARALLEL_PAGES)]
        new_this_round = 0
        with ThreadPoolExecutor(max_workers=THC_PARALLEL_PAGES) as ex:
            futures = {ex.submit(thc_page, domain, str(o), page_size): o for o in offsets}
            for fut in as_completed(futures):
                subs, _, _ = fut.result()
                if subs:
                    before = len(all_subs)
                    all_subs |= subs
                    delta = len(all_subs) - before
                    if delta:
                        new_this_round += delta
        if new_this_round:
            with _thc_live_lock:
                _thc_live_count += new_this_round
            empty_batches_in_a_row = 0
        else:
            empty_batches_in_a_row += 1
            if empty_batches_in_a_row >= 2:
                break
        offset += THC_PARALLEL_PAGES * page_size
    return all_subs

def thc_fetch_sequential(domain, page_size):
    global _thc_live_count
    all_subs = set()
    page_state = ''
    while True:
        subs, next_state, _ = thc_page(domain, page_state, page_size)
        if subs is None and next_state is None:
            break
        if subs:
            delta = len(subs - all_subs)
            all_subs |= subs
            if delta:
                with _thc_live_lock:
                    _thc_live_count += delta
        if not next_state:
            break
        page_state = next_state
        if len(all_subs) > 2000000:
            break
    return all_subs

def thc_fetch_subdomains(domain):
    strat = _thc_strategy or {'limit': 100, 'mode': 'sequential'}
    page_size = strat['limit']
    t0 = time.time()
    if strat['mode'] == 'numeric_offsets':
        subs = thc_fetch_parallel_offsets(domain, page_size)
    else:
        subs = thc_fetch_sequential(domain, page_size)
    dt = time.time() - t0
    return (subs, {'pages': '?', 'mode': strat['mode'], 'seconds': dt, 'page_size': page_size})

def thc_write_output(path, force=False):
    global _thc_last_write_time
    now = time.time()
    if not force and now - _thc_last_write_time < THC_OUTPUT_WRITE_INTERVAL:
        return
    with _thc_subdomains_lock:
        subs = sorted(_thc_all_subdomains)
    tmp = path + '.tmp'
    with open(tmp, 'w', encoding='utf-8') as f:
        if subs:
            f.write('\n'.join(subs) + '\n')
    os.replace(tmp, path)
    _thc_last_write_time = now

def thc_live_refresher(pbar, stop_event):
    while not stop_event.is_set():
        stop_event.wait(0.5)
        try:
            with _thc_live_lock:
                n = _thc_live_count
            pbar.set_postfix_str(f'subs={n}', refresh=False)
            pbar.refresh()
        except Exception:
            pass

def thc_process_batch(domains, output_file, pbar):
    with ThreadPoolExecutor(max_workers=THC_MAX_WORKERS) as ex:
        fut2d = {ex.submit(thc_fetch_subdomains, d): d for d in domains}
        for fut in as_completed(fut2d):
            domain = fut2d[fut]
            try:
                subs, dbg = fut.result(timeout=THC_REQUEST_TIMEOUT * 4)
            except Exception:
                subs, dbg = (set(), {'mode': '?', 'pages': '?', 'seconds': 0.0, 'page_size': 0})
            if subs:
                with _thc_subdomains_lock:
                    _thc_all_subdomains.update(subs)
            if THC_DEBUG:
                pbar.clear()
                meta = f"[{dbg['mode']}, page_size={dbg['page_size']}, {dbg['seconds']:.1f}s]"
                print(f"{thc_c('•', THC_C.CYAN)} {thc_c(domain, THC_C.WHITE)} → {thc_c(str(len(subs)), THC_C.GREEN)} subs {thc_c(meta, THC_C.GREY)}")
                pbar.refresh()
            pbar.update(1)
            thc_write_output(output_file)
    pbar.refresh()

def thc_read_domains_from_file(path):
    with open(path, 'r', encoding='utf-8', errors='ignore') as f:
        for line in f:
            d = line.strip()
            if not d or d.startswith('#'):
                continue
            nd = thc_normalize_domain(d)
            if thc_is_valid_input_domain(nd):
                yield nd

def subdomain_scanner():
    global _thc_all_subdomains, _thc_last_write_time, _thc_live_count, _thc_strategy
    _orig_gai = socket.getaddrinfo

    def custom_getaddrinfo(host, port, family=0, type=0, proto=0, flags=0):
        if host == 'ip.thc.org' and DNS_AVAILABLE:
            try:
                resolver = dns.resolver.Resolver()
                resolver.nameservers = ['8.8.8.8', '1.1.1.1']
                for rdata in resolver.resolve(host, 'A'):
                    return [(socket.AF_INET, socket.SOCK_STREAM, 6, '', (str(rdata), port))]
            except Exception:
                pass
        return _orig_gai(host, port, family, type, proto, flags)
    socket.getaddrinfo = custom_getaddrinfo
    try:
        thc_banner()
        mode = thc_pick_mode()
        if mode is None:
            return
        thc_rule()
        domains = []
        if mode == '1':
            d = thc_ask('Enter domain')
            if d is None:
                return
            nd = thc_normalize_domain(d)
            if not thc_is_valid_input_domain(nd):
                thc_bad(f"'{d}' is not a valid domain.")
                return
            domains = [nd]
            thc_good(f'Target: {thc_c(nd, THC_C.CYAN + THC_C.BOLD)}')
        else:
            path = thc_ask('Path to domain list (.txt)')
            if path is None:
                return
            if not path or not os.path.exists(path):
                thc_bad('File not found.')
                return
            thc_info('Scanning file for valid domains...')
            domains = list(thc_read_domains_from_file(path))
            if not domains:
                thc_bad('No valid domains in file.')
                return
            thc_good(f'Loaded {thc_c(str(len(domains)), THC_C.CYAN + THC_C.BOLD)} valid domains.')
        if not _TLDE_OK:
            thc_warn('tldextract not installed – using heuristic.  pip install tldextract')
        targets, mapping = thc_collapse_to_registrable(domains)
        promoted = {k: v for k, v in mapping.items() if k != v}
        if promoted:
            thc_info('Registrable-domain mapping applied:')
            shown = 0
            for k, v in promoted.items():
                if shown >= 20:
                    print(f"     {thc_c('… and ' + str(len(promoted) - shown) + ' more', THC_C.GREY)}")
                    break
                print(f'     {thc_c(k, THC_C.GREY)} → {thc_c(v, THC_C.CYAN)}')
                shown += 1
        print()
        thc_good(f'Targets to query: {thc_c(str(len(targets)), THC_C.CYAN + THC_C.BOLD)}')
        default_out = 'subdomains.txt'
        output_file = thc_ask('Output filename', default=default_out)
        if output_file is None:
            return
        output_file = output_file or default_out
        if os.path.exists(output_file):
            ans = thc_ask(f"'{output_file}' exists. Overwrite? (y/n)", default='n')
            if ans is None:
                return
            if ans.lower() != 'y':
                thc_warn('Cancelled.')
                return
        open(output_file, 'w').close()
        _thc_all_subdomains.clear()
        _thc_last_write_time = 0.0
        _thc_live_count = 0
        _thc_strategy = None
        thc_rule()
        thc_probe_strategy(targets[0])
        thc_info(f'Threads/domain: {thc_c(str(THC_MAX_WORKERS), THC_C.CYAN)}   Parallel pages: {thc_c(str(THC_PARALLEL_PAGES), THC_C.CYAN)}   Output: {thc_c(output_file, THC_C.CYAN)}')
        thc_rule()
        print()
        pbar = tqdm(total=len(targets), desc=thc_c('Processing', THC_C.CYAN), unit='domain', bar_format='{l_bar}{bar}| {n_fmt}/{total_fmt} [{elapsed}<{remaining}, {rate_fmt}] {postfix}', dynamic_ncols=True, mininterval=0.5, miniters=1, colour='cyan')
        stop_event = threading.Event()
        threading.Thread(target=thc_live_refresher, args=(pbar, stop_event), daemon=True).start()
        batch = []
        try:
            for nd in targets:
                batch.append(nd)
                if len(batch) >= THC_BATCH_SIZE:
                    thc_process_batch(batch, output_file, pbar)
                    batch = []
            if batch:
                thc_process_batch(batch, output_file, pbar)
        finally:
            stop_event.set()
            pbar.close()
            thc_write_output(output_file, force=True)
        print()
        thc_rule()
        thc_good(f'Done. {thc_c(str(len(_thc_all_subdomains)), THC_C.GREEN + THC_C.BOLD)} unique subdomains captured.')
        thc_good(f'Saved to: {thc_c(output_file, THC_C.CYAN + THC_C.BOLD)}')
        thc_rule()
        print()
        while True:
            c = ask(f'\n{Fore.CYAN}1. Scan another\n2. Back to main menu\nChoose (1-2): {Style.RESET_ALL}')
            if c is None or c == '2':
                return
            if c == '1':
                break
            print(f'{Fore.RED}Invalid choice.{Style.RESET_ALL}')
    except KeyboardInterrupt:
        try:
            thc_write_output('subdomains.txt', force=True)
        except Exception:
            pass
        print()
        thc_warn('Interrupted. Collected data already saved.')
    except Exception as e:
        print()
        thc_bad(f'Error: {e}')
    finally:
        socket.getaddrinfo = _orig_gai
CYAN = '[96m'
MAGENTA = '[95m'
BOLD = '[1m'
DIM = '[2m'
RESET = '[0m'
TITLE_LINES = [' _   _  ___  ____ _____ _   _    _    __  __ _____', '| | | |/ _ \\/ ___|_   _| \\ | |  / \\  |  \\/  | ____|', '| |_| | | | \\___ \\ | | |  \\| | / _ \\ | |\\/| |  _|', '|  _  | |_| |___) || | | |\\  |/ ___ \\| |  | | |___', '|_| |_|\\___/|____/ |_| |_| \\_/_/   \\_\\_|  |_|_____', ' / _| / _ \\  / \\  | \\ | | \\ | | ____|  _ \\   _| || |_', ' \\___ \\| | | |/ _ \\ |  \\| |  \\| |  _| | |_) | |_  ..  _|', ' ___) | |_| / ___ \\| |\\  | |\\  | |___|  _ <  |_      _|', '|____/ \\___/_/   \\_\\_| \\_|_| \\_|_____|_| \\_\\   |_||_|']
SERVER_DB = [('cloudflare', 'Cloudflare'), ('cloud flare', 'Cloudflare'), ('cf-ray', 'Cloudflare'), ('cf-cache', 'Cloudflare'), ('akamaighost', 'Akamai'), ('akamaiedge', 'Akamai'), ('akamaitechnologies', 'Akamai'), ('akamai', 'Akamai'), ('warp/', 'Akamai Warp'), ('fastly', 'Fastly'), ('varnish/fastly', 'Fastly'), ('cloudfront', 'AWS CloudFront'), ('amazons3', 'Amazon S3'), ('awselb', 'Amazon ELB'), ('elasticloadbalancing', 'Amazon ELB'), ('google frontend', 'Google Cloud CDN'), ('gws', 'Google Web Server'), ('ghs', 'Google Hosted'), ('gfe', 'Google Front End'), ('sffe', 'Google Front End'), ('esf', 'Google Edge'), ('gse', 'Google Search Appliance'), ('google cloud', 'Google Cloud'), ('microsoft-iis', 'Microsoft-IIS'), ('microsoft-httpapi', 'Microsoft HTTPAPI'), ('iis/', 'Microsoft-IIS'), ('kestrel', 'Kestrel'), ('microsoft-azure', 'Azure'), ('azure-cdn', 'Azure CDN'), ('arr/', 'Azure App Service'), ('waws', 'Azure Websites'), ('bunnycdn', 'BunnyCDN'), ('bunny cdn', 'BunnyCDN'), ('stackpath', 'StackPath'), ('highwinds', 'StackPath / Highwinds'), ('netdna', 'MaxCDN / NetDNA'), ('maxcdn', 'MaxCDN'), ('keycdn', 'KeyCDN'), ('cdn77', 'CDN77'), ('cachefly', 'CacheFly'), ('limelight', 'Limelight'), ('llnw', 'Limelight'), ('level3', 'Level3'), ('edgecast', 'Edgecast'), ('verizondigital', 'Verizon Digital'), ('verizon', 'Verizon'), ('sucuri', 'Sucuri'), ('cloudproxy', 'Sucuri CloudProxy'), ('incapsula', 'Imperva Incapsula'), ('imperva', 'Imperva'), ('alibaba', 'Alibaba Cloud'), ('aliyun', 'Aliyun CDN'), ('tencent', 'Tencent Cloud'), ('yunjiasu', 'Baidu Yunjiasu'), ('baidu', 'Baidu'), ('yottaa', 'Yottaa'), ('instart', 'Instart Logic'), ('reflected', 'Reflected Networks'), ('rackspace', 'Rackspace CDN'), ('belugacdn', 'BelugaCDN'), ('ovh', 'OVH CDN'), ('gcore', 'Gcore'), ('gcdn', 'Gcore'), ('medianova', 'Medianova'), ('onapp', 'OnApp'), ('airee', 'Airee'), ('big-ip', 'F5 BIG-IP'), ('bigip', 'F5 BIG-IP'), ('f5', 'F5'), ('bigip asm', 'F5 BIG-IP ASM'), ('netscaler', 'Citrix NetScaler'), ('citrix-adc', 'Citrix ADC'), ('citrix', 'Citrix'), ('barracuda', 'Barracuda WAF'), ('fortiweb', 'Fortinet FortiWeb'), ('fortinet', 'Fortinet'), ('radware', 'Radware AppWall'), ('wallarm', 'Wallarm'), ('signal sciences', 'Signal Sciences'), ('signalsciences', 'Signal Sciences'), ('mod_security', 'ModSecurity'), ('modsecurity', 'ModSecurity'), ('denyall', 'DenyAll'), ('a10', 'A10 Thunder'), ('thunder adc', 'A10 Thunder'), ('reblaze', 'Reblaze'), ('apache-coyote', 'Apache Tomcat'), ('tomcat', 'Apache Tomcat'), ('ibm_http_server', 'IBM HTTP Server'), ('ibm http server', 'IBM HTTP Server'), ('oracle-http-server', 'Oracle HTTP Server'), ('iplanet', 'Oracle iPlanet'), ('apache', 'Apache'), ('ats/', 'Apache Traffic Server'), ('traffic server', 'Apache Traffic Server'), ('openresty', 'OpenResty'), ('openlitespeed', 'OpenLiteSpeed'), ('tengine', 'Tengine'), ('angie', 'Angie'), ('unit/', 'Nginx Unit'), ('nginx-unit', 'Nginx Unit'), ('nginx', 'NGINX'), ('litespeed', 'LiteSpeed'), ('caddy', 'Caddy'), ('lighttpd', 'Lighttpd'), ('cherokee', 'Cherokee'), ('hiawatha', 'Hiawatha'), ('thttpd', 'thttpd'), ('boa/', 'Boa'), ('yaws', 'Yaws'), ('zeus', 'Zeus'), ('monkey', 'Monkey'), ('aolserver', 'AOLserver'), ('netscape-enterprise', 'Netscape Enterprise'), ('netscape', 'Netscape'), ('roxen', 'Roxen'), ('abyss', 'Abyss'), ('sambar', 'Sambar'), ('xitami', 'Xitami'), ('savant', 'Savant'), ('goahead', 'GoAhead'), ('allegro', 'Allegro'), ('nostromo', 'Nostromo'), ('jana-server', 'Jana-Server'), ('winserver', 'Winserver'), ('squid', 'Squid'), ('nuster', 'Nuster'), ('pound', 'Pound'), ('winginx', 'Winginx'), ('webseal', 'WebSEAL'), ('sun one', 'Sun ONE'), ('sun-one', 'Sun ONE'), ('lotus-domino', 'Lotus Domino'), ('domino', 'Lotus Domino'), ('hp web jetadmin', 'HP Web Jetadmin'), ('serveraid', 'ServeRAID'), ('h2o', 'H2O'), ('cowboy', 'Cowboy (Erlang)'), ('mochiweb', 'MochiWeb'), ('g-wan', 'G-WAN'), ('lwan', 'Lwan'), ('xavante', 'Xavante (Lua)'), ('karrigell', 'Karrigell'), ('jigsaw', 'Jigsaw (W3C)'), ('w3c httpd', 'W3C httpd'), ('miniserv', 'Webmin MiniServ'), ('webmin', 'Webmin'), ('xerver', 'Xerver'), ('omnhttpd', 'OmniHTTPd'), ('purveyor', 'Purveyor'), ('wn/', 'WN Server'), ('intrasrv', 'Intrasrv'), ('bestwww', 'BestWWW'), ('wdaemon', 'WDaemon'), ('aphid', 'Aphid'), ('hermes', 'Hermes'), ('wns', 'WNS'), ('jetty', 'Jetty'), ('wildfly', 'WildFly'), ('jboss', 'JBoss'), ('glassfish', 'GlassFish'), ('payara', 'Payara'), ('weblogic', 'WebLogic'), ('websphere', 'WebSphere'), ('undertow', 'Undertow'), ('resin', 'Resin'), ('jrun', 'JRun'), ('coldfusion', 'ColdFusion'), ('lucee', 'Lucee'), ('railo', 'Railo'), ('gunicorn', 'Gunicorn'), ('uwsgi', 'uWSGI'), ('waitress', 'Waitress'), ('werkzeug', 'Werkzeug'), ('flask', 'Flask'), ('django', 'Django'), ('tornado', 'Tornado'), ('twistedweb', 'TwistedWeb'), ('cherrypy', 'CherryPy'), ('bottle', 'Bottle'), ('pyramid', 'Pyramid'), ('aiohttp', 'Aiohttp'), ('hypercorn', 'Hypercorn'), ('daphne', 'Daphne'), ('uvicorn', 'Uvicorn'), ('zope', 'Zope'), ('plone', 'Plone'), ('basehttp', 'Python BaseHTTP'), ('simplehttp', 'Python SimpleHTTP'), ('webrick', 'WEBrick'), ('puma', 'Puma'), ('unicorn', 'Unicorn'), ('phusion passenger', 'Passenger'), ('passenger', 'Passenger'), ('thin', 'Thin'), ('rainbows', 'Rainbows'), ('falcon', 'Falcon'), ('node.js', 'Node.js'), ('nodejs', 'Node.js'), ('node/', 'Node.js'), ('express', 'Express'), ('koa', 'Koa'), ('hapi', 'Hapi'), ('fastify', 'Fastify'), ('next.js', 'Next.js'), ('nextjs', 'Next.js'), ('nuxt', 'Nuxt'), ('sails', 'Sails.js'), ('meteor', 'Meteor'), ('bun/', 'Bun'), ('deno', 'Deno'), ('go-http-client', 'Go net/http'), ('net/http', 'Go net/http'), ('actix-web', 'Actix'), ('actix', 'Actix'), ('hyper/', 'Hyper (Rust)'), ('rocket', 'Rocket (Rust)'), ('warp/', 'Warp (Rust)'), ('axum', 'Axum'), ('php-fpm', 'PHP-FPM'), ('php/', 'PHP'), ('hhvm', 'HHVM'), ('roadrunner', 'RoadRunner'), ('swoole', 'Swoole'), ('frankenphp', 'FrankenPHP'), ('perl/', 'Perl'), ('starman', 'Starman'), ('mojolicious', 'Mojolicious'), ('dancer', 'Dancer'), ('catalyst', 'Catalyst'), ('haproxy', 'HAProxy'), ('varnish', 'Varnish'), ('traefik', 'Traefik'), ('envoy', 'Envoy'), ('kong', 'Kong'), ('fabio', 'Fabio'), ('vulcand', 'Vulcand'), ('skipper', 'Skipper'), ('vercel', 'Vercel'), ('netlify', 'Netlify'), ('heroku', 'Heroku'), ('firebase', 'Firebase Hosting'), ('github.com', 'GitHub Pages'), ('github.io', 'GitHub Pages'), ('gitlab', 'GitLab Pages'), ('render', 'Render'), ('railway', 'Railway'), ('fly.io', 'Fly.io'), ('fly-io', 'Fly.io'), ('deno deploy', 'Deno Deploy'), ('amplify', 'AWS Amplify'), ('digitalocean', 'DigitalOcean'), ('donode', 'DigitalOcean'), ('kinsta', 'Kinsta'), ('wp engine', 'WP Engine'), ('wpe-', 'WP Engine'), ('pantheon', 'Pantheon'), ('platform.sh', 'Platform.sh'), ('platformsh', 'Platform.sh'), ('cloudways', 'Cloudways'), ('siteground', 'SiteGround'), ('bluehost', 'Bluehost'), ('hostgator', 'HostGator'), ('godaddy', 'GoDaddy'), ('namecheap', 'Namecheap'), ('wp-', 'WordPress'), ('wordpress', 'WordPress'), ('x-drupal', 'Drupal'), ('drupal', 'Drupal'), ('joomla', 'Joomla'), ('magento', 'Magento'), ('shopify', 'Shopify'), ('wix.com', 'Wix'), ('squarespace', 'Squarespace'), ('ghost', 'Ghost'), ('typo3', 'TYPO3'), ('prestashop', 'PrestaShop'), ('opencart', 'OpenCart'), ('oracle', 'Oracle'), ('cisco', 'Cisco'), ('novell', 'Novell'), ('edirectory', 'Novell eDirectory'), ('meinberg', 'Meinberg NTP'), ('ntpd', 'ntpd'), ('bind', 'BIND DNS'), ('powerdns', 'PowerDNS'), ('dovecot', 'Dovecot'), ('postfix', 'Postfix'), ('exim', 'Exim'), ('sendmail', 'Sendmail'), ('proftpd', 'ProFTPD'), ('vsftpd', 'vsftpd'), ('pure-ftpd', 'Pure-FTPd'), ('filezilla', 'FileZilla Server'), ('serv-u', 'Serv-U'), ('openssh', 'OpenSSH'), ('server', 'Other'), ('http', 'Other')]

def detect_server(headers):
    if 'cf-ray' in headers:
        return 'Cloudflare'
    if 'x-vercel-id' in headers:
        return 'Vercel'
    server_header = headers.get('server', '').lower()
    for pattern, name in SERVER_DB:
        if pattern in server_header:
            return name
    via_header = headers.get('via', '').lower()
    for pattern, name in SERVER_DB:
        if pattern in via_header:
            return f'{name} (Via)'
    return 'Unknown'

def check_host(hostname):
    c = pycurl.Curl()
    try:
        c.setopt(c.URL, f'http://{hostname}')
        c.setopt(c.TIMEOUT, 2)
        c.setopt(c.CONNECTTIMEOUT, 1)
        c.setopt(c.NOBODY, True)
        headers = []
        c.setopt(c.HEADERFUNCTION, headers.append)
        c.perform()
        header_dict = {}
        for h in headers:
            if b':' in h:
                k, v = h.decode('latin-1').split(':', 1)
                header_dict[k.strip().lower()] = v.strip()
        status = c.getinfo(c.RESPONSE_CODE)
        if status == 302:
            return None
        return (hostname, status, detect_server(header_dict))
    except pycurl.error as e:
        return None if e.args and e.args[0] in [6, 7, 28, 35, 56] else (hostname, 'Error', 'Unknown')
    finally:
        c.close()

async def file_scanner():
    while True:
        clear_screen()
        print_art(TITLE_LINES, CYAN)
        print()
        try:
            filename = ask('Enter path to file with hostnames (or \'back\'): ')
            if filename is None:
                return
            if not filename:
                continue
            if not os.path.exists(filename):
                print(f"{Fore.RED}Error: File '{filename}' not found.{Style.RESET_ALL}")
                choice = ask(f'{Fore.YELLOW}1. Try again\n2. Back to main menu\nChoose (1-2): {Style.RESET_ALL}')
                if choice is None or choice == '2':
                    return
                continue
            with open(filename, 'r') as f:
                hostnames = list({line.strip() for line in f if line.strip()})
                total = len(hostnames)
                if not total:
                    print(f'{Fore.YELLOW}No valid hostnames found in file.{Style.RESET_ALL}')
                    choice = ask(f'{Fore.YELLOW}1. Try another file\n2. Back to main menu\nChoose (1-2): {Style.RESET_ALL}')
                    if choice is None or choice == '2':
                        return
                    continue
                print(f'\n{BOLD}Scanning {total} hosts (with server detection){RESET}\n')
                start_time = time.time()
                processed = 0
                found = 0
                lock = threading.Lock()

                def update_progress(result=None, error_msg=None):
                    nonlocal processed, found
                    with lock:
                        processed += 1
                        elapsed = time.time() - start_time
                        speed = processed / elapsed if elapsed > 0 else 0
                        sys.stdout.write('\r[K')
                        if result:
                            host, status, server = result
                            line = f'{CYAN}{host}{RESET}: {MAGENTA}{status}{RESET} [{MAGENTA}{server}{RESET}]'
                            w = term_width()
                            if len(line) > w - 1:
                                line = line[:w - 4] + '...'
                            sys.stdout.write(f'{line}\n')
                            append_to_v4(line)
                            found += 1
                        if error_msg:
                            sys.stdout.write(f'\r{DIM}Progress: {processed}/{total} | {speed:.1f}/s | Found: {found} | Err: {error_msg[:25]}{RESET}')
                        else:
                            sys.stdout.write(f'\r{DIM}Progress: {processed}/{total} | {speed:.1f}/s | Found: {found}{RESET}')
                        sys.stdout.flush()
                max_workers = min(50, (os.cpu_count() or 2) * 4)
                with ThreadPoolExecutor(max_workers=max_workers) as executor:
                    future_to_host = {executor.submit(check_host, hostname): hostname for hostname in hostnames}
                    for future in as_completed(future_to_host):
                        try:
                            update_progress(result=future.result())
                        except Exception as e:
                            update_progress(error_msg=str(e))
                sys.stdout.write('\r[K')
                elapsed = time.time() - start_time
                print(f'\n{DIM}Completed in {elapsed:.1f}s | Found: {found} active hosts{RESET}')
        except KeyboardInterrupt:
            print(f'\n{Fore.YELLOW}Scan interrupted by user.{Style.RESET_ALL}')
        except Exception as e:
            print(f'{Fore.RED}Unexpected error: {str(e)}{Style.RESET_ALL}')
        while True:
            print(f'\n{Fore.CYAN}Options:{Style.RESET_ALL}')
            print(f'{Fore.GREEN}1. Scan another file{Style.RESET_ALL}')
            print(f'{Fore.YELLOW}2. Back to main menu{Style.RESET_ALL}')
            choice = ask(f'{Fore.CYAN}Enter your choice (1-2): {Style.RESET_ALL}')
            if choice is None or choice == '2':
                return
            if choice == '1':
                break
            print(f'{Fore.RED}Invalid choice.{Style.RESET_ALL}')
title_proxy = 'PROXY  SCANNER ANY ISP - V6 MASTERS'
subtitle_proxy = 'CREATOR TELEGRAM: @mrfrankofc'
title_v2 = 'VERSION 6 🆂🅲🅰🅽🅽🅴🆁'
subtitle_v2 = '₮ɆⱠɆ₲Ɽ₳₥ ₲ⱤØɄ₱: https://t.me/anyispscannertool'
owner_proxy = 'O҉W҉N҉E҉R҉: https://t.me/mrfrankofc'
logo_proxy_lines = ['⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⣀⡠⢤⡀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀', '⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⢀⡴⠟⠃⠀⠀⠙⣄⠀⠀⠀⠀⠀⠀⠀⠀⠀', '⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⣠⠋⠀⠀⠀⠀⠀⠀⠘⣆⠀⠀⠀⠀⠀⠀⠀⠀', '⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⢠⠾⢛⠒⠀⠀⠀⠀⠀⠀⠀⢸⡆⠀⠀⠀⠀⠀⠀⠀', '⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⣿⣶⣄⡈⠓⢄⠠⡀⠀⠀⠀⣄⣷⠀⠀⠀⠀⠀⠀⠀', '⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⢀⣿⣷⠀⠈⠱⡄⠑⣌⠆⠀⠀⡜⢻⠀⠀⠀⠀⠀⠀⠀', '⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⢸⣿⡿⠳⡆⠐⢿⣆⠈⢿⠀⠀⡇⠘⡆⠀⠀⠀⠀⠀⠀', '⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⢿⣿⣷⡇⠀⠀⠈⢆⠈⠆⢸⠀⠀⢣⠀⠀⠀⠀⠀⠀', '⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠘⣿⣿⣿⣧⠀⠀⠈⢂⠀⡇⠀⠀⢨⠓⣄⠀⠀⠀⠀', '⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⣸⣿⣿⣿⣦⣤⠖⡏⡸⠀⣀⡴⠋⠀⠈⠢⡀⠀⠀', '⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⢠⣾⠁⣹⣿⣿⣿⣷⣾⠽⠖⠊⢹⣀⠄⠀⠀⠀⠈⢣⡀', '⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⡟⣇⣰⢫⢻⢉⠉⠀⣿⡆⠀⠀⡸⡏⠀⠀⠀⠀⠀⠀⢇', '⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⢨⡇⡇⠈⢸⢸⢸⠀⠀⡇⡇⠀⠀⠁⠻⡄⡠⠂⠀⠀⠀⠘', '⢤⣄⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⢠⠛⠓⡇⠀⠸⡆⢸⠀⢠⣿⠀⠀⠀⠀⣰⣿⣵⡆⠀⠀⠀⠀', '⠈⢻⣷⣦⣀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⣠⡿⣦⣀⡇⠀⢧⡇⠀⠀⢺⡟⠀⠀⠀⢰⠉⣰⠟⠊⣠⠂⠀⡸', '⠀⠀⢻⣿⣿⣷⣦⣀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⣠⢧⡙⠺⠿⡇⠀⠘⠇⠀⠀⢸⣧⠀⠀⢠⠃⣾⣌⠉⠩⠭⠍⣉⡇', '⠀⠀⠀⠻⣿⣿⣿⣿⣿⣦⣀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⣠⣞⣋⠀⠈⠀⡳⣧⠀⠀⠀⠀⠀⢸⡏⠀⠀⡞⢰⠉⠉⠉⠉⠉⠓⢻⠃', '⠀⠀⠀⠀⠹⣿⣿⣿⣿⣿⣿⣷⡄⠀⠀⢀⣀⠠⠤⣤⣤⠤⠞⠓⢠⠈⡆⠀⢣⣸⣾⠆⠀⠀⠀⠀⠀⢀⣀⡼⠁⡿⠈⣉⣉⣒⡒⠢⡼⠀', '⠀⠀⠀⠀⠀⠘⣿⣿⣿⣿⣿⣿⣿⣎⣽⣶⣤⡶⢋⣤⠃⣠⡦⢀⡼⢦⣾⡤⠚⣟⣁⣀⣀⣀⣀⠀⣀⣈⣀⣠⣾⣅⠀⠑⠂⠤⠌⣩⡇⠀', '⠀⠀⠀⠀⠀⠀⠘⢿⣿⣿⣿⣿⣿⣿⣿⣿⣿⡁⣺⢁⣞⣉⡴⠟⡀⠀⠀⠀⠁⠸⡅⠀⠈⢷⠈⠏⠙⠀⢹⡛⠀⢉⠀⠀⠀⣀⣀⣼⡇⠀', '⠀⠀⠀⠀⠀⠀⠀⠀⠈⠻⣿⣿⣿⣿⣿⣿⣿⣿⣽⣿⡟⢡⠖⣡⡴⠂⣀⣀⣀⣰⣁⣀⣀⣸⠀⠀⠀⠀⠈⠁⠀⠀⠈⠀⣠⠜⠋⣠⠁⠀', '⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠙⢿⣿⣿⣿⡟⢿⣿⣿⣷⡟⢋⣥⣖⣉⠀⠈⢁⡀⠤⠚⠿⣷⡦⢀⣠⣀⠢⣄⣀⡠⠔⠋⠁⠀⣼⠃⠀⠀', '⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠈⠻⣿⣿⡄⠈⠻⣿⣿⢿⣛⣩⠤⠒⠉⠁⠀⠀⠀⠀⠀⠉⠒⢤⡀⠉⠁⠀⠀⠀⠀⠀⢀⡿⠀⠀⠀', '⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠈⠙⢿⣤⣤⠴⠟⠋⠉⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠈⠑⠤⠀⠀⠀⠀⠀⢩⠇⠀⠀⠀']

def display_banner():
    w = term_width()
    print_art(logo_proxy_lines, Fore.RED + Style.BRIGHT)
    print(center_block(title_proxy, w))
    print(center_block(subtitle_proxy, w))
    print(center_block(title_v2, w))
    print(center_block(subtitle_v2, w))
    print(center_block(owner_proxy, w))
    print('\n' + '=' * min(w, 80) + '\n')

class BugScanner:
    threads: int = 30

    def __init__(self):
        self._threads = self.threads
        self._method_list = []
        self._host_list = []
        self._port_list = []

    def filter_list(self, lst):
        return [x for x in lst if x]

    def log(self, msg):
        print(msg)

    def log_replace(self, *args):
        print(*args)

    def request(self, method, url, retry=1, timeout=3, allow_redirects=False, proxies=None):
        try:
            req = requests.request(method, url, timeout=timeout, allow_redirects=allow_redirects, proxies=proxies)
            return req
        except Exception:
            return None

    def request_connection_error(self, *a, **k):
        return 1

    def request_read_timeout(self, *a, **k):
        return 1

    def request_timeout(self, *a, **k):
        return 1

    def convert_host_port(self, host, port):
        return host + (f':{port}' if port not in ['80', '443'] else '')

    def get_url(self, host, port, uri=None):
        port = str(port)
        protocol = 'https' if port == '443' else 'http'
        return f'{protocol}://{self.convert_host_port(host, port)}' + (f'/{uri}' if uri is not None else '')

    def start(self):
        for payload in self.get_task_list():
            self.task(payload)
        self.complete()

    def get_task_list(self):
        return []

    def task(self, payload):
        pass

    def task_success(self, data):
        pass

    def complete(self):
        pass

class DirectScanner(BugScanner):
    method_list = []
    host_list = []
    port_list = []
    isp_redirects = ['http://safaricom.zerod.live/?c=77', 'http://91.220.208.30', 'https://jio.com/BalanceExhaust', 'https://portal.ncnd.vodacom.co.tz']

    def log_info(self, **kwargs):
        for x in ['status_code', 'server']:
            kwargs[x] = kwargs.get(x, '')
        location = kwargs.get('location')
        if location:
            if location.startswith(f"https://{kwargs['host']}"):
                kwargs['status_code'] = f"{kwargs['status_code']:<4}"
            else:
                kwargs['host'] += f' -> {location}'
        base_message = ['[36m{method:<6}[0m', '[35m{status_code:<4}[0m', '{server:<17}', '[94m{port:<4}[0m', '[92m{host:<22}[0m']
        if 'ips' in kwargs and kwargs['ips']:
            base_message.append('[93m{ips:<15}[0m')
        msg = '  '.join(base_message)
        self.log(msg.format(**kwargs))

    def get_task_list(self):
        for method in self.filter_list(self.method_list):
            for host in self.filter_list(self.host_list):
                for port in self.filter_list(self.port_list):
                    yield {'method': method.upper(), 'host': host, 'port': port}

    def resolve_host_to_ips(self, host):
        try:
            return ','.join(socket.gethostbyname_ex(host)[2])
        except (socket.gaierror, socket.herror):
            return ''

    def is_ip_address(self, host):
        try:
            socket.inet_aton(host)
            return True
        except socket.error:
            return False

    def init(self):
        self.log_info(method='Method', status_code='Code', server='Server', port='Port', host='Host', ips='')
        self.log_info(method='------', status_code='----', server='------', port='----', host='----', ips='')

    def task(self, payload):
        method = payload['method']
        host = payload['host']
        port = payload['port']
        try:
            response = self.request(method, self.get_url(host, port), retry=1, timeout=3, allow_redirects=False)
        except Exception:
            return
        if response is not None:
            status_code = response.status_code
            server = response.headers.get('server', '')
            location = response.headers.get('location', '')
            if status_code == 302 and location in self.isp_redirects:
                return
            if status_code and status_code != 302:
                ips = self.resolve_host_to_ips(host) if not self.is_ip_address(host) else ''
                data = {'method': method, 'host': host, 'port': port, 'status_code': status_code, 'server': server, 'location': location, 'ips': ips}
                self.task_success(data)
                self.log_info(**data)

class ProxyScanner(DirectScanner):
    proxy = []

    def log_replace(self, *args):
        self.log(':'.join(self.proxy), *args)

    def request(self, *args, **kwargs):
        proxy = self.get_url(self.proxy[0], self.proxy[1])
        return super().request(*args, proxies={'http': proxy, 'https': proxy}, **kwargs)

def generate_ips_from_cidr(cidr):
    ip_list = []
    try:
        network = ipaddress.ip_network(cidr, strict=False)
        for ip in network.hosts():
            ip_list.append(str(ip))
    except ValueError as e:
        print('Error:', e)
    return ip_list

def process_file(filename):
    host_list = []
    with open(filename) as file:
        for line in file:
            line = line.strip()
            if not line:
                continue
            try:
                if '/' in line:
                    host_list.extend(generate_ips_from_cidr(line))
                else:
                    host_list.append(line)
            except ValueError:
                pass
    return host_list

def proxy_scanner_main():
    while True:
        clear_screen()
        display_banner()
        proxy_input = ask('Enter proxy:port (or \'back\' to return): ')
        if proxy_input is None:
            return
        if ':' not in proxy_input:
            print(f'{Fore.RED}Invalid proxy format. Use proxy:port{Style.RESET_ALL}')
            c = ask(f'{Fore.YELLOW}1. Try again\n2. Back to main menu\nChoose (1-2): {Style.RESET_ALL}')
            if c is None or c == '2':
                return
            continue
        proxy_host, proxy_port = proxy_input.split(':')
        filename = ask('Enter the file name (or \'back\'): ')
        if filename is None:
            return
        if not filename:
            continue
        try:
            host_list = process_file(filename)
        except FileNotFoundError:
            print(f"{Fore.RED}Error: File '{filename}' not found.{Style.RESET_ALL}")
            c = ask(f'{Fore.YELLOW}1. Try again\n2. Back to main menu\nChoose (1-2): {Style.RESET_ALL}')
            if c is None or c == '2':
                return
            continue
        scanner = ProxyScanner()
        scanner.proxy = [proxy_host, proxy_port]
        scanner.method_list = ['GET']
        scanner.host_list = host_list
        scanner.port_list = ['80', '443']
        scanner.threads = 30
        scanner.start()
        while True:
            c = ask(f'{Fore.MAGENTA}1. Scan another\n2. Back to main menu\nChoose (1-2): {Style.RESET_ALL}')
            if c is None or c == '2':
                return
            if c == '1':
                break
            print(f'{Fore.RED}Invalid choice.{Style.RESET_ALL}')
        continue
RED = '[1;91m'
GREEN = '[1;92m'
YELLOW = '[1;93m'
BLUE = '[1;94m'
MAGENTA = '[1;95m'
CYAN = '[1;96m'
WHITE = '[1;97m'
RESET = '[0m'
_ANSI_RE = re.compile('\\x1b\\[[0-9;]*[A-Za-z]')

def _max_conc():
    """Auto-tune concurrency from CPU count and RLIMIT_NOFILE."""
    cpu = os.cpu_count() or 4
    try:
        import resource
        soft, _ = resource.getrlimit(resource.RLIMIT_NOFILE)
        file_cap = max(300, min(3000, soft - 100))
    except Exception:
        file_cap = 800
    cpu_cap = max(200, min(3000, cpu * 200))
    return min(file_cap, cpu_cap)
MAX_CONC = _max_conc()
MAIN_INITIAL_CONC = min(MAX_CONC, max(200, MAX_CONC // 2))
MAIN_INITIAL_TIMEOUT = 1.2
MAIN_MIN_TIMEOUT = 0.6
MAIN_MAX_TIMEOUT = 2.0
RESCAN_WORKERS = min(MAX_CONC, 150)
RESCAN_TIMEOUT = 3.0
SWEEP_WORKERS = min(MAX_CONC, 30)
SWEEP_TIMEOUT = 6.0

class Controller:

    def __init__(self, initial_limit, initial_timeout, min_timeout=MAIN_MIN_TIMEOUT, max_timeout=MAIN_MAX_TIMEOUT, min_limit=50, max_limit=None):
        self.limit = max(10, min(max_limit or MAX_CONC, initial_limit))
        self.timeout = max(min_timeout, min(max_timeout, initial_timeout))
        self.min_timeout = min_timeout
        self.max_timeout = max_timeout
        self.min_limit = min_limit
        self.max_limit = max_limit or MAX_CONC
        self.results = deque(maxlen=100)
        self.resp_times = deque(maxlen=100)
        self.samples = 0
        self.enabled = True

    def record(self, rtype, elapsed):
        if not self.enabled:
            return
        self.results.append(rtype)
        if rtype == 'success':
            self.resp_times.append(elapsed)
        self.samples += 1
        if self.samples >= 20 and len(self.results) >= 15:
            self.samples = 0
            self._adjust()

    def _adjust(self):
        total = len(self.results)
        success = sum((1 for r in self.results if r == 'success'))
        rate = success / total if total else 0
        if rate >= 0.9:
            self.limit = min(self.max_limit, int(self.limit * 1.2) + 30)
            if self.resp_times:
                srt = sorted(self.resp_times)
                p90 = srt[int(len(srt) * 0.9)]
                target = max(self.min_timeout, p90 * 2.5)
                self.timeout = max(self.min_timeout, min(self.max_timeout, min(self.timeout * 0.95, target)))
        elif rate >= 0.7:
            pass
        elif rate >= 0.5:
            self.limit = max(self.min_limit, int(self.limit * 0.9))
        elif rate >= 0.3:
            self.limit = max(self.min_limit, int(self.limit * 0.8))
            self.timeout = min(self.max_timeout, self.timeout * 1.1)
        else:
            self.limit = max(self.min_limit, int(self.limit * 0.7))
            self.timeout = min(self.max_timeout, self.timeout * 1.15)

async def check_host(hostname, ip, timeout):
    try:
        ipaddress.ip_address(ip)
    except ValueError:
        return ('error', None, None, 0.0)
    start = time.time()
    try:
        reader, writer = await asyncio.wait_for(asyncio.open_connection(ip, 80, limit=16384), timeout=timeout)
    except asyncio.TimeoutError:
        return ('timeout', None, None, time.time() - start)
    except (ConnectionRefusedError, OSError):
        return ('refused', None, None, time.time() - start)
    except Exception:
        return ('error', None, None, time.time() - start)
    try:
        try:
            sock = writer.get_extra_info('socket')
            if sock:
                sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        except Exception:
            pass
        req = f'GET / HTTP/1.1\r\nHost: {hostname}\r\nUser-Agent: Mozilla/5.0\r\nAccept: */*\r\nConnection: close\r\n\r\n'.encode('ascii', errors='ignore')
        writer.write(req)
        try:
            await asyncio.wait_for(writer.drain(), timeout=min(timeout, 0.3))
        except Exception:
            pass
        data = b''
        deadline = time.time() + timeout
        while b'\r\n\r\n' not in data and len(data) < 8192:
            remaining = deadline - time.time()
            if remaining <= 0:
                break
            try:
                chunk = await asyncio.wait_for(reader.read(4096), timeout=remaining)
            except asyncio.TimeoutError:
                break
            if not chunk:
                break
            data += chunk
        elapsed = time.time() - start
        if data:
            resp = data.decode('utf-8', errors='ignore')
            return ('success', _status(resp), _server(resp), elapsed)
        return ('no-response', None, None, elapsed)
    except Exception:
        return ('error', None, None, time.time() - start)
    finally:
        try:
            writer.close()
        except Exception:
            pass

def _status(resp):
    if resp.startswith('HTTP/'):
        try:
            return resp.split(' ', 2)[1]
        except Exception:
            pass
    return 'unknown'

def _server(resp):
    for line in resp.split('\r\n')[:20]:
        if line.lower().startswith('server:'):
            return line.split(':', 1)[1].strip()
    return 'unknown'

def short_status(s):
    if not s or s == 'unknown':
        return '???'
    if s == 'timeout':
        return 'TIM'
    if s == 'refused':
        return 'REF'
    if s == 'error':
        return 'ERR'
    if s == 'no-response':
        return 'NRS'
    return s

def count_hosts(filename):
    valid = 0
    skipped = 0
    with open(filename, 'r', encoding='utf-8-sig', errors='ignore') as f:
        for line in f:
            line = line.strip()
            if not line or line.startswith('#'):
                continue
            if len(line.split()) >= 2:
                valid += 1
            else:
                skipped += 1
    return (valid, skipped)

def iter_hosts(filename):
    with open(filename, 'r', encoding='utf-8-sig', errors='ignore') as f:
        for line in f:
            line = line.strip()
            if not line or line.startswith('#'):
                continue
            parts = line.split()
            if len(parts) >= 2:
                yield (parts[0], parts[1])

def pair_hash(hostname, ip):
    return hashlib.md5(f'{hostname}\x00{ip}'.encode('utf-8', 'ignore')).digest()

def _plain_len(s):
    return len(_ANSI_RE.sub('', s))

def _term_width():
    try:
        return max(shutil.get_terminal_size().columns, 20)
    except Exception:
        return 80

def _truncate_ansi(s, max_vis):
    out, vis, i, in_esc = ([], 0, 0, False)
    while i < len(s):
        ch = s[i]
        if ch == '':
            in_esc = True
            out.append(ch)
        elif in_esc:
            out.append(ch)
            if ch.isalpha():
                in_esc = False
        else:
            if vis >= max_vis:
                break
            out.append(ch)
            vis += 1
        i += 1
    out.append(RESET)
    return ''.join(out)

class TermDisplay:
    MAX_CLEAR_ROWS = 30

    def __init__(self):
        self.raw_last = ''
        self.prev_vis_len = 0
        self.prev_width = 0

    def _clear_prev(self, curr_width):
        if self.prev_vis_len <= 0:
            return
        rows_now = max(1, (self.prev_vis_len + curr_width - 1) // curr_width)
        if self.prev_width > 0:
            rows_old = max(1, (self.prev_vis_len + self.prev_width - 1) // self.prev_width)
        else:
            rows_old = 1
        rows = min(max(rows_now, rows_old), self.MAX_CLEAR_ROWS)
        if rows > 1:
            sys.stdout.write(f'\x1b[{rows - 1}A')
        for i in range(rows):
            sys.stdout.write('\r[K')
            if i < rows - 1:
                sys.stdout.write('[1B')
        if rows > 1:
            sys.stdout.write(f'\x1b[{rows - 1}A')

    def _draw_progress(self, line):
        self.raw_last = line
        curr_width = _term_width() - 1
        if self.prev_width > 0 and self.prev_width != curr_width:
            self._clear_prev(curr_width)
        out = _truncate_ansi(line, curr_width)
        sys.stdout.write('\r[?7l' + out + '[K[?7h')
        sys.stdout.flush()
        self.prev_vis_len = _plain_len(out)
        self.prev_width = curr_width

    def update_progress(self, line):
        self._draw_progress(line)

    def emit_result(self, text):
        curr_width = _term_width() - 1
        if self.prev_width > 0 and self.prev_width != curr_width:
            self._clear_prev(curr_width)
        else:
            sys.stdout.write('\r[K')
        sys.stdout.write('[?7l' + _truncate_ansi(text, curr_width) + '[?7h\n')
        if self.raw_last:
            out = _truncate_ansi(self.raw_last, curr_width)
            sys.stdout.write('\r[?7l' + out + '[K[?7h')
            self.prev_vis_len = _plain_len(out)
            self.prev_width = curr_width
        sys.stdout.flush()

    def clear_line(self):
        curr_width = _term_width() - 1
        if self.prev_width > 0 and self.prev_width != curr_width:
            self._clear_prev(curr_width)
        else:
            sys.stdout.write('\r[K')
        sys.stdout.write('[?7h')
        sys.stdout.flush()
        self.prev_vis_len = 0
        self.prev_width = 0

def _build_variants(tag, scanned, total_hint, pct, alive, dead, pending, controller, speed, code_disp, show_rescan):
    if show_rescan:
        return [f'{MAGENTA}[{tag} {scanned}/{total_hint} {pct:5.1f}%]{RESET} {GREEN}OTHER ALIVE : {alive}{RESET} {RED}DEAD HOSTS : {dead}{RESET} {YELLOW}RESCAN : {pending}{RESET} | c={controller.limit} t={controller.timeout:.2f}s | {speed:.0f}/s | {CYAN}{code_disp}{RESET}', f'{MAGENTA}[{tag} {scanned}/{total_hint} {pct:4.1f}%]{RESET} {GREEN}ALIVE:{alive}{RESET} {RED}DEAD:{dead}{RESET} {YELLOW}RSCN:{pending}{RESET} | c={controller.limit} t={controller.timeout:.1f}s | {speed:.0f}/s | {CYAN}{code_disp}{RESET}', f'{MAGENTA}[{tag} {scanned}/{total_hint} {pct:3.0f}%]{RESET} {GREEN}A:{alive}{RESET} {RED}D:{dead}{RESET} {YELLOW}R:{pending}{RESET} {speed:.0f}/s {CYAN}{code_disp}{RESET}', f'{scanned}/{total_hint} {speed:.0f}/s {CYAN}{code_disp}{RESET}', f'{scanned}/{total_hint} {code_disp}']
    else:
        return [f'{MAGENTA}[{tag} {scanned}/{total_hint} {pct:5.1f}%]{RESET} {GREEN}OTHER ALIVE : {alive}{RESET} {RED}DEAD HOSTS : {dead}{RESET} | c={controller.limit} t={controller.timeout:.2f}s | {speed:.0f}/s | {CYAN}{code_disp}{RESET}', f'{MAGENTA}[{tag} {scanned}/{total_hint} {pct:4.1f}%]{RESET} {GREEN}ALIVE:{alive}{RESET} {RED}DEAD:{dead}{RESET} | c={controller.limit} t={controller.timeout:.1f}s | {speed:.0f}/s | {CYAN}{code_disp}{RESET}', f'{MAGENTA}[{tag} {scanned}/{total_hint} {pct:3.0f}%]{RESET} {GREEN}A:{alive}{RESET} {RED}D:{dead}{RESET} {speed:.0f}/s {CYAN}{code_disp}{RESET}', f'{scanned}/{total_hint} {speed:.0f}/s {CYAN}{code_disp}{RESET}', f'{scanned}/{total_hint} {code_disp}']

def _fit_line(variants, max_width):
    for v in variants:
        if _plain_len(v) < max_width:
            return (v, _plain_len(v))
    v = variants[-1]
    out = []
    vis = 0
    i = 0
    in_esc = False
    while i < len(v) and vis < max_width - 1:
        ch = v[i]
        if ch == '':
            in_esc = True
            out.append(ch)
            i += 1
        elif in_esc:
            out.append(ch)
            if ch.isalpha():
                in_esc = False
            i += 1
        else:
            out.append(ch)
            vis += 1
            i += 1
    out.append(RESET)
    trunc = ''.join(out)
    return (trunc, _plain_len(trunc))

def _live_result_str(hostname, status, server):
    if status and status.startswith('2'):
        sc = GREEN
    elif status and status.startswith('3'):
        sc = YELLOW
    elif status and status.startswith('4'):
        sc = RED
    elif status and status.startswith('5'):
        sc = MAGENTA
    else:
        sc = WHITE
    return f"{CYAN}{hostname}{RESET} : {sc}{status or '???'}{RESET} : {BLUE}{server or 'unknown'}{RESET}"

async def progress_reporter(scanned_get, stats, controller, total_hint, stop_evt, tag, last, display, show_rescan=True, start_scanned=0):
    start = time.time()
    while not stop_evt.is_set():
        try:
            await asyncio.wait_for(stop_evt.wait(), timeout=0.08)
            break
        except asyncio.TimeoutError:
            pass
        max_w = _term_width() - 1
        scanned = scanned_get()
        elapsed = time.time() - start
        effective = max(0, scanned - start_scanned)
        speed = effective / elapsed if elapsed > 0 else 0
        pct = scanned / total_hint * 100 if total_hint > 0 else 0
        code_disp = last['value'] if last['value'] else '···'
        if show_rescan:
            alive = stats['found']
            dead = len(stats['failed'])
            pending = max(0, stats['deferred'] - stats['rescanned'])
        else:
            dead = len(stats['failed'])
            alive = max(0, scanned - dead)
            pending = 0
        variants = _build_variants(tag, scanned, total_hint, pct, alive, dead, pending, controller, speed, code_disp, show_rescan)
        line, _ = _fit_line(variants, max_w)
        display.update_progress(line)
    display.clear_line()

async def _run_async_scan(input_file, output_file, total, skipped, start_idx=0, live_results=False):
    """Wrapper that guarantees the output file handle closes and the
    loop-level SIGINT handler is removed when the scan finishes."""
    output_f = open(output_file, 'a', buffering=1, encoding='utf-8', errors='replace')
    try:
        await _run_async_scan_inner(input_file, output_file, total, skipped, start_idx, live_results, output_f)
    finally:
        try:
            output_f.close()
        except Exception:
            pass
        try:
            import signal as _sig
            asyncio.get_running_loop().remove_signal_handler(_sig.SIGINT)
        except Exception:
            pass

async def _run_async_scan_inner(input_file, output_file, total, skipped, start_idx, live_results, output_f):
    out_lock = asyncio.Lock()
    stop_evt = asyncio.Event()
    display = TermDisplay()
    try:
        import signal
        asyncio.get_running_loop().add_signal_handler(signal.SIGINT, stop_evt.set)
    except Exception:
        pass
    processed_hashes = set()
    stats = {'main_scanned': start_idx, 'sweep_scanned': 0, 'found': 0, 'failed': [], 'deferred': 0, 'rescanned': 0}
    initial_scanned = start_idx
    last = {'value': ''}
    rescan_q: asyncio.Queue = asyncio.Queue()
    main_controller = Controller(initial_limit=MAIN_INITIAL_CONC, initial_timeout=MAIN_INITIAL_TIMEOUT, min_timeout=MAIN_MIN_TIMEOUT, max_timeout=MAIN_MAX_TIMEOUT, min_limit=100, max_limit=MAX_CONC)
    rescan_controller = Controller(initial_limit=RESCAN_WORKERS, initial_timeout=RESCAN_TIMEOUT, min_timeout=RESCAN_TIMEOUT, max_timeout=RESCAN_TIMEOUT, min_limit=RESCAN_WORKERS, max_limit=RESCAN_WORKERS)
    rescan_controller.enabled = False

    async def resolve(hostname, ip, controller, is_rescan, final=False):
        try:
            rtype, status, server, elapsed = await check_host(hostname, ip, controller.timeout)
            controller.record(rtype, elapsed)
            ok = rtype == 'success' and status is not None and (status != '302')
            if ok:
                try:
                    async with out_lock:
                        output_f.write(f"{hostname}:80 {status} : {server or 'unknown'}\n")
                        output_f.flush()
                    stats['found'] += 1
                    processed_hashes.add(pair_hash(hostname, ip))
                    if live_results:
                        try:
                            display.emit_result(_live_result_str(hostname, status, server))
                        except Exception:
                            pass
                except Exception as e:
                    sys.stderr.write(f'\nWrite error {hostname}: {e}\n')
                    if final:
                        stats['failed'].append((hostname, ip))
                        processed_hashes.add(pair_hash(hostname, ip))
                    else:
                        await rescan_q.put((hostname, ip))
                        stats['deferred'] += 1
            elif is_rescan or final:
                stats['failed'].append((hostname, ip))
                if final:
                    processed_hashes.add(pair_hash(hostname, ip))
            else:
                await rescan_q.put((hostname, ip))
                stats['deferred'] += 1
            last['value'] = short_status(status if rtype == 'success' else rtype)
        except Exception as e:
            sys.stderr.write(f'\nTask error {hostname}: {e}\n')
            if final:
                stats['failed'].append((hostname, ip))
                processed_hashes.add(pair_hash(hostname, ip))
            else:
                await rescan_q.put((hostname, ip))
                stats['deferred'] += 1
        finally:
            if not is_rescan:
                stats['main_scanned'] += 1
            elif final:
                stats['sweep_scanned'] += 1

    async def rescan_worker():
        while True:
            task = await rescan_q.get()
            try:
                if task is None:
                    return
                if stop_evt.is_set():
                    continue
                hostname, ip = task
                await resolve(hostname, ip, rescan_controller, is_rescan=True, final=False)
                stats['rescanned'] += 1
            finally:
                rescan_q.task_done()
    rescan_workers = [asyncio.create_task(rescan_worker()) for _ in range(RESCAN_WORKERS)]
    stop_progress = asyncio.Event()
    progress_task = asyncio.create_task(progress_reporter(lambda: stats['main_scanned'], stats, main_controller, total, stop_progress, 'P1', last, display, show_rescan=True, start_scanned=initial_scanned))
    try:
        tasks = set()
        for idx, (hostname, ip) in enumerate(iter_hosts(input_file)):
            if idx < start_idx:
                continue
            if stop_evt.is_set():
                break
            while len(tasks) >= main_controller.limit:
                done, tasks = await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
                for t in done:
                    try:
                        await t
                    except Exception:
                        pass
                if stop_evt.is_set():
                    break
            if stop_evt.is_set():
                break
            tasks.add(asyncio.create_task(resolve(hostname, ip, main_controller, is_rescan=False, final=False)))
        if tasks:
            await asyncio.gather(*tasks, return_exceptions=True)
    finally:
        stop_progress.set()
        await progress_task
    interrupted = stop_evt.is_set()
    if interrupted:
        remaining = []
        while not rescan_q.empty():
            try:
                item = rescan_q.get_nowait()
                if item is not None:
                    remaining.append(item)
                rescan_q.task_done()
            except asyncio.QueueEmpty:
                break
        remaining.extend(stats['failed'])
        for idx, (hostname, ip) in enumerate(iter_hosts(input_file)):
            if idx < start_idx:
                continue
            if pair_hash(hostname, ip) not in processed_hashes:
                pair = (hostname, ip)
                if pair not in remaining:
                    remaining.append(pair)
        with open('interrupted_hosts.txt', 'w', encoding='utf-8') as ff:
            seen = set()
            for h, ip in remaining:
                key = (h, ip)
                if key not in seen:
                    seen.add(key)
                    ff.write(f'{h} {ip}\n')
        next_start = stats['main_scanned'] + 1
        print(f'\n{YELLOW}Interrupted. Saved {len(seen)} unprocessed hosts → interrupted_hosts.txt{RESET}')
        print(f'{YELLOW}Resume by entering start #: {next_start}{RESET}')
        for _ in range(RESCAN_WORKERS):
            await rescan_q.put(None)
        for w in rescan_workers:
            w.cancel()
        await asyncio.gather(*rescan_workers, return_exceptions=True)
    else:
        for _ in range(RESCAN_WORKERS):
            await rescan_q.put(None)
        await asyncio.gather(*rescan_workers, return_exceptions=True)
    if not interrupted and stats['failed']:
        seen = set()
        dedup_failed = []
        for h, ip in stats['failed']:
            key = (h, ip)
            if key not in seen:
                seen.add(key)
                dedup_failed.append((h, ip))
        stats['failed'] = dedup_failed
        print(f'\n{CYAN}=== Final sweep ({len(dedup_failed)} hosts, t={SWEEP_TIMEOUT}s) ==={RESET}')
        sweep_controller = Controller(initial_limit=SWEEP_WORKERS, initial_timeout=SWEEP_TIMEOUT, min_timeout=SWEEP_TIMEOUT, max_timeout=SWEEP_TIMEOUT, min_limit=SWEEP_WORKERS, max_limit=SWEEP_WORKERS)
        sweep_controller.enabled = False
        sweep_failed_before = stats['failed']
        stats['failed'] = []
        stats['sweep_scanned'] = 0
        sweep_tasks = set()
        stop_sweep = asyncio.Event()
        last_sweep = {'value': ''}
        progress_sweep = asyncio.create_task(progress_reporter(lambda: stats['sweep_scanned'], stats, sweep_controller, len(sweep_failed_before), stop_sweep, 'SWEEP', last_sweep, display, show_rescan=False))
        try:
            for hostname, ip in sweep_failed_before:
                if stop_evt.is_set():
                    break
                while len(sweep_tasks) >= SWEEP_WORKERS:
                    done, sweep_tasks = await asyncio.wait(sweep_tasks, return_when=asyncio.FIRST_COMPLETED)
                    for t in done:
                        try:
                            await t
                        except Exception:
                            pass
                sweep_tasks.add(asyncio.create_task(resolve(hostname, ip, sweep_controller, is_rescan=True, final=True)))
            if sweep_tasks:
                await asyncio.gather(*sweep_tasks, return_exceptions=True)
        finally:
            stop_sweep.set()
            await progress_sweep
        if stats['failed']:
            with open('failed_hosts.txt', 'w', encoding='utf-8') as ff:
                for h, ip in stats['failed']:
                    ff.write(f'{h} {ip}\n')
            print(f"{YELLOW}{len(stats['failed'])} unreachable → failed_hosts.txt{RESET}")
    display.clear_line()
    print(f'\n{CYAN}=== Audit ==={RESET}')
    missing = []
    for idx, (hostname, ip) in enumerate(iter_hosts(input_file)):
        if idx < start_idx:
            continue
        if pair_hash(hostname, ip) not in processed_hashes:
            missing.append((hostname, ip))
    if missing:
        if interrupted:
            with open('interrupted_hosts.txt', 'a', encoding='utf-8') as ff:
                for h, ip in missing:
                    ff.write(f'{h} {ip}\n')
            print(f'{YELLOW}{len(missing)} hosts unprocessed (interrupted) → interrupted_hosts.txt{RESET}')
        else:
            with open('unaccounted_hosts.txt', 'w', encoding='utf-8') as ff:
                for h, ip in missing:
                    ff.write(f'{h} {ip}\n')
            print(f'{RED}WARNING: {len(missing)} hosts unaccounted → unaccounted_hosts.txt{RESET}')
    else:
        print(f'{GREEN}Audit passed: every scanned host accounted for{RESET}')
    alive_this_run = stats['found']
    dead_this_run = len(stats['failed']) if os.path.isfile('failed_hosts.txt') else len(stats['failed'])
    scanned_this_run = stats['main_scanned'] - start_idx
    skipped_prior = start_idx
    print(f'\n{GREEN}=== Complete ==={RESET}')
    print(f'  Input valid hosts:      {total}')
    if skipped_prior:
        print(f'  Skipped (prior scan):   {skipped_prior}')
    print(f'  Scanned this run:       {scanned_this_run}')
    print(f'  ALIVE (this run):       {alive_this_run}')
    print(f'  DEAD  (this run):       {dead_this_run}')
    if skipped:
        print(f'  Skipped (malformed):    {skipped}')
    print(f'  Output:                 {output_file}')

async def unlimited_scanner_no_freeze():
    clear_screen()
    print(f'{CYAN}UNLIMITED SCAN NO FREEZE — Async V6.6{RESET}')
    print(f'{YELLOW}Format: hostname IP  (one per line, # = comment){RESET}')
    print(f"{GREEN}⚙  Auto-tuned concurrency : {WHITE}{MAX_CONC}{GREEN}  (CPUs: {os.cpu_count() or '?'}){RESET}")
    print(f'{GREEN}⚙  Initial workers        : {WHITE}{MAIN_INITIAL_CONC}{RESET}\n')
    while True:
        input_file = ask(f"{CYAN}Hosts file or 'back': {RESET}")
        if input_file is None:
            return
        if not input_file:
            print(f'{RED}Enter a file path.{RESET}')
            continue
        if os.path.isfile(input_file):
            break
        print(f'{RED}File not found{RESET}')
    print(f'{YELLOW}Counting hosts...{RESET}')
    total, skipped = count_hosts(input_file)
    print(f'{GREEN}Valid hosts: {total}{RESET}')
    if skipped:
        print(f'{YELLOW}Skipped (malformed): {skipped}{RESET}')
    if total == 0:
        print(f'{RED}No valid hosts{RESET}')
        input('Press Enter to return to main menu...')
        return
    output_file = ask(f'{CYAN}Output file (default: unlimited_scan_results.txt): {RESET}')
    if output_file is None:
        return
    if not output_file:
        output_file = 'unlimited_scan_results.txt'
    start_raw = ask(f'{CYAN}Start from host # (1-{total}, Enter = 1): {RESET}')
    if start_raw is None:
        return
    if start_raw:
        try:
            start_num = max(1, min(total, int(start_raw)))
        except ValueError:
            start_num = 1
    else:
        start_num = 1
    start_idx = start_num - 1
    if start_idx > 0:
        print(f'{GREEN}Resuming: will skip first {start_idx} hosts, start at #{start_num}.{RESET}')
        if not os.path.isfile(output_file):
            with open(output_file, 'w', encoding='utf-8') as f:
                f.write(f"# Scan started (resumed at #{start_num}): {time.strftime('%Y-%m-%d %H:%M:%S')}\n")
    else:
        with open(output_file, 'w', encoding='utf-8') as f:
            f.write(f"# Scan started: {time.strftime('%Y-%m-%d %H:%M:%S')}\n")
    live = ask(f'{CYAN}Show live results while scanning? (y/n): {RESET}')
    if live is None:
        return
    live_results = live.lower() in ('y', 'yes')
    clear_screen()
    print(f'{CYAN}UNLIMITED SCAN NO FREEZE — running...{RESET}')
    print(f'{YELLOW}Input : {input_file}{RESET}')
    print(f'{YELLOW}Output: {output_file}{RESET}')
    print(f'{GREEN}Workers: {MAX_CONC} (auto){RESET}')
    print()
    try:
        await _run_async_scan(input_file, output_file, total, skipped, start_idx=start_idx, live_results=live_results)
    except KeyboardInterrupt:
        print(f'\n{YELLOW}Interrupted{RESET}')

def load_hostnames_simple(file_path, start_line):
    try:
        with open(file_path, 'r') as f:
            for _ in range(start_line):
                next(f, None)
            for line in f:
                yield line.strip()
    except FileNotFoundError:
        print(f'{Fore.RED}File not found: {file_path}{Style.RESET_ALL}')
        return None
    except Exception as e:
        print(f'{Fore.RED}Error reading file: {e}{Style.RESET_ALL}')
        return None

class AdvancedHostnameScannerSimple:

    def __init__(self):
        self.SERVER_MAPPINGS = {'Cloudflare': ['cloudflare', 'cloud flare', 'cf-ray', 'cf-cache'], 'Akamai': ['akamaighost', 'akamaiedge', 'akamaitechnologies', 'akamai'], 'Akamai Warp': ['warp/'], 'Fastly': ['fastly', 'varnish/fastly'], 'AWS CloudFront': ['cloudfront'], 'Amazon S3': ['amazons3', 's3.amazonaws'], 'Amazon ELB': ['awselb', 'elasticloadbalancing'], 'Google Cloud CDN': ['google frontend', 'google cloud'], 'Google Web Server': ['gws'], 'Google Hosted': ['ghs'], 'Google Front End': ['gfe', 'sffe'], 'Google Edge': ['esf'], 'Google Search Appliance': ['gse'], 'Microsoft-IIS': ['microsoft-iis', 'iis/'], 'Microsoft HTTPAPI': ['microsoft-httpapi'], 'Kestrel': ['kestrel'], 'Azure': ['microsoft-azure', 'azure'], 'Azure CDN': ['azure-cdn'], 'Azure App Service': ['arr/', 'waws'], 'Edgecast / Verizon': ['ecs (', 'edgecast', 'verizondigital', 'verizon'], 'BunnyCDN': ['bunnycdn', 'bunny cdn'], 'StackPath': ['stackpath', 'highwinds'], 'MaxCDN / NetDNA': ['maxcdn', 'netdna'], 'KeyCDN': ['keycdn'], 'CDN77': ['cdn77'], 'CacheFly': ['cachefly'], 'Limelight': ['limelight', 'llnw'], 'Level3': ['level3', 'level 3'], 'Sucuri CloudProxy': ['sucuri', 'cloudproxy'], 'Imperva Incapsula': ['incapsula', 'imperva'], 'Alibaba Cloud CDN': ['alibaba', 'aliyun'], 'Tencent Cloud CDN': ['tencent', 'tencentcloud'], 'Baidu Yunjiasu': ['yunjiasu', 'baidu'], 'Yottaa': ['yottaa'], 'Instart Logic': ['instart'], 'Reflected Networks': ['reflected'], 'Rackspace CDN': ['rackspace'], 'BelugaCDN': ['belugacdn'], 'OVH CDN': ['ovh'], 'Gcore': ['gcore', 'gcdn'], 'Medianova': ['medianova'], 'OnApp': ['onapp'], 'Airee': ['airee'], 'F5 BIG-IP': ['big-ip', 'bigip', 'f5'], 'F5 BIG-IP ASM': ['bigip asm', 'big-ip asm'], 'Citrix NetScaler': ['netscaler', 'citrix-adc', 'citrix'], 'Barracuda WAF': ['barracuda'], 'Fortinet FortiWeb': ['fortiweb', 'fortinet'], 'Radware AppWall': ['radware'], 'Wallarm': ['wallarm'], 'Signal Sciences': ['signal sciences', 'signalsciences'], 'ModSecurity': ['mod_security', 'modsecurity'], 'DenyAll': ['denyall'], 'A10 Thunder': ['a10', 'thunder adc'], 'Reblaze': ['reblaze'], 'Apache Tomcat': ['tomcat', 'apache-coyote'], 'Apache': ['apache'], 'IBM HTTP Server': ['ibm_http_server', 'ibm http server'], 'Oracle HTTP Server': ['oracle-http-server'], 'Oracle iPlanet': ['iplanet'], 'Apache Traffic Server': ['ats/', 'traffic server'], 'Nginx': ['nginx'], 'OpenResty': ['openresty'], 'Tengine': ['tengine'], 'Angie': ['angie'], 'Nginx Unit': ['unit/', 'nginx-unit'], 'LiteSpeed': ['litespeed'], 'OpenLiteSpeed': ['openlitespeed'], 'Caddy': ['caddy'], 'Lighttpd': ['lighttpd'], 'Cherokee': ['cherokee'], 'Hiawatha': ['hiawatha'], 'thttpd': ['thttpd'], 'Boa': ['boa/'], 'Yaws': ['yaws'], 'Zeus': ['zeus'], 'Monkey': ['monkey'], 'AOLserver': ['aolserver'], 'Netscape Enterprise': ['netscape-enterprise', 'netscape'], 'Roxen': ['roxen'], 'Abyss': ['abyss'], 'Sambar': ['sambar'], 'Xitami': ['xitami'], 'Savant': ['savant'], 'GoAhead': ['goahead'], 'Allegro': ['allegro'], 'Nostromo': ['nostromo'], 'Jana-Server': ['jana-server'], 'Winserver': ['winserver'], 'Squid': ['squid'], 'Nuster': ['nuster'], 'Pound': ['pound'], 'Winginx': ['winginx'], 'WebSEAL': ['webseal'], 'Sun ONE': ['sun one', 'sun-one'], 'Lotus Domino': ['lotus-domino', 'domino'], 'HP Web Jetadmin': ['hp web jetadmin'], 'ServeRAID': ['serveraid'], 'H2O': ['h2o'], 'Cowboy': ['cowboy'], 'MochiWeb': ['mochiweb'], 'G-WAN': ['g-wan'], 'Lwan': ['lwan'], 'Xavante': ['xavante'], 'Karrigell': ['karrigell'], 'Jigsaw': ['jigsaw'], 'W3C httpd': ['w3c httpd'], 'Webmin MiniServ': ['miniserv', 'webmin'], 'Xerver': ['xerver'], 'OmniHTTPd': ['omnhttpd'], 'Purveyor': ['purveyor'], 'WN Server': ['wn/'], 'Intrasrv': ['intrasrv'], 'BestWWW': ['bestwww'], 'Jetty': ['jetty'], 'WildFly': ['wildfly'], 'JBoss': ['jboss'], 'GlassFish': ['glassfish'], 'Payara': ['payara'], 'WebLogic': ['weblogic'], 'WebSphere': ['websphere'], 'Undertow': ['undertow'], 'Resin': ['resin'], 'JRun': ['jrun'], 'ColdFusion': ['coldfusion'], 'Lucee': ['lucee'], 'Railo': ['railo'], 'Gunicorn': ['gunicorn'], 'uWSGI': ['uwsgi'], 'Waitress': ['waitress'], 'Werkzeug': ['werkzeug'], 'Flask': ['flask'], 'Django': ['django'], 'Tornado': ['tornado'], 'TwistedWeb': ['twistedweb'], 'CherryPy': ['cherrypy'], 'Bottle': ['bottle'], 'Pyramid': ['pyramid'], 'Aiohttp': ['aiohttp'], 'Hypercorn': ['hypercorn'], 'Daphne': ['daphne'], 'Uvicorn': ['uvicorn'], 'Zope': ['zope'], 'Plone': ['plone'], 'Python BaseHTTP': ['basehttp', 'simplehttp'], 'WEBrick': ['webrick'], 'Puma': ['puma'], 'Unicorn': ['unicorn'], 'Passenger': ['phusion passenger', 'passenger'], 'Thin': ['thin'], 'Rainbows': ['rainbows'], 'Falcon': ['falcon'], 'Node.js': ['node.js', 'nodejs', 'node/'], 'Express': ['express'], 'Koa': ['koa'], 'Hapi': ['hapi'], 'Fastify': ['fastify'], 'Next.js': ['next.js', 'nextjs'], 'Nuxt': ['nuxt'], 'Sails.js': ['sails'], 'Meteor': ['meteor'], 'Bun': ['bun/'], 'Deno': ['deno'], 'Go net/http': ['go-http-client', 'net/http'], 'Actix': ['actix-web', 'actix'], 'Hyper (Rust)': ['hyper/'], 'Rocket (Rust)': ['rocket'], 'Warp (Rust)': ['warp/'], 'Axum': ['axum'], 'PHP-FPM': ['php-fpm'], 'PHP': ['php/'], 'HHVM': ['hhvm'], 'RoadRunner': ['roadrunner'], 'Swoole': ['swoole'], 'FrankenPHP': ['frankenphp'], 'Perl': ['perl/'], 'Starman': ['starman'], 'Mojolicious': ['mojolicious'], 'Dancer': ['dancer'], 'Catalyst': ['catalyst'], 'HAProxy': ['haproxy'], 'Varnish': ['varnish'], 'Traefik': ['traefik'], 'Envoy': ['envoy'], 'Kong': ['kong'], 'Fabio': ['fabio'], 'Vulcand': ['vulcand'], 'Skipper': ['skipper'], 'Vercel': ['vercel'], 'Netlify': ['netlify'], 'Heroku': ['heroku'], 'Firebase Hosting': ['firebase'], 'GitHub Pages': ['github.com', 'github.io'], 'GitLab Pages': ['gitlab'], 'Render': ['render'], 'Railway': ['railway'], 'Fly.io': ['fly.io', 'fly-io'], 'Deno Deploy': ['deno deploy'], 'AWS Amplify': ['amplify'], 'DigitalOcean': ['digitalocean', 'donode'], 'Kinsta': ['kinsta'], 'WP Engine': ['wp engine', 'wpe-'], 'Pantheon': ['pantheon'], 'Platform.sh': ['platform.sh', 'platformsh'], 'Cloudways': ['cloudways'], 'SiteGround': ['siteground'], 'Bluehost': ['bluehost'], 'HostGator': ['hostgator'], 'GoDaddy': ['godaddy'], 'Namecheap': ['namecheap'], 'WordPress': ['wp-', 'wordpress'], 'Drupal': ['x-drupal', 'drupal'], 'Joomla': ['joomla'], 'Magento': ['magento'], 'Shopify': ['shopify'], 'Wix': ['wix.com'], 'Squarespace': ['squarespace'], 'Ghost': ['ghost'], 'TYPO3': ['typo3'], 'PrestaShop': ['prestashop'], 'OpenCart': ['opencart'], 'Dovecot': ['dovecot'], 'Postfix': ['postfix'], 'Exim': ['exim'], 'Sendmail': ['sendmail'], 'BIND DNS': ['bind'], 'PowerDNS': ['powerdns'], 'Meinberg NTP': ['meinberg'], 'ntpd': ['ntpd'], 'ProFTPD': ['proftpd'], 'vsftpd': ['vsftpd'], 'Pure-FTPd': ['pure-ftpd'], 'FileZilla Server': ['filezilla'], 'Serv-U': ['serv-u'], 'OpenSSH': ['openssh'], 'Oracle': ['oracle'], 'Cisco': ['cisco'], 'Novell': ['novell'], 'Novell eDirectory': ['edirectory'], 'Other': ['server', 'http'], 'Unknown': []}

    def detect_server(self, sh):
        if not sh:
            return 'Unknown'
        sh = sh.lower()
        for server, patterns in self.SERVER_MAPPINGS.items():
            for pattern in patterns:
                if pattern.lower() in sh:
                    return server
        return 'Other'

    def get_http_response_fast(self, hostname, port=80, timeout=2):
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
                s.settimeout(timeout)
                s.connect((hostname, port))
                s.send(f'HEAD / HTTP/1.1\r\nHost: {hostname}\r\nConnection: close\r\n\r\n'.encode())
                response = b''
                while True:
                    data = s.recv(1024)
                    if not data or b'\r\n\r\n' in response:
                        break
                    response += data
                return response.decode(errors='ignore').split('\r\n\r\n')[0]
        except:
            return None

    def scan_host_fast(self, hostname):
        hostname = hostname.strip()
        if not hostname:
            return (hostname, None, None)
        headers = self.get_http_response_fast(hostname)
        if not headers:
            return (hostname, None, None)
        status_code = None
        server_header = None
        lines = headers.split('\r\n')
        if len(lines) > 0:
            try:
                status_code = int(lines[0].split(' ')[1])
            except:
                pass
        for line in lines[1:]:
            if line.lower().startswith('server:'):
                server_header = line.split(':', 1)[1].strip()
                break
        return (hostname, status_code, self.detect_server(server_header))

    def run_scan_fast(self, file_path, results_file, start_line):
        try:
            with open(results_file, 'w', encoding='utf-8') as outfile:
                hostnames = load_hostnames_simple(file_path, start_line)
                if hostnames is None:
                    return
                state = {'scanned': 0, 'found': 0, 'errors': 0, 'progress_len': 0, 'start': time.time()}

                def clear_progress():
                    if state['progress_len'] > 0:
                        sys.stdout.write('\r' + ' ' * state['progress_len'] + '\r')
                        sys.stdout.flush()
                        state['progress_len'] = 0

                def draw_progress():
                    elapsed = time.time() - state['start']
                    speed = state['scanned'] / elapsed if elapsed > 0 else 0
                    line = f"Scanned {state['scanned']} | Found {state['found']} | Errors {state['errors']} | {speed:.1f}/s  (Ctrl+C to stop)"
                    w = term_width()
                    if len(line) > w - 1:
                        line = line[:w - 4] + '...'
                    sys.stdout.write('\r' + line)
                    sys.stdout.flush()
                    state['progress_len'] = len(line)

                def print_result(hostname, status, server):
                    clear_progress()
                    w = term_width()
                    h = hostname
                    s = str(status)
                    sv = server if server else 'Unknown'
                    plain = f'{h} : {s} : {sv}'
                    if len(plain) > w - 1:
                        excess = len(plain) - (w - 2)
                        if len(h) > excess + 3:
                            h = h[:len(h) - excess - 3] + '...'
                        else:
                            h = h[:max(3, len(h) - excess)]
                    print(f'{Fore.CYAN}{h}{Style.RESET_ALL} : {Fore.MAGENTA}{s}{Style.RESET_ALL} : {Fore.YELLOW}{sv}{Style.RESET_ALL}')
                    draw_progress()
                max_workers = 100
                futures = set()
                with ThreadPoolExecutor(max_workers=max_workers) as executor:
                    primed = 0
                    for _ in range(max_workers * 4):
                        try:
                            h = next(hostnames)
                        except StopIteration:
                            break
                        if h:
                            futures.add(executor.submit(self.scan_host_fast, h))
                            primed += 1
                    if primed == 0:
                        print(f'{Fore.YELLOW}No hostnames to scan.{Style.RESET_ALL}')
                        return
                    draw_progress()
                    try:
                        while futures:
                            done, _ = wait(futures, return_when=FIRST_COMPLETED)
                            for future in done:
                                futures.discard(future)
                                try:
                                    result = future.result()
                                except Exception:
                                    state['errors'] += 1
                                    continue
                                state['scanned'] += 1
                                hostname, status_code, server = result
                                if status_code and status_code != 302:
                                    line = f"{hostname} : {status_code} : {server or 'Unknown'}"
                                    outfile.write(line + '\n')
                                    outfile.flush()
                                    append_to_v4(line)
                                    state['found'] += 1
                                    print_result(hostname, status_code, server)
                                else:
                                    state['errors'] += 1
                                try:
                                    h = next(hostnames)
                                    if h:
                                        futures.add(executor.submit(self.scan_host_fast, h))
                                except StopIteration:
                                    pass
                                if state['scanned'] % 3 == 0:
                                    draw_progress()
                    except KeyboardInterrupt:
                        clear_progress()
                        print(f'{Fore.YELLOW}\nScan paused. Results so far saved to {results_file}{Style.RESET_ALL}')
                        return
                clear_progress()
                elapsed = time.time() - state['start']
                print()
                print(f"{Fore.GREEN}Scan complete. {state['found']} live hosts ({state['scanned']} scanned in {elapsed:.1f}s). Saved to {results_file}{Style.RESET_ALL}")
        except Exception as e:
            print(f'{Fore.RED}Error in scan: {e}{Style.RESET_ALL}')
            return

async def option_10_advanced_hostname_scanner():
    while True:
        try:
            clear_screen()
            w = term_width()
            print()
            print(f"{Fore.RED}{Style.BRIGHT}{center_block('DOMAIN SCANNER TXT ORDINARY V6', w)}{Style.RESET_ALL}")
            print(f"{Fore.CYAN}{center_block('Telegram: @Hacker254prime', w)}{Style.RESET_ALL}")
            print(f"{Fore.YELLOW}{center_block(chr(34) + 'Type back at any time to return to main menu' + chr(34), w)}{Style.RESET_ALL}")
            print()
            scanner = AdvancedHostnameScannerSimple()
            while True:
                input_file = ask(f"\n{Fore.CYAN}Enter path to hostnames file (or 'back'): {Style.RESET_ALL}")
                if input_file is None:
                    return
                if not input_file:
                    print(f'{Fore.YELLOW}Please enter a file path.{Style.RESET_ALL}')
                    continue
                if not os.path.isfile(input_file):
                    print(f'{Fore.RED}File not found: {input_file}{Style.RESET_ALL}')
                    while True:
                        c = ask(f'{Fore.YELLOW}1. Try again\n2. Back to main menu\nChoose (1-2): {Style.RESET_ALL}')
                        if c is None or c == '2':
                            return
                        if c == '1':
                            break
                        print(f'{Fore.RED}Invalid choice.{Style.RESET_ALL}')
                    continue
                break
            while True:
                results_file = ask(f"{Fore.CYAN}Enter results file (default: host_results.txt, or 'back'): {Style.RESET_ALL}")
                if results_file is None:
                    return
                if not results_file:
                    results_file = 'host_results.txt'
                    break
                if not re.match('^[\\w\\-. ]+$', results_file):
                    print(f'{Fore.RED}Invalid file name.{Style.RESET_ALL}')
                    continue
                break
            while True:
                print(f'\n{Fore.CYAN}Choose scan mode:{Style.RESET_ALL}')
                print(f'{Fore.WHITE}1 = NEW scan (start from line 0){Style.RESET_ALL}')
                print(f'{Fore.WHITE}2 = RESUME scan from specific line{Style.RESET_ALL}')
                print(f"{Fore.YELLOW}Type 'back' to return{Style.RESET_ALL}")
                mode = ask(f"{Fore.CYAN}Enter choice (1/2 or 'back'): {Style.RESET_ALL}")
                if mode is None:
                    return
                if mode == '1':
                    start_line = 0
                    print(f'{Fore.GREEN}Starting NEW scan...{Style.RESET_ALL}')
                    break
                elif mode == '2':
                    while True:
                        ri = ask(f"{Fore.CYAN}Enter line number to resume from (or 'back'): {Style.RESET_ALL}")
                        if ri is None:
                            return
                        if ri.isdigit():
                            start_line = int(ri)
                            if start_line >= 0:
                                print(f'{Fore.GREEN}Resuming from line {start_line}...{Style.RESET_ALL}')
                                break
                            else:
                                print(f'{Fore.RED}Must be 0 or greater.{Style.RESET_ALL}')
                        else:
                            print(f'{Fore.RED}Invalid number.{Style.RESET_ALL}')
                    break
                else:
                    print(f'{Fore.RED}Invalid choice.{Style.RESET_ALL}')
            print(f'\n{Fore.CYAN}Starting scan...{Style.RESET_ALL}')
            scanner.run_scan_fast(input_file, results_file, start_line)
            print(f'\n{Fore.GREEN}Scan completed! Results saved to {results_file}{Style.RESET_ALL}')
            while True:
                c = ask(f'\n{Fore.CYAN}1. Scan another file\n2. Back to main menu\nChoose (1-2): {Style.RESET_ALL}')
                if c is None or c == '2':
                    return
                if c == '1':
                    break
                print(f'{Fore.RED}Invalid choice.{Style.RESET_ALL}')
        except KeyboardInterrupt:
            print(f'\n{Fore.YELLOW}Operation cancelled.{Style.RESET_ALL}')
            return
        except Exception as e:
            print(f'{Fore.RED}Unexpected error: {str(e)}{Style.RESET_ALL}')
            return

async def create_anti_dpi_format():
    RED_BOLD = '[1;31m'
    GREEN_BOLD = '[1;32m'
    YELLOW_BOLD = '[1;33m'
    CYAN_BOLD = '[1;36m'
    RESET = '[0m'

    @dataclass
    class Stats:
        processed: int = 0
        success: int = 0
        failed: int = 0
        written: int = 0
        duplicates: int = 0
        start_time: float = field(default_factory=time.time)
        lock: threading.Lock = field(default_factory=threading.Lock)

        def update(self, processed=0, success=0, failed=0, written=0, duplicates=0):
            with self.lock:
                self.processed += processed
                self.success += success
                self.failed += failed
                self.written += written
                self.duplicates += duplicates
                return (self.processed, self.success, self.failed, self.written, self.duplicates)

        @property
        def rate(self):
            with self.lock:
                elapsed = time.time() - self.start_time
                return self.processed / elapsed if elapsed > 0 else 0

    class ProgressDisplay:

        def __init__(self, total, unique):
            self.total = total
            self.unique = unique
            self.last_len = 0
            self.start = time.time()

        def fmt(self, n):
            if n >= 1000000000:
                return f'{n / 1000000000.0:.1f}B'
            if n >= 1000000:
                return f'{n / 1000000.0:.1f}M'
            if n >= 1000:
                return f'{n / 1000.0:.0f}K'
            return str(n)

        def show(self, stats, current=''):
            proc, succ, fail, writ, dup = stats.update()
            pct = min(100, int(proc * 100 / self.total)) if self.total else 0
            bar = '=' * (pct // 5) + '>' + ' ' * (20 - pct // 5 - 1)
            if pct == 100:
                bar = '=' * 20
            rate = stats.rate / 1000
            w = term_width()
            line = f'\r[{bar}] {pct:3d}% | {self.fmt(proc):>6} | ✓{self.fmt(succ):>5} | ✗{self.fmt(fail):>5} | 🔄{self.fmt(dup):>5} | 💾{self.fmt(writ):>5} | {rate:.1f}K/s | {current[:20]:<20}'
            if len(line) > w - 1:
                line = line[:w - 4] + '...'
            sys.stdout.write('\r' + ' ' * self.last_len + '\r')
            sys.stdout.write(line)
            sys.stdout.flush()
            self.last_len = len(line)

        def done(self):
            sys.stdout.write('\n')

    class ImmediateWriter:

        def __init__(self, filename):
            self.filename = filename
            self.file = open(filename, 'w', buffering=1, encoding='utf-8', errors='replace')
            self.lock = threading.Lock()
            self._closed = False
            self.seen_hostnames = set()

        def write(self, hostname, ip):
            with self.lock:
                if not self._closed:
                    if hostname in self.seen_hostnames:
                        return False
                    self.file.write(f'{hostname}\t{ip}\n')
                    self.file.flush()
                    os.fsync(self.file.fileno())
                    self.seen_hostnames.add(hostname)
                    return True
            return False

        def close(self):
            with self.lock:
                if not self._closed:
                    self.file.close()
                    self._closed = True

        def __enter__(self):
            return self

        def __exit__(self, *args):
            self.close()

    def resolve_getaddrinfo(hostname):
        try:
            result = socket.getaddrinfo(hostname, None, socket.AF_INET, socket.SOCK_STREAM)
            if result:
                return result[0][4][0]
        except:
            pass
        return None

    def count_lines_and_deduplicate(filename):
        size = os.path.getsize(filename)
        print(f'📊 Analyzing {size / 1000000000.0:.2f} GB file...')
        total = 0
        unique_hostnames = set()
        with open(filename, 'r', encoding='utf-8', errors='replace') as f:
            for line in f:
                h = line.strip()
                if h and (not h.startswith('#')):
                    total += 1
                    unique_hostnames.add(h)
        return (total, len(unique_hostnames))
    while True:
        clear_screen()
        w = min(term_width(), 90)
        line = '=' * w
        print(f'{CYAN_BOLD}{line}{RESET}')
        print(f"{GREEN_BOLD}{center_block('CREATE FILE FORMAT FOR ANTI DPI (DNS RESOLVER v6.2)', w)}{RESET}")
        print(f'{CYAN_BOLD}{line}{RESET}')
        print(f"{YELLOW_BOLD}{center_block(chr(34) + 'Type back at any prompt to return to main menu' + chr(34), w)}{RESET}")
        print()
        infile = ask(f"{CYAN_BOLD}📥 Input file (or 'back'): {RESET}")
        if infile is None:
            return
        infile = infile.strip('"\'')
        if not os.path.exists(infile):
            print(f'{RED_BOLD}❌ File not found{RESET}')
            input('Press Enter to continue...')
            continue
        outfile = ask(f"{CYAN_BOLD}📤 Output file (or 'back'): {RESET}")
        if outfile is None:
            return
        outfile = outfile.strip('"\'')
        if os.path.exists(outfile):
            ans = ask(f"{YELLOW_BOLD}⚠️  Overwrite {outfile}? (y/N) (or 'back'): {RESET}")
            if ans is None:
                return
            if ans.lower() != 'y':
                continue
        size = os.path.getsize(infile)
        print(f'\n📦 {size / 1000000000.0:.2f} GB input')
        if size > 20000000000.0:
            concurrency = 1000
            print('🚀 ULTRA mode: 1000 concurrent')
        elif size > 2000000000.0:
            concurrency = 500
            print('⚡ HIGH mode: 500 concurrent')
        else:
            concurrency = 200
            print('🔹 NORMAL mode: 200 concurrent')
        total, unique = count_lines_and_deduplicate(infile)
        duplicates = total - unique
        print(f'🎯 {total:,} total hostnames\n📊 {unique:,} unique hostnames')
        if duplicates > 0:
            print(f'🔄 {duplicates:,} duplicates will be resolved once')
        print()
        if total == 0:
            print('❌ Empty file')
            input('Press Enter to continue...')
            continue
        stats = Stats()
        progress = ProgressDisplay(total, unique)
        sem = asyncio.Semaphore(concurrency)
        shutdown = False
        seen_for_processing = set()

        def signal_handler(s, f):
            nonlocal shutdown
            shutdown = True
            print('\n⚠️  Shutting down gracefully...')
        signal.signal(signal.SIGINT, signal_handler)
        signal.signal(signal.SIGTERM, signal_handler)
        print('🚀 Resolving...')
        print('=' * min(term_width(), 85))
        try:
            with ThreadPoolExecutor(max_workers=concurrency) as executor, ImmediateWriter(outfile) as writer:
                loop = asyncio.get_event_loop()
                pending = set()

                async def resolve_one(hostname):
                    if shutdown:
                        return
                    async with sem:
                        ip = await loop.run_in_executor(executor, resolve_getaddrinfo, hostname)
                        if ip:
                            written = await loop.run_in_executor(executor, writer.write, hostname, ip)
                            if written:
                                stats.update(success=1, written=1)
                            else:
                                stats.update(success=1, duplicates=1)
                        else:
                            stats.update(failed=1)
                        stats.update(processed=1)
                        if stats.processed % 10 == 0:
                            progress.show(stats, hostname)
                with open(infile, 'r', encoding='utf-8', errors='replace') as f:
                    for line in f:
                        if shutdown:
                            break
                        hostname = line.strip()
                        if not hostname or hostname.startswith('#'):
                            continue
                        if hostname in seen_for_processing:
                            stats.update(processed=1, duplicates=1)
                            continue
                        seen_for_processing.add(hostname)
                        task = asyncio.create_task(resolve_one(hostname))
                        pending.add(task)
                        if len(pending) >= concurrency:
                            done, pending = await asyncio.wait(pending, return_when=asyncio.FIRST_COMPLETED)
                            for t in done:
                                try:
                                    await t
                                except:
                                    pass
                if pending and (not shutdown):
                    await asyncio.gather(*pending, return_exceptions=True)
        except KeyboardInterrupt:
            print(f'\n{YELLOW_BOLD}⚠️  Interrupted{RESET}')
        except Exception as e:
            print(f'\n{RED_BOLD}💥 Error: {e}{RESET}')
        progress.done()
        proc, succ, fail, writ, dup = stats.update()
        elapsed = time.time() - stats.start_time
        line = '=' * min(term_width(), 85)
        print(line)
        print(f'✅ COMPLETE')
        print(f'   Total processed: {proc:,}')
        print(f'   Unique hostnames: {unique:,}')
        print(f'   Successful resolutions: {succ:,}')
        print(f'   Failed resolutions: {fail:,}')
        print(f'   Duplicates skipped: {dup:,}')
        print(f'   Written to file: {writ:,}')
        print(f'   Time: {elapsed / 60:.1f} minutes @ {stats.rate:.0f}/s')
        if os.path.exists(outfile):
            fsize = os.path.getsize(outfile)
            print(f'   Output: {outfile} ({fsize / 1000000.0:.1f} MB)')
        while True:
            c = ask(f'\n{CYAN_BOLD}1. Run another\n2. Back to main menu\nChoose (1-2): {RESET}')
            if c is None or c == '2':
                return
            if c == '1':
                break
            print(f'{RED_BOLD}Invalid choice.{RESET}')

async def new_domains_scanner_unlimited():
    try:
        import new_domains_scanner as _nd
    except Exception as e:
        print(f'\n\x1b[38;2;255;60;60mError loading scanner module: {e}{RESET_C}')
        try:
            input(f'{GOLD}Press Enter to return to main menu...{RESET_C}')
        except Exception:
            time.sleep(2)
        return
    await _nd.no_freeze_scanner()

def option_9_exit():
    print(f'\n{Fore.YELLOW}Exiting program...{Style.RESET_ALL}')
    try:
        state_data = {'last_exit': datetime.datetime.now().strftime('%Y-%m-%d %H:%M:%S'), 'results_file': RESULTS_FILE, 'remaining_days': days_remaining()}
        with open(STATE_FILE, 'w') as f:
            json.dump(state_data, f, indent=2)
        print(f'{Fore.GREEN}State saved successfully.{Style.RESET_ALL}')
    except Exception as e:
        print(f'{Fore.YELLOW}Warning: Could not save state: {e}{Style.RESET_ALL}')
    try:
        if 'LAST_RUN_FILE' in globals():
            update_last_run_date()
    except:
        pass
    print(f'{Fore.CYAN}Goodbye!{Style.RESET_ALL}')
    sys.exit(0)

async def safe_dispatch(name, func, is_async=False):
    try:
        if is_async:
            await func()
        else:
            res = func()
            if asyncio.iscoroutine(res):
                await res
    except KeyboardInterrupt:
        print(f'\n{GOLD}{name} interrupted. Returning to menu...{RESET_C}')
        time.sleep(0.6)
    except Exception as e:
        print(f'\n\x1b[38;2;255;60;60mError in {name}: {e}{RESET_C}')
        try:
            input(f'{GOLD}Press Enter to return to main menu...{RESET_C}')
        except Exception:
            time.sleep(2)

async def main_menu():
    while True:
        clear_screen()
        w = max(40, min(term_width(), 100))
        border = '═' * (w - 2)
        print()
        print(grad('╔' + border + '╗', FIRE_1, FIRE_2))
        title = 'V6 ANY-SNI FINDER SCRIPT 2026 PREMIUM'.center(w - 2)
        print(f'\x1b[38;2;255;60;20m║{RESET_C}' + grad(title, FIRE_1, FIRE_2) + f'\x1b[38;2;255;200;40m║{RESET_C}')
        print(grad('╚' + border + '╝', FIRE_2, FIRE_1))
        print()
        art = ['                _,.-----.,_', '               ,-~           ~-.', '              ,^___           ___^.', '            /~"   ~"   .   "~   "~\\', '           Y  ,--._    I    _.--.  Y', '            | Y     ~-. | ,-~     Y |', '            | |        }}:{{        | |', '            j l       / | \\       ! l', '         .-~  (__,.--" .^. "--.,__)  ~-.', '        (           / / | \\ \\           )', '         \\.____,   ~  \\/"\\/  ~   .____,/', '          ^.____                 ____.^', '             | |T ~\\  !   !  /~ T| |', '             | |l   _ _ _ _ _   !| |', '             | l \\/V V V V V V\\/ j |', '             l  \\ \\|_|_|_|_|_|/ /  !', '              \\  \\[T T T T T TI/  /', '               \\  `^-^-^-^-^-^\'  /', '                \\               /', '                 \\.           ,/', '                   "^-.___,-^"']
        art_width = max((len(line) for line in art))
        art = [line.ljust(art_width) for line in art]
        if art_width > w - 2:
            art_width = w - 2
            art = [line[:art_width] for line in art]
        pad = max(0, (w - art_width) // 2)
        total = len(art)
        for i, line in enumerate(art):
            t = i / max(total - 1, 1)
            r = int(FIRE_1[0] + (FIRE_2[0] - FIRE_1[0]) * t)
            g = int(FIRE_1[1] + (FIRE_2[1] - FIRE_1[1]) * t)
            b = int(FIRE_1[2] + (FIRE_2[2] - FIRE_1[2]) * t)
            print(' ' * pad + f'\x1b[38;2;{r};{g};{b}m{line}{RESET_C}')
        print()
        tagline = '◆  SNI FINDER  ·  NETWORK SCANNER  ·  ANTI-DPI TOOLKIT  ◆'
        print(grad(tagline.center(w), CYAN_1, CYAN_2))
        print()
        days = days_remaining()
        print(grad('━' * w, PINK_1, PINK_2))
        label = f'  ● DAYS REMAINING '
        val = '  ∞  '
        pad_line = w - len(f'  ● DAYS REMAINING   ∞  ')
        print(f'{SOFT_CYAN}{label}{RESET_C}{GOLD}\x1b[1m{val}{RESET_C}' + ' ' * max(0, pad_line))
        print(f'{SOFT_CYAN}  ● POWERED BY     {RESET_C}  {HOT_PINK}\x1b[1mMr Frank{RESET_C}')
        print(f'{SOFT_CYAN}  ● OWNER          {RESET_C}  {HOT_PINK}\x1b[1mhttps://t.me/mrfrankofc{RESET_C}')
        print(f'{SOFT_CYAN}  ● GROUP          {RESET_C}  \x1b[38;2;0;200;255mhttps://t.me/anyispscannertool{RESET_C}')
        print(grad('━' * w, PINK_2, PINK_1))
        print()
        note_top = '╭' + '─' * (w - 2) + '╮'
        note_text = '  ⚠  Group link not working? Contact the owner on Telegram: @mrfrankofc'
        if len(note_text) > w - 2:
            note_text = note_text[:w - 5] + '...'
        note_pad = max(0, w - 2 - len(note_text))
        note_bot = '╰' + '─' * (w - 2) + '╯'
        print(f'{ORANGE}{note_top}{RESET_C}')
        print(f"{ORANGE}│{RESET_C}{GOLD}{note_text}{RESET_C}{' ' * note_pad}{ORANGE}│{RESET_C}")
        print(f'{ORANGE}{note_bot}{RESET_C}')
        print()
        title_menu = ' MAIN MENU V6 '
        print(grad('╔' + title_menu.center(w - 2, '═') + '╗', CYAN_1, CYAN_2))
        menu = [('1', 'IP CIDR SCANNER CUSTOM PORT SCAN — SUPPORTS CIDR TXT OR SINGLE CIDR'), ('2', 'REVERSE IP SCANNER V6'), ('3', 'SUBDOMAIN_SCANNER'), ('4', 'FILE.TXT SCANNER (SMALL FILE)'), ('5', 'PROXY SCANNER'), ('6', 'NO FREEZE SCANNER HOSTNAME IP FORMAT (HYBRID)'), ('7', 'DOMAIN SCANNER TXT ORDINARY'), ('8', 'CREATE FILE FORMAT FOR ANTI DPI (DNS RESOLVER)'), ('9', 'SSH+SNI DIRECT HOSTNAME PORT 443 SCANNER'), ('10', 'NEW DOMAINS SCANNING METHOD UNLIMITED'), ('11', 'EXIT')]
        for num, desc in menu:
            if num == '11':
                arrow = f'\x1b[38;2;255;40;40m▸{RESET_C}'
                num_c = f'\x1b[38;2;255;60;60m\x1b[1m{num:>2}{RESET_C}'
                desc_c = f'\x1b[38;2;255;100;100m{desc}{RESET_C}'
            else:
                arrow = f'{GOLD}▸{RESET_C}'
                num_c = f'{GOLD}\x1b[1m{num:>2}{RESET_C}'
                desc_c = f'{WHITE_B}{desc}{RESET_C}'
            row = f'   {arrow}  {num_c}{DIM_GRAY}.{RESET_C}  {desc_c}'
            vis = f'   ▸  {num:>2}.  {desc}'
            max_vis = w - 4
            if len(vis) > max_vis:
                vis = vis[:max_vis - 3] + '...'
                desc = desc[:max(0, len(desc) - (len(f'   ▸  {num:>2}.  {desc}') - max_vis))] + '...'
            pad = w - 2 - len(vis)
            border_l = grad('║', CYAN_1, CYAN_2)
            border_r = grad('║', CYAN_2, CYAN_1)
            print(f"{border_l}{RESET_C}{row}{' ' * max(0, pad)} {border_r}")
        print(grad('╚' + '═' * (w - 2) + '╝', CYAN_2, CYAN_1))
        print()
        try:
            prompt = f"{grad('  ◆ ', FIRE_1, FIRE_2)}{SOFT_CYAN}Select an option {RESET_C}{DIM_GRAY}(1-11){RESET_C}{SOFT_CYAN}:{RESET_C} "
            choice = input(prompt).strip()
            if choice == '1':
                await safe_dispatch('Option 1', custom_port_scanner, is_async=True)
            elif choice == '2':
                await safe_dispatch('Option 2', reverse_ip_scanner_v2, is_async=True)
            elif choice == '3':
                await safe_dispatch('Option 3', subdomain_scanner, is_async=False)
            elif choice == '4':
                await safe_dispatch('Option 4', file_scanner, is_async=True)
            elif choice == '5':
                await safe_dispatch('Option 5', proxy_scanner_main, is_async=False)
            elif choice == '6':
                await safe_dispatch('Option 6', unlimited_scanner_no_freeze, is_async=True)
            elif choice == '7':
                await safe_dispatch('Option 7', option_10_advanced_hostname_scanner, is_async=True)
            elif choice == '8':
                await safe_dispatch('Option 8', create_anti_dpi_format, is_async=True)
            elif choice == '9':
                await safe_dispatch('Option 9', ssh_sni_direct_scanner, is_async=True)
            elif choice == '10':
                await safe_dispatch('Option 10', new_domains_scanner_unlimited, is_async=True)
            elif choice == '11':
                option_9_exit()
            else:
                print(f'\x1b[38;2;255;60;60mInvalid choice. Please select 1-11.{RESET_C}')
                time.sleep(1)
        except KeyboardInterrupt:
            print(f'\n{GOLD}Returning to menu...{RESET_C}')
            time.sleep(0.5)
        except Exception as e:
            print(f'\n\x1b[38;2;255;60;60mError: {e}{RESET_C}')
            time.sleep(2)
if __name__ == '__main__':
    with open(RESULTS_FILE, 'w', encoding='utf-8') as f:
        f.write('Scan Results Log - V6.txt\n')
        f.write('=' * 50 + '\n')
        f.write(f'Scan session started: {datetime.datetime.now()}\n\n')
    asyncio.run(main_menu())

def run_engine():
    with open(RESULTS_FILE, 'w', encoding='utf-8') as f:
        f.write('Scan Results Log - V6.txt\n')
        f.write('=' * 50 + '\n')
        f.write(f'Scan session started: {datetime.datetime.now()}\n\n')
    asyncio.run(main_menu())
