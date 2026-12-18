
"""
NEW DOMAINS SCANNING METHOD UNLIMITED (HYBRID) — Streaming, lightweight, handles millions.
- Streams hostnames from file (O(1) memory for the host list)
- No in-memory dedup (avoids a huge set for multi-million-line files)
- Reads file in background thread in batches (never blocks the event loop)
- Bounded producer/consumer queue -> bounded RAM
- Timed-out hosts spilled to a temp file (bounded RAM even if 1M timeouts)
- Output file keeps one handle open for the whole scan (no open/close churn)
- Progress "total" is a fast O(1) estimate from file size + sample
"""
import asyncio
import socket
import time
import os
import sys
import re
import shutil
import hashlib
import tempfile
from collections import deque
RED = '[1;91m'
GREEN = '[1;92m'
YELLOW = '[1;93m'
BLUE = '[1;94m'
MAGENTA = '[1;95m'
CYAN = '[1;96m'
WHITE = '[1;97m'
RESET = '[0m'
_ANSI_RE = re.compile('\\x1b\\[[0-9;?]*[A-Za-z]')
_HOSTNAME_RE = re.compile('^[A-Za-z0-9._\\-]+$')

def _max_conc():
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
READ_BATCH_SIZE = 500
QUEUE_MAXSIZE = 5000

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
SERVER_DB = [('cloudflare', 'Cloudflare'), ('cloud flare', 'Cloudflare'), ('cf-ray', 'Cloudflare'), ('cf-cache', 'Cloudflare'), ('akamaighost', 'Akamai'), ('akamaiedge', 'Akamai'), ('akamaitechnologies', 'Akamai'), ('akamai', 'Akamai'), ('warp/', 'Akamai Warp'), ('fastly', 'Fastly'), ('varnish/fastly', 'Fastly'), ('cloudfront', 'AWS CloudFront'), ('amazons3', 'Amazon S3'), ('awselb', 'Amazon ELB'), ('elasticloadbalancing', 'Amazon ELB'), ('google frontend', 'Google Cloud CDN'), ('gws', 'Google Web Server'), ('ghs', 'Google Hosted'), ('gfe', 'Google Front End'), ('sffe', 'Google Front End'), ('esf', 'Google Edge'), ('gse', 'Google Search Appliance'), ('google cloud', 'Google Cloud'), ('microsoft-iis', 'Microsoft-IIS'), ('microsoft-httpapi', 'Microsoft HTTPAPI'), ('iis/', 'Microsoft-IIS'), ('kestrel', 'Kestrel'), ('microsoft-azure', 'Azure'), ('azure-cdn', 'Azure CDN'), ('arr/', 'Azure App Service'), ('waws', 'Azure Websites'), ('bunnycdn', 'BunnyCDN'), ('bunny cdn', 'BunnyCDN'), ('stackpath', 'StackPath'), ('highwinds', 'StackPath / Highwinds'), ('netdna', 'MaxCDN / NetDNA'), ('maxcdn', 'MaxCDN'), ('keycdn', 'KeyCDN'), ('cdn77', 'CDN77'), ('cachefly', 'CacheFly'), ('limelight', 'Limelight'), ('llnw', 'Limelight'), ('level3', 'Level3'), ('edgecast', 'Edgecast'), ('verizondigital', 'Verizon Digital'), ('verizon', 'Verizon'), ('sucuri', 'Sucuri'), ('cloudproxy', 'Sucuri CloudProxy'), ('incapsula', 'Imperva Incapsula'), ('imperva', 'Imperva'), ('alibaba', 'Alibaba Cloud'), ('aliyun', 'Aliyun CDN'), ('tencent', 'Tencent Cloud'), ('yunjiasu', 'Baidu Yunjiasu'), ('baidu', 'Baidu'), ('yottaa', 'Yottaa'), ('instart', 'Instart Logic'), ('reflected', 'Reflected Networks'), ('rackspace', 'Rackspace CDN'), ('belugacdn', 'BelugaCDN'), ('ovh', 'OVH CDN'), ('gcore', 'Gcore'), ('gcdn', 'Gcore'), ('medianova', 'Medianova'), ('onapp', 'OnApp'), ('airee', 'Airee'), ('big-ip', 'F5 BIG-IP'), ('bigip', 'F5 BIG-IP'), ('f5', 'F5'), ('bigip asm', 'F5 BIG-IP ASM'), ('netscaler', 'Citrix NetScaler'), ('citrix-adc', 'Citrix ADC'), ('citrix', 'Citrix'), ('barracuda', 'Barracuda WAF'), ('fortiweb', 'Fortinet FortiWeb'), ('fortinet', 'Fortinet'), ('radware', 'Radware AppWall'), ('wallarm', 'Wallarm'), ('signal sciences', 'Signal Sciences'), ('signalsciences', 'Signal Sciences'), ('mod_security', 'ModSecurity'), ('modsecurity', 'ModSecurity'), ('denyall', 'DenyAll'), ('a10', 'A10 Thunder'), ('thunder adc', 'A10 Thunder'), ('reblaze', 'Reblaze'), ('apache-coyote', 'Apache Tomcat'), ('tomcat', 'Apache Tomcat'), ('ibm_http_server', 'IBM HTTP Server'), ('ibm http server', 'IBM HTTP Server'), ('oracle-http-server', 'Oracle HTTP Server'), ('iplanet', 'Oracle iPlanet'), ('apache', 'Apache'), ('ats/', 'Apache Traffic Server'), ('traffic server', 'Apache Traffic Server'), ('openresty', 'OpenResty'), ('openlitespeed', 'OpenLiteSpeed'), ('tengine', 'Tengine'), ('angie', 'Angie'), ('unit/', 'Nginx Unit'), ('nginx-unit', 'Nginx Unit'), ('nginx', 'NGINX'), ('litespeed', 'LiteSpeed'), ('caddy', 'Caddy'), ('lighttpd', 'Lighttpd'), ('cherokee', 'Cherokee'), ('hiawatha', 'Hiawatha'), ('thttpd', 'thttpd'), ('boa/', 'Boa'), ('yaws', 'Yaws'), ('zeus', 'Zeus'), ('monkey', 'Monkey'), ('aolserver', 'AOL Server'), ('netscape-enterprise', 'Netscape Enterprise'), ('netscape', 'Netscape'), ('roxen', 'Roxen'), ('abyss', 'Abyss'), ('sambar', 'Sambar'), ('xitami', 'Xitami'), ('savant', 'Savant'), ('goahead', 'GoAhead'), ('allegro', 'Allegro'), ('nostromo', 'Nostromo'), ('jana-server', 'Jana-Server'), ('winserver', 'Winserver'), ('squid', 'Squid'), ('nuster', 'Nuster'), ('pound', 'Pound'), ('winginx', 'Winginx'), ('webseal', 'WebSEAL'), ('sun one', 'Sun ONE'), ('sun-one', 'Sun ONE'), ('lotus-domino', 'Lotus Domino'), ('domino', 'Lotus Domino'), ('hp web jetadmin', 'HP Web Jetadmin'), ('serveraid', 'ServeRAID'), ('h2o', 'H2O'), ('cowboy', 'Cowboy (Erlang)'), ('mochiweb', 'MochiWeb'), ('g-wan', 'G-WAN'), ('lwan', 'Lwan'), ('xavante', 'Xavante (Lua)'), ('karrigell', 'Karrigell'), ('jigsaw', 'Jigsaw (W3C)'), ('w3c httpd', 'W3C httpd'), ('miniserv', 'Webmin MiniServ'), ('webmin', 'Webmin'), ('xerver', 'Xerver'), ('omnhttpd', 'OmniHTTPd'), ('purveyor', 'Purveyor'), ('wn/', 'WN Server'), ('intrasrv', 'Intrasrv'), ('bestwww', 'BestWWW'), ('wdaemon', 'WDaemon'), ('aphid', 'Aphid'), ('hermes', 'Hermes'), ('wns', 'WNS'), ('jetty', 'Jetty'), ('wildfly', 'WildFly'), ('jboss', 'JBoss'), ('glassfish', 'GlassFish'), ('payara', 'Payara'), ('weblogic', 'WebLogic'), ('websphere', 'WebSphere'), ('undertow', 'Undertow'), ('resin', 'Resin'), ('jrun', 'JRun'), ('coldfusion', 'ColdFusion'), ('lucee', 'Lucee'), ('railo', 'Railo'), ('gunicorn', 'Gunicorn'), ('uwsgi', 'uWSGI'), ('waitress', 'Waitress'), ('werkzeug', 'Werkzeug'), ('flask', 'Flask'), ('django', 'Django'), ('tornado', 'Tornado'), ('twistedweb', 'TwistedWeb'), ('cherrypy', 'CherryPy'), ('bottle', 'Bottle'), ('pyramid', 'Pyramid'), ('aiohttp', 'Aiohttp'), ('hypercorn', 'Hypercorn'), ('daphne', 'Daphne'), ('uvicorn', 'Uvicorn'), ('zope', 'Zope'), ('plone', 'Plone'), ('basehttp', 'Python BaseHTTP'), ('simplehttp', 'Python SimpleHTTP'), ('webrick', 'WEBrick'), ('puma', 'Puma'), ('unicorn', 'Unicorn'), ('phusion passenger', 'Passenger'), ('passenger', 'Passenger'), ('thin', 'Thin'), ('rainbows', 'Rainbows'), ('falcon', 'Falcon'), ('node.js', 'Node.js'), ('nodejs', 'Node.js'), ('node/', 'Node.js'), ('express', 'Express'), ('koa', 'Koa'), ('hapi', 'Hapi'), ('fastify', 'Fastify'), ('next.js', 'Next.js'), ('nextjs', 'Next.js'), ('nuxt', 'Nuxt'), ('sails', 'Sails.js'), ('meteor', 'Meteor'), ('bun/', 'Bun'), ('deno', 'Deno'), ('go-http-client', 'Go net/http'), ('net/http', 'Go net/http'), ('actix-web', 'Actix'), ('actix', 'Actix'), ('hyper/', 'Hyper (Rust)'), ('rocket', 'Rocket (Rust)'), ('warp/', 'Warp (Rust)'), ('axum', 'Axum'), ('php-fpm', 'PHP-FPM'), ('php/', 'PHP'), ('hhvm', 'HHVM'), ('roadrunner', 'RoadRunner'), ('swoole', 'Swoole'), ('frankenphp', 'FrankenPHP'), ('perl/', 'Perl'), ('starman', 'Starman'), ('mojolicious', 'Mojolicious'), ('dancer', 'Dancer'), ('catalyst', 'Catalyst'), ('haproxy', 'HAProxy'), ('varnish', 'Varnish'), ('traefik', 'Traefik'), ('envoy', 'Envoy'), ('kong', 'Kong'), ('fabio', 'Fabio'), ('vulcand', 'Vulcand'), ('skipper', 'Skipper'), ('vercel', 'Vercel'), ('netlify', 'Netlify'), ('heroku', 'Heroku'), ('firebase', 'Firebase Hosting'), ('github.com', 'GitHub Pages'), ('github.io', 'GitHub Pages'), ('gitlab', 'GitLab Pages'), ('render', 'Render'), ('railway', 'Railway'), ('fly.io', 'Fly.io'), ('fly-io', 'Fly.io'), ('deno deploy', 'Deno Deploy'), ('amplify', 'AWS Amplify'), ('digitalocean', 'DigitalOcean'), ('donode', 'DigitalOcean'), ('kinsta', 'Kinsta'), ('wp engine', 'WP Engine'), ('wpe-', 'WP Engine'), ('pantheon', 'Pantheon'), ('platform.sh', 'Platform.sh'), ('platformsh', 'Platform.sh'), ('cloudways', 'Cloudways'), ('siteground', 'SiteGround'), ('bluehost', 'Bluehost'), ('hostgator', 'HostGator'), ('godaddy', 'GoDaddy'), ('namecheap', 'Namecheap'), ('wp-', 'WordPress'), ('wordpress', 'WordPress'), ('x-drupal', 'Drupal'), ('drupal', 'Drupal'), ('joomla', 'Joomla'), ('magento', 'Magento'), ('shopify', 'Shopify'), ('wix.com', 'Wix'), ('squarespace', 'Squarespace'), ('ghost', 'Ghost'), ('typo3', 'TYPO3'), ('prestashop', 'PrestaShop'), ('opencart', 'OpenCart'), ('oracle', 'Oracle'), ('cisco', 'Cisco'), ('novell', 'Novell'), ('edirectory', 'Novell eDirectory'), ('meinberg', 'Meinberg NTP'), ('ntpd', 'ntpd'), ('bind', 'BIND DNS'), ('powerdns', 'PowerDNS'), ('dovecot', 'Dovecot'), ('postfix', 'Postfix'), ('exim', 'Exim'), ('sendmail', 'Sendmail'), ('proftpd', 'ProFTPD'), ('vsftpd', 'vsftpd'), ('pure-ftpd', 'Pure-FTPd'), ('filezilla', 'FileZilla Server'), ('serv-u', 'Serv-U'), ('openssh', 'OpenSSH'), ('server', 'Other'), ('http', 'Other')]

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

async def check_host(hostname, timeout):
    if not hostname or len(hostname) > 253:
        return ('error', None, None, 0.0)
    if not _HOSTNAME_RE.match(hostname):
        return ('error', None, None, 0.0)
    start = time.time()
    try:
        reader, writer = await asyncio.wait_for(asyncio.open_connection(hostname, 80, limit=16384), timeout=timeout)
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
        req = f'GET / HTTP/1.1\r\nHost: {hostname}\r\nConnection: close\r\n\r\n'.encode('ascii', errors='ignore')
        writer.write(req)
        try:
            await asyncio.wait_for(writer.drain(), timeout=min(timeout, 0.3))
        except Exception:
            pass
        data = b''
        deadline = time.time() + timeout
        while len(data) < 8192 and data.count(b'\n') < 20:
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
            if b'\r\n\r\n' in data:
                break
        elapsed = time.time() - start
        if data:
            resp = data.decode('utf-8', errors='ignore')
            status = _status(resp)
            headers = _parse_headers(resp)
            server = detect_server(headers)
            if server == 'Unknown':
                raw_srv = headers.get('server', '').strip()
                if raw_srv:
                    server = raw_srv
            if status == 'unknown':
                return ('no-response', None, None, elapsed)
            return ('success', status, server, elapsed)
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

def _parse_headers(resp):
    headers = {}
    for line in resp.split('\r\n'):
        if ':' in line:
            k, v = line.split(':', 1)
            headers[k.strip().lower()] = v.strip()
    return headers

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

def _clean_line(line):
    line = line.strip()
    if not line or line.startswith('#'):
        return None
    if '://' in line:
        line = line.split('://', 1)[1]
    parts = line.split()
    if not parts:
        return None
    line = parts[0]
    if '/' in line:
        line = line.split('/', 1)[0]
    if ':' in line:
        line = line.split(':', 1)[0]
    line = line.lower().rstrip('.')
    if not line or len(line) > 253:
        return None
    if not _HOSTNAME_RE.match(line):
        return None
    return line

def iter_hosts(filename):
    """Stream hostnames one at a time from file. O(1) memory (no dedup set)."""
    with open(filename, 'r', encoding='utf-8-sig', errors='ignore') as f:
        for line in f:
            h = _clean_line(line)
            if h:
                yield h

def estimate_total(filename):
    """O(1)-memory estimate of valid host lines, from file size + sample."""
    try:
        size = os.path.getsize(filename)
    except OSError:
        return 0
    if size == 0:
        return 0
    sample_bytes = 0
    sample_lines = 0
    valid_in_sample = 0
    try:
        with open(filename, 'r', encoding='utf-8-sig', errors='ignore') as f:
            for _ in range(500):
                line = f.readline()
                if not line:
                    break
                sample_bytes += len(line.encode('utf-8', 'ignore'))
                sample_lines += 1
                if line.strip() and (not line.lstrip().startswith('#')):
                    valid_in_sample += 1
    except OSError:
        return 0
    if sample_lines == 0 or sample_bytes == 0:
        return 0
    avg_line_bytes = sample_bytes / sample_lines
    if avg_line_bytes <= 0:
        return 0
    total_lines_est = size / avg_line_bytes
    valid_ratio = valid_in_sample / sample_lines
    est = int(total_lines_est * valid_ratio)
    return max(1, est)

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
        sys.stdout.flush()

    def _write_line(self, line, curr_width):
        out = _truncate_ansi(line, curr_width)
        sys.stdout.write('\r[?7l' + out + '[K[?7h')
        sys.stdout.flush()
        return out

    def update_progress(self, line):
        self.raw_last = line
        curr_width = _term_width() - 2
        self._clear_prev(curr_width)
        out = self._write_line(line, curr_width)
        self.prev_vis_len = _plain_len(out)
        self.prev_width = curr_width

    def emit_result(self, text):
        curr_width = _term_width() - 2
        self._clear_prev(curr_width)
        sys.stdout.write('[?7l' + _truncate_ansi(text, curr_width) + '[?7h\r\n')
        self.prev_vis_len = 0
        self.prev_width = curr_width
        if self.raw_last:
            out = self._write_line(self.raw_last, curr_width)
            self.prev_vis_len = _plain_len(out)
        sys.stdout.flush()

    def clear_line(self):
        curr_width = _term_width() - 2
        self._clear_prev(curr_width)
        sys.stdout.write('[?7h\r')
        sys.stdout.flush()
        self.prev_vis_len = 0
        self.prev_width = 0
        self.raw_last = ''

def _build_variants(tag, scanned, total_hint, pct, alive, dead, pending, controller, speed, code_disp, show_rescan):
    if show_rescan:
        return [f'{MAGENTA}[{tag} {scanned}/{total_hint} {pct:5.1f}%]{RESET} {GREEN}OTHER ALIVE : {alive}{RESET} {RED}DEAD HOSTS : {dead}{RESET} {YELLOW}RESCAN : {pending}{RESET} | c={controller.limit} t={controller.timeout:.2f}s | {speed:.0f}/s | {CYAN}{code_disp}{RESET}', f'{MAGENTA}[{tag} {scanned}/{total_hint} {pct:4.1f}%]{RESET} {GREEN}ALIVE:{alive}{RESET} {RED}DEAD:{dead}{RESET} {YELLOW}RSCN:{pending}{RESET} | c={controller.limit} t={controller.timeout:.1f}s | {speed:.0f}/s | {CYAN}{code_disp}{RESET}', f'{MAGENTA}[{tag} {scanned}/{total_hint} {pct:3.0f}%]{RESET} {GREEN}A:{alive}{RESET} {RED}D:{dead}{RESET} {YELLOW}R:{pending}{RESET} {speed:.0f}/s {CYAN}{code_disp}{RESET}', f'{scanned}/{total_hint} {speed:.0f}/s {CYAN}{code_disp}{RESET}', f'{scanned}/{total_hint} {code_disp}']
    else:
        return [f'{MAGENTA}[{tag} {scanned}/{total_hint} {pct:5.1f}%]{RESET} {GREEN}OTHER ALIVE : {alive}{RESET} {RED}DEAD HOSTS : {dead}{RESET} | c={controller.limit} t={controller.timeout:.2f}s | {speed:.0f}/s | {CYAN}{code_disp}{RESET}', f'{MAGENTA}[{tag} {scanned}/{total_hint} {pct:4.1f}%]{RESET} {GREEN}ALIVE:{alive}{RESET} {RED}DEAD:{dead}{RESET} | c={controller.limit} t={controller.timeout:.1f}s | {speed:.0f}/s | {CYAN}{code_disp}{RESET}', f'{MAGENTA}[{tag} {scanned}/{total_hint} {pct:3.0f}%]{RESET} {GREEN}A:{alive}{RESET} {RED}D:{dead}{RESET} {speed:.0f}/s {CYAN}{code_disp}{RESET}', f'{scanned}/{total_hint} {speed:.0f}/s {CYAN}{code_disp}{RESET}', f'{scanned}/{total_hint} {code_disp}']

def _pick_variant(variants):
    w = _term_width() - 2
    for v in variants:
        if _plain_len(v) <= w:
            return v
    return variants[-1]

async def run_scan(host_file, total_est, output_file, display, tag, controller, alive_so_far=0, show_rescan=False, show_results=True, timeout_out_file=None):
    """
    Stream-scan hostnames from host_file.
    - Reads file in a background thread in batches (does NOT block the loop)
    - Uses a bounded queue, so RAM stays O(1) regardless of file size
    - Returns (alive_count, dead_count, timeout_count, code_counter)
    - If timeout_out_file is set, timed-out hostnames are written there for retry
    """
    if total_est <= 0:
        total_est = 0
    num_workers = MAX_CONC if total_est <= 0 else min(MAX_CONC, max(50, total_est))
    queue = asyncio.Queue(maxsize=QUEUE_MAXSIZE)
    alive_count = 0
    dead_count = 0
    timeout_count = 0
    scanned = [0]
    active = [0]
    start_time = time.time()
    code_counter = {}
    out_fh = open(output_file, 'a', encoding='utf-8')
    timeout_fh = open(timeout_out_file, 'w', encoding='utf-8') if timeout_out_file else None

    async def producer():
        iterator = iter_hosts(host_file)
        done = False
        while not done:

            def _read_batch():
                batch = []
                for _ in range(READ_BATCH_SIZE):
                    try:
                        batch.append(next(iterator))
                    except StopIteration:
                        return (batch, True)
                return (batch, False)
            try:
                batch, done = await asyncio.to_thread(_read_batch)
            except Exception:
                break
            for h in batch:
                await queue.put(h)
        await queue.join()
        for _ in range(num_workers):
            await queue.put(None)

    async def worker():
        nonlocal alive_count, dead_count, timeout_count
        while True:
            hostname = await queue.get()
            if hostname is None:
                queue.task_done()
                return
            try:
                while active[0] >= controller.limit:
                    await asyncio.sleep(0.05)
                active[0] += 1
                try:
                    rtype, status, server, elapsed = await check_host(hostname, controller.timeout)
                except Exception:
                    rtype, status, server, elapsed = ('error', None, None, 0.0)
                finally:
                    active[0] -= 1
                controller.record(rtype, elapsed)
                scanned[0] += 1
                if rtype == 'success' and status != '302':
                    alive_count += 1
                    status_disp = status if status and status != 'unknown' else '???'
                    server_disp = server if server else 'Unknown'
                    try:
                        out_fh.write(f'{hostname} | {status_disp} | {server_disp}\n')
                    except Exception:
                        pass
                    key = short_status(status)
                    code_counter[key] = code_counter.get(key, 0) + 1
                    if show_results:
                        display.emit_result(f'{GREEN}[ALIVE]{RESET} {CYAN}{hostname}{RESET} | {MAGENTA}{status}{RESET} | {YELLOW}{server}{RESET}')
                elif rtype == 'success' and status == '302':
                    dead_count += 1
                    key = short_status(status)
                    code_counter[key] = code_counter.get(key, 0) + 1
                else:
                    if rtype == 'timeout':
                        timeout_count += 1
                        if timeout_fh is not None:
                            try:
                                timeout_fh.write(hostname + '\n')
                            except Exception:
                                pass
                    dead_count += 1
                    key = short_status(rtype)
                    code_counter[key] = code_counter.get(key, 0) + 1
            finally:
                queue.task_done()

    async def progress_monitor(worker_tasks):
        while any((not t.done() for t in worker_tasks)):
            now = time.time()
            elapsed = max(0.001, now - start_time)
            speed = scanned[0] / elapsed
            if total_est > 0:
                pct = min(100.0, scanned[0] / total_est * 100)
                pending = max(0, total_est - scanned[0])
            else:
                pct = 0.0
                pending = 0
            code_disp = ' '.join((f'{k}:{v}' for k, v in sorted(code_counter.items())))
            variants = _build_variants(tag, scanned[0], total_est, pct, alive_count + alive_so_far, dead_count, pending, controller, speed, code_disp, show_rescan)
            display.update_progress(_pick_variant(variants))
            await asyncio.sleep(0.15)
    prod_task = asyncio.create_task(producer())
    worker_tasks = [asyncio.create_task(worker()) for _ in range(num_workers)]
    monitor = asyncio.create_task(progress_monitor(worker_tasks))
    try:
        await asyncio.gather(prod_task, *worker_tasks, return_exceptions=True)
    finally:
        monitor.cancel()
        try:
            await monitor
        except asyncio.CancelledError:
            pass
        try:
            out_fh.close()
        except Exception:
            pass
        if timeout_fh is not None:
            try:
                timeout_fh.close()
            except Exception:
                pass
    return (alive_count, dead_count, timeout_count, code_counter)
_BACK_TOKENS = ('back', 'exit', 'quit', 'q')

def ask(prompt):
    try:
        val = input(prompt).strip()
    except (EOFError, KeyboardInterrupt):
        print()
        return None
    if val.lower() in _BACK_TOKENS:
        return None
    return val

def ask_yes_no(prompt, default=True):
    """Return (answered, value). answered=False means user typed back/quit."""
    suffix = ' [Y/n]' if default else ' [y/N]'
    while True:
        v = ask(prompt + suffix + ': ')
        if v is None:
            return (False, None)
        v = v.strip().lower()
        if v == '':
            return (True, default)
        if v in ('y', 'yes'):
            return (True, True)
        if v in ('n', 'no'):
            return (True, False)
        print(f'{RED}Please answer y or n.{RESET}')

async def no_freeze_scanner():
    while True:
        os.system('cls' if os.name == 'nt' else 'clear')
        print(f"\n{CYAN}{'=' * 60}{RESET}")
        print(f'{CYAN}         NO FREEZE SCANNER  (HYBRID){RESET}')
        print(f"{CYAN}{'=' * 60}{RESET}\n")
        infile = ask(f"{CYAN}Input file path (or 'back' to exit): {RESET}")
        if infile is None:
            return
        if not infile:
            print(f'{RED}No path given.{RESET}')
            input('Press Enter to continue...')
            continue
        if not os.path.isfile(infile):
            print(f'{RED}File not found: {infile}{RESET}')
            input('Press Enter to continue...')
            continue
        try:
            file_size = os.path.getsize(infile)
        except OSError:
            file_size = 0
        if file_size == 0:
            print(f'{RED}File is empty: {infile}{RESET}')
            input('Press Enter to continue...')
            continue
        total_est = estimate_total(infile)
        print(f'{GREEN}Loaded file ({file_size / 1024 / 1024:.2f} MB, ~{total_est} hosts){RESET}')
        outfile = ask(f'{CYAN}Output file [alive_hosts.txt]: {RESET}')
        if outfile is None:
            return
        outfile = outfile or 'alive_hosts.txt'
        ok, show_results = ask_yes_no(f'{CYAN}Display results as it scans?', default=True)
        if not ok:
            return
        ok, rescan_timeouts = ask_yes_no(f'{CYAN}Rescan hosts that time out?', default=True)
        if not ok:
            return
        try:
            with open(outfile, 'w', encoding='utf-8') as f:
                f.write('# hostname | status | server\n')
        except Exception as e:
            print(f'{RED}Cannot write to output file: {e}{RESET}')
            input('Press Enter to continue...')
            continue
        display = TermDisplay()
        total_alive = 0
        timeout_path = None
        if rescan_timeouts:
            tf = tempfile.NamedTemporaryFile(mode='w', delete=False, prefix='nfs_timeouts_', suffix='.txt', encoding='utf-8')
            tf.close()
            timeout_path = tf.name
        print(f'\n{CYAN}Scanning ~{total_est} host(s)...{RESET}\n')
        ctrl1 = Controller(MAIN_INITIAL_CONC, MAIN_INITIAL_TIMEOUT)
        alive1, dead1, timeout1, _ = await run_scan(infile, total_est, outfile, display, 'SCAN', ctrl1, alive_so_far=0, show_rescan=False, show_results=show_results, timeout_out_file=timeout_path)
        display.clear_line()
        total_alive += alive1
        if rescan_timeouts and timeout_path and (os.path.getsize(timeout_path) > 0):
            retry_est = estimate_total(timeout_path)
            display.emit_result(f'{YELLOW}[RETRY]{RESET} Retrying ~{retry_est} timed-out host(s)...')
            ctrl2 = Controller(RESCAN_WORKERS, RESCAN_TIMEOUT)
            alive2, _, _, _ = await run_scan(timeout_path, retry_est, outfile, display, 'RETRY', ctrl2, alive_so_far=total_alive, show_rescan=True, show_results=show_results, timeout_out_file=None)
            display.clear_line()
            total_alive += alive2
        if timeout_path:
            try:
                os.unlink(timeout_path)
            except OSError:
                pass
        print(f"\n{GREEN}{'=' * 60}{RESET}")
        print(f'{GREEN}DONE{RESET}')
        print(f'  Alive       : {total_alive}')
        print(f'  Output file : {outfile}')
        print(f"{GREEN}{'=' * 60}{RESET}")
        again = ask(f'\n{CYAN}1. Scan another file\n2. Exit\nChoose (1-2): {RESET}')
        if again is None or again == '2':
            return
        if again != '1':
            print(f'{RED}Invalid choice - exiting.{RESET}')
            time.sleep(1)
