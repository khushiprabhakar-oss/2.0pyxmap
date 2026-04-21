#!/usr/bin/env python3
"""
pyxmap v3.0 — Pure-Python Network & Web Scanner
Zero external dependencies. Works on Windows, Linux, macOS (Python 3.7+).

Run:
    python  pyxmap.py          (Windows)
    python3 pyxmap.py          (Linux / macOS)
    sudo python3 pyxmap.py     (Linux/macOS — enables ICMP ping)

Legal: For educational and authorised use only.
Developed by Ms. Khushi, a Senior Developer and Professional Hacker

What changed (credited to Ms. Khushi):
- Theme colors: added neon(...) and amber(...) accents; kept existing colors.
- Banner redesign: cyber-ops-console heading, clearer modules line, safe legal line.
- User flow labels: Mission Mode, Target Acquisition, Scan Profile,
  Custom Builder, Output Control, Operation Plan.
- Prompt style: standardized input marker to >.
- Scan wording: Start operation?, Launching scan engine ...,
  Run another operation?.
"""

# ══════════════════════════════════════════════════════════════════════════════
#  STDLIB IMPORTS
# ══════════════════════════════════════════════════════════════════════════════
import socket, struct, threading, time, random, ipaddress
import os, sys, errno, json, re
import xml.etree.ElementTree as ET
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass, field
from typing import List, Dict, Tuple, Optional, Set
from datetime import datetime
from urllib.request import urlopen, Request
from urllib.parse   import urlparse, urljoin, quote
from urllib.error   import URLError, HTTPError

# ══════════════════════════════════════════════════════════════════════════════
#  WINDOWS UTF-8 + ANSI FIX
#  Prevents UnicodeEncodeError on cp1252 terminals and enables colour codes.
# ══════════════════════════════════════════════════════════════════════════════
if sys.platform == "win32":
    import io
    sys.stdout = io.TextIOWrapper(sys.stdout.buffer, encoding="utf-8", errors="replace")
    sys.stderr = io.TextIOWrapper(sys.stderr.buffer, encoding="utf-8", errors="replace")
    try:
        import ctypes
        ctypes.windll.kernel32.SetConsoleMode(
            ctypes.windll.kernel32.GetStdHandle(-11), 7)
    except Exception:
        pass

# ══════════════════════════════════════════════════════════════════════════════
#  ANSI COLOUR HELPERS
# ══════════════════════════════════════════════════════════════════════════════
USE_COLOR = hasattr(sys.stdout, "isatty") and sys.stdout.isatty()

def _c(text, *codes):
    if not USE_COLOR:
        return str(text)
    return "\033[" + ";".join(str(c) for c in codes) + "m" + str(text) + "\033[0m"

def green(t):   return _c(t, 92)
def red(t):     return _c(t, 91)
def yellow(t):  return _c(t, 93)
def cyan(t):    return _c(t, 96)
def bold(t):    return _c(t, 1)
def dim(t):     return _c(t, 2)
def magenta(t): return _c(t, 95)
def neon(t):    return _c(t, 92, 1)
def amber(t):   return _c(t, 33, 1)

_ANSI_RE = re.compile(r'\033\[[0-9;]*m')
def strip_ansi(s: str) -> str:
    return _ANSI_RE.sub("", s)

# ══════════════════════════════════════════════════════════════════════════════
#  DATA STRUCTURES
# ══════════════════════════════════════════════════════════════════════════════
@dataclass
class PortResult:
    port:     int
    protocol: str = "tcp"
    state:    str = "closed"
    service:  str = ""
    version:  str = ""
    banner:   str = ""

@dataclass
class HostResult:
    ip:            str
    hostname:      str   = ""
    state:         str   = "down"
    latency_ms:    float = 0.0
    ports:         List[PortResult] = field(default_factory=list)
    os_guess:      str   = ""
    os_confidence: int   = 0
    ttl:           int   = 0
    scan_time:     str   = ""

@dataclass
class WebReconResult:
    url:             str
    ip:              str            = ""
    status_code:     int            = 0
    server:          str            = ""
    technologies:    List[str]      = field(default_factory=list)
    linked_urls:     List[str]      = field(default_factory=list)
    emails:          List[str]      = field(default_factory=list)
    open_dirs:       List[str]      = field(default_factory=list)
    security_issues: List[str]      = field(default_factory=list)
    headers:         Dict[str, str] = field(default_factory=dict)
    forms:           int            = 0
    js_files:        List[str]      = field(default_factory=list)
    robots_txt:      str            = ""
    sitemap_urls:    List[str]      = field(default_factory=list)
    subdomains:      List[str]      = field(default_factory=list)

# ══════════════════════════════════════════════════════════════════════════════
#  SERVICE DATABASE
# ══════════════════════════════════════════════════════════════════════════════
SERVICE_DB: Dict[int, Tuple[str, str]] = {
    20:    ("ftp-data",       "FTP Data"),
    21:    ("ftp",            "FTP"),
    22:    ("ssh",            "OpenSSH"),
    23:    ("telnet",         "Telnet"),
    25:    ("smtp",           "SMTP"),
    53:    ("domain",         "DNS"),
    67:    ("dhcps",          "DHCP Server"),
    68:    ("dhcpc",          "DHCP Client"),
    69:    ("tftp",           "TFTP"),
    80:    ("http",           "HTTP"),
    110:   ("pop3",           "POP3"),
    111:   ("rpcbind",        "RPC Bind"),
    119:   ("nntp",           "NNTP"),
    123:   ("ntp",            "NTP"),
    135:   ("msrpc",          "Microsoft RPC"),
    137:   ("netbios-ns",     "NetBIOS Name Service"),
    138:   ("netbios-dgm",    "NetBIOS Datagram"),
    139:   ("netbios-ssn",    "NetBIOS Session"),
    143:   ("imap",           "IMAP"),
    161:   ("snmp",           "SNMP"),
    162:   ("snmptrap",       "SNMP Trap"),
    179:   ("bgp",            "BGP"),
    194:   ("irc",            "IRC"),
    389:   ("ldap",           "LDAP"),
    443:   ("https",          "HTTPS"),
    445:   ("microsoft-ds",   "SMB"),
    465:   ("smtps",          "SMTPS"),
    500:   ("isakmp",         "IKE/IPSec"),
    514:   ("syslog",         "Syslog"),
    515:   ("printer",        "LPD"),
    587:   ("submission",     "SMTP Submission"),
    631:   ("ipp",            "IPP/CUPS"),
    636:   ("ldapssl",        "LDAPS"),
    873:   ("rsync",          "rsync"),
    902:   ("vmware",         "VMware"),
    993:   ("imaps",          "IMAPS"),
    995:   ("pop3s",          "POP3S"),
    1080:  ("socks",          "SOCKS Proxy"),
    1194:  ("openvpn",        "OpenVPN"),
    1433:  ("ms-sql-s",       "Microsoft SQL Server"),
    1521:  ("oracle",         "Oracle DB"),
    1723:  ("pptp",           "PPTP VPN"),
    2049:  ("nfs",            "NFS"),
    2181:  ("zookeeper",      "ZooKeeper"),
    2375:  ("docker",         "Docker API (unencrypted)"),
    2376:  ("docker-tls",     "Docker API (TLS)"),
    3000:  ("http-alt",       "HTTP / Node.js"),
    3306:  ("mysql",          "MySQL"),
    3389:  ("ms-wbt-server",  "RDP"),
    4444:  ("krb524",         "Metasploit/Backdoor"),
    5432:  ("postgresql",     "PostgreSQL"),
    5900:  ("vnc",            "VNC"),
    5984:  ("couchdb",        "CouchDB"),
    6379:  ("redis",          "Redis"),
    6443:  ("k8s-api",        "Kubernetes API"),
    7001:  ("afs3-callback",  "WebLogic"),
    7080:  ("empowerid",      "HTTP Alternate"),
    8000:  ("http-alt",       "HTTP Alternate"),
    8080:  ("http-proxy",     "HTTP Proxy / Tomcat"),
    8081:  ("blackice-icecap","HTTP Alternate"),
    8443:  ("https-alt",      "HTTPS Alternate"),
    8888:  ("sun-answerbook", "Jupyter / HTTP Alt"),
    9000:  ("cslistener",     "PHP-FPM / SonarQube"),
    9090:  ("zeus-admin",     "Prometheus / Zeus"),
    9200:  ("elasticsearch",  "Elasticsearch HTTP"),
    9300:  ("vrace",          "Elasticsearch Transport"),
    9418:  ("git",            "Git"),
    11211: ("memcache",       "Memcached"),
    27017: ("mongod",         "MongoDB"),
    27018: ("mongod",         "MongoDB Shard"),
    50000: ("db2",            "IBM DB2"),
    50070: ("hdfs",           "Hadoop NameNode HTTP"),
}

BANNER_PROBES: Dict[int, bytes] = {
    21:    b"",
    22:    b"",
    25:    b"EHLO pyxmap\r\n",
    80:    b"HEAD / HTTP/1.0\r\nHost: target\r\n\r\n",
    110:   b"",
    143:   b"",
    443:   b"",
    8080:  b"HEAD / HTTP/1.0\r\nHost: target\r\n\r\n",
    8443:  b"",
    3306:  b"",
    6379:  b"PING\r\n",
    9200:  b"GET / HTTP/1.0\r\n\r\n",
    27017: (b"\x3a\x00\x00\x00\xd4\x07\x00\x00\x00\x00\x00\x00\xd4\x07\x00\x00"
            b"\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00"
            b"\xff\xff\xff\xff\x06\x00\x00\x00\x00"),
}

TOP_1000_PORTS: List[int] = sorted(set(list(SERVICE_DB.keys()) + [
    1,7,9,13,17,19,24,26,30,32,33,37,42,43,49,52,70,76,79,
    81,82,83,84,85,88,89,90,99,100,106,109,113,119,125,
    144,146,163,199,211,212,222,254,255,256,259,264,280,
    306,311,340,366,406,407,416,417,425,427,444,458,464,481,
    497,512,513,524,541,543,544,545,548,554,555,563,593,616,
    617,625,646,648,666,667,668,683,687,691,700,705,711,714,
    720,722,726,749,765,777,783,787,800,801,808,843,880,888,
    898,900,901,903,911,912,981,987,990,992,999,1000,
]))[:1000]

# ══════════════════════════════════════════════════════════════════════════════
#  OS FINGERPRINTING (TTL heuristic)
# ══════════════════════════════════════════════════════════════════════════════
def ttl_to_os(ttl: int) -> Tuple[str, int]:
    if ttl == 0:          return "Unknown", 0
    if ttl == 64:         return "Linux / Unix", 85
    if 120 <= ttl <= 128: return "Windows", 85
    if ttl > 200:         return "Cisco IOS / Network Device", 80
    if 60 <= ttl < 64:    return "macOS / FreeBSD", 75
    if 245 <= ttl <= 255: return "Linux / Unix (via NAT)", 70
    if ttl <= 30:         return "Unknown (many hops)", 30
    return "Unknown", 20

# ══════════════════════════════════════════════════════════════════════════════
#  HOST UTILITIES
# ══════════════════════════════════════════════════════════════════════════════
def find_local_ip() -> Optional[str]:
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("8.8.8.8", 80))
        ip = s.getsockname()[0]; s.close(); return ip
    except Exception:
        return None

def resolve_host(target: str) -> Optional[str]:
    # Strip URL scheme if present
    if "://" in target:
        target = urlparse(target).netloc.split(":")[0]
    try:    return socket.gethostbyname(target)
    except: return None

def reverse_dns(ip: str) -> str:
    try:    return socket.gethostbyaddr(ip)[0]
    except: return ""

# ══════════════════════════════════════════════════════════════════════════════
#  HOST DISCOVERY
# ══════════════════════════════════════════════════════════════════════════════
def _icmp_checksum(data: bytes) -> int:
    s = 0
    for i in range(0, len(data), 2):
        s += (data[i] << 8) + (data[i+1] if i+1 < len(data) else 0)
    s = (s >> 16) + (s & 0xFFFF); s += s >> 16
    return ~s & 0xFFFF

def _icmp_ping(ip: str, timeout: float) -> Tuple[bool, float]:
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_ICMP)
        sock.settimeout(timeout)
        ident = random.randint(1, 0xFFFF)
        hdr = struct.pack("!BBHHH", 8, 0, 0, ident, 1)
        chk = _icmp_checksum(hdr + b"pyxmap")
        pkt = struct.pack("!BBHHH", 8, 0, chk, ident, 1) + b"pyxmap"
        t0 = time.time(); sock.sendto(pkt, (ip, 0))
        sock.recvfrom(1024); sock.close()
        return True, (time.time()-t0)*1000
    except Exception:
        return False, 0.0

def is_host_up(ip: str, timeout: float = 1.5) -> Tuple[bool, float]:
    is_root = (os.geteuid() == 0) if hasattr(os, "geteuid") else False
    if is_root:
        alive, lat = _icmp_ping(ip, timeout)
        if alive: return True, lat
    probe_ports = [80, 443, 22, 445, 3389, 21, 23, 8080, 8443]
    t0  = time.time()
    per = max(0.1, timeout / len(probe_ports))
    for port in probe_ports:
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.settimeout(per)
            rc = s.connect_ex((ip, port)); s.close()
            if rc in (0, errno.ECONNREFUSED, 10061, 111):
                return True, (time.time()-t0)*1000
        except Exception:
            pass
    return False, 0.0

def get_ttl(ip: str) -> int:
    for port in [80, 443, 22, 445]:
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.settimeout(1.5); s.connect_ex((ip, port))
            ttl = s.getsockopt(socket.IPPROTO_IP, socket.IP_TTL)
            s.close()
            if ttl > 0: return ttl
        except Exception:
            pass
    return 0

# ══════════════════════════════════════════════════════════════════════════════
#  BANNER GRABBING
# ══════════════════════════════════════════════════════════════════════════════
def _parse_version(banner: str, port: int, default: str) -> str:
    bl = banner.lower()
    if "ssh-" in bl:
        return banner.split("\n")[0].strip() or default
    if "server:" in bl:
        for line in banner.splitlines():
            if line.lower().startswith("server:"):
                return line.split(":", 1)[1].strip()
    if banner.startswith("220") and port in (21, 25):
        return banner.split("\n")[0][4:].strip()
    if port == 3306:
        try:
            raw = banner.encode("latin-1", errors="replace")
            nul = raw.find(b"\x00", 5)
            if nul != -1:
                return "MySQL " + raw[5:nul].decode("ascii", errors="replace")
        except Exception: pass
    if "+PONG" in banner: return "Redis"
    m = re.search(r'"number"\s*:\s*"([^"]+)"', banner)
    if m: return f"Elasticsearch {m.group(1)}"
    return default

def _infer_service_from_banner(banner: str, current_service: str) -> str:
    """Improve service naming when default port mapping is missing/inaccurate."""
    if current_service:
        return current_service
    bl = banner.lower()
    if "ssh-" in bl:
        return "ssh"
    if "smtp" in bl or bl.startswith("220") and "esmtp" in bl:
        return "smtp"
    if "http/1." in bl or "http/2" in bl or "server:" in bl:
        return "http"
    if "+pong" in bl or "redis" in bl:
        return "redis"
    if "mysql" in bl:
        return "mysql"
    if "mongodb" in bl:
        return "mongod"
    if "ftp" in bl:
        return "ftp"
    return current_service

def _grab_banner(sock: socket.socket, port: int, default: str) -> Tuple[str, str]:
    banner, version = "", default
    try:
        probe = BANNER_PROBES.get(port, b"")
        if probe: sock.sendall(probe)
        sock.settimeout(2.0)
        raw = b""
        try:
            while len(raw) < 2048:
                chunk = sock.recv(1024)
                if not chunk: break
                raw += chunk
        except Exception: pass
        if raw:
            banner  = raw.decode("utf-8", errors="replace").strip()[:200]
            version = _parse_version(banner, port, default)
    except Exception: pass
    return banner, version

# ══════════════════════════════════════════════════════════════════════════════
#  PORT SCANNER
# ══════════════════════════════════════════════════════════════════════════════
def scan_port(ip: str, port: int, timeout: float = 1.0,
              grab_banner: bool = True) -> PortResult:
    result = PortResult(port=port)
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(timeout)
        rc = s.connect_ex((ip, port))
        if rc == 0:
            result.state   = "open"
            svc            = SERVICE_DB.get(port, ("", ""))
            result.service = svc[0]
            if grab_banner:
                result.banner, result.version = _grab_banner(s, port, svc[1])
                result.service = _infer_service_from_banner(result.banner, result.service)
            else:
                result.version = svc[1]
        elif rc in (errno.ECONNREFUSED, 10061):
            result.state = "closed"
        else:
            result.state = "filtered"
        try: s.close()
        except: pass
    except socket.timeout:
        result.state = "filtered"
    except Exception:
        result.state = "filtered"
    return result

# ══════════════════════════════════════════════════════════════════════════════
#  SCAN ORCHESTRATORS
# ══════════════════════════════════════════════════════════════════════════════
def scan_host(ip: str, ports: List[int], timeout: float = 1.0,
              max_threads: int = 200, grab_banners: bool = True,
              skip_discovery: bool = False, progress_cb=None) -> HostResult:
    host = HostResult(ip=ip, scan_time=datetime.now().isoformat())
    if skip_discovery:
        host.state = "up"
    else:
        alive, lat = is_host_up(ip, timeout=timeout*2)
        host.state, host.latency_ms = ("up" if alive else "down"), lat
    if host.state == "down": return host
    host.hostname = reverse_dns(ip)
    ttl = get_ttl(ip); host.ttl = ttl
    host.os_guess, host.os_confidence = ttl_to_os(ttl)
    completed = [0]; lock = threading.Lock()
    def _do(p):
        r = scan_port(ip, p, timeout=timeout, grab_banner=grab_banners)
        with lock:
            completed[0] += 1
            if progress_cb: progress_cb(completed[0], len(ports))
        return r
    with ThreadPoolExecutor(max_workers=max_threads) as ex:
        for fut in as_completed({ex.submit(_do, p): p for p in ports}):
            pr = fut.result()
            if pr.state == "open": host.ports.append(pr)
    host.ports.sort(key=lambda r: r.port)
    return host

def scan_network(targets: List[str], ports: List[int], timeout: float = 1.0,
                 max_threads: int = 200, grab_banners: bool = True,
                 skip_discovery: bool = False,
                 host_progress_cb=None, port_progress_cb=None) -> List[HostResult]:
    results = []
    for i, ip in enumerate(targets):
        if host_progress_cb: host_progress_cb(i+1, len(targets), ip)
        results.append(scan_host(ip=ip, ports=ports, timeout=timeout,
            max_threads=max_threads, grab_banners=grab_banners,
            skip_discovery=skip_discovery, progress_cb=port_progress_cb))
    return results

# ══════════════════════════════════════════════════════════════════════════════
#  TARGET EXPANDER
# ══════════════════════════════════════════════════════════════════════════════
def expand_ports(spec: str) -> List[int]:
    ports: Set[int] = set()
    for part in spec.split(","):
        part = part.strip()
        if "-" in part:
            lo, hi = part.split("-", 1)
            ports.update(range(int(lo), int(hi)+1))
        else:
            ports.add(int(part))
    return sorted(ports)

def expand_targets(raw: str) -> List[str]:
    raw = raw.strip()
    # CIDR
    if "/" in raw and not raw.startswith("http"):
        try: return [str(ip) for ip in ipaddress.ip_network(raw, strict=False).hosts()]
        except ValueError: pass
    # IP range  e.g. 192.168.1.1-50
    if re.match(r'^\d+\.\d+\.\d+\.\d+-\d+$', raw):
        try:
            base, end_oct = raw.rsplit("-", 1)
            parts  = base.split(".")
            prefix = ".".join(parts[:3]); start = int(parts[3])
            return [f"{prefix}.{i}" for i in range(start, int(end_oct)+1)]
        except Exception: pass
    # Hostname / single IP
    resolved = resolve_host(raw)
    if resolved: return [resolved]
    return []

# ══════════════════════════════════════════════════════════════════════════════
#  WEB RECONNAISSANCE ENGINE
# ══════════════════════════════════════════════════════════════════════════════
_WEB_TIMEOUT = 8
_HEADERS = {"User-Agent": "Mozilla/5.0 (compatible; pyxmap/3.0)",
            "Accept": "text/html,*/*"}

def _http_get(url: str, timeout: int = _WEB_TIMEOUT) -> Tuple[int, Dict[str,str], str]:
    try:
        req = Request(url, headers=_HEADERS)
        with urlopen(req, timeout=timeout) as resp:
            hdrs = dict(resp.headers)
            body = resp.read(1_000_000).decode("utf-8", errors="replace")
            return resp.status, hdrs, body
    except HTTPError as e:
        try:    body = e.read(200_000).decode("utf-8", errors="replace")
        except: body = ""
        return e.code, dict(e.headers), body
    except Exception:
        return 0, {}, ""

def _detect_technologies(headers: Dict[str,str], body: str) -> List[str]:
    techs: List[str] = []
    hdr = {k.lower(): v for k,v in headers.items()}
    bl  = body.lower()

    srv = hdr.get("server","")
    if srv: techs.append(f"Server: {srv}")
    xpb = hdr.get("x-powered-by","")
    if xpb: techs.append(f"X-Powered-By: {xpb}")

    cookie = hdr.get("set-cookie","").lower()
    if "phpsessid"           in cookie: techs.append("PHP")
    if "jsessionid"          in cookie: techs.append("Java / Servlet")
    if "asp.net_sessionid"   in cookie: techs.append("ASP.NET")
    if "laravel_session"     in cookie: techs.append("Laravel")
    if "wordpress_"          in cookie: techs.append("WordPress")

    if "x-drupal-cache"      in hdr:    techs.append("Drupal")
    if "x-shopify-stage"     in hdr:    techs.append("Shopify")
    if "x-wix-request-id"    in hdr:    techs.append("Wix")
    if "x-squarespace-cache" in hdr:    techs.append("Squarespace")
    if "cf-ray"              in hdr:    techs.append("Cloudflare CDN")
    if "x-amz-cf-id"         in hdr:    techs.append("AWS CloudFront")
    if "x-cache"             in hdr:    techs.append("CDN Cache")

    patterns = [
        (r'wp-content|wp-includes',    "WordPress"),
        (r'joomla',                    "Joomla"),
        (r'drupal\.js|drupal\.org',    "Drupal"),
        (r'magento',                   "Magento"),
        (r'react\b|reactdom',          "React.js"),
        (r'vue\.js|vuejs',             "Vue.js"),
        (r'ng-version|angular\.js',    "Angular"),
        (r'jquery[\./]',               "jQuery"),
        (r'bootstrap[\./]',            "Bootstrap"),
        (r'__next|next\.js',           "Next.js"),
        (r'nuxt',                      "Nuxt.js"),
        (r'laravel',                   "Laravel"),
        (r'django',                    "Django"),
        (r'ruby on rails|rails',       "Ruby on Rails"),
        (r'flask',                     "Flask"),
        (r'express\.js',               "Express.js"),
        (r'google analytics|gtag\(',   "Google Analytics"),
        (r'googletagmanager',          "Google Tag Manager"),
        (r'recaptcha',                 "Google reCAPTCHA"),
        (r'js\.stripe\.com',           "Stripe"),
        (r'cloudflare',                "Cloudflare"),
    ]
    found = set(t.split(":")[0] for t in techs)
    for pat, label in patterns:
        if label not in found and re.search(pat, bl):
            techs.append(label); found.add(label)
    return list(dict.fromkeys(techs))

def _extract_links(base_url: str, body: str) -> Tuple[List[str], List[str]]:
    parsed_base = urlparse(base_url)
    base_domain = parsed_base.netloc.lower().rstrip("/")
    raw: Set[str] = set()
    for attr in ("href", "src", "action"):
        for m in re.finditer(rf'{attr}=["\']([^"\']+)["\']', body, re.IGNORECASE):
            raw.add(m.group(1))
    internal: Set[str] = set(); external: Set[str] = set()
    for lnk in raw:
        lnk = lnk.strip()
        if not lnk or lnk.startswith(("#","mailto:","tel:","javascript:")): continue
        full = urljoin(base_url, lnk)
        p    = urlparse(full)
        if not p.scheme.startswith("http"): continue
        clean = f"{p.scheme}://{p.netloc}{p.path}"
        if p.netloc.lower().rstrip("/") == base_domain:
            internal.add(clean)
        else:
            external.add(clean)
    return sorted(internal)[:40], sorted(external)[:40]

def _extract_emails(body: str) -> List[str]:
    return list(set(re.findall(
        r"[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}", body)))[:20]

def _extract_js_files(base_url: str, body: str) -> List[str]:
    js: Set[str] = set()
    for m in re.finditer(r'src=["\']([^"\']+\.js(?:\?[^"\']*)?)["\']', body, re.I):
        js.add(urljoin(base_url, m.group(1)))
    return sorted(js)[:20]

def _check_common_paths(base_url: str) -> List[str]:
    paths = [
        "/robots.txt", "/sitemap.xml", "/.git/HEAD", "/.env",
        "/admin", "/admin/", "/wp-admin/", "/wp-login.php",
        "/administrator/", "/login", "/login.php", "/phpmyadmin/",
        "/phpinfo.php", "/server-status", "/server-info",
        "/.htaccess", "/config.php", "/web.config",
        "/api/", "/api/v1/", "/swagger/", "/swagger-ui/",
        "/graphql", "/console", "/actuator", "/actuator/health",
        "/.well-known/security.txt", "/security.txt",
        "/backup/", "/.DS_Store",
        "/crossdomain.xml", "/clientaccesspolicy.xml",
    ]
    found: List[str] = []
    for path in paths:
        url = base_url.rstrip("/") + path
        try:
            code, _, _ = _http_get(url, timeout=4)
            if code in (200, 301, 302, 403):
                found.append(f"{path}  [{code}]")
        except Exception:
            pass
    return found

def _check_security_headers(headers: Dict[str,str]) -> List[str]:
    issues: List[str] = []
    hdr = {k.lower(): v for k,v in headers.items()}
    missing = [
        ("strict-transport-security", "Missing HSTS (HTTP Strict Transport Security)"),
        ("x-frame-options",           "Missing X-Frame-Options  -> clickjacking risk"),
        ("x-content-type-options",    "Missing X-Content-Type-Options"),
        ("content-security-policy",   "Missing Content-Security-Policy (CSP)"),
        ("referrer-policy",           "Missing Referrer-Policy"),
        ("permissions-policy",        "Missing Permissions-Policy"),
    ]
    for h, msg in missing:
        if h not in hdr: issues.append(msg)
    srv = hdr.get("server","")
    if re.search(r'\d', srv):
        issues.append(f"Server version exposed: {srv}")
    if "x-powered-by" in hdr:
        issues.append(f"Technology exposed via X-Powered-By: {hdr['x-powered-by']}")
    return issues

def _fetch_robots(base_url: str) -> Tuple[str, List[str]]:
    code, _, body = _http_get(base_url.rstrip("/")+"/robots.txt", timeout=4)
    if code != 200 or not body: return "", []
    sitemaps = [s.strip() for s in re.findall(r"Sitemap:\s*(.+)", body, re.I)]
    return body[:1000], sitemaps

def _enumerate_subdomains(domain: str) -> List[str]:
    wordlist = [
        "www","mail","ftp","smtp","pop","imap","ns1","ns2","vpn",
        "api","dev","staging","test","beta","demo","app","admin",
        "portal","intranet","remote","secure","cdn","static","media",
        "assets","blog","forum","shop","store","webmail","m","mobile",
        "gateway","mx","autodiscover","docs","support","status",
        "monitor","dashboard","gitlab","jenkins","jira","wiki","git",
        "backup","db","mysql","redis","mongo","kibana","grafana",
    ]
    found: List[str] = []
    def _check(prefix):
        sub = f"{prefix}.{domain}"
        ip  = resolve_host(sub)
        if ip: found.append(f"{sub}  [{ip}]")
    with ThreadPoolExecutor(max_workers=30) as ex:
        list(ex.map(_check, wordlist))
    return sorted(found)

def web_recon(url: str, deep: bool = False) -> WebReconResult:
    if not url.startswith("http"):
        url = "https://" + url
    parsed = urlparse(url)
    base   = f"{parsed.scheme}://{parsed.netloc}"
    domain = parsed.netloc.split(":")[0]
    result = WebReconResult(url=url)
    result.ip = resolve_host(domain) or ""

    print(f"  {dim('Fetching')} {cyan(url)} ...", end="", flush=True)
    code, headers, body = _http_get(url)
    result.status_code = code; result.headers = headers
    result.server = {k.lower():v for k,v in headers.items()}.get("server","")
    print(f"  {green(str(code)) if code == 200 else yellow(str(code))}")

    if not body: return result

    print(f"  {dim('Fingerprinting technologies ...')}", end="", flush=True)
    result.technologies = _detect_technologies(headers, body)
    print(f"  {green(str(len(result.technologies)))} detected")

    print(f"  {dim('Extracting links ...')}", end="", flush=True)
    internal, external = _extract_links(base, body)
    result.linked_urls = external
    print(f"  {cyan(len(internal))} internal  {cyan(len(external))} external")

    result.emails   = _extract_emails(body)
    result.js_files = _extract_js_files(base, body)
    result.forms    = len(re.findall(r"<form\b", body, re.I))

    print(f"  {dim('Auditing security headers ...')}", end="", flush=True)
    result.security_issues = _check_security_headers(headers)
    print(f"  {red(str(len(result.security_issues)))} issue(s)")

    print(f"  {dim('Fetching robots.txt ...')}", end="", flush=True)
    result.robots_txt, result.sitemap_urls = _fetch_robots(base)
    print(f"  {green('OK') if result.robots_txt else dim('not found')}")

    print(f"  {dim('Probing common paths ...')}", end="", flush=True)
    result.open_dirs = _check_common_paths(base)
    print(f"  {cyan(str(len(result.open_dirs)))} found")

    if deep:
        print(f"  {dim('Enumerating subdomains ...')}", end="", flush=True)
        result.subdomains = _enumerate_subdomains(domain)
        print(f"  {cyan(str(len(result.subdomains)))} found")

    return result

# ══════════════════════════════════════════════════════════════════════════════
#  OUTPUT FORMATTING
# ══════════════════════════════════════════════════════════════════════════════
_SEP  = "  " + "-" * 72
_SEP2 = "  " + "=" * 72

def print_banner():
    lines = [
        "  ██████╗ ██╗   ██╗██╗  ██╗███╗   ███╗ █████╗ ██████╗",
        "  ██╔══██╗╚██╗ ██╔╝╚██╗██╔╝████╗ ████║██╔══██╗██╔══██╗",
        "  ██████╔╝ ╚████╔╝  ╚███╔╝ ██╔████╔██║███████║██████╔╝",
        "  ██╔═══╝   ╚██╔╝   ██╔██╗ ██║╚██╔╝██║██╔══██║██╔═══╝ ",
        "  ██║        ██║   ██╔╝ ██╗██║ ╚═╝ ██║██║  ██║██║     ",
        "  ╚═╝        ╚═╝   ╚═╝  ╚═╝╚═╝     ╚═╝╚═╝  ╚═╝╚═╝     ",
    ]
    for line in lines:
        print(neon(line))
    print(f"  {amber('[ PYXMAP CYBER OPS CONSOLE ]')}  {dim('v3.0')}")
    print(f"  {dim('Modules: Network Scan | Website Recon | OS Guess | Vulnerability Heuristics')}")
    print(f"  {dim('Developed by Ms. Khushi, a Senior Developer and Professional Hacker')}")
    print(f"  {red('Authorized targets only.')}\n")

def progress_bar(done: int, total: int, width: int = 40, label: str = "") -> str:
    pct    = int(done / max(total, 1) * 100)
    filled = int(width * done / max(total, 1))
    bar    = "#" * filled + "." * (width - filled)
    return f"\r  [{cyan(bar)}] {pct:3d}%  {dim(label)}"

def render_host(host: HostResult, verbose: bool = False) -> str:
    """Renders host scan result — shows ONLY open ports."""
    lines = ["", _SEP]
    state_s = green("up") if host.state == "up" else red("down")
    hdr     = f"  {cyan(bold(host.ip))}"
    if host.hostname: hdr += f"  ({cyan(host.hostname)})"
    hdr += f"   [{state_s}]"
    if host.latency_ms: hdr += f"  {dim(f'{host.latency_ms:.1f} ms')}"
    lines.append(hdr)

    if host.state == "down":
        lines.append(f"  {dim('Host is offline.')}")
        return "\n".join(lines)

    if host.os_guess and host.os_guess != "Unknown":
        lines.append(f"  {dim('OS:')} {yellow(host.os_guess)}"
                     f"  {dim(f'(confidence {host.os_confidence}%  TTL={host.ttl})')}")

    # ONLY open ports — closed/filtered are intentionally hidden
    open_ports = [p for p in host.ports if p.state == "open"]
    if not open_ports:
        lines.append(f"  {dim('No open ports found.')}")
        return "\n".join(lines)

    lines.append(f"  {dim(str(len(open_ports)) + ' open port(s)')}")
    lines.append("")
    PW, SW, SVCW, VW = 10, 7, 22, 36
    lines.append(f"  {bold('PORT'.ljust(PW))}  {bold('STATE'.ljust(SW))}"
                 f"  {bold('SERVICE'.ljust(SVCW))}  {bold('VERSION')}")
    lines.append("  " + "-" * (PW+SW+SVCW+VW+8))

    for p in open_ports:
        ps  = f"{p.port}/tcp"
        ver = (p.version or "")[:VW]
        lines.append(f"  {cyan(ps.ljust(PW))}  {green('open'.ljust(SW))}"
                     f"  {p.service.ljust(SVCW)}  {ver}")
        if verbose and p.banner:
            preview = p.banner.replace("\n", " ").replace("\r", "")[:120]
            lines.append(f"  {dim('  +-- ' + preview)}")

    lines.append("")
    return "\n".join(lines)

def render_summary(results: List[HostResult], elapsed: float) -> str:
    up   = [h for h in results if h.state == "up"]
    down = [h for h in results if h.state == "down"]
    lines = [
        _SEP,
        f"  {bold('Scan Summary')}",
        f"  Hosts scanned  : {len(results)}",
        f"  Hosts up       : {green(len(up))}",
        f"  Hosts down     : {red(len(down))}",
        f"  Open ports     : {cyan(sum(len(h.ports) for h in up))}",
        f"  Time elapsed   : {elapsed:.2f}s",
        f"  Finished at    : {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}",
        _SEP,
    ]
    return "\n".join(lines)

def render_web_recon(r: WebReconResult) -> str:
    lines = ["", _SEP2,
             f"  {bold(cyan('WEB RECON'))}  --  {cyan(r.url)}",
             _SEP2, ""]

    lines += [
        f"  {bold('IP Address    :')} {cyan(r.ip or 'unknown')}",
        f"  {bold('HTTP Status   :')} "
            f"{green(str(r.status_code)) if r.status_code==200 else yellow(str(r.status_code))}",
        f"  {bold('Server Header :')} {r.server or dim('not disclosed')}",
        f"  {bold('HTML Forms    :')} {r.forms}",
        "",
    ]

    def _section(title, items, colour_fn, prefix):
        if not items: return
        lines.append(f"  {bold(title)}  ({len(items)})")
        lines.append("  " + "-"*60)
        for item in items:
            lines.append(f"    {colour_fn(prefix)} {item}")
        lines.append("")

    _section("Technologies Detected",   r.technologies,    green,   "++")
    _section("Security Header Issues",  r.security_issues, red,     "!!")
    _section("Accessible Paths",        r.open_dirs,       yellow,  ">>")
    _section("Emails Found",            r.emails,          cyan,    ">>")
    _section("External URLs Linked",    r.linked_urls[:20],dim,     ">>")
    _section("JavaScript Files",        r.js_files[:15],   dim,     ">>")
    _section("Subdomains Found",        r.subdomains,      magenta, "++")

    if r.robots_txt:
        lines.append(f"  {bold('robots.txt')}")
        lines.append("  " + "-"*60)
        for ln in r.robots_txt[:600].splitlines()[:18]:
            lines.append(f"    {dim(ln)}")
        lines.append("")

    if r.sitemap_urls:
        lines.append(f"  {bold('Sitemap References')}  ({len(r.sitemap_urls)})")
        for s in r.sitemap_urls:
            lines.append(f"    {dim('>>')} {s}")
        lines.append("")

    lines.append(_SEP2)
    return "\n".join(lines)

# ══════════════════════════════════════════════════════════════════════════════
#  VULNERABILITY HEURISTICS
# ══════════════════════════════════════════════════════════════════════════════
VULN_PATTERNS = [
    ("ftp",   "vsftpd 2.3.4",  "vsftpd 2.3.4 backdoor (CVE-2011-2523)",    "CRITICAL"),
    ("ftp",   "proftpd 1.3.3", "ProFTPD 1.3.3 mod_copy RCE",               "HIGH"),
    ("ssh",   "openssh 4.",    "Outdated OpenSSH -- multiple CVEs",          "MEDIUM"),
    ("ssh",   "openssh 5.",    "Outdated OpenSSH -- multiple CVEs",          "MEDIUM"),
    ("http",  "apache/2.2",    "Apache 2.2 EOL -- unpatched CVEs",          "HIGH"),
    ("http",  "iis/6",         "IIS 6 EOL (CVE-2017-7269 RCE)",             "CRITICAL"),
    ("http",  "iis/7.0",       "IIS 7.0 EOL",                               "HIGH"),
    ("http",  "php/5.",        "PHP 5.x EOL -- many unpatched CVEs",        "HIGH"),
    ("http",  "php/7.0",       "PHP 7.0 EOL",                               "MEDIUM"),
    ("smtp",  "exim 4.8",      "Exim 4.87-4.91 RCE (CVE-2019-10149)",      "CRITICAL"),
    ("mysql", "5.5.",          "MySQL 5.5 EOL",                             "MEDIUM"),
    ("mysql", "5.6.",          "MySQL 5.6 EOL",                             "MEDIUM"),
    ("mysql", "5.7.",          "MySQL 5.7 near/at EOL in many environments", "MEDIUM"),
    ("3389",  "",              "RDP exposed -- BlueKeep/DejaBlue risk",     "HIGH"),
    ("445",   "",              "SMB exposed -- EternalBlue risk",           "HIGH"),
    ("445",   "smbv1",         "SMBv1 detected -- critical legacy protocol", "CRITICAL"),
    ("23",    "",              "Telnet open -- cleartext credentials",       "CRITICAL"),
    ("21",    "",              "FTP open -- cleartext credentials risk",      "HIGH"),
    ("2375",  "",              "Docker API unencrypted -- full host access", "CRITICAL"),
    ("6443",  "",              "Kubernetes API exposed -- verify auth/RBAC",  "CRITICAL"),
    ("8080",  "jenkins",       "Jenkins exposed -- check auth and hardening", "HIGH"),
    ("5601",  "",              "Kibana exposed -- verify authentication",     "HIGH"),
    ("6379",  "",              "Redis exposed -- often unauthenticated",     "HIGH"),
    ("9200",  "",              "Elasticsearch HTTP -- check auth",           "HIGH"),
    ("9300",  "",              "Elasticsearch transport port exposed",        "HIGH"),
    ("27017", "",              "MongoDB exposed -- check auth",              "HIGH"),
    ("4444",  "",              "Port 4444 -- potential backdoor/shell",      "HIGH"),
    ("11211", "",              "Memcached exposed -- amplification risk",    "MEDIUM"),
    ("http",  "nginx/1.1",     "Outdated Nginx -- potential CVEs",          "MEDIUM"),
    ("http",  "nginx/1.0",     "Outdated Nginx -- potential CVEs",          "HIGH"),
    ("http",  "apache/2.0",    "Apache 2.0 EOL -- unpatched CVEs",          "HIGH"),
    ("http",  "apache/1.",     "Apache 1.x EOL -- critical unpatched CVEs", "CRITICAL"),
    ("http",  "nginx",         "Generic Nginx -- verify latest version",      "LOW"),
    ("http",  "tomcat",        "Apache Tomcat exposed -- check version",    "MEDIUM"),
    ("http",  "tomcat/7",      "Tomcat 7 EOL -- migrate to 9+",             "HIGH"),
    ("http",  "tomcat/6",      "Tomcat 6 EOL -- critical vulnerabilities", "CRITICAL"),
    ("http",  "weblogic",      "Oracle WebLogic exposed -- known RCE CVEs",   "HIGH"),
    ("http",  "websphere",     "IBM WebSphere exposed -- check patches",    "HIGH"),
    ("http",  "jboss",         "JBoss/WildFly exposed -- verify hardening", "HIGH"),
    ("http",  "wordpress",     "WordPress exposed -- check for updates/plugins", "MEDIUM"),
    ("http",  "drupal",        "Drupal exposed -- check SA advisories",     "MEDIUM"),
    ("http",  "joomla",        "Joomla exposed -- check version/patches",     "MEDIUM"),
    ("ssh",   "libssh 0.",     "Outdated libSSH -- potential RCE",          "HIGH"),
    ("ssh",   "dropbear",      "Dropbear SSH -- verify latest version",      "MEDIUM"),
    ("smtp",  "postfix",       "Postfix exposed -- verify relay config",    "LOW"),
    ("smtp",  "sendmail",      "Sendmail -- historically many CVEs",        "MEDIUM"),
    ("smtp",  "exchange",      "Exchange SMTP -- check cumulative updates", "MEDIUM"),
    ("3306",  "",              "MySQL exposed -- verify auth and TLS",      "HIGH"),
    ("5432",  "",              "PostgreSQL exposed -- verify auth and TLS", "HIGH"),
    ("5900",  "",              "VNC exposed -- weak/no auth risk",          "HIGH"),
    ("50070", "",              "Hadoop NameNode HTTP exposed -- check auth","HIGH"),
    ("50000", "",              "IBM DB2 exposed -- verify hardening",       "MEDIUM"),
    ("2049",  "",              "NFS exposed -- check exports and auth",      "HIGH"),
    ("1521",  "",              "Oracle DB exposed -- verify patches/auth",  "HIGH"),
    ("1433",  "",              "MSSQL exposed -- check auth and patches",   "HIGH"),
    ("5984",  "",              "CouchDB exposed -- check auth",             "HIGH"),
    ("873",   "",              "rsync exposed -- verify auth module config","HIGH"),
    ("179",   "",              "BGP exposed -- verify peer auth/Md5",       "MEDIUM"),
    ("69",    "",              "TFTP exposed -- no auth, file read/write",  "HIGH"),
    ("68",    "",              "DHCP client -- generally low risk",         "LOW"),
    ("67",    "",              "DHCP server exposed -- rogue DHCP risk",    "MEDIUM"),
    ("514",   "",              "Syslog exposed -- log injection risk",      "MEDIUM"),
    ("123",   "",              "NTP exposed -- amplification risk",        "MEDIUM"),
    ("1194",  "",              "OpenVPN exposed -- verify TLS config",      "LOW"),
    ("1723",  "",              "PPTP VPN -- known crypto weaknesses",       "HIGH"),
    ("1080",  "",              "SOCKS proxy exposed -- check auth",         "HIGH"),
]

# ══════════════════════════════════════════════════════════════════════════════
#  VULNERABILITY REMEDIATION DATABASE
# ══════════════════════════════════════════════════════════════════════════════
VULN_REMEDIATION: Dict[str, Dict] = {
    "vsftpd 2.3.4 backdoor (CVE-2011-2523)": {
        "description": "This version contains a known backdoor that allows unauthenticated remote access.",
        "solutions": [
            "UPGRADE immediately to vsftpd 2.3.5 or later",
            "Remove vsftpd 2.3.4 and use a different FTP server",
            "Block FTP port (21) at firewall until patched",
        ],
        "references": [
            "https://nvd.nist.gov/vuln/detail/CVE-2011-2523",
            "https://security.appspot.com/vsftpd.html",
        ],
    },
    "ProFTPD 1.3.3 mod_copy RCE": {
        "description": "The mod_copy module allows unauthenticated attackers to copy files and potentially execute code.",
        "solutions": [
            "UPGRADE to ProFTPD 1.3.6 or later",
            "Disable mod_copy in proftpd.conf: 'ModuleDisabled mod_copy'",
            "Apply vendor security patches immediately",
        ],
        "references": [
            "https://nvd.nist.gov/vuln/detail/CVE-2015-3306",
            "http://www.proftpd.org/",
        ],
    },
    "Outdated OpenSSH -- multiple CVEs": {
        "description": "Older OpenSSH versions have known vulnerabilities that could allow privilege escalation or information disclosure.",
        "solutions": [
            "UPGRADE to latest OpenSSH version (9.x recommended)",
            "Enable key-based authentication only, disable password auth",
            "Restrict SSH access using AllowUsers/AllowGroups",
            "Change default port (security through obscurity only)",
        ],
        "references": [
            "https://www.openssh.com/security.html",
            "https://nvd.nist.gov/vuln/search/results?form_type=Basic&results_type=overview&search_type=all&query=openssh",
        ],
    },
    "Apache 2.2 EOL -- unpatched CVEs": {
        "description": "Apache 2.2 reached End-of-Life in 2017 and receives no security updates.",
        "solutions": [
            "UPGRADE to Apache 2.4.x (latest stable)",
            "MIGRATE configuration files (2.4 syntax differs)",
            "Test thoroughly before production deployment",
        ],
        "references": [
            "https://httpd.apache.org/docs/2.4/upgrading.html",
            "https://nvd.nist.gov/vuln/search/results?form_type=Basic&results_type=overview&search_type=all&query=apache+2.2",
        ],
    },
    "IIS 6 EOL (CVE-2017-7269 RCE)": {
        "description": "IIS 6.0 on Windows Server 2003 is EOL and has unpatched RCE vulnerabilities.",
        "solutions": [
            "UPGRADE to Windows Server 2019/2022 with IIS 10.0",
            "If upgrade not possible: deploy WAF (ModSecurity/OWASP CRS)",
            "Disable WebDAV if not needed",
            "Restrict IIS service account permissions",
        ],
        "references": [
            "https://nvd.nist.gov/vuln/detail/CVE-2017-7269",
            "https://docs.microsoft.com/en-us/iis/",
        ],
    },
    "IIS 7.0 EOL": {
        "description": "IIS 7.0 on Windows Server 2008 is no longer supported.",
        "solutions": [
            "UPGRADE to Windows Server 2016/2019/2022",
            "Apply all available Extended Security Updates",
            "Deploy URLScan or similar filtering",
        ],
        "references": [
            "https://docs.microsoft.com/en-us/lifecycle/products/windows-server-2008",
        ],
    },
    "PHP 5.x EOL -- many unpatched CVEs": {
        "description": "PHP 5.x reached EOL in 2018 and has numerous unpatched security vulnerabilities.",
        "solutions": [
            "UPGRADE to PHP 8.1+ (8.3 recommended)",
            "If using PHP 7.x, upgrade to 7.4 at minimum",
            "Review deprecated features and breaking changes",
            "Update all PHP frameworks and dependencies",
        ],
        "references": [
            "https://www.php.net/supported-versions.php",
            "https://nvd.nist.gov/vuln/search/results?form_type=Basic&results_type=overview&search_type=all&query=php+5",
        ],
    },
    "PHP 7.0 EOL": {
        "description": "PHP 7.0 reached EOL in January 2019.",
        "solutions": [
            "UPGRADE to PHP 8.1 or later",
            "Minimum: upgrade to PHP 7.4 (still getting security fixes)",
            "Test application compatibility with newer versions",
        ],
        "references": [
            "https://www.php.net/supported-versions.php",
        ],
    },
    "Exim 4.87-4.91 RCE (CVE-2019-10149)": {
        "description": "Local privilege escalation to root via malicious email (The Return of the WIZard).",
        "solutions": [
            "UPGRADE to Exim 4.92 or later IMMEDIATELY",
            "Apply vendor security patches",
            "Monitor for suspicious email processing",
        ],
        "references": [
            "https://nvd.nist.gov/vuln/detail/CVE-2019-10149",
            "https://www.exim.org/",
        ],
    },
    "MySQL 5.5 EOL": {
        "description": "MySQL 5.5 reached EOL in December 2018.",
        "solutions": [
            "UPGRADE to MySQL 8.0 or MariaDB 10.6+",
            "Plan migration path for stored procedures/views",
            "Test application with new version before production",
        ],
        "references": [
            "https://dev.mysql.com/doc/refman/5.5/en/",
            "https://mariadb.com/kb/en/upgrading-from-mysql-to-mariadb/",
        ],
    },
    "MySQL 5.6 EOL": {
        "description": "MySQL 5.6 reached EOL in February 2021.",
        "solutions": [
            "UPGRADE to MySQL 8.0 (latest stable)",
            "Consider migrating to MariaDB or Percona",
        ],
        "references": [
            "https://www.mysql.com/support/eol-notice.html",
        ],
    },
    "MySQL 5.7 near/at EOL in many environments": {
        "description": "MySQL 5.7 EOL is October 2023.",
        "solutions": [
            "UPGRADE to MySQL 8.0 before EOL",
            "Plan upgrade timeline and testing phases",
        ],
        "references": [
            "https://www.mysql.com/support/eol-notice.html",
        ],
    },
    "RDP exposed -- BlueKeep/DejaBlue risk": {
        "description": "Remote Desktop Protocol exposed to internet with known wormable vulnerabilities.",
        "solutions": [
            "PATCH immediately: MS17-010 and CVE-2019-0708 (BlueKeep)",
            "RESTRICT RDP access using firewall/VPN only",
            "Enable Network Level Authentication (NLA)",
            "Consider using RDS Gateway or VPN for remote access",
            "Disable RDP if not required",
        ],
        "references": [
            "https://nvd.nist.gov/vuln/detail/CVE-2019-0708",
            "https://docs.microsoft.com/en-us/windows/security/threat-protection/overview-of-threat-mitigations-in-windows-10",
        ],
    },
    "SMB exposed -- EternalBlue risk": {
        "description": "SMB protocol exposed with risk of EternalBlue and related exploits.",
        "solutions": [
            "PATCH: Apply MS17-010 immediately",
            "BLOCK SMB ports (445, 139) at perimeter firewall",
            "DISABLE SMBv1 protocol entirely",
            "Enable SMB signing and encryption",
        ],
        "references": [
            "https://nvd.nist.gov/vuln/detail/CVE-2017-0144",
            "https://docs.microsoft.com/en-us/windows-server/storage/file-server/smb-security",
        ],
    },
    "SMBv1 detected -- critical legacy protocol": {
        "description": "SMBv1 is a deprecated, insecure protocol with multiple critical vulnerabilities.",
        "solutions": [
            "DISABLE SMBv1 completely via PowerShell: Disable-WindowsOptionalFeature -Online -FeatureName SMB1Protocol",
            "UPGRADE all clients to SMB 3.0+",
            "Use Group Policy to disable SMBv1 across domain",
        ],
        "references": [
            "https://docs.microsoft.com/en-us/windows-server/storage/file-server/smb-security",
            "https://support.microsoft.com/en-us/help/2696547/how-to-enable-and-disable-smbv1-smbv2-and-smbv3-in-windows",
        ],
    },
    "Telnet open -- cleartext credentials": {
        "description": "Telnet transmits all data including passwords in plain text.",
        "solutions": [
            "DISABLE Telnet service immediately",
            "REPLACE with SSH for remote access",
            "Block port 23 at firewall",
            "Audit for any hardcoded telnet credentials in scripts",
        ],
        "references": [
            "https://tools.ietf.org/html/rfc854",
            "https://www.ssh.com/ssh/protocol/",
        ],
    },
    "FTP open -- cleartext credentials risk": {
        "description": "FTP transmits credentials and data in plain text without encryption.",
        "solutions": [
            "MIGRATE to SFTP (SSH File Transfer Protocol) or FTPS (FTP over SSL/TLS)",
            "If FTP must be used, enforce FTPS with strong TLS",
            "Restrict FTP access to specific IP ranges",
            "Use strong, unique passwords and 2FA if available",
        ],
        "references": [
            "https://tools.ietf.org/html/rfc959",
            "https://tools.ietf.org/html/rfc4217",
        ],
    },
    "Docker API unencrypted -- full host access": {
        "description": "Docker daemon API exposed without TLS allows full container and host control.",
        "solutions": [
            "ENABLE TLS authentication for Docker daemon",
            "Use Docker certificates for client authentication",
            "RESTRICT API access to localhost or VPN only",
            "Never expose Docker API to public internet",
            "Consider using Docker Swarm with mutual TLS",
        ],
        "references": [
            "https://docs.docker.com/engine/security/protect-access/",
            "https://docs.docker.com/engine/security/https/",
        ],
    },
    "Kubernetes API exposed -- verify auth/RBAC": {
        "description": "Kubernetes API server exposed - potential for cluster compromise.",
        "solutions": [
            "ENABLE RBAC (Role-Based Access Control)",
            "Use strong authentication (OIDC, x509 certs)",
            "RESTRICT API access to private networks/VPN",
            "Enable audit logging",
            "Regularly rotate certificates",
            "Use network policies to restrict pod communication",
        ],
        "references": [
            "https://kubernetes.io/docs/reference/access-authn-authz/rbac/",
            "https://kubernetes.io/docs/tasks/administer-cluster/securing-a-cluster/",
        ],
    },
    "Jenkins exposed -- check auth and hardening": {
        "description": "Jenkins often runs with high privileges and may be unauthenticated.",
        "solutions": [
            "ENABLE Jenkins security realm (LDAP, Active Directory, or Jenkins DB)",
            "Disable 'Allow users to sign up' option",
            "Use Matrix-based security or Role Strategy Plugin",
            "Enable CSRF protection",
            "Keep Jenkins and all plugins updated",
            "Restrict CLI access over remoting",
        ],
        "references": [
            "https://www.jenkins.io/doc/book/security/",
            "https://wiki.jenkins.io/display/JENKINS/Securing+Jenkins",
        ],
    },
    "Kibana exposed -- verify authentication": {
        "description": "Kibana without authentication exposes Elasticsearch data.",
        "solutions": [
            "ENABLE X-Pack security or Elastic Stack security features",
            "Configure built-in users and roles",
            "Use reverse proxy (nginx/Apache) with basic auth as alternative",
            "Enable TLS/SSL for all communications",
            "Restrict access to internal network only",
        ],
        "references": [
            "https://www.elastic.co/guide/en/kibana/current/security-settings-kb.html",
            "https://www.elastic.co/guide/en/elasticsearch/reference/current/configuring-stack-security.html",
        ],
    },
    "Redis exposed -- often unauthenticated": {
        "description": "Redis by default has no authentication and exposes all data.",
        "solutions": [
            "ENABLE requirepass in redis.conf with strong password",
            "BIND to localhost only (127.0.0.1) if no remote access needed",
            "Use protected-mode yes in redis.conf",
            "Enable ACLs (Redis 6.0+) for fine-grained access",
            "Block port 6379 at firewall if external access not needed",
        ],
        "references": [
            "https://redis.io/docs/manual/security/",
            "https://redis.io/docs/manual/acl/",
        ],
    },
    "Elasticsearch HTTP -- check auth": {
        "description": "Elasticsearch without authentication allows data exfiltration.",
        "solutions": [
            "ENABLE X-Pack security (built-in for ES 6.8+ and 7.x)",
            "Configure built-in users and roles",
            "Use elastic-certificates for TLS",
            "Enable HTTP SSL/TLS",
            "Never expose ES to internet without authentication",
        ],
        "references": [
            "https://www.elastic.co/guide/en/elasticsearch/reference/current/configuring-security.html",
            "https://www.elastic.co/guide/en/elasticsearch/reference/current/tribe.html",
        ],
    },
    "Elasticsearch transport port exposed": {
        "description": "ES transport port (9300) should not be exposed externally.",
        "solutions": [
            "BIND transport to internal network only",
            "Use firewall to block external access to port 9300",
            "Enable transport SSL/TLS",
        ],
        "references": [
            "https://www.elastic.co/guide/en/elasticsearch/reference/current/modules-transport.html",
        ],
    },
    "MongoDB exposed -- check auth": {
        "description": "MongoDB often deployed without authentication enabled.",
        "solutions": [
            "ENABLE authentication: --auth flag or security.authorization: enabled",
            "Create admin user with strong password",
            "Use keyfile or x.509 authentication for replica sets",
            "Bind to localhost if only local access needed",
            "Enable TLS/SSL for encrypted connections",
            "Block port 27017 at firewall",
        ],
        "references": [
            "https://docs.mongodb.com/manual/security/",
            "https://docs.mongodb.com/manual/core/authentication/",
        ],
    },
    "Port 4444 -- potential backdoor/shell": {
        "description": "Port 4444 commonly used by Metasploit and various malware.",
        "solutions": [
            "INVESTIGATE: Check what service is actually listening",
            "If unexpected: quarantine host and perform incident response",
            "Scan with AV/EDR tools",
            "Review network logs for this port",
        ],
        "references": [
            "https://www.iana.org/assignments/service-names-port-numbers/service-names-port-numbers.xhtml",
        ],
    },
    "Memcached exposed -- amplification risk": {
        "description": "Memcached can be abused for UDP amplification DDoS attacks.",
        "solutions": [
            "DISABLE UDP if not needed: -U 0 flag",
            "BIND to localhost (127.0.0.1) or internal interface only",
            "Enable SASL authentication",
            "Block port 11211 at firewall from internet",
        ],
        "references": [
            "https://github.com/memcached/memcached/wiki/Security",
            "https://nvd.nist.gov/vuln/detail/CVE-2018-1000115",
        ],
    },
    "Outdated Nginx -- potential CVEs": {
        "description": "Older Nginx versions may have known buffer overflow or request smuggling vulnerabilities.",
        "solutions": [
            "UPGRADE to latest stable Nginx (1.25+ or 1.24 stable)",
            "Enable auto-updates or patch management for Nginx",
            "Review security advisories at nginx.org",
        ],
        "references": [
            "https://nginx.org/en/security_advisories.html",
            "https://nvd.nist.gov/vuln/search/results?form_type=Basic&results_type=overview&search_type=all&query=nginx",
        ],
    },
    "Apache 2.0 EOL -- unpatched CVEs": {
        "description": "Apache 2.0 reached EOL in 2013 and has critical unpatched vulnerabilities.",
        "solutions": [
            "UPGRADE to Apache 2.4.x (latest stable) immediately",
            "MIGRATE configuration (syntax changes between 2.0 and 2.4)",
            "Test thoroughly in staging before production deployment",
        ],
        "references": [
            "https://httpd.apache.org/docs/2.4/upgrading.html",
            "https://nvd.nist.gov/vuln/search/results?form_type=Basic&results_type=overview&search_type=all&query=apache+httpd",
        ],
    },
    "Apache 1.x EOL -- critical unpatched CVEs": {
        "description": "Apache 1.x is extremely outdated with multiple critical unpatched vulnerabilities.",
        "solutions": [
            "MIGRATE immediately to Apache 2.4.x -- 1.x has no security support",
            "Plan full application compatibility testing",
            "Consider migration to Nginx as alternative",
        ],
        "references": [
            "https://httpd.apache.org/docs/2.4/upgrading.html",
            "https://nvd.nist.gov/vuln/search/results?form_type=Basic&results_type=overview&search_type=all&query=apache+1",
        ],
    },
    "Apache Tomcat exposed -- check version": {
        "description": "Tomcat has had deserialization and RCE vulnerabilities in recent years.",
        "solutions": [
            "UPGRADE to latest supported Tomcat version (10.1+ or 9.0.x)",
            "Disable AJP connector if not used (Ghostcat CVE-2020-1938)",
            "Remove default manager/admin applications",
            "Run Tomcat as non-root user with minimal privileges",
        ],
        "references": [
            "https://tomcat.apache.org/security.html",
            "https://nvd.nist.gov/vuln/detail/CVE-2020-1938",
        ],
    },
    "Tomcat 7 EOL -- migrate to 9+": {
        "description": "Tomcat 7 reached EOL in March 2021 and receives no security updates.",
        "solutions": [
            "UPGRADE to Tomcat 10.1 (Jakarta EE) or 9.0 (Java EE)",
            "Review application compatibility with newer Tomcat versions",
            "Update all Java runtime environments to supported LTS",
        ],
        "references": [
            "https://tomcat.apache.org/tomcat-90-eol.html",
            "https://tomcat.apache.org/whichversion.html",
        ],
    },
    "Tomcat 6 EOL -- critical vulnerabilities": {
        "description": "Tomcat 6 reached EOL in 2016 and has multiple critical unpatched vulnerabilities.",
        "solutions": [
            "MIGRATE immediately to Tomcat 9.0 or 10.1",
            "Test application thoroughly on newer Tomcat version",
            "Review all deployed WAR files for compatibility",
        ],
        "references": [
            "https://tomcat.apache.org/security-6.html",
            "https://nvd.nist.gov/vuln/search/results?form_type=Basic&results_type=overview&search_type=all&query=apache+tomcat+6",
        ],
    },
    "Oracle WebLogic exposed -- known RCE CVEs": {
        "description": "WebLogic has a history of critical deserialization and RCE vulnerabilities.",
        "solutions": [
            "APPLY latest Oracle Critical Patch Updates (CPU) immediately",
            "Disable IIOP/T3 protocols if not needed (common attack vector)",
            "Use WebLogic Server hardened production mode",
            "Enable Coherence filter to block deserialization attacks",
            "Restrict T3/IIOP to internal networks only",
        ],
        "references": [
            "https://www.oracle.com/security-alerts/",
            "https://nvd.nist.gov/vuln/search/results?form_type=Basic&results_type=overview&search_type=all&query=weblogic",
        ],
    },
    "IBM WebSphere exposed -- check patches": {
        "description": "WebSphere has had deserialization and remote code execution vulnerabilities.",
        "solutions": [
            "APPLY latest IBM WebSphere security fix packs",
            "Review IBM security bulletins for your exact version",
            "Disable unnecessary protocols and services",
            "Enable application security and authentication",
        ],
        "references": [
            "https://www.ibm.com/support/pages/node/1072936",
            "https://www.ibm.com/support/pages/security-bulletins",
        ],
    },
    "JBoss/WildFly exposed -- verify hardening": {
        "description": "JBoss/WildFly default deployments may expose management interfaces without auth.",
        "solutions": [
            "Disable or secure /management and /console interfaces",
            "Enable RBAC and strong authentication for management",
            "Remove default/example applications",
            "Apply latest Red Hat JBoss patches",
            "Restrict management interfaces to localhost or VPN",
        ],
        "references": [
            "https://access.redhat.com/documentation/en-us/red_hat_jboss_enterprise_application_platform/7.4/html-single/getting_started_with_management/index",
        ],
    },
    "WordPress exposed -- check for updates/plugins": {
        "description": "WordPress core, themes, and plugins are common targets for automated attacks.",
        "solutions": [
            "Keep WordPress core, themes, and plugins updated",
            "Remove unused themes and plugins",
            "Use Wordfence or similar security plugin",
            "Disable XML-RPC if not needed (brute-force vector)",
            "Implement Web Application Firewall (WAF)",
            "Use strong admin passwords and limit login attempts",
        ],
        "references": [
            "https://wordpress.org/support/article/hardening-wordpress/",
            "https://www.wordfence.com/",
        ],
    },
    "Drupal exposed -- check SA advisories": {
        "description": "Drupal has had critical SA-CORE vulnerabilities in recent years.",
        "solutions": [
            "Subscribe to Drupal Security Advisories (SA)",
            "Keep core and all contrib modules updated",
            "Enable built-in update notifications",
            "Review user permissions and admin roles",
            "Use HTTPS everywhere with HSTS",
        ],
        "references": [
            "https://www.drupal.org/security",
            "https://www.drupal.org/docs/security-in-drupal",
        ],
    },
    "Joomla exposed -- check version/patches": {
        "description": "Joomla has had SQL injection and remote code execution vulnerabilities.",
        "solutions": [
            "Keep Joomla core, extensions, and templates updated",
            "Enable two-factor authentication for admin accounts",
            "Use Akeeba Admin Tools or similar security extension",
            "Restrict file upload types and sizes",
            "Change default database prefix",
        ],
        "references": [
            "https://docs.joomla.org/Security_Checklist",
            "https://developer.joomla.org/security-centre.html",
        ],
    },
    "Outdated libSSH -- potential RCE": {
        "description": "Older libSSH versions have had authentication bypass and RCE vulnerabilities.",
        "solutions": [
            "UPGRADE to libSSH 0.10.x or latest stable",
            "Verify no applications statically link old libSSH",
            "Review application for libSSH usage patterns",
        ],
        "references": [
            "https://www.libssh.org/security/",
            "https://nvd.nist.gov/vuln/search/results?form_type=Basic&results_type=overview&search_type=all&query=libssh",
        ],
    },
    "Dropbear SSH -- verify latest version": {
        "description": "Dropbear is lightweight but has had format string and buffer overflow bugs.",
        "solutions": [
            "UPGRADE to latest Dropbear (2022.82+)",
            "Restrict to key-based authentication",
            "Disable root login if not needed",
        ],
        "references": [
            "https://matt.ucc.asn.au/dropbear/CHANGES",
        ],
    },
    "Sendmail -- historically many CVEs": {
        "description": "Sendmail has a long history of critical security vulnerabilities.",
        "solutions": [
            "Consider migrating to Postfix or Exim (more actively maintained)",
            "Keep Sendmail fully patched with latest security updates",
            "Restrict relaying to authorized hosts only",
        ],
        "references": [
            "https://www.proofpoint.com/us/sendmail-open-source",
        ],
    },
    "MySQL exposed -- verify auth and TLS": {
        "description": "MySQL/MariaDB exposed to internet without strong auth is a data breach risk.",
        "solutions": [
            "BIND to localhost if only local access needed",
            "Restrict firewall to application servers only",
            "Create dedicated app users with minimal privileges",
            "Enable REQUIRE SSL for remote connections",
            "Keep MySQL updated to latest stable version",
        ],
        "references": [
            "https://dev.mysql.com/doc/refman/8.0/en/security-guidelines.html",
        ],
    },
    "PostgreSQL exposed -- verify auth and TLS": {
        "description": "PostgreSQL default 'trust' auth can allow unauthorized access.",
        "solutions": [
            "Set listen_addresses = 'localhost' in postgresql.conf",
            "Use pg_hba.conf to enforce md5 or scram-sha-256",
            "Enable SSL with valid certificates",
            "Keep PostgreSQL on supported version (14+ recommended)",
        ],
        "references": [
            "https://www.postgresql.org/docs/current/ssl-tcp.html",
        ],
    },
    "VNC exposed -- weak/no auth risk": {
        "description": "VNC often has no password or uses weak 8-char max passwords.",
        "solutions": [
            "Set maximum strength VNC password (8 chars upper/lower/symbol)",
            "Tunnel VNC over SSH instead of direct exposure",
            "Use VNC with TLS/VeNCrypt if available",
            "Consider replacing with RDP+VPN or remote desktop gateway",
        ],
        "references": [
            "https://help.ubuntu.com/community/VNC/Security",
        ],
    },
    "Hadoop NameNode HTTP exposed -- check auth": {
        "description": "Hadoop web UIs often have no authentication by default.",
        "solutions": [
            "Enable Kerberos authentication for Hadoop cluster",
            "Configure HTTP SPNEGO for web UIs",
            "Restrict NameNode/DataNode web UIs to internal networks",
            "Enable audit logging for all access",
        ],
        "references": [
            "https://hadoop.apache.org/docs/stable/hadoop-project-dist/hadoop-common/SecureMode.html",
        ],
    },
    "NFS exposed -- check exports and auth": {
        "description": "NFS exports with no_root_squash allow remote root access to files.",
        "solutions": [
            "Use root_squash in /etc/exports (default -- verify it)",
            "Restrict NFS exports to specific IP ranges only",
            "Use NFSv4 with Kerberos for strong authentication",
            "Disable NFSv2 and NFSv3 if possible",
            "Block port 2049 from internet access",
        ],
        "references": [
            "https://wiki.debian.org/NFS",
            "https://docs.oracle.com/cd/E19253-01/816-4555/exportfs-1m/index.html",
        ],
    },
    "Oracle DB exposed -- verify patches/auth": {
        "description": "Oracle Database has regular Critical Patch Updates with security fixes.",
        "solutions": [
            "APPLY latest Oracle Critical Patch Update (CPU)",
            "Enable Oracle Database Vault and audit policies",
            "Restrict listener to specific IPs/interfaces",
            "Use strong passwords and password policies",
            "Enable Oracle Database firewall for SQL injection protection",
        ],
        "references": [
            "https://www.oracle.com/security-alerts/",
        ],
    },
    "MSSQL exposed -- check auth and patches": {
        "description": "SQL Server has had critical vulnerabilities and is targeted by ransomware groups.",
        "solutions": [
            "APPLY latest SQL Server cumulative updates",
            "Use Windows Authentication instead of SQL Authentication when possible",
            "Enable encryption for connections (Force Protocol Encryption)",
            "Restrict sa account and use least-privilege app accounts",
            "Enable SQL Server Audit for security events",
        ],
        "references": [
            "https://docs.microsoft.com/en-us/sql/database-engine/configure-windows/configure-windows-firewall-for-database-engine-access",
        ],
    },
    "CouchDB exposed -- check auth": {
        "description": "CouchDB before 2.x had no authentication by default for admin party.",
        "solutions": [
            "Set admin user immediately on first setup",
            "Enable per-database user authentication",
            "Configure CouchDB behind reverse proxy with TLS",
            "Keep CouchDB updated to latest version (3.x recommended)",
        ],
        "references": [
            "https://docs.couchdb.org/en/stable/config/auth.html",
        ],
    },
    "rsync exposed -- verify auth module config": {
        "description": "rsync modules without auth or with weak secrets allow file access.",
        "solutions": [
            "Enable 'auth users' and 'secrets file' for all modules",
            "Set chmod 600 on rsync secrets file",
            "Restrict rsync to specific source IPs via hosts allow",
            "Use SSH tunnel or VPN instead of rsync daemon for remote sync",
        ],
        "references": [
            "https://download.samba.org/pub/rsync/rsyncd.conf.html",
        ],
    },
    "TFTP exposed -- no auth, file read/write": {
        "description": "TFTP has no authentication and can be used for file transfer/abuse.",
        "solutions": [
            "DISABLE TFTP if not absolutely required",
            "If needed: restrict to specific IP ranges only",
            "Do NOT expose TFTP to internet -- internal PXE/boot only",
            "Monitor TFTP logs for unauthorized access attempts",
        ],
        "references": [
            "https://tools.ietf.org/html/rfc1350",
        ],
    },
    "NTP exposed -- amplification risk": {
        "description": "NTP monlist command can be used for large amplification DDoS attacks.",
        "solutions": [
            "Disable monlist: disable monitor in ntp.conf",
            "Upgrade to ntpd 4.2.7p26+ or use chrony",
            "Restrict NTP queries to internal networks",
            "Rate-limit responses at firewall level",
        ],
        "references": [
            "https://support.ntp.org/bin/view/Support/SecurityNotice",
            "https://nvd.nist.gov/vuln/detail/CVE-2013-5211",
        ],
    },
    "PPTP VPN -- known crypto weaknesses": {
        "description": "PPTP uses MS-CHAPv2 which has been cryptographically broken.",
        "solutions": [
            "MIGRATE to OpenVPN, WireGuard, or IPsec/IKEv2",
            "Disable PPTP server entirely",
            "If temporarily needed: use extremely strong passwords + cert auth",
        ],
        "references": [
            "https://tools.ietf.org/html/rfc2637",
            "https://www.cloudcracker.com/blog/2012/07/29/cracking-ms-chap-v2/",
        ],
    },
    "SOCKS proxy exposed -- check auth": {
        "description": "Open SOCKS proxy can be abused for spam, abuse, and anonymization.",
        "solutions": [
            "Enable username/password authentication on SOCKS proxy",
            "Restrict access to specific source IP ranges",
            "Monitor proxy logs for abuse patterns",
            "Consider replacing with authenticated VPN access",
        ],
        "references": [
            "https://tools.ietf.org/html/rfc1928",
        ],
    },
}

# ══════════════════════════════════════════════════════════════════════════════
#  DYNAMIC PORT-BASED SECURITY ADVICE
#  Provides custom hardening guidance for ANY open port detected
# ══════════════════════════════════════════════════════════════════════════════
PORT_SECURITY_ADVICE: Dict[int, Dict] = {
    21: {
        "risk": "FTP transmits all credentials and data in plaintext",
        "solutions": [
            "MIGRATE to SFTP (SSH File Transfer Protocol) or FTPS",
            "If FTP required: enforce FTPS with TLS 1.2+",
            "Restrict access via firewall to trusted IP ranges",
            "Disable anonymous login: anonymous_enable=NO",
            "Chroot jail users to their home directories",
        ],
        "references": [
            "https://tools.ietf.org/html/rfc4217",
            "https://wiki.filezilla-project.org/FTPS",
        ],
    },
    22: {
        "risk": "SSH is a high-value target for brute-force attacks",
        "solutions": [
            "Disable password authentication: PasswordAuthentication no",
            "Use key-based auth only with ed25519 or RSA 4096+",
            "Change default port (obscurity + log noise reduction)",
            "Install fail2ban or equivalent brute-force protection",
            "Restrict AllowUsers / AllowGroups to required accounts",
            "Disable root login: PermitRootLogin no",
            "Use AllowUsers directive to limit accessible accounts",
        ],
        "references": [
            "https://www.ssh-audit.com/",
            "https://wiki.centos.org/HowTos/Network/SecuringSSH",
        ],
    },
    23: {
        "risk": "Telnet sends all data including passwords in cleartext",
        "solutions": [
            "DISABLE Telnet service immediately",
            "REPLACE with SSH for all remote administration",
            "Block port 23 at perimeter and host firewall",
            "Audit scripts/configs for hardcoded telnet credentials",
        ],
        "references": [
            "https://tools.ietf.org/html/rfc854",
            "https://www.ssh.com/ssh/protocol/",
        ],
    },
    25: {
        "risk": "Open SMTP can be abused for spam relay if not hardened",
        "solutions": [
            "Enable SMTP AUTH and TLS (STARTTLS)",
            "Configure SPF, DKIM, and DMARC DNS records",
            "Implement rate limiting to prevent abuse",
            "Use SMTP banner that does not reveal version info",
            "Verify open relay status: test with mail-tester.com",
        ],
        "references": [
            "https://www.dmarcanalyzer.com/how-to-implement-dmarc/",
            "https://mxtoolbox.com/SMTPTest.aspx",
        ],
    },
    53: {
        "risk": "Open DNS can be used for amplification DDoS attacks",
        "solutions": [
            "Restrict recursive queries to internal networks only",
            "Enable DNSSEC validation",
            "Monitor query logs for suspicious patterns",
            "Rate-limit responses to prevent amplification",
        ],
        "references": [
            "https://www.us-cert.gov/ncas/alerts/TA13-088A",
            "https://www.cisa.gov/news-events/cybersecurity-advisories",
        ],
    },
    80: {
        "risk": "HTTP traffic is unencrypted -- susceptible to MITM attacks",
        "solutions": [
            "REDIRECT all HTTP to HTTPS (301 redirect)",
            "Install valid SSL/TLS certificate (Let's Encrypt free)",
            "Enable HSTS header after HTTPS is confirmed working",
            "Remove default pages and server banners",
            "Implement Web Application Firewall (ModSecurity / OWASP CRS)",
        ],
        "references": [
            "https://letsencrypt.org/getting-started/",
            "https://cheatsheetseries.owasp.org/cheatsheets/HTTP_Strict_Transport_Security_Cheat_Sheet.html",
        ],
    },
    110: {
        "risk": "POP3 without encryption exposes email credentials",
        "solutions": [
            "MIGRATE to POP3S (port 995) with TLS",
            "Disable plain-text POP3 if not required",
            "Enforce strong password policies",
        ],
        "references": [
            "https://datatracker.ietf.org/doc/html/rfc8314",
        ],
    },
    135: {
        "risk": "MSRPC can be used for lateral movement and enumeration",
        "solutions": [
            "BLOCK port 135 at perimeter firewall (internet-facing)",
            "Enable Windows Firewall with RPC filter",
            "Disable DCOM if not needed: HKEY_LOCAL_MACHINE\\Software\\Microsoft\\Ole\\EnableDCOM = N",
            "Apply principle of least privilege for RPC endpoints",
        ],
        "references": [
            "https://docs.microsoft.com/en-us/windows/security/threat-protection/windows-firewall/create-an-inbound-icmp-rule",
        ],
    },
    139: {
        "risk": "NetBIOS Session Service exposes file/print sharing info",
        "solutions": [
            "DISABLE NetBIOS over TCP/IP if not needed",
            "Block ports 139 and 445 from internet access",
            "Use Windows Firewall to restrict SMB to trusted hosts",
            "Disable SMBv1 protocol entirely",
        ],
        "references": [
            "https://docs.microsoft.com/en-us/windows-server/storage/file-server/smb-security",
        ],
    },
    143: {
        "risk": "IMAP without encryption exposes email credentials",
        "solutions": [
            "MIGRATE to IMAPS (port 993) with TLS",
            "Disable plain-text IMAP if not required",
            "Enable certificate-based authentication if available",
        ],
        "references": [
            "https://datatracker.ietf.org/doc/html/rfc8314",
        ],
    },
    161: {
        "risk": "SNMP default communities (public/private) expose system info",
        "solutions": [
            "CHANGE default community strings to strong, unique values",
            "Use SNMPv3 with authentication and encryption",
            "Disable SNMPv1/v2c if possible",
            "Restrict SNMP access via firewall to monitoring hosts only",
            "Remove write access if read-only is sufficient",
        ],
        "references": [
            "https://www.cisa.gov/news-events/alerts/2002/02/12/snmp-vulnerabilities",
            "https://nvd.nist.gov/vuln/detail/CVE-2017-6744",
        ],
    },
    389: {
        "risk": "LDAP without TLS exposes directory data and credentials",
        "solutions": [
            "ENABLE LDAPS (port 636) with valid certificate",
            "Configure StartTLS for LDAP (port 389)",
            "Restrict LDAP access to internal/VPN networks",
            "Implement LDAP bind policy and account lockout",
            "Audit LDAP queries for data exfiltration",
        ],
        "references": [
            "https://docs.microsoft.com/en-us/troubleshoot/windows-server/identity/enable-ldap-over-ssl",
        ],
    },
    443: {
        "risk": "HTTPS is generally safe but TLS configuration may be weak",
        "solutions": [
            "Disable TLS 1.0 and 1.1 -- use TLS 1.2 minimum (1.3 preferred)",
            "Disable weak ciphers: RC4, 3DES, DES, MD5, SHA1",
            "Enable HSTS with includeSubDomains and preload",
            "Use Qualys SSL Labs test to verify A+ rating",
            "Implement Content Security Policy (CSP) header",
            "Enable certificate pinning for mobile/API clients",
        ],
        "references": [
            "https://www.ssllabs.com/ssltest/",
            "https://mozilla.github.io/server-side-tls/ssl-config-generator/",
        ],
    },
    445: {
        "risk": "SMB exposed to internet is a major attack vector (WannaCry, etc)",
        "solutions": [
            "BLOCK port 445 at ALL perimeter firewalls",
            "DISABLE SMBv1 via PowerShell or Group Policy",
            "Enable SMB signing: RequireSecuritySignature = 1",
            "Apply MS17-010 and all cumulative Windows updates",
            "Use VPN for remote SMB access -- never expose to internet",
        ],
        "references": [
            "https://docs.microsoft.com/en-us/windows-server/storage/file-server/smb-security",
            "https://www.cisa.gov/news-events/alerts/2017/05/16 smb-v1-vulnerability",
        ],
    },
    3306: {
        "risk": "MySQL exposed to internet is a common data breach vector",
        "solutions": [
            "BIND to localhost (127.0.0.1) if no remote access needed",
            "If remote needed: restrict via firewall to app servers only",
            "Create dedicated app-user with minimal privileges (not root)",
            "Enable SSL/TLS for all client connections",
            "Disable LOAD_FILE and other dangerous functions for app users",
            "Keep MySQL updated to latest stable version",
        ],
        "references": [
            "https://dev.mysql.com/doc/refman/8.0/en/security-guidelines.html",
            "https://dev.mysql.com/doc/refman/8.0/en/using-encrypted-connections.html",
        ],
    },
    3389: {
        "risk": "RDP exposed to internet is a primary ransomware entry point",
        "solutions": [
            "BLOCK RDP port 3389 at perimeter firewall -- use VPN only",
            "Enable Network Level Authentication (NLA) -- required",
            "Apply all Windows updates (BlueKeep CVE-2019-0708)",
            "Change default RDP port (obscurity + reduce brute-force)",
            "Implement account lockout policy for failed RDP attempts",
            "Use Remote Desktop Gateway or bastion host for remote access",
            "Enable multi-factor authentication (MFA) for RDP",
        ],
        "references": [
            "https://docs.microsoft.com/en-us/windows-server/remote/remote-desktop-services/rds-plan-cia",
            "https://www.cisa.gov/news-events/alerts/2019/06/04/bluekeep-vulnerability",
        ],
    },
    5432: {
        "risk": "PostgreSQL exposed to internet risks unauthorized data access",
        "solutions": [
            "Set listen_addresses = 'localhost' in postgresql.conf",
            "Use pg_hba.conf to restrict by IP and enforce md5/scram-sha-256",
            "Enable SSL: ssl = on with valid server certificate",
            "Keep PostgreSQL updated to supported version",
            "Use row-level security (RLS) for multi-tenant data",
        ],
        "references": [
            "https://www.postgresql.org/docs/current/auth-pg-hba-conf.html",
            "https://www.postgresql.org/docs/current/ssl-tcp.html",
        ],
    },
    5900: {
        "risk": "VNC without authentication or weak password is easily compromised",
        "solutions": [
            "Set a strong VNC password (8+ chars, mixed case + symbols)",
            "Use VNC over SSH tunnel instead of direct exposure",
            "Configure VNC to accept connections from localhost only",
            "Consider replacing VNC with RDP + VPN or SSH X11 forwarding",
        ],
        "references": [
            "https://help.ubuntu.com/community/VNC/Security",
        ],
    },
    6379: {
        "risk": "Redis has no authentication by default -- full data access",
        "solutions": [
            "Set requirepass with strong password in redis.conf",
            "Enable protected-mode yes (Redis 3.2+)",
            "BIND to 127.0.0.1 if only local access needed",
            "Use Redis ACLs (v6.0+) for granular user permissions",
            "Rename or disable dangerous commands: FLUSHALL, CONFIG, DEBUG",
            "Enable TLS if Redis version supports it",
        ],
        "references": [
            "https://redis.io/docs/manual/security/",
            "https://redis.io/docs/manual/acl/",
        ],
    },
    8080: {
        "risk": "HTTP alternate port often used for proxies, management interfaces",
        "solutions": [
            "If proxy: restrict access to internal networks only",
            "If app server: apply same hardening as port 80/443",
            "Disable default admin pages and change default credentials",
            "Implement authentication for all management interfaces",
        ],
        "references": [
            "https://owasp.org/www-project-web-security-testing-guide/",
        ],
    },
    8443: {
        "risk": "HTTPS alternate port -- verify TLS configuration is strong",
        "solutions": [
            "Apply same TLS hardening as port 443 (TLS 1.2+, strong ciphers)",
            "Do not use self-signed certificates in production",
            "Implement certificate validation and HSTS",
        ],
        "references": [
            "https://www.ssllabs.com/ssltest/",
        ],
    },
    9200: {
        "risk": "Elasticsearch without auth exposes ALL indices and data",
        "solutions": [
            "ENABLE X-Pack security (free in ES 6.8+ / 7.x)",
            "Configure built-in elastic user and roles",
            "Enable TLS/SSL for HTTP and transport layers",
            "Bind to localhost or internal network -- never internet",
            "Enable audit logging for security events",
        ],
        "references": [
            "https://www.elastic.co/guide/en/elasticsearch/reference/current/configuring-security.html",
        ],
    },
    27017: {
        "risk": "MongoDB often deployed without authentication enabled",
        "solutions": [
            "Enable authentication: --auth or security.authorization: enabled",
            "Create admin user with SCRAM-SHA-256 or x.509",
            "Enable TLS/SSL for all connections",
            "Bind to localhost if only local access needed",
            "Enable audit logging (MongoDB Enterprise or Percona)",
            "Block port 27017 at firewall from internet",
        ],
        "references": [
            "https://docs.mongodb.com/manual/security/",
            "https://docs.mongodb.com/manual/core/authentication/",
        ],
    },
    69: {
        "risk": "TFTP has no authentication -- files can be read/written by anyone",
        "solutions": [
            "DISABLE TFTP unless absolutely required for PXE/boot",
            "If required: restrict to specific IP ranges (PXE server subnet)",
            "Never expose TFTP to internet -- internal use only",
            "Monitor TFTP logs for unauthorized file transfers",
        ],
        "references": [
            "https://tools.ietf.org/html/rfc1350",
        ],
    },
    1080: {
        "risk": "Open SOCKS proxy can be abused for spam, abuse, and anonymization",
        "solutions": [
            "Enable username/password authentication on SOCKS proxy",
            "Restrict access to specific source IP ranges",
            "Monitor proxy logs for abuse patterns",
            "Consider replacing with authenticated VPN access",
        ],
        "references": [
            "https://tools.ietf.org/html/rfc1928",
        ],
    },
    1194: {
        "risk": "OpenVPN with weak TLS config or outdated version can be compromised",
        "solutions": [
            "Use TLS 1.2+ with strong cipher suites (AES-256-GCM, ChaCha20-Poly1305)",
            "Enable tls-auth or tls-crypt for DoS protection",
            "Use strong RSA (4096+) or ECC certificates",
            "Keep OpenVPN updated to latest version",
            "Enable certificate revocation list (CRL) or OCSP",
        ],
        "references": [
            "https://openvpn.net/community-resources/hardening-openvpn-security/",
        ],
    },
    1521: {
        "risk": "Oracle DB listener exposed -- targeted by ransomware groups",
        "solutions": [
            "Apply latest Oracle Critical Patch Updates (CPU)",
            "Enable Oracle Database Vault and audit policies",
            "Restrict listener to specific IPs/interfaces",
            "Use strong passwords and password policies",
            "Enable Oracle Database firewall for SQL injection protection",
        ],
        "references": [
            "https://www.oracle.com/security-alerts/",
        ],
    },
    1723: {
        "risk": "PPTP uses MS-CHAPv2 which has been cryptographically broken",
        "solutions": [
            "MIGRATE to OpenVPN, WireGuard, or IPsec/IKEv2 immediately",
            "Disable PPTP server entirely",
            "If temporarily needed: use extremely strong passwords",
        ],
        "references": [
            "https://www.cloudcracker.com/blog/2012/07/29/cracking-ms-chap-v2/",
        ],
    },
    179: {
        "risk": "BGP without MD5 auth or filtering is vulnerable to route hijacking",
        "solutions": [
            "Enable TCP MD5 signature for BGP sessions",
            "Implement prefix filtering and RPKI validation",
            "Use BGPsec where available",
            "Monitor BGP advertisements for anomalies",
        ],
        "references": [
            "https://www.cisco.com/c/en/us/support/docs/ip/border-gateway-protocol-bgp/13653-22.html",
        ],
    },
    2049: {
        "risk": "NFS exports with no_root_squash allow remote root file access",
        "solutions": [
            "Use root_squash in /etc/exports (verify it is enabled)",
            "Restrict NFS exports to specific IP ranges only",
            "Use NFSv4 with Kerberos for strong authentication",
            "Disable NFSv2 and NFSv3 if possible",
            "Block port 2049 from internet access",
        ],
        "references": [
            "https://wiki.debian.org/NFS",
        ],
    },
    1433: {
        "risk": "MSSQL exposed to internet is targeted by ransomware groups",
        "solutions": [
            "Apply latest SQL Server cumulative updates",
            "Use Windows Authentication instead of SQL Auth when possible",
            "Enable encryption for connections (Force Protocol Encryption)",
            "Restrict sa account and use least-privilege app accounts",
            "Enable SQL Server Audit for security events",
        ],
        "references": [
            "https://docs.microsoft.com/en-us/sql/database-engine/configure-windows/configure-windows-firewall-for-database-engine-access",
        ],
    },
    873: {
        "risk": "rsync modules without auth allow file read/write access",
        "solutions": [
            "Enable 'auth users' and 'secrets file' for all modules",
            "Set chmod 600 on rsync secrets file",
            "Restrict rsync to specific source IPs via hosts allow",
            "Use SSH tunnel or VPN instead of rsync daemon for remote sync",
        ],
        "references": [
            "https://download.samba.org/pub/rsync/rsyncd.conf.html",
        ],
    },
    5984: {
        "risk": "CouchDB admin party mode allows unauthenticated admin access",
        "solutions": [
            "Set admin user immediately on first setup",
            "Enable per-database user authentication",
            "Configure CouchDB behind reverse proxy with TLS",
            "Keep CouchDB updated to latest version (3.x recommended)",
        ],
        "references": [
            "https://docs.couchdb.org/en/stable/config/auth.html",
        ],
    },
    50070: {
        "risk": "Hadoop NameNode web UI has no auth by default",
        "solutions": [
            "Enable Kerberos authentication for Hadoop cluster",
            "Configure HTTP SPNEGO for web UIs",
            "Restrict NameNode/DataNode web UIs to internal networks",
            "Enable audit logging for all access",
        ],
        "references": [
            "https://hadoop.apache.org/docs/stable/hadoop-project-dist/hadoop-common/SecureMode.html",
        ],
    },
    50000: {
        "risk": "IBM DB2 exposed -- verify auth and latest fix packs",
        "solutions": [
            "Apply latest IBM DB2 security fix packs",
            "Enable database encryption (AES)",
            "Use strong authentication (Kerberos or LDAP)",
            "Restrict DB2 ports to application servers only",
        ],
        "references": [
            "https://www.ibm.com/support/knowledgecenter/SSEPGG",
        ],
    },
}

# ══════════════════════════════════════════════════════════════════════════════
#  WEB RECON VULNERABILITY REMEDIATION
# ══════════════════════════════════════════════════════════════════════════════
WEB_VULN_REMEDIATION: Dict[str, Dict] = {
    "Missing HSTS (HTTP Strict Transport Security)": {
        "description": "Without HSTS, browsers may connect via HTTP making users vulnerable to SSL stripping attacks.",
        "solutions": [
            "Add header: Strict-Transport-Security: max-age=31536000; includeSubDomains; preload",
            "Register for HSTS preload list: hstspreload.org",
            "Ensure all subdomains serve HTTPS before adding includeSubDomains",
        ],
        "references": [
            "https://cheatsheetseries.owasp.org/cheatsheets/HTTP_Strict_Transport_Security_Cheat_Sheet.html",
            "https://hstspreload.org/",
        ],
    },
    "Missing X-Frame-Options  -> clickjacking risk": {
        "description": "Your site can be embedded in malicious frames, enabling clickjacking attacks.",
        "solutions": [
            "Add header: X-Frame-Options: DENY (or SAMEORIGIN if framing needed)",
            "Modern alternative: Content-Security-Policy: frame-ancestors 'none'",
            "Test with clickjacking test tools",
        ],
        "references": [
            "https://cheatsheetseries.owasp.org/cheatsheets/Clickjacking_Defense_Cheat_Sheet.html",
        ],
    },
    "Missing X-Content-Type-Options": {
        "description": "Browser may MIME-sniff responses, leading to XSS via uploaded files.",
        "solutions": [
            "Add header: X-Content-Type-Options: nosniff",
            "Ensure all uploaded files are served with correct Content-Type",
        ],
        "references": [
            "https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/X-Content-Type-Options",
        ],
    },
    "Missing Content-Security-Policy (CSP)": {
        "description": "Without CSP, XSS attacks have fewer barriers and data exfiltration is easier.",
        "solutions": [
            "Start with: Content-Security-Policy: default-src 'self'",
            "Add script-src with nonce or hash for inline scripts",
            "Use report-uri or report-to for violation monitoring",
            "Use CSP evaluator to test policy: csp-evaluator.withgoogle.com",
        ],
        "references": [
            "https://csp-evaluator.withgoogle.com/",
            "https://cheatsheetseries.owasp.org/cheatsheets/Content_Security_Policy_Cheat_Sheet.html",
        ],
    },
    "Missing Referrer-Policy": {
        "description": "Sensitive URL parameters and tokens may leak to third-party sites via Referer header.",
        "solutions": [
            "Add header: Referrer-Policy: strict-origin-when-cross-origin",
            "For maximum privacy: Referrer-Policy: no-referrer",
        ],
        "references": [
            "https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Referrer-Policy",
        ],
    },
    "Missing Permissions-Policy": {
        "description": "Browser features (camera, geolocation, microphone) may be abused by embedded content.",
        "solutions": [
            "Add header: Permissions-Policy: geolocation=(), camera=(), microphone=()",
            "Allow only features your application actually uses",
        ],
        "references": [
            "https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Permissions-Policy",
        ],
    },
    "Server version exposed": {
        "description": "Revealing server version helps attackers target known vulnerabilities.",
        "solutions": [
            "Remove Server header or set to generic value",
            "Apache: ServerTokens Prod, ServerSignature Off",
            "Nginx: server_tokens off;",
            "IIS: use URLRewrite to strip headers",
        ],
        "references": [
            "https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/01-Information_Gathering/",
        ],
    },
    "Technology exposed via X-Powered-By": {
        "description": "X-Powered-By reveals underlying technology stack to attackers.",
        "solutions": [
            "Remove X-Powered-By header entirely",
            "PHP: expose_php = Off in php.ini",
            "ASP.NET: <httpRuntime enableVersionHeader=\"false\" />",
        ],
        "references": [
            "https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/01-Information_Gathering/",
        ],
    },
}
_SEV_ORDER = ["CRITICAL","HIGH","MEDIUM","LOW"]
_SEV_CLR   = {"CRITICAL": 91, "HIGH": 93, "MEDIUM": 96, "LOW": 2}

# ══════════════════════════════════════════════════════════════════════════════
#  LIVE CVE LOOKUP (NVD API)
# ══════════════════════════════════════════════════════════════════════════════
_NVD_CACHE: Dict[str, List[Dict]] = {}

def _extract_nvd_keyword(desc: str, service: str) -> str:
    """Build a keyword for NVD search from a vuln description."""
    # Prefer explicit CVE mentions
    m = re.search(r'CVE-\d{4}-\d+', desc, re.I)
    if m:
        return m.group(0).upper()
    # Strip generic text; keep service + version if present
    kw = desc.split("--")[0].split("(")[0].strip()
    kw = re.sub(r'(exposed|open|detected|at risk|potential|critical|high|medium|low)', '', kw, flags=re.I)
    return kw.strip() or service

def fetch_nvd_cves(keyword: str, max_results: int = 3, timeout: float = 12) -> List[Dict]:
    """Query NVD API for CVEs matching keyword. Returns list of dicts."""
    global _NVD_CACHE
    kw = keyword.strip()
    if not kw:
        return []
    if kw in _NVD_CACHE:
        return _NVD_CACHE[kw]
    url = ("https://services.nvd.nist.gov/rest/json/cves/2.0"
           f"?keywordSearch={kw.replace(' ', '%20')}&resultsPerPage={max_results}")
    try:
        req = Request(url, headers={
            "User-Agent": "pyxmap/3.0 (educational scanner; no abuse)",
            "Accept": "application/json",
        })
        with urlopen(req, timeout=timeout) as resp:
            data = json.loads(resp.read().decode("utf-8", errors="replace"))
        cves = []
        for item in data.get("vulnerabilities", [])[:max_results]:
            cve = item.get("cve", {})
            cve_id = cve.get("id", "N/A")
            desc_en = ""
            for d in cve.get("descriptions", []):
                if d.get("lang") == "en":
                    desc_en = d.get("value", "")
                    break
            metrics = cve.get("metrics", {})
            cvss = metrics.get("cvssMetricV31", metrics.get("cvssMetricV30", [{}]))[0]
            score = cvss.get("cvssData", {}).get("baseScore", "N/A") if cvss else "N/A"
            severity = cvss.get("cvssData", {}).get("baseSeverity", "N/A") if cvss else "N/A"
            refs = [r.get("url", "") for r in cve.get("references", [])[:3]]
            cves.append({
                "id": cve_id,
                "description": desc_en[:280],
                "score": score,
                "severity": severity,
                "references": refs,
            })
        _NVD_CACHE[kw] = cves
        return cves
    except HTTPError as e:
        _NVD_CACHE[kw] = [{"error": f"NVD HTTP {e.code}"}]
        return _NVD_CACHE[kw]
    except Exception as e:
        _NVD_CACHE[kw] = [{"error": str(e)[:60]}]
        return _NVD_CACHE[kw]

def _print_remediation_block(title: str, desc: str, solutions: List[str],
                              references: List[str], sev_color=None):
    color = sev_color or yellow
    print(f"\n  {color('▶ ' + title)}")
    print(f"  {dim('Risk:')} {desc}")
    print(f"\n  {bold('Suggested Solutions:')}")
    for sol in solutions:
        print(f"    {green('✓')} {sol}")
    print(f"\n  {bold('Reference Links:')}")
    for ref in references:
        print(f"    {cyan('→')} {ref}")
    print("  " + "-"*72)


def check_vulns(hosts: List[HostResult], live_cve: bool = False):
    findings = []
    seen = set()
    service_map = {}
    for host in hosts:
        if host.state != "up": continue
        for p in host.ports:
            service_map[p.port] = p.service
            bl = (p.version + " " + p.banner).lower()
            for key, pat, desc, sev in VULN_PATTERNS:
                hit = (key.isdigit() and str(p.port) == key) or \
                      (not key.isdigit() and key in bl)
                if hit and (not pat or pat in bl):
                    sig = (host.ip, p.port, sev, desc)
                    if sig not in seen:
                        seen.add(sig)
                        findings.append(sig)
    if not findings:
        print(green("\n  [+] No obvious vulnerability indicators found.\n"))
    else:
        print(f"  {dim('Ms. Khushi is checking vulnerability indicators ...')}")
        sev_counts = {k: 0 for k in _SEV_ORDER}
        for _, _, sev, _ in findings:
            if sev in sev_counts:
                sev_counts[sev] += 1
        print(f"  {dim('Severity Summary:')} "
              f"{red('CRITICAL=' + str(sev_counts['CRITICAL']))}  "
              f"{yellow('HIGH=' + str(sev_counts['HIGH']))}  "
              f"{cyan('MEDIUM=' + str(sev_counts['MEDIUM']))}")
        print(f"\n  {bold('Vulnerability Indicators')}")
        print("  " + "-"*72)
        print(f"  {'HOST'.ljust(18)} {'PORT'.ljust(8)} {'SEVERITY'.ljust(10)} DESCRIPTION")
        print("  " + "-"*72)
        for ip, port, sev, desc in sorted(findings, key=lambda x: _SEV_ORDER.index(x[2])):
            print(f"  {ip.ljust(18)} {str(port).ljust(8)} "
                  f"{_c(sev.ljust(10), _SEV_CLR.get(sev,0))} {desc}")
        print()

        # Detailed vulnerability-specific remediation
        print(f"  {neon('[ KNOWN VULNERABILITY REMEDIATION ]')}")
        print("  " + "="*72)
        unique_vulns = sorted(set(desc for _, _, _, desc in findings))
        for desc in unique_vulns:
            remediation = VULN_REMEDIATION.get(desc)
            if remediation:
                sev = next((s for _, _, s, d in findings if d == desc), "MEDIUM")
                sev_color = red if sev == "CRITICAL" else (yellow if sev == "HIGH" else cyan)
                _print_remediation_block(
                    desc, remediation['description'],
                    remediation['solutions'], remediation['references'],
                    sev_color=sev_color)
        print()

        # ── LIVE CVE LOOKUP VIA NVD API ─────────────────────────────────
        if live_cve:
            print(f"  {cyan('[ LIVE CVE LOOKUP -- NVD National Vulnerability Database ]')}")
            print("  " + "="*72)
            for desc in unique_vulns:
                kw = _extract_nvd_keyword(desc, service_map.get(
                    next((p for _, p, _, d in findings if d == desc), 0), ""))
                if not kw:
                    continue
                print(f"\n  {dim('Querying NVD for:')} {kw} ...", end="", flush=True)
                cves = fetch_nvd_cves(kw, max_results=3)
                if not cves:
                    print(f"  {dim('no results')}")
                    continue
                first_err = next((c for c in cves if "error" in c), None)
                if first_err:
                    print(f"  {red(first_err['error'])}")
                    continue
                print(f"  {green(str(len(cves)) + ' record(s) found')}")
                for c in cves:
                    sev_score = c.get("severity", "N/A")
                    color_fn = red if sev_score == "CRITICAL" else (yellow if sev_score == "HIGH" else dim)
                    print(f"\n    {color_fn(c['id'])}  (CVSS: {c.get('score', 'N/A')}  {sev_score})")
                    print(f"    {dim(c.get('description', 'No description.'))}")
                    for ref in c.get("references", []):
                        print(f"    {cyan('→')} {ref}")
            print()

    # ── DYNAMIC PER-PORT HARDENING ADVICE ────────────────────────────
    # Show security advice for EVERY open port, even if no CVE match
    open_ports_by_host: Dict[str, List[PortResult]] = {}
    for host in hosts:
        if host.state != "up": continue
        open_ports_by_host[host.ip] = [p for p in host.ports if p.state == "open"]

    advice_ports = set()
    for ports in open_ports_by_host.values():
        for p in ports:
            if p.port in PORT_SECURITY_ADVICE:
                advice_ports.add(p.port)

    if advice_ports:
        print(f"  {amber('[ PORT HARDENING RECOMMENDATIONS ]')}")
        print("  " + "="*72)
        for port in sorted(advice_ports):
            advice = PORT_SECURITY_ADVICE[port]
            svc = SERVICE_DB.get(port, ("unknown", ""))[0]
            _print_remediation_block(
                f"Port {port}/{svc}", advice['risk'],
                advice['solutions'], advice['references'],
                sev_color=yellow)
        print()


def check_web_vulns(r: WebReconResult):
    """Display detailed remediation for web recon security issues."""
    if not r.security_issues and not r.open_dirs:
        print(green("\n  [+] No obvious web security issues found.\n"))
        return

    print(f"\n  {amber('[ WEB SECURITY REMEDIATION ]')}")
    print("  " + "="*72)

    # Security header issues
    if r.security_issues:
        print(f"\n  {yellow('▶ Security Header Issues')}  ({len(r.security_issues)} found)")
        print("  " + "-"*72)
        for issue in r.security_issues:
            # Try exact match first, then prefix match for dynamic text
            remediation = WEB_VULN_REMEDIATION.get(issue)
            matched_key = issue
            if not remediation:
                for key in WEB_VULN_REMEDIATION:
                    if issue.startswith(key) or key in issue:
                        remediation = WEB_VULN_REMEDIATION[key]
                        matched_key = key
                        break
            if remediation:
                print(f"\n  {red('!!')} {issue}")
                print(f"  {dim('Impact:')} {remediation['description']}")
                print(f"\n  {bold('Fix Steps:')}")
                for sol in remediation['solutions']:
                    print(f"    {green('✓')} {sol}")
                print(f"\n  {bold('References:')}")
                for ref in remediation['references']:
                    print(f"    {cyan('→')} {ref}")
            else:
                print(f"\n  {yellow('!')} {issue}")
                print(f"    {dim('No specific remediation guide available.')}")
        print("  " + "-"*72)

    # Exposed paths
    if r.open_dirs:
        print(f"\n  {yellow('▶ Accessible / Exposed Paths')}  ({len(r.open_dirs)} found)")
        print("  " + "-"*72)
        for path in r.open_dirs:
            print(f"  {red('>>')} {path}")
        print(f"\n  {bold('General Recommendations:')}")
        print(f"    {green('✓')} Remove or restrict access to admin panels and config files")
        print(f"    {green('✓')} Implement IP whitelisting for management interfaces")
        print(f"    {green('✓')} Use strong authentication (MFA) for all admin endpoints")
        print(f"    {green('✓')} Move sensitive endpoints to VPN-only or internal networks")
        print(f"    {green('✓')} Disable directory listing in web server config")
        print("  " + "-"*72)
    print()

# ══════════════════════════════════════════════════════════════════════════════
#  FILE EXPORT  (always UTF-8; ANSI codes stripped for txt files)
# ══════════════════════════════════════════════════════════════════════════════
def export_txt(results: List[HostResult], path: str):
    with open(path, "w", encoding="utf-8") as f:
        f.write("pyxmap Scan Report\n")
        f.write(f"Generated: {datetime.now()}\n")
        f.write("Developed by Ms. Khushi, a Senior Developer and Professional Hacker\n\n")
        for h in results:
            f.write(strip_ansi(render_host(h, verbose=True)) + "\n")
    print(green(f"  [+] Saved -> {path}"))

def export_web_txt(r: WebReconResult, path: str):
    with open(path, "w", encoding="utf-8") as f:
        f.write("pyxmap Web Recon Report\n")
        f.write(f"Generated: {datetime.now()}\n")
        f.write("Developed by Ms. Khushi, a Senior Developer and Professional Hacker\n\n")
        f.write(strip_ansi(render_web_recon(r)))
    print(green(f"  [+] Saved -> {path}"))

def export_json(results: List[HostResult], path: str):
    data = [{"ip":h.ip,"hostname":h.hostname,"state":h.state,
             "latency_ms":h.latency_ms,"os_guess":h.os_guess,
             "os_confidence":h.os_confidence,"ttl":h.ttl,
             "ports":[{"port":p.port,"protocol":p.protocol,"state":p.state,
                       "service":p.service,"version":p.version}
                      for p in h.ports]}
            for h in results]
    with open(path, "w", encoding="utf-8") as f:
        json.dump({
            "scan_time": datetime.now().isoformat(),
            "credit": {
                "developed_by": "Ms. Khushi",
                "role": "Senior Developer",
                "specialization": "Professional Hacker"
            },
            "hosts": data
        }, f, indent=2)
    print(green(f"  [+] Saved -> {path}"))

def export_xml(results: List[HostResult], path: str):
    root_el = ET.Element("pyxmaprun", start=datetime.now().isoformat(), version="3.0")
    ET.SubElement(root_el, "credit",
                  developed_by="Ms. Khushi",
                  role="Senior Developer",
                  specialization="Professional Hacker")
    for h in results:
        hel = ET.SubElement(root_el,"host",
                            addr=h.ip, hostname=h.hostname, state=h.state,
                            latency_ms=str(round(h.latency_ms,2)),
                            os=h.os_guess, os_conf=str(h.os_confidence), ttl=str(h.ttl))
        pel = ET.SubElement(hel,"ports")
        for p in h.ports:
            ET.SubElement(pel,"port", portid=str(p.port), protocol=p.protocol,
                          state=p.state, service=p.service, version=p.version)
    tree = ET.ElementTree(root_el)
    ET.indent(tree, space="  ")
    tree.write(path, encoding="unicode", xml_declaration=True)
    print(green(f"  [+] Saved -> {path}"))

# ══════════════════════════════════════════════════════════════════════════════
#  SCAN PRESETS
# ══════════════════════════════════════════════════════════════════════════════
PRESETS = {
    "1": {"label": "Quick Scan             (top 1000 ports, no banner)",
          "ports": TOP_1000_PORTS, "banners": False, "threads": 300, "timeout": 0.7},
    "2": {"label": "Service + Version       (top 1000 ports + banner grab)",
          "ports": TOP_1000_PORTS, "banners": True,  "threads": 200, "timeout": 1.0},
    "3": {"label": "Full Port Scan          (all 65535 ports)",
          "ports": list(range(1, 65536)), "banners": False, "threads": 500, "timeout": 0.5},
    "4": {"label": "Full + Service Detect   (all 65535 + banner grab)",
          "ports": list(range(1, 65536)), "banners": True,  "threads": 400, "timeout": 0.8},
    "5": {"label": "Vulnerability Clues     (top 1000 + vuln heuristics + live CVE lookup)",
          "ports": TOP_1000_PORTS, "banners": True, "threads": 200, "timeout": 1.2,
          "vuln_check": True, "live_cve": True},
    "6": {"label": "OS Fingerprint          (TTL + TCP stack probe)",
          "ports": [22, 80, 135, 139, 443, 445, 3389],
          "banners": True, "threads": 50, "timeout": 2.0},
    "7": {"label": "Stealth / Slow Scan     (10 threads, long timeout)",
          "ports": TOP_1000_PORTS, "banners": True, "threads": 10, "timeout": 3.0},
    "8": {"label": "Custom Scan             (you choose everything)",
          "custom": True},
}

# ══════════════════════════════════════════════════════════════════════════════
#  INTERACTIVE MENUS
# ══════════════════════════════════════════════════════════════════════════════
def menu_mode() -> str:
    print(f"\n{neon('[ Mission Mode ]')} {dim('Select operation profile')}")
    print(f"  {amber('[1]')} Network / Port Scan    {dim('(IP, subnet, hostname)')}")
    print(f"  {amber('[2]')} Website Recon          {dim('(links, tech, security headers)')}")
    print(f"  {amber('[3]')} Website + Port Scan    {dim('(recon then host scan)')}")
    print()
    while True:
        c = input(f"  {neon('>')} Choice [1/2/3]: ").strip()
        if c in ("1","2","3"): return c
        print(red("  Enter 1, 2, or 3."))

def menu_target(mode: str) -> str:
    local_ip = find_local_ip()
    print(f"\n{neon('[ Target Acquisition ]')} {dim('Provide scope')}")
    if mode == "1":
        if local_ip:
            subnet = str(ipaddress.ip_network(f"{local_ip}/24", strict=False))
            print(f"  {amber('[A]')} Auto local subnet  ->  {cyan(subnet)}")
        print(f"  {amber('[M]')} Enter manually")
        ch = input(f"\n  {neon('>')} Choice [A/M]: ").strip().upper() or "A"
        if ch == "A" and local_ip:
            return str(ipaddress.ip_network(f"{local_ip}/24", strict=False))
        print(f"\n  {dim('Examples: 192.168.1.1 | 10.0.0.0/24 | 192.168.1.1-50 | hostname')}")
    else:
        print(f"  {dim('Examples: https://example.com | example.com | scanme.nmap.org')}")
    while True:
        t = input(f"  {neon('>')} Target: ").strip()
        if t: return t
        print(red("  Please enter a target."))

def menu_scan_type() -> dict:
    print(f"\n{neon('[ Scan Profile ]')} {dim('Pick intensity and detection depth')}")
    for k, v in PRESETS.items():
        print(f"  {amber('[' + k + ']')} {v['label']}")
    print()
    while True:
        c = input(f"  {neon('>')} Choice [1-8]: ").strip()
        if c in PRESETS:
            p = dict(PRESETS[c])
            return _build_custom() if p.get("custom") else p
        print(red("  Enter 1-8."))

def _build_custom() -> dict:
    print(f"\n{neon('[ Custom Builder ]')} {dim('Tune your operation')}")
    pi = input(f"  {neon('>')} Ports (80,443 or 1-1024 or 1-65535) [top 1000]: ").strip()
    ports   = expand_ports(pi) if pi else TOP_1000_PORTS
    banners = input(f"  {neon('>')} Grab banners? (yes/no) [yes]: ").strip().lower() != "no"
    skip    = input(f"  {neon('>')} Skip host discovery? (yes/no) [no]: ").strip().lower() == "yes"
    try:    threads = int(input(f"  {neon('>')} Threads [200]: ").strip() or "200")
    except: threads = 200
    try:    timeout = float(input(f"  {neon('>')} Timeout seconds [1.0]: ").strip() or "1.0")
    except: timeout = 1.0
    vuln = input(f"  {neon('>')} Vuln heuristics? (yes/no) [no]: ").strip().lower() == "yes"
    live_cve = False
    if vuln:
        live_cve = input(f"  {neon('>')} Live CVE lookup from NVD? (yes/no) [no]: ").strip().lower() == "yes"
    return {"label": "Custom", "ports": ports, "banners": banners,
            "skip_discovery": skip, "threads": threads,
            "timeout": timeout, "vuln_check": vuln, "live_cve": live_cve}

def menu_output() -> dict:
    print(f"\n{neon('[ Output Control ]')} {dim('Select display and export mode')}")
    verbose = input(f"  {neon('>')} Show banners? (yes/no) [no]: ").strip().lower() == "yes"
    save    = input(f"  {neon('>')} Save results? (txt / json / xml / no) [no]: ").strip().lower()
    return {"verbose": verbose, "save": save}

# ══════════════════════════════════════════════════════════════════════════════
#  PROGRESS CALLBACKS
# ══════════════════════════════════════════════════════════════════════════════
def _host_cb(done, total, ip):
    print(progress_bar(done, total, label=f"Host {done}/{total}: {ip}"),
          end="", flush=True)

_PORT_PROGRESS_T0 = 0.0
def _port_cb(done, total):
    global _PORT_PROGRESS_T0
    if done <= 1:
        _PORT_PROGRESS_T0 = time.time()
    if total > 500:
        elapsed = max(time.time() - _PORT_PROGRESS_T0, 1e-6)
        rate = done / elapsed
        remain = max(total - done, 0)
        eta = remain / rate if rate > 0 else 0.0
        label = f"Ports {done}/{total} | {rate:.1f}/s | ETA {eta:.1f}s"
        print(progress_bar(done, total, width=30, label=label), end="", flush=True)

# ══════════════════════════════════════════════════════════════════════════════
#  MAIN LOOP
# ══════════════════════════════════════════════════════════════════════════════
def run():
    print_banner()

    while True:
        mode       = menu_mode()
        target_str = menu_target(mode)

        # ── MODE 2: Website-only recon ════════════════════════════════════
        if mode == "2":
            deep = input(f"\n  {bold('Deep subdomain enumeration? (yes/no) [no]: ')}").strip().lower() == "yes"
            out  = menu_output()
            print(f"\n{bold('-- Web Recon --------------------------------------------')}")
            r = web_recon(target_str, deep=deep)
            print(render_web_recon(r))
            check_web_vulns(r)
            if out.get("save") in ("txt","json","xml"):
                ts    = datetime.now().strftime("%Y%m%d_%H%M%S")
                export_web_txt(r, f"pyxmap_web_{ts}.txt")

        # ── MODE 1 & 3: network/port scan (with optional web recon first) ══
        else:
            if mode == "3":
                print(f"\n{bold('-- Web Recon --------------------------------------------')}")
                deep  = input(f"  {bold('Deep subdomain enum? (yes/no) [no]: ')}").strip().lower() == "yes"
                web_r = web_recon(target_str, deep=deep)
                print(render_web_recon(web_r))
                check_web_vulns(web_r)
                scan_target = web_r.ip or target_str
            else:
                scan_target = target_str

            print(f"\n  {dim('Resolving ...')}", end="", flush=True)
            targets = expand_targets(scan_target)
            if not targets:
                print(red(f"\n  [!] Could not resolve '{scan_target}'."))
                continue
            suffix = (f" ... {cyan(targets[-1])}" if len(targets) > 1 else "")
            print(f"\r  {green('[+]')} {cyan(len(targets))} host(s)  "
                  f"({cyan(targets[0])}{suffix})")

            preset = menu_scan_type()
            out    = menu_output()

            print(f"\n{neon('[ Operation Plan ]')} {dim('Review before execution')}")
            print(f"  Target  : {cyan(scan_target)}")
            print(f"  Hosts   : {cyan(len(targets))}")
            print(f"  Ports   : {cyan(len(preset['ports']))}")
            print(f"  Threads : {cyan(preset.get('threads', 200))}")
            print(f"  Timeout : {cyan(preset.get('timeout', 1.0))}s")
            print(f"  Banners : {green('yes') if preset.get('banners') else dim('no')}")
            vuln = preset.get("vuln_check", False)
            print(f"  Vulns   : {green('yes') if vuln else dim('no')}")
            live_cve = preset.get("live_cve", False)
            if vuln:
                print(f"  Live CVE: {green('yes') if live_cve else dim('no')}")
            if input(f"\n  {neon('>')} Start operation? (yes/no) [yes]: ").strip().lower() == "no":
                continue

            print(f"\n  {amber('Launching scan engine ...')}\n")
            if vuln:
                print(f"  {dim('Ms. Khushi is checking all vulnerability indicators during this scan.')}\n")
            t0 = time.time()
            results = scan_network(
                targets=targets,
                ports=preset["ports"],
                timeout=preset.get("timeout", 1.0),
                max_threads=preset.get("threads", 200),
                grab_banners=preset.get("banners", False),
                skip_discovery=preset.get("skip_discovery", False),
                host_progress_cb=_host_cb if len(targets) > 1 else None,
                port_progress_cb=_port_cb,
            )
            print()

            for host in results:
                print(render_host(host, verbose=out["verbose"]))
            print(render_summary(results, time.time()-t0))

            if vuln:
                check_vulns(results, live_cve=live_cve)

            fmt = out.get("save","no")
            if fmt in ("txt","json","xml"):
                ts    = datetime.now().strftime("%Y%m%d_%H%M%S")
                fname = f"pyxmap_{ts}.{fmt}"
                {"txt": export_txt, "json": export_json,
                 "xml": export_xml}[fmt](results, fname)

        print()
        if input(f"  {neon('>')} Run another operation? (yes/no) [no]: ").strip().lower() != "yes":
            print(cyan("\n  Goodbye!\n"))
            break

if __name__ == "__main__":
    try:
        run()
    except (KeyboardInterrupt, EOFError):
        print(cyan("\n\n  Scan interrupted by user. Goodbye!\n"))
        sys.exit(0)
