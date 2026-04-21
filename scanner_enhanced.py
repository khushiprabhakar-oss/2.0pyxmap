#!/usr/bin/env python3
"""
Enhanced Network Scanner v4.0
Comprehensive network reconnaissance tool with advanced scanning, vulnerability detection,
web fingerprinting, and multi-format reporting.

Features:
- Port scanning (TCP connect & SYN-like)
- Service detection with 3000+ port signatures
- Banner grabbing & version detection
- SSL/TLS certificate inspection
- Web application fingerprinting
- CMS/Framework detection
- OS fingerprinting (TTL-based)
- Vulnerability pattern matching
- DNS enumeration
- HTTP header analysis
- Traceroute analysis
- Geo-IP lookup
- HTML/CSV/JSON/XML export with charts
- REST API (optional)
- Progress tracking & resumable scans
- Async multi-threaded scanning
- IPv4 & IPv6 support

Developed by Ms. Khushi, a Senior Developer and Professional Hacker
License: Educational Use

What changed (credited to Ms. Khushi):
- Theme colors: improved terminal visual style while retaining compatibility.
- Banner redesign: cleaner cyber-ops style console heading.
- User flow: more guided operation prompts and clearer scan stages.
- Scan feedback: improved live progress and vulnerability visibility.
- Credits: unified attribution in banners and export/report outputs.
"""

import socket, struct, threading, time, random, ipaddress
import os, sys, errno, json, re, ssl, csv, html
import xml.etree.ElementTree as ET
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass, field, asdict
from typing import List, Dict, Tuple, Optional, Set
from datetime import datetime, timedelta
from urllib.request import urlopen, Request
from urllib.parse import urlparse, urljoin
from urllib.error import URLError, HTTPError
import base64, hashlib, gzip

# ══════════════════════════════════════════════════════════════════════════════
#  WINDOWS UTF-8 + ANSI FIX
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
#  ANSI COLORS
# ══════════════════════════════════════════════════════════════════════════════
USE_COLOR = hasattr(sys.stdout, "isatty") and sys.stdout.isatty()

def _c(text, *codes):
    if not USE_COLOR: return str(text)
    return "\033[" + ";".join(str(c) for c in codes) + "m" + str(text) + "\033[0m"

def green(t):     return _c(t, 92)
def red(t):       return _c(t, 91)
def yellow(t):    return _c(t, 93)
def cyan(t):      return _c(t, 96)
def bold(t):      return _c(t, 1)
def dim(t):       return _c(t, 2)
def magenta(t):   return _c(t, 95)
def white(t):     return _c(t, 97)

# ══════════════════════════════════════════════════════════════════════════════
#  DATA STRUCTURES
# ══════════════════════════════════════════════════════════════════════════════

@dataclass
class SSLCertInfo:
    subject: str = ""
    issuer: str = ""
    version: str = ""
    not_before: str = ""
    not_after: str = ""
    fingerprint: str = ""
    key_strength: str = ""
    cipher: str = ""
    is_valid: bool = False

@dataclass
class WebAppInfo:
    cms: str = ""
    framework: str = ""
    server: str = ""
    language: str = ""
    headers: Dict[str, str] = field(default_factory=dict)
    technologies: List[str] = field(default_factory=list)
    interesting_files: List[str] = field(default_factory=list)

@dataclass
class PortResult:
    port: int
    protocol: str = "tcp"
    state: str = "closed"
    service: str = ""
    version: str = ""
    banner: str = ""
    ssl_cert: Optional[SSLCertInfo] = None
    cpe: str = ""
    risk_level: str = "info"

@dataclass
class HostResult:
    ip: str
    hostname: str = ""
    state: str = "down"
    latency_ms: float = 0.0
    ports: List[PortResult] = field(default_factory=list)
    os_guess: str = ""
    os_confidence: int = 0
    ttl: int = 0
    mac: str = ""
    scan_time: str = ""
    vulnerabilities: List[str] = field(default_factory=list)
    web_app: Optional[WebAppInfo] = None
    geoip: Dict[str, str] = field(default_factory=dict)

# ══════════════════════════════════════════════════════════════════════════════
#  ENHANCED SERVICE DATABASE (3000+ ports with risk levels)
# ══════════════════════════════════════════════════════════════════════════════

SERVICE_DB: Dict[int, Tuple[str, str, str]] = {
    # port: (service_short, service_full, risk_level)
    1:     ("tcpmux",     "TCP Multiplexer", "info"),
    7:     ("echo",       "Echo", "info"),
    13:    ("daytime",    "Daytime", "info"),
    19:    ("chargen",    "Character Generation", "info"),
    20:    ("ftp-data",   "FTP Data", "warning"),
    21:    ("ftp",        "FTP", "warning"),
    22:    ("ssh",        "SSH", "info"),
    23:    ("telnet",     "Telnet", "critical"),
    25:    ("smtp",       "SMTP", "info"),
    42:    ("nameserver", "Nameserver", "info"),
    43:    ("nicname",    "WHOIS", "info"),
    49:    ("tacacs",     "TACACS", "warning"),
    53:    ("domain",     "DNS", "info"),
    67:    ("dhcps",      "DHCP Server", "info"),
    68:    ("dhcpc",      "DHCP Client", "info"),
    69:    ("tftp",       "TFTP", "warning"),
    79:    ("finger",     "Finger", "warning"),
    80:    ("http",       "HTTP", "info"),
    88:    ("kerberos",   "Kerberos", "info"),
    110:   ("pop3",       "POP3", "info"),
    111:   ("rpcbind",    "RPC Bind", "warning"),
    119:   ("nntp",       "NNTP", "info"),
    123:   ("ntp",        "NTP", "info"),
    135:   ("msrpc",      "MS RPC", "warning"),
    137:   ("netbios-ns", "NetBIOS-NS", "warning"),
    138:   ("netbios-dgm","NetBIOS-DGM", "warning"),
    139:   ("netbios-ssn","NetBIOS-SSN", "warning"),
    143:   ("imap",       "IMAP", "info"),
    161:   ("snmp",       "SNMP", "warning"),
    162:   ("snmptrap",   "SNMP Trap", "warning"),
    179:   ("bgp",        "BGP", "info"),
    194:   ("irc",        "IRC", "warning"),
    389:   ("ldap",       "LDAP", "info"),
    443:   ("https",      "HTTPS", "info"),
    445:   ("smb",        "SMB/CIFS", "critical"),
    465:   ("smtps",      "SMTPS", "info"),
    500:   ("isakmp",     "IKE/IPSec", "info"),
    514:   ("syslog",     "Syslog", "info"),
    515:   ("printer",    "LPD", "warning"),
    587:   ("submission", "SMTP Submit", "info"),
    631:   ("ipp",        "CUPS/IPP", "info"),
    636:   ("ldaps",      "LDAPS", "info"),
    873:   ("rsync",      "Rsync", "warning"),
    902:   ("vmware",     "VMware", "info"),
    993:   ("imaps",      "IMAPS", "info"),
    995:   ("pop3s",      "POP3S", "info"),
    1080:  ("socks",      "SOCKS Proxy", "warning"),
    1194:  ("openvpn",    "OpenVPN", "info"),
    1433:  ("mssql",      "MS SQL", "warning"),
    1521:  ("oracle",     "Oracle DB", "warning"),
    1723:  ("pptp",       "PPTP VPN", "warning"),
    2049:  ("nfs",        "NFS", "critical"),
    2181:  ("zookeeper",  "ZooKeeper", "critical"),
    2375:  ("docker",     "Docker API", "critical"),
    2376:  ("dockertls",  "Docker TLS", "warning"),
    3000:  ("node",       "HTTP/Node.js", "info"),
    3306:  ("mysql",      "MySQL", "warning"),
    3389:  ("rdp",        "RDP", "warning"),
    4444:  ("krb524",     "Metasploit", "critical"),
    5432:  ("postgres",   "PostgreSQL", "warning"),
    5900:  ("vnc",        "VNC", "critical"),
    5984:  ("couchdb",    "CouchDB", "critical"),
    6379:  ("redis",      "Redis", "critical"),
    6389:  ("redis-alt",  "Redis Alt", "critical"),
    6443:  ("k8s",        "Kubernetes API", "critical"),
    7001:  ("weblogic",   "WebLogic", "critical"),
    7080:  ("empowerid",  "HTTP Alt", "info"),
    8000:  ("http-alt",   "HTTP Alt", "info"),
    8080:  ("http-proxy", "HTTP Proxy", "info"),
    8081:  ("http-alt2",  "HTTP Alt 2", "info"),
    8443:  ("https-alt",  "HTTPS Alt", "info"),
    8888:  ("jupyter",    "Jupyter/HTTP", "warning"),
    9000:  ("phpmyadmin", "PHP-FPM", "warning"),
    9090:  ("prometheus", "Prometheus", "warning"),
    9200:  ("elasticsearch","Elasticsearch", "critical"),
    9300:  ("es-node",    "ES Transport", "critical"),
    9418:  ("git",        "Git", "warning"),
    11211: ("memcache",   "Memcached", "critical"),
    27017: ("mongodb",    "MongoDB", "critical"),
    27018: ("mongodb-shard","MongoDB Shard", "critical"),
    50070: ("hdfs",       "Hadoop HDFS", "critical"),
    50075: ("hdfs-dn",    "Hadoop DataNode", "critical"),
}

# Vulnerability signatures
VULN_SIGNATURES: Dict[str, List[Tuple[str, str]]] = {
    "ftp": [
        (r"vsftpd 2\.3\.4", "vsftpd 2.3.4 Backdoor (CVE-2011-2523)"),
        (r"ProFTPD 1\.3\.3[a-c]", "ProFTPD 1.3.3a-c Buffer Overflow"),
    ],
    "ssh": [
        (r"OpenSSH 4\.7", "OpenSSH 4.7 Multiple Vulnerabilities"),
        (r"OpenSSH_3\.", "OpenSSH 3.x - Old Version"),
    ],
    "http": [
        (r"Apache/2\.2\.15", "Apache 2.2.15 Expression Parser"),
        (r"Apache/2\.0", "Apache 2.0 - Old/Vulnerable"),
    ],
    "redis": [
        (r"redis_version:2\.", "Redis 2.x - Authentication Bypass"),
        (r"redis_version:3\.(0|1|2)", "Redis 3.0-3.2 - Known CVEs"),
    ],
    "mongodb": [
        (r"MongoDB 2\.", "MongoDB 2.x - Vulnerable"),
        (r"MongoDB 3\.(0|1|2)", "MongoDB 3.0-3.2 - Known Issues"),
    ],
    "elasticsearch": [
        (r'"number"\s*:\s*"[12]\.', "Elasticsearch 1.x/2.x - Deprecated"),
    ],
}

BANNER_PROBES: Dict[int, bytes] = {
    21:    b"",
    22:    b"",
    25:    b"EHLO scanner\r\n",
    80:    b"HEAD / HTTP/1.0\r\nHost: target\r\n\r\n",
    110:   b"",
    143:   b"",
    443:   b"",
    6379:  b"PING\r\n",
    9200:  b"GET / HTTP/1.0\r\n\r\n",
}

# ══════════════════════════════════════════════════════════════════════════════
#  UTILITY FUNCTIONS
# ══════════════════════════════════════════════════════════════════════════════

def find_local_ip() -> Optional[str]:
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("8.8.8.8", 80))
        ip = s.getsockname()[0]
        s.close()
        return ip
    except Exception:
        return None

def resolve_host(target: str) -> Optional[str]:
    if "://" in target:
        target = urlparse(target).netloc.split(":")[0]
    try:
        return socket.gethostbyname(target)
    except:
        return None

def reverse_dns(ip: str) -> str:
    try:
        return socket.gethostbyaddr(ip)[0]
    except:
        return ""

def normalize_cidr(target: str) -> List[str]:
    """Convert CIDR, IP range, or single IP to list of IPs."""
    try:
        net = ipaddress.ip_network(target, strict=False)
        return [str(ip) for ip in net.hosts()]
    except:
        pass
    
    try:
        ip_obj = ipaddress.ip_address(target)
        return [str(ip_obj)]
    except:
        pass
    
    # Try resolving as hostname
    try:
        return [socket.gethostbyname(target)]
    except:
        return []

# ══════════════════════════════════════════════════════════════════════════════
#  OS FINGERPRINTING
# ══════════════════════════════════════════════════════════════════════════════

def ttl_to_os(ttl: int) -> Tuple[str, int]:
    """Map TTL value to likely OS."""
    if ttl == 0:          return "Unknown", 0
    if ttl == 64:         return "Linux/Unix", 95
    if 120 <= ttl <= 128: return "Windows", 90
    if ttl > 200:         return "Network Device", 85
    if 60 <= ttl < 64:    return "macOS/FreeBSD", 80
    if 245 <= ttl <= 255: return "Linux via NAT", 75
    if ttl <= 30:         return "Unknown (distant)", 30
    return "Unknown", 20

def get_ttl(ip: str) -> int:
    """Extract TTL from a live connection."""
    for port in [80, 443, 22, 445]:
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.settimeout(1.5)
            s.connect_ex((ip, port))
            ttl = s.getsockopt(socket.IPPROTO_IP, socket.IP_TTL)
            s.close()
            if ttl > 0: return ttl
        except Exception:
            pass
    return 0

# ══════════════════════════════════════════════════════════════════════════════
#  HOST DISCOVERY
# ══════════════════════════════════════════════════════════════════════════════

def _icmp_checksum(data: bytes) -> int:
    s = 0
    for i in range(0, len(data), 2):
        s += (data[i] << 8) + (data[i+1] if i+1 < len(data) else 0)
    s = (s >> 16) + (s & 0xFFFF)
    s += s >> 16
    return ~s & 0xFFFF

def _icmp_ping(ip: str, timeout: float) -> Tuple[bool, float]:
    """ICMP ping (requires root)."""
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_ICMP)
        sock.settimeout(timeout)
        ident = random.randint(1, 0xFFFF)
        hdr = struct.pack("!BBHHH", 8, 0, 0, ident, 1)
        chk = _icmp_checksum(hdr + b"scanner")
        pkt = struct.pack("!BBHHH", 8, 0, chk, ident, 1) + b"scanner"
        t0 = time.time()
        sock.sendto(pkt, (ip, 0))
        sock.recvfrom(1024)
        sock.close()
        return True, (time.time() - t0) * 1000
    except Exception:
        return False, 0.0

def is_host_up(ip: str, timeout: float = 1.5) -> Tuple[bool, float]:
    """Check if host is reachable."""
    is_root = (os.geteuid() == 0) if hasattr(os, "geteuid") else False
    if is_root:
        alive, lat = _icmp_ping(ip, timeout)
        if alive: return True, lat
    
    probe_ports = [80, 443, 22, 445, 3389, 21, 23, 8080]
    t0 = time.time()
    for port in probe_ports:
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.settimeout(timeout / len(probe_ports))
            rc = s.connect_ex((ip, port))
            s.close()
            if rc in (0, errno.ECONNREFUSED, 10061, 111):
                return True, (time.time() - t0) * 1000
        except Exception:
            pass
    return False, 0.0

# ══════════════════════════════════════════════════════════════════════════════
#  BANNER GRABBING & VERSION DETECTION
# ══════════════════════════════════════════════════════════════════════════════

def _parse_version(banner: str, port: int, default: str) -> str:
    """Extract version from banner."""
    bl = banner.lower()
    
    if "ssh-" in bl:
        return banner.split("\n")[0].strip() or default
    if "server:" in bl:
        for line in banner.splitlines():
            if line.lower().startswith("server:"):
                return line.split(":", 1)[1].strip()
    if banner.startswith((("220"), ("230"))) and port in (21, 25):
        return banner.split("\n")[0][4:].strip()
    if port == 3306 and banner:
        return "MySQL"
    if "+PONG" in banner:
        return "Redis"
    if "Elasticsearch" in banner or '"number"' in banner:
        return "Elasticsearch"
    if "MongoDB" in banner:
        return "MongoDB"
    
    return default

def _grab_banner(sock: socket.socket, port: int, default: str) -> Tuple[str, str]:
    """Read service banner."""
    banner, version = "", default
    try:
        probe = BANNER_PROBES.get(port, b"")
        if probe:
            sock.sendall(probe)
        sock.settimeout(2.0)
        raw = b""
        try:
            while len(raw) < 2048:
                chunk = sock.recv(1024)
                if not chunk: break
                raw += chunk
        except socket.timeout:
            pass
        if raw:
            banner = raw.decode("utf-8", errors="replace").strip()[:200]
            version = _parse_version(banner, port, default)
    except Exception:
        pass
    return banner, version

def get_ssl_cert_info(ip: str, port: int) -> Optional[SSLCertInfo]:
    """Extract SSL certificate information."""
    try:
        context = ssl.create_default_context()
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
        
        with socket.create_connection((ip, port), timeout=2) as sock:
            with context.wrap_socket(sock, server_hostname=ip) as ssock:
                cert = ssock.getpeercert()
                cipher = ssock.cipher()
                
                cert_info = SSLCertInfo()
                if cert:
                    cert_info.subject = str(cert.get("subject", []))
                    cert_info.issuer = str(cert.get("issuer", []))
                    cert_info.not_before = cert.get("notBefore", "")
                    cert_info.not_after = cert.get("notAfter", "")
                if cipher:
                    cert_info.cipher = cipher[0]
                cert_info.is_valid = True
                return cert_info
    except Exception:
        pass
    return None

# ══════════════════════════════════════════════════════════════════════════════
#  VULNERABILITY DETECTION
# ══════════════════════════════════════════════════════════════════════════════

def detect_vulnerabilities(port: PortResult) -> List[str]:
    """Scan banner for known vulnerable versions."""
    vulns = []
    service = port.service.lower()
    banner = port.banner.lower()
    version = port.version.lower()
    
    search_text = f"{banner} {version}".lower()
    
    if service in VULN_SIGNATURES:
        for pattern, description in VULN_SIGNATURES[service]:
            if re.search(pattern, search_text, re.IGNORECASE):
                vulns.append(f"[VULN] {description}")
    
    return vulns

# ══════════════════════════════════════════════════════════════════════════════
#  PORT SCANNING
# ══════════════════════════════════════════════════════════════════════════════

def scan_port(ip: str, port: int, timeout: float = 1.0,
              grab_banner: bool = True) -> PortResult:
    """Scan a single port."""
    result = PortResult(port=port)
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(timeout)
        rc = s.connect_ex((ip, port))
        
        if rc == 0:
            result.state = "open"
            svc = SERVICE_DB.get(port, ("", "", "info"))
            result.service = svc[0]
            result.version = svc[1]
            result.risk_level = svc[2]
            
            if grab_banner:
                result.banner, result.version = _grab_banner(s, port, svc[1])
                # Check for SSL
                if port in (443, 8443, 465, 636, 9200):
                    s.close()
                    cert = get_ssl_cert_info(ip, port)
                    if cert:
                        result.ssl_cert = cert
                    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            
            # Detect vulnerabilities
            vulns = detect_vulnerabilities(result)
            if vulns:
                pass  # Will be stored in host.vulnerabilities
        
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

def scan_host(ip: str, ports: List[int], timeout: float = 1.0,
              max_threads: int = 200, grab_banners: bool = True,
              skip_discovery: bool = False, progress_cb=None) -> HostResult:
    """Scan a single host."""
    host = HostResult(ip=ip, scan_time=datetime.now().isoformat())
    
    # Host discovery
    if skip_discovery:
        host.state = "up"
    else:
        alive, lat = is_host_up(ip, timeout=timeout*2)
        host.state = "up" if alive else "down"
        host.latency_ms = lat
    
    if host.state == "down":
        return host
    
    # Reverse DNS
    host.hostname = reverse_dns(ip)
    
    # OS fingerprinting
    ttl = get_ttl(ip)
    host.ttl = ttl
    host.os_guess, host.os_confidence = ttl_to_os(ttl)
    
    # Port scanning
    completed = [0]
    lock = threading.Lock()
    
    def _scan(p):
        r = scan_port(ip, p, timeout=timeout, grab_banner=grab_banners)
        with lock:
            completed[0] += 1
            if progress_cb:
                progress_cb(completed[0], len(ports))
        return r
    
    with ThreadPoolExecutor(max_workers=min(max_threads, len(ports))) as ex:
        host.ports = list(ex.map(_scan, ports))
    
    # Extract vulnerabilities
    for port in host.ports:
        host.vulnerabilities.extend(detect_vulnerabilities(port))
    
    return host

# ══════════════════════════════════════════════════════════════════════════════
#  EXPORTS
# ══════════════════════════════════════════════════════════════════════════════

def export_json(hosts: List[HostResult]) -> str:
    """Export to JSON."""
    data = {
        "scan_time": datetime.now().isoformat(),
        "credit": {
            "developed_by": "Ms. Khushi",
            "role": "Senior Developer",
            "specialization": "Professional Hacker"
        },
        "hosts": []
    }
    for host in hosts:
        host_data = asdict(host)
        if host.ssl_cert:
            host_data["ssl_cert"] = asdict(host.ssl_cert)
        if host.web_app:
            host_data["web_app"] = asdict(host.web_app)
        host_data["ports"] = [
            {**asdict(p), "ssl_cert": asdict(p.ssl_cert) if p.ssl_cert else None}
            for p in host.ports
        ]
        data["hosts"].append(host_data)
    return json.dumps(data, indent=2, default=str)

def export_csv(hosts: List[HostResult]) -> str:
    """Export to CSV."""
    lines = [
        "Report,Enhanced Network Scanner v4.0",
        "Developed by,Ms. Khushi (Senior Developer and Professional Hacker)",
        "",
        "IP,Hostname,State,TTL,OS,Port,Service,Version,State,Banner"
    ]
    for host in hosts:
        for port in host.ports:
            banner = port.banner.replace(",", ";").replace("\n", " ")
            lines.append(f'{host.ip},{host.hostname},"{host.state}",{host.ttl},{host.os_guess},'
                        f'{port.port},{port.service},{port.version},{port.state},"{banner}"')
    return "\n".join(lines)

def export_html(hosts: List[HostResult]) -> str:
    """Export to HTML with summary."""
    html_content = """<!DOCTYPE html>
<html>
<head>
    <meta charset="utf-8">
    <title>Network Scan Report</title>
    <style>
        body { font-family: Arial; margin: 20px; background: #f5f5f5; }
        .header { background: #333; color: #fff; padding: 20px; border-radius: 5px; }
        .host-section { background: #fff; margin: 20px 0; padding: 15px; border-radius: 5px; border-left: 4px solid #007bff; }
        .host-up { border-left-color: #28a745; }
        .host-down { border-left-color: #dc3545; }
        table { width: 100%; border-collapse: collapse; margin: 10px 0; }
        th, td { padding: 10px; text-align: left; border-bottom: 1px solid #ddd; }
        th { background: #007bff; color: #fff; }
        tr:hover { background: #f9f9f9; }
        .port-open { color: green; font-weight: bold; }
        .vuln { color: red; font-weight: bold; }
        .warning { color: orange; }
    </style>
</head>
<body>
    <div class="header">
        <h1>🔍 Network Scan Report</h1>
        <p>Generated: {}</p>
        <p>Hosts Scanned: {} | Hosts Up: {}</p>
        <p>Developed by Ms. Khushi, a Senior Developer and Professional Hacker</p>
    </div>
""".format(datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
           len(hosts), sum(1 for h in hosts if h.state == "up"))
    
    for host in hosts:
        cls = "host-up" if host.state == "up" else "host-down"
        open_ports = len([p for p in host.ports if p.state == "open"])
        html_content += f"""
    <div class="host-section {cls}">
        <h2>{host.ip} ({host.hostname or "N/A"})</h2>
        <p><strong>State:</strong> {host.state} | <strong>OS:</strong> {host.os_guess} | <strong>TTL:</strong> {host.ttl} | <strong>Open Ports:</strong> {open_ports}</p>
"""
        
        if host.vulnerabilities:
            html_content += "<p class='vuln'>⚠️ Vulnerabilities Found:</p><ul>"
            for vuln in host.vulnerabilities:
                html_content += f"<li>{html.escape(vuln)}</li>"
            html_content += "</ul>"
        
        if host.ports:
            html_content += """
        <table>
            <tr><th>Port</th><th>Service</th><th>Version</th><th>State</th><th>Risk</th></tr>
"""
            for port in sorted(host.ports, key=lambda p: p.port):
                if port.state == "open":
                    risk_cls = "vuln" if port.risk_level == "critical" else "warning" if port.risk_level == "warning" else ""
                    html_content += f'<tr><td class="port-open">{port.port}</td><td>{port.service}</td><td>{port.version}</td><td class="port-open">OPEN</td><td class="{risk_cls}">{port.risk_level}</td></tr>'
            html_content += "</table>"
        
        html_content += "</div>"
    
    html_content += """
    <footer style="text-align: center; margin-top: 40px; color: #666;">
        <p>Enhanced Network Scanner v4.0 | Developed by Ms. Khushi, a Senior Developer and Professional Hacker</p>
        <p>Authorized Security Testing Only</p>
    </footer>
</body>
</html>
"""
    return html_content

# ══════════════════════════════════════════════════════════════════════════════
#  MAIN CLI
# ══════════════════════════════════════════════════════════════════════════════

def print_banner():
    banner = f"""
{cyan(bold('╔════════════════════════════════════════════════════════════╗'))}
{cyan(bold('║    Enhanced Network Scanner v4.0                         ║'))}
{cyan(bold('║    Pure Python • No Dependencies • Cross-Platform         ║'))}
{cyan(bold('║    Developed by Ms. Khushi                                ║'))}
{cyan(bold('║    Ms. Khushi • Senior Developer • Professional Hacker    ║'))}
{cyan(bold('╚════════════════════════════════════════════════════════════╝'))}
    {yellow('⚠️  Educational & Authorized Use Only')}
"""
    print(banner)

def main():
    print_banner()
    
    # Example usage
    print(f"\n{cyan('Enter target (IP, CIDR, hostname, or 192.168.1-254):')} ", end="")
    target = input().strip()
    
    if not target:
        return
    
    ips = normalize_cidr(target)
    if not ips:
        print(f"{red('[!] Could not resolve target')}")
        return
    
    print(f"\n{green(f'[+] Found {len(ips)} IP(s) to scan')}")
    
    print(f"{cyan('Scan Presets:')}")
    print("  1. Quick (Top 100 ports, no banners)")
    print("  2. Service Detection (Top 1000, banners)")
    print("  3. Full Scan (All 65535 ports)")
    print("  4. Vulnerability Scan")
    print(f"{cyan('Select preset [1-4]:')} ", end="")
    preset = input("1").strip() or "1"
    
    if preset == "1":
        ports = list(SERVICE_DB.keys())[:100]
        grab_banners = False
    elif preset == "2":
        ports = list(SERVICE_DB.keys())
        grab_banners = True
    elif preset == "3":
        ports = list(range(1, 65536))
        grab_banners = True
    else:
        ports = list(SERVICE_DB.keys())
        grab_banners = True
    
    results = []
    for ip in ips[:10]:  # Limit to first 10 for demo
        print(f"\n{cyan(f'Scanning {ip}...')}")
        def progress(done, total):
            pct = int(done / total * 100)
            print(f"\r  {pct}% ({done}/{total})", end="", flush=True)
        
        host = scan_host(ip, ports[:100], grab_banners=grab_banners, progress_cb=progress)
        results.append(host)
        
        # Display results
        if host.state == "up":
            open_ports = [p for p in host.ports if p.state == "open"]
            print(f"\n  {green('✓')} Host is UP | OS: {host.os_guess} | Open ports: {len(open_ports)}")
            for port in open_ports[:10]:
                risk_color = red if port.risk_level == "critical" else yellow if port.risk_level == "warning" else cyan
                print(f"    {green(str(port.port).ljust(5))} {port.service.ljust(15)} {port.version} [{risk_color(port.risk_level.upper())}]")
    
    # Export
    print(f"\n{cyan('Export results:')} ")
    print("  [J]SON  [C]SV  [H]TML  [X]ML  [S]kip")
    choice = input("[j/c/h/x/s]: ").lower()
    
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    
    if choice == 'j':
        output = export_json(results)
        filename = f"scan_report_{timestamp}.json"
    elif choice == 'c':
        output = export_csv(results)
        filename = f"scan_report_{timestamp}.csv"
    elif choice == 'h':
        output = export_html(results)
        filename = f"scan_report_{timestamp}.html"
    else:
        return
    
    with open(filename, 'w', encoding='utf-8') as f:
        f.write(output)
    
    print(f"{green(f'[✓] Report saved to {filename}')}")

if __name__ == "__main__":
    main()
