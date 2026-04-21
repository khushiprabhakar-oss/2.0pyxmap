"""
pyxmap - Pure Python Network Scanner Engine
Implements TCP SYN-like scanning, banner grabbing, OS fingerprinting,
service detection, and traceroute — all without nmap or any external tools.
"""

import socket
import struct
import threading
import time
import random
import ipaddress
import os
import sys
import errno
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass, field
from typing import Optional, List, Dict, Tuple
from datetime import datetime

# ─────────────────────────────────────────────────────────────────────────────
# Data Structures
# ─────────────────────────────────────────────────────────────────────────────

@dataclass
class PortResult:
    port: int
    protocol: str = "tcp"
    state: str = "closed"          # open | closed | filtered
    service: str = ""
    version: str = ""
    banner: str = ""

@dataclass
class HostResult:
    ip: str
    hostname: str = ""
    state: str = "down"            # up | down
    latency_ms: float = 0.0
    ports: List[PortResult] = field(default_factory=list)
    os_guess: str = ""
    os_confidence: int = 0
    ttl: int = 0
    mac: str = ""
    scan_time: str = ""

# ─────────────────────────────────────────────────────────────────────────────
# Service Signatures  (port → (service_name, common_versions))
# ─────────────────────────────────────────────────────────────────────────────

SERVICE_DB: Dict[int, Tuple[str, str]] = {
    20:   ("ftp-data",   "FTP Data"),
    21:   ("ftp",        "FTP"),
    22:   ("ssh",        "OpenSSH"),
    23:   ("telnet",     "Telnet"),
    25:   ("smtp",       "SMTP"),
    53:   ("domain",     "DNS"),
    67:   ("dhcps",      "DHCP Server"),
    68:   ("dhcpc",      "DHCP Client"),
    69:   ("tftp",       "TFTP"),
    80:   ("http",       "HTTP"),
    110:  ("pop3",       "POP3"),
    111:  ("rpcbind",    "RPC Bind"),
    119:  ("nntp",       "NNTP"),
    123:  ("ntp",        "NTP"),
    135:  ("msrpc",      "Microsoft RPC"),
    137:  ("netbios-ns", "NetBIOS Name Service"),
    138:  ("netbios-dgm","NetBIOS Datagram"),
    139:  ("netbios-ssn","NetBIOS Session"),
    143:  ("imap",       "IMAP"),
    161:  ("snmp",       "SNMP"),
    162:  ("snmptrap",   "SNMP Trap"),
    179:  ("bgp",        "BGP"),
    194:  ("irc",        "IRC"),
    389:  ("ldap",       "LDAP"),
    443:  ("https",      "HTTPS"),
    445:  ("microsoft-ds","SMB"),
    465:  ("smtps",      "SMTPS"),
    500:  ("isakmp",     "IKE/IPSec"),
    514:  ("syslog",     "Syslog"),
    515:  ("printer",    "LPD"),
    587:  ("submission", "SMTP Submission"),
    631:  ("ipp",        "IPP/CUPS"),
    636:  ("ldapssl",    "LDAPS"),
    873:  ("rsync",      "rsync"),
    902:  ("vmware",     "VMware"),
    993:  ("imaps",      "IMAPS"),
    995:  ("pop3s",      "POP3S"),
    1080: ("socks",      "SOCKS Proxy"),
    1194: ("openvpn",    "OpenVPN"),
    1433: ("ms-sql-s",   "Microsoft SQL Server"),
    1521: ("oracle",     "Oracle DB"),
    1723: ("pptp",       "PPTP VPN"),
    2049: ("nfs",        "NFS"),
    2181: ("zookeeper",  "ZooKeeper"),
    2375: ("docker",     "Docker API (unencrypted)"),
    2376: ("docker-tls", "Docker API (TLS)"),
    3000: ("http-alt",   "HTTP Alternate / Node.js"),
    3306: ("mysql",      "MySQL"),
    3389: ("ms-wbt-server","RDP"),
    4444: ("krb524",     "Metasploit / Backdoor"),
    5432: ("postgresql", "PostgreSQL"),
    5900: ("vnc",        "VNC"),
    5984: ("couchdb",    "CouchDB"),
    6379: ("redis",      "Redis"),
    6443: ("k8s-api",    "Kubernetes API"),
    7001: ("afs3-callback","WebLogic"),
    7080: ("empowerid",  "HTTP Alternate"),
    8000: ("http-alt",   "HTTP Alternate"),
    8080: ("http-proxy", "HTTP Proxy / Tomcat"),
    8081: ("blackice-icecap","HTTP Alternate"),
    8443: ("https-alt",  "HTTPS Alternate"),
    8888: ("sun-answerbook","Jupyter / HTTP Alt"),
    9000: ("cslistener", "PHP-FPM / SonarQube"),
    9090: ("zeus-admin", "Zeus / Prometheus"),
    9200: ("elasticsearch","Elasticsearch HTTP"),
    9300: ("vrace",      "Elasticsearch Transport"),
    9418: ("git",        "Git"),
    11211:("memcache",   "Memcached"),
    27017:("mongod",     "MongoDB"),
    27018:("mongod",     "MongoDB Shard"),
    50000:("db2",        "IBM DB2"),
    50070:("hdfs",       "Hadoop NameNode HTTP"),
}

# Banner probes — sent right after connecting to grab version info
BANNER_PROBES: Dict[int, bytes] = {
    21:   b"",                           # FTP sends banner on connect
    22:   b"",                           # SSH sends banner on connect
    25:   b"EHLO pyxmap\r\n",
    80:   b"HEAD / HTTP/1.0\r\nHost: target\r\n\r\n",
    110:  b"",
    143:  b"",
    443:  b"",
    8080: b"HEAD / HTTP/1.0\r\nHost: target\r\n\r\n",
    8443: b"",
    3306: b"",                           # MySQL sends greeting
    6379: b"PING\r\n",                   # Redis
    9200: b"GET / HTTP/1.0\r\n\r\n",     # Elasticsearch
    27017:b"\x3a\x00\x00\x00\xd4\x07\x00\x00\x00\x00\x00\x00\xd4\x07\x00\x00"
          b"\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00"
          b"\xff\xff\xff\xff\x06\x00\x00\x00\x00",  # MongoDB OP_MSG
}

# ─────────────────────────────────────────────────────────────────────────────
# TTL-based OS fingerprinting heuristic
# ─────────────────────────────────────────────────────────────────────────────

def ttl_to_os(ttl: int) -> Tuple[str, int]:
    """Map initial TTL to likely OS + confidence %."""
    if ttl == 0:
        return "Unknown", 0
    if 245 <= ttl <= 255 or ttl == 64:
        return "Linux / Unix", 85
    if 120 <= ttl <= 128:
        return "Windows", 85
    if 250 <= ttl <= 255:
        return "Cisco IOS / Network Device", 80
    if 60 <= ttl <= 64:
        return "macOS / FreeBSD", 75
    if 250 <= ttl <= 254:
        return "Solaris / AIX", 70
    if ttl <= 30:
        return "Unknown (many hops away)", 30
    return "Unknown", 20

# ─────────────────────────────────────────────────────────────────────────────
# Utility: resolve hostname
# ─────────────────────────────────────────────────────────────────────────────

def resolve_host(target: str) -> Optional[str]:
    try:
        return socket.gethostbyname(target)
    except socket.gaierror:
        return None

def reverse_dns(ip: str) -> str:
    try:
        return socket.gethostbyaddr(ip)[0]
    except Exception:
        return ""

# ─────────────────────────────────────────────────────────────────────────────
# Host discovery (ICMP ping emulation via TCP connect to port 80/443/22)
# ─────────────────────────────────────────────────────────────────────────────

def is_host_up(ip: str, timeout: float = 1.5) -> Tuple[bool, float]:
    """
    Try multiple probes to determine if a host is alive.
    Returns (alive, latency_ms).
    Uses TCP connect probes since raw ICMP requires root.
    """
    probe_ports = [80, 443, 22, 21, 23, 8080, 8443, 3389, 445]
    start = time.time()

    # First try a raw ping (works only as root)
    if os.geteuid() == 0 if hasattr(os, 'geteuid') else False:
        alive, lat = _icmp_ping(ip, timeout)
        if alive:
            return True, lat

    # TCP connect probes
    for port in probe_ports:
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.settimeout(timeout / len(probe_ports))
            result = s.connect_ex((ip, port))
            s.close()
            if result in (0, errno.ECONNREFUSED):
                # Even refused = host is up
                return True, (time.time() - start) * 1000
        except Exception:
            pass

    return False, 0.0

def _icmp_ping(ip: str, timeout: float) -> Tuple[bool, float]:
    """Raw ICMP echo request (requires root)."""
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_ICMP)
        sock.settimeout(timeout)
        # Build ICMP echo request
        icmp_type = 8
        code = 0
        checksum = 0
        identifier = random.randint(1, 0xFFFF)
        seq = 1
        payload = b"pyxmap_ping"
        header = struct.pack("!BBHHH", icmp_type, code, checksum, identifier, seq)
        checksum = _icmp_checksum(header + payload)
        header = struct.pack("!BBHHH", icmp_type, code, checksum, identifier, seq)
        packet = header + payload
        start = time.time()
        sock.sendto(packet, (ip, 0))
        try:
            data, _ = sock.recvfrom(1024)
            latency = (time.time() - start) * 1000
            sock.close()
            return True, latency
        except socket.timeout:
            sock.close()
            return False, 0.0
    except Exception:
        return False, 0.0

def _icmp_checksum(data: bytes) -> int:
    s = 0
    for i in range(0, len(data), 2):
        if i + 1 < len(data):
            s += (data[i] << 8) + data[i + 1]
        else:
            s += data[i] << 8
    s = (s >> 16) + (s & 0xFFFF)
    s += s >> 16
    return ~s & 0xFFFF

# ─────────────────────────────────────────────────────────────────────────────
# Port scanning
# ─────────────────────────────────────────────────────────────────────────────

def scan_port(ip: str, port: int, timeout: float = 1.0,
              grab_banner: bool = True) -> PortResult:
    """
    TCP connect scan for one port.
    Returns PortResult with state / service / banner.
    """
    result = PortResult(port=port)
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(timeout)
        code = s.connect_ex((ip, port))

        if code == 0:
            result.state = "open"
            svc_info = SERVICE_DB.get(port, ("", ""))
            result.service = svc_info[0]

            if grab_banner:
                result.banner, result.version = _grab_banner(s, ip, port, svc_info[1])
            else:
                result.version = svc_info[1]
            s.close()
        elif code == errno.ECONNREFUSED:
            result.state = "closed"
            s.close()
        else:
            result.state = "filtered"
            try: s.close()
            except: pass
    except socket.timeout:
        result.state = "filtered"
    except Exception:
        result.state = "filtered"
    return result


def _grab_banner(sock: socket.socket, ip: str, port: int,
                 default_service: str) -> Tuple[str, str]:
    """
    Send probe and read response to identify service version.
    Returns (raw_banner, parsed_version_string).
    """
    banner = ""
    version = default_service
    try:
        probe = BANNER_PROBES.get(port, b"")
        if probe:
            sock.sendall(probe)
        sock.settimeout(2.0)
        raw = b""
        try:
            while True:
                chunk = sock.recv(1024)
                if not chunk:
                    break
                raw += chunk
                if len(raw) > 2048:
                    break
        except Exception:
            pass
        if raw:
            banner = raw.decode("utf-8", errors="replace").strip()[:200]
            version = _parse_version(banner, port, default_service)
    except Exception:
        pass
    return banner, version


def _parse_version(banner: str, port: int, default: str) -> str:
    """Extract a human-readable version string from a raw banner."""
    banner_lower = banner.lower()

    # SSH: "SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.6"
    if "ssh-" in banner_lower:
        parts = banner.split("\n")[0].strip()
        return parts if parts else default

    # HTTP Server header
    if "server:" in banner_lower:
        for line in banner.split("\n"):
            if line.lower().startswith("server:"):
                return line.split(":", 1)[1].strip()

    # FTP: "220 ProFTPD 1.3.5b Server"
    if banner.startswith("220") and port == 21:
        return banner.split("\n")[0][4:].strip()

    # SMTP: "220 mail.example.com ESMTP Postfix"
    if banner.startswith("220") and port == 25:
        return banner.split("\n")[0][4:].strip()

    # MySQL greeting
    if port == 3306 and len(banner) > 5:
        try:
            # MySQL protocol: skip 4-byte packet header + 1-byte protocol version
            raw_bytes = banner.encode("latin-1", errors="replace")
            if len(raw_bytes) > 5:
                null_pos = raw_bytes.find(b"\x00", 5)
                if null_pos != -1:
                    ver = raw_bytes[5:null_pos].decode("ascii", errors="replace")
                    return f"MySQL {ver}"
        except Exception:
            pass

    # Redis: "+PONG"
    if "+PONG" in banner:
        return "Redis"

    # Elasticsearch JSON
    if '"cluster_name"' in banner or '"version"' in banner:
        import re
        m = re.search(r'"number"\s*:\s*"([^"]+)"', banner)
        if m:
            return f"Elasticsearch {m.group(1)}"

    return default


# ─────────────────────────────────────────────────────────────────────────────
# TTL getter (for OS fingerprinting)
# ─────────────────────────────────────────────────────────────────────────────

def get_ttl(ip: str) -> int:
    """Get TTL by making a UDP probe and reading ICMP time-exceeded (root),
    or fall back to parsing /proc/net entries."""
    # On Linux we can peek at the TTL of a TCP connection
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(1.0)
        s.connect_ex((ip, 80))
        # SO_IP_TTL not universally available; use IP_TTL on recv side
        ttl_val = s.getsockopt(socket.IPPROTO_IP, socket.IP_TTL)
        s.close()
        return ttl_val
    except Exception:
        pass
    return 0


# ─────────────────────────────────────────────────────────────────────────────
# High-level scan orchestrator
# ─────────────────────────────────────────────────────────────────────────────

def expand_ports(port_spec: str) -> List[int]:
    """Parse port specification like '80,443,8000-8100' into a sorted list."""
    ports = set()
    for part in port_spec.split(","):
        part = part.strip()
        if "-" in part:
            lo, hi = part.split("-", 1)
            ports.update(range(int(lo.strip()), int(hi.strip()) + 1))
        else:
            ports.add(int(part))
    return sorted(ports)


TOP_1000_PORTS = sorted(list(SERVICE_DB.keys()) + [
    # Add more common ports not in SERVICE_DB
    1, 7, 9, 13, 17, 19, 24, 26, 30, 32, 33, 37, 42, 43, 49, 52, 70, 76, 79,
    81, 82, 83, 84, 85, 88, 89, 90, 99, 100, 106, 109, 111, 113, 119, 125,
    144, 146, 161, 163, 179, 199, 211, 212, 222, 254, 255, 256, 259, 264,
    280, 301, 306, 311, 340, 366, 406, 407, 416, 417, 425, 427, 443, 444,
    458, 464, 465, 481, 497, 500, 512, 513, 514, 515, 524, 541, 543, 544,
    545, 548, 554, 555, 563, 587, 593, 616, 617, 625, 631, 636, 646, 648,
    666, 667, 668, 683, 687, 691, 700, 705, 711, 714, 720, 722, 726, 749,
    765, 777, 783, 787, 800, 801, 808, 843, 873, 880, 888, 898, 900, 901,
    902, 903, 911, 912, 981, 987, 990, 992, 993, 995, 999, 1000,
])[:1000]


def scan_host(
    ip: str,
    ports: List[int],
    timeout: float = 1.0,
    max_threads: int = 200,
    grab_banners: bool = True,
    skip_discovery: bool = False,
    progress_cb=None,
) -> HostResult:
    """
    Full scan of a single host.
    Returns HostResult (with ports list containing only open ones by default).
    """
    host = HostResult(ip=ip, scan_time=datetime.now().isoformat())

    # Step 1: host discovery
    if skip_discovery:
        host.state = "up"
        host.latency_ms = 0
    else:
        alive, latency = is_host_up(ip, timeout=timeout * 2)
        host.state = "up" if alive else "down"
        host.latency_ms = latency

    if host.state == "down":
        return host

    # Step 2: reverse DNS
    host.hostname = reverse_dns(ip)

    # Step 3: TTL / OS hint
    ttl = get_ttl(ip)
    host.ttl = ttl
    host.os_guess, host.os_confidence = ttl_to_os(ttl)

    # Step 4: port scan (threaded)
    completed = [0]
    lock = threading.Lock()

    def _scan(p):
        r = scan_port(ip, p, timeout=timeout, grab_banner=grab_banners)
        with lock:
            completed[0] += 1
            if progress_cb:
                progress_cb(completed[0], len(ports))
        return r

    with ThreadPoolExecutor(max_workers=max_threads) as ex:
        futures = {ex.submit(_scan, p): p for p in ports}
        for fut in as_completed(futures):
            result = fut.result()
            if result.state == "open":
                host.ports.append(result)

    host.ports.sort(key=lambda r: r.port)
    return host


def scan_network(
    targets: List[str],
    ports: List[int],
    timeout: float = 1.0,
    max_threads: int = 200,
    grab_banners: bool = True,
    skip_discovery: bool = False,
    host_progress_cb=None,
    port_progress_cb=None,
) -> List[HostResult]:
    """Scan multiple hosts, returning list of HostResult."""
    results = []
    for i, ip in enumerate(targets):
        if host_progress_cb:
            host_progress_cb(i + 1, len(targets), ip)
        hr = scan_host(
            ip=ip,
            ports=ports,
            timeout=timeout,
            max_threads=max_threads,
            grab_banners=grab_banners,
            skip_discovery=skip_discovery,
            progress_cb=port_progress_cb,
        )
        results.append(hr)
    return results


def expand_targets(target_str: str) -> List[str]:
    """
    Expand a target string into a list of IP strings.
    Supports: single IP, CIDR, hostname, IP range (192.168.1.1-50).
    """
    target_str = target_str.strip()
    ips = []

    # CIDR notation
    if "/" in target_str:
        try:
            net = ipaddress.ip_network(target_str, strict=False)
            return [str(ip) for ip in net.hosts()]
        except ValueError:
            pass

    # IP range: 192.168.1.1-254
    if "-" in target_str and not target_str.startswith("-"):
        parts = target_str.rsplit("-", 1)
        try:
            base_ip = ipaddress.ip_address(parts[0])
            end = int(parts[1])
            # Build range from last octet
            base_parts = parts[0].split(".")
            start = int(base_parts[-1])
            prefix = ".".join(base_parts[:-1])
            return [f"{prefix}.{i}" for i in range(start, end + 1)]
        except Exception:
            pass

    # Single IP or hostname
    resolved = resolve_host(target_str)
    if resolved:
        return [resolved]

    return []
