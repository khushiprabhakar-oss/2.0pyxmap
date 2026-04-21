import subprocess
import socket
import ipaddress
import shutil
import os
import sys
import re
import tempfile
from datetime import datetime

# ANSI colour helpers
GREEN  = "\033[92m"
YELLOW = "\033[93m"
RED    = "\033[91m"
CYAN   = "\033[96m"
BOLD   = "\033[1m"
RESET  = "\033[0m"

def c(text, colour): return f"{colour}{text}{RESET}"

# Banner
def generate_banner():
    banner = f"""
{CYAN}{BOLD}
  ╔══════════════════════════════════════════════════════╗
  ║        Automated Network Scanner  v2.0               ║
    ║  Developed by Ms. Khushi                             ║
    ║  Senior Developer and Professional Hacker            ║
  ║  Warning: Educational & authorised use ONLY          ║
  ║               https://nmap.org                       ║
  ╚══════════════════════════════════════════════════════╝
{RESET}"""
    print(banner)

# Pre-flight checks
def check_nmap():
    """Abort early if nmap is not found on PATH."""
    if shutil.which("nmap") is None:
        print(c("\n[✗] Nmap is NOT installed or not on PATH.", RED))
        print("    Install it:  sudo apt install nmap   (Debian/Ubuntu)")
        print("                 sudo dnf install nmap   (Fedora/RHEL)")
        print("                 https://nmap.org/download.html  (Windows/macOS)")
        sys.exit(1)
    # grab nmap version for display
    try:
        ver = subprocess.check_output(["nmap", "--version"],
                                      stderr=subprocess.DEVNULL,
                                      text=True).splitlines()[0]
        print(c(f"[✓] {ver}", GREEN))
    except Exception:
        pass

def check_root(feature="OS fingerprinting"):
    """Return True if running as root/Administrator."""
    is_root = False
    if hasattr(os, "geteuid"):
        is_root = os.geteuid() == 0
    elif os.name == "nt":
        try:
            import ctypes
            is_root = ctypes.windll.shell32.IsUserAnAdmin() != 0
        except Exception:
            is_root = False

    if not is_root:
        print(c(f"\n[!] {feature} requires root/sudo privileges. "
                "Some results may be incomplete.", YELLOW))
    return is_root

# Target selection
def find_local_ip():
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("8.8.8.8", 80))
        ip = s.getsockname()[0]
        s.close()
        return ip
    except Exception as e:
        print(c(f"[!] Could not determine local IP: {e}", YELLOW))
        return None

def get_target():
    """Interactive prompt for the scan target."""
    print(f"\n{BOLD}── Target Selection ─────────────────────────────────{RESET}")
    local_ip = find_local_ip()
    if local_ip:
        subnet = str(ipaddress.ip_network(f"{local_ip}/24", strict=False))
        print(f"  [A] Auto-detect local subnet  ({subnet})")
    print("  [M] Enter a target manually")
    choice = input("\n  Choose [A/M]: ").strip().upper()

    if choice == "A" and local_ip:
        subnet_obj = ipaddress.ip_network(f"{local_ip}/24", strict=False)
        hosts = len(list(subnet_obj.hosts()))
        target = str(subnet_obj)
        print(c(f"  Target set to: {target}  ({hosts} hosts)", CYAN))
        return target
    else:
        return prompt_manual_target()

def prompt_manual_target():
    print("\n  Enter a target. Examples:")
    print("    Single IP  : 192.168.1.1")
    print("    CIDR range : 10.0.0.0/24")
    print("    Hostname   : scanme.nmap.org")
    while True:
        raw = input("\n  Target: ").strip()
        if not raw:
            print(c("  [!] Target cannot be empty.", RED))
            continue
        # Basic sanity – nmap will validate further
        if re.match(r'^[\w\.\-/: ]+$', raw):
            print(c(f"  Target set to: {raw}", CYAN))
            return raw
        print(c("  [!] Invalid characters in target.", RED))

# Scan type menu
SCAN_MENU = [
    ("1",  "Open Ports + Service Versions (all 65535 ports)",
           {"ports": "1-65535", "flags": ["-sV"]}),
    ("2",  "Quick Service Scan (top 1000 ports)",
           {"ports": "1-1000",  "flags": ["-sV"]}),
    ("3",  "Aggressive Scan  (-A : OS + version + scripts + traceroute)",
           {"ports": "1-65535", "flags": ["-A"]}),
    ("4",  "OS Fingerprinting (-O)",
           {"ports": "1-1000",  "flags": ["-O"]}),
    ("5",  "Default Script Scan (-sC + -sV)",
           {"ports": "1-1000",  "flags": ["-sC", "-sV"]}),
    ("6",  "Vulnerability Scan (vuln script, all ports)",
           {"ports": "1-65535", "flags": ["-sV", "--script=vuln"]}),
    ("7",  "Vulnerability Scan (vuln script, top 1000 ports)",
           {"ports": "1-1000",  "flags": ["-sV", "--script=vuln"]}),
    ("8",  "Custom Port Scan  (you specify ports + flags)",
           None),
]

def show_scan_menu():
    print(f"\n{BOLD}── Scan Options ─────────────────────────────────────{RESET}")
    for key, label, _ in SCAN_MENU:
        print(f"  [{key}] {label}")
    print()

def get_scan_config():
    show_scan_menu()
    choice = input("  Enter choice: ").strip()
    for key, label, cfg in SCAN_MENU:
        if choice == key:
            if key == "8":
                return build_custom_scan()
            # OS / Aggressive scans need root
            if cfg and ("-O" in cfg["flags"] or "-A" in cfg["flags"]):
                check_root(label)
            return cfg
    print(c("  [!] Invalid choice.", RED))
    return get_scan_config()

def build_custom_scan():
    """Let the user assemble a fully custom scan."""
    print(f"\n{BOLD}  ── Custom Scan Builder ──{RESET}")
    # Ports
    ports_input = input("  Ports (e.g. 80,443,8080 or 21-25 or 1-65535) [default: 1-1000]: ").strip()
    ports = ports_input if ports_input else "1-1000"
    # Extra flags
    print("  Extra flags (space-separated). Examples: -sV  -sC  -O  -A  --script=vuln")
    flags_input = input("  Flags [default: -sV]: ").strip()
    flags = flags_input.split() if flags_input else ["-sV"]
    if "-O" in flags or "-A" in flags:
        check_root("OS fingerprinting / Aggressive mode")
    return {"ports": ports, "flags": flags}

# Run the scan
def run_scan(target, cfg):
    ports  = cfg.get("ports", "1-1000")
    flags  = cfg.get("flags", ["-sV"])
    # Build command; always add XML output so we can parse it.
    fd, tmp_xml = tempfile.mkstemp(prefix="anscan_result_", suffix=".xml")
    os.close(fd)
    cmd = ["nmap", "-p", ports] + flags + ["-oX", tmp_xml, target]

    print(f"\n{CYAN}  Command: {' '.join(cmd)}{RESET}")
    print(c("  Scanning … (this may take a while)\n", YELLOW))

    start = datetime.now()
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True)
        elapsed = datetime.now() - start
        return proc.stdout, proc.stderr, tmp_xml, elapsed
    except Exception as e:
        print(c(f"  [✗] Scan failed: {e}", RED))
        return None, str(e), None, None

# Parse & pretty-print
def parse_and_display(stdout, stderr, xml_path, elapsed):
    """
    Try to parse the XML for a clean table; fall back to raw stdout.
    We avoid the python-nmap dependency and use stdlib xml.etree instead.
    """
    import xml.etree.ElementTree as ET

    parsed_ok = False
    if xml_path and os.path.exists(xml_path):
        try:
            tree = ET.parse(xml_path)
            root = tree.getroot()
            hosts = root.findall("host")
            if hosts:
                parsed_ok = True
                _display_table(hosts)
        except ET.ParseError:
            pass   # fall through to raw output

    if not parsed_ok:
        print(f"\n{BOLD}── Raw Scan Output ──────────────────────────────────{RESET}")
        print(stdout or "No output returned.")

    if stderr and stderr.strip():
        print(c(f"\n[!] Nmap stderr:\n{stderr.strip()}", YELLOW))

    if elapsed:
        print(c(f"\n  Scan completed in {elapsed}", GREEN))


def _extract_host_info(host):
    addr_el = host.find("address[@addrtype='ipv4']")
    addr = addr_el.get("addr", "?") if addr_el is not None else "?"

    status_el = host.find("status")
    state = status_el.get("state", "?") if status_el is not None else "?"
    state_col = GREEN if state == "up" else RED

    hn_el = host.find(".//hostname")
    if hn_el is not None:
        addr = f"{addr} ({hn_el.get('name', '')})"

    return addr, state, state_col


def _extract_open_ports(host):
    open_ports = []
    for port in host.findall(".//port"):
        p_state = port.find("state")
        if p_state is None or p_state.get("state") != "open":
            continue

        svc = port.find("service")
        portid = port.get("portid", "?") + "/" + port.get("protocol", "?")
        svc_name = svc.get("name", "?") if svc is not None else "?"
        version = ""
        if svc is not None:
            version = (svc.get("product", "") + " " + svc.get("version", "")).strip()
        open_ports.append((portid, svc_name, version))

    return open_ports


def _print_host_rows(addr, state, state_col, open_ports, col_widths):
    if not open_ports:
        _print_row([addr, state, "-", "-", "-"], col_widths, state_col)
        return

    first = True
    for portid, svc_name, version in open_ports:
        row_host = addr if first else ""
        row_stat = state if first else ""
        _print_row([row_host, row_stat, portid, svc_name, version], col_widths, state_col)
        first = False


def _print_os_guess(host):
    os_matches = host.findall(".//osmatch")
    if os_matches:
        best = os_matches[0]
        print(c(f"      OS guess: {best.get('name','')} "
                f"(accuracy {best.get('accuracy','')}%)", CYAN))


def _display_table(hosts):
    COL = [18, 6, 8, 20, 30]   # widths for each column
    header = ["HOST", "STATE", "PORT", "SERVICE", "VERSION"]
    sep    = "  " + "  ".join("─" * w for w in COL)

    print(f"\n{BOLD}── Scan Results ─────────────────────────────────────{RESET}")
    print(sep)
    print("  " + "  ".join(h.ljust(COL[i]) for i, h in enumerate(header)))
    print(sep)

    for host in hosts:
        addr, state, state_col = _extract_host_info(host)
        open_ports = _extract_open_ports(host)
        _print_host_rows(addr, state, state_col, open_ports, COL)
        _print_os_guess(host)
        print(sep)

def _print_row(cols, widths, state_colour):
    parts = []
    for i, val in enumerate(cols):
        if i == 1 and val in ("up", "down"):
            parts.append(c(val.ljust(widths[i]), state_colour))
        else:
            parts.append(str(val).ljust(widths[i]))
    print("  " + "  ".join(parts))

# Save results
def offer_save(stdout, xml_path):
    save = input("\n  Save results to file? (yes/no) [no]: ").strip().lower()
    if save != "yes":
        return
    ts   = datetime.now().strftime("%Y%m%d_%H%M%S")
    txt_path = f"scan_{ts}.txt"
    with open(txt_path, "w") as f:
        f.write("Automated Network Scanner Report\n")
        f.write(f"Generated: {datetime.now()}\n")
        f.write("Developed by Ms. Khushi, a Senior Developer and Professional Hacker\n\n")
        f.write(stdout or "")
    print(c(f"  [✓] Text results saved to: {txt_path}", GREEN))
    if xml_path and os.path.exists(xml_path):
        import shutil as sh
        xml_dest = f"scan_{ts}.xml"
        sh.copy(xml_path, xml_dest)
        print(c(f"  [✓] XML  results saved to: {xml_dest}", GREEN))

# Main loop
def main():
    generate_banner()
    check_nmap()

    while True:
        target = get_target()
        cfg    = get_scan_config()

        stdout, stderr, xml_path, elapsed = run_scan(target, cfg)

        if stdout is not None:
            parse_and_display(stdout, stderr, xml_path, elapsed)
            offer_save(stdout, xml_path)
        else:
            print(c("  [✗] Scan produced no output.", RED))
            if stderr:
                print(c(f"  stderr: {stderr}", RED))

        print()
        again = input("  Run another scan? (yes/no) [no]: ").strip().lower()
        if xml_path and os.path.exists(xml_path):
            try:
                os.remove(xml_path)
            except OSError:
                pass
        if again != "yes":
            print(c("\n  Goodbye!\n", CYAN))
            break

if __name__ == "__main__":
    main()
