"""
pyxmap - Output Formatter
Renders HostResult data as coloured terminal tables, plain text, and XML.
"""

import os
import json
import xml.etree.ElementTree as ET
from datetime import datetime
from typing import List, Optional
from engine.scanner import HostResult, PortResult

# ─────────────────────────────────────────────────────────────────────────────
# ANSI colours
# ─────────────────────────────────────────────────────────────────────────────

def _supports_color() -> bool:
    return hasattr(os.sys.stdout, "isatty") and os.sys.stdout.isatty()

USE_COLOR = _supports_color()

def _c(text, *codes) -> str:
    if not USE_COLOR:
        return str(text)
    return "\033[" + ";".join(str(c) for c in codes) + "m" + str(text) + "\033[0m"

def green(t):  return _c(t, 92)
def red(t):    return _c(t, 91)
def yellow(t): return _c(t, 93)
def cyan(t):   return _c(t, 96)
def bold(t):   return _c(t, 1)
def dim(t):    return _c(t, 2)
def magenta(t):return _c(t, 95)

# ─────────────────────────────────────────────────────────────────────────────
# Progress bar
# ─────────────────────────────────────────────────────────────────────────────

def progress_bar(done: int, total: int, width: int = 40, label: str = "") -> str:
    if total == 0:
        pct = 100
    else:
        pct = int(done / total * 100)
    filled = int(width * done / max(total, 1))
    bar = "█" * filled + "░" * (width - filled)
    return f"\r  {cyan(bar)} {pct:3d}%  {dim(label)}"

# ─────────────────────────────────────────────────────────────────────────────
# Banner / header
# ─────────────────────────────────────────────────────────────────────────────

BANNER = f"""
{cyan(bold('  ██████╗ ██╗   ██╗██╗  ██╗███╗   ███╗ █████╗ ██████╗ '))}
{cyan(bold('  ██╔══██╗╚██╗ ██╔╝╚██╗██╔╝████╗ ████║██╔══██╗██╔══██╗'))}
{cyan(bold('  ██████╔╝ ╚████╔╝  ╚███╔╝ ██╔████╔██║███████║██████╔╝'))}
{cyan(bold('  ██╔═══╝   ╚██╔╝   ██╔██╗ ██║╚██╔╝██║██╔══██║██╔═══╝ '))}
{cyan(bold('  ██║        ██║   ██╔╝ ██╗██║ ╚═╝ ██║██║  ██║██║     '))}
{cyan(bold('  ╚═╝        ╚═╝   ╚═╝  ╚═╝╚═╝     ╚═╝╚═╝  ╚═╝╚═╝     '))}
  {bold('Pure-Python Network Scanner')}  {dim('v2.0')}  {dim('— No nmap needed')}
    {dim('Developed by Ms. Khushi, a Senior Developer and Professional Hacker')}
  {dim('For educational & authorised use only.')}
"""


def print_banner():
    print(BANNER)

# ─────────────────────────────────────────────────────────────────────────────
# Host result renderer
# ─────────────────────────────────────────────────────────────────────────────

_SEP = "  " + "─" * 70

def render_host(host: HostResult, show_closed: bool = False,
                verbose: bool = False) -> str:
    lines = []
    lines.append("")
    lines.append(_SEP)

    # Header
    state_str = green("up") if host.state == "up" else red("down")
    name_str = f"  {cyan(bold(host.ip))}"
    if host.hostname:
        name_str += f"  ({cyan(host.hostname)})"
    name_str += f"   [{state_str}]"
    if host.latency_ms:
        name_str += f"  {dim(f'{host.latency_ms:.1f} ms')}"
    lines.append(name_str)

    if host.state == "down":
        lines.append(f"  {dim('Host appears to be offline.')}")
        return "\n".join(lines)

    # OS info
    if host.os_guess and host.os_guess != "Unknown":
        lines.append(f"  {dim('OS Guess:')} {yellow(host.os_guess)}"
                     f" {dim(f'({host.os_confidence}% confidence)')}"
                     f"  {dim(f'TTL={host.ttl}')}")

    if not host.ports:
        lines.append(f"  {dim('No open ports found.')}")
        return "\n".join(lines)

    # Column widths
    port_w, state_w, svc_w, ver_w = 9, 8, 20, 35
    lines.append("")
    # Table header
    hdr = (f"  {bold('PORT'.ljust(port_w))}"
           f"  {bold('STATE'.ljust(state_w))}"
           f"  {bold('SERVICE'.ljust(svc_w))}"
           f"  {bold('VERSION')}")
    lines.append(hdr)
    lines.append("  " + "─" * (port_w + state_w + svc_w + ver_w + 8))

    for p in host.ports:
        if p.state != "open" and not show_closed:
            continue
        port_str = f"{p.port}/{p.protocol}"
        if p.state == "open":
            state_col = green(p.state.ljust(state_w))
        elif p.state == "filtered":
            state_col = yellow(p.state.ljust(state_w))
        else:
            state_col = dim(p.state.ljust(state_w))

        ver = p.version[:ver_w] if p.version else ""
        row = (f"  {cyan(port_str.ljust(port_w))}"
               f"  {state_col}"
               f"  {p.service.ljust(svc_w)}"
               f"  {ver}")
        lines.append(row)

        if verbose and p.banner:
            banner_preview = p.banner.replace("\n", " ").replace("\r", "")[:120]
            lines.append(f"  {dim('  └─ Banner: ' + banner_preview)}")

    lines.append("")
    return "\n".join(lines)


def render_summary(results: List[HostResult], elapsed: float) -> str:
    lines = []
    up   = [h for h in results if h.state == "up"]
    down = [h for h in results if h.state == "down"]
    open_ports = sum(len(h.ports) for h in up)

    lines.append(_SEP)
    lines.append(f"  {bold('Scan Summary')}")
    lines.append(f"  Total hosts scanned : {len(results)}")
    lines.append(f"  Hosts up            : {green(len(up))}")
    lines.append(f"  Hosts down          : {red(len(down))}")
    lines.append(f"  Open ports found    : {cyan(open_ports)}")
    lines.append(f"  Time elapsed        : {elapsed:.2f}s")
    lines.append(f"  Scan finished at    : {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    lines.append(_SEP)
    return "\n".join(lines)

# ─────────────────────────────────────────────────────────────────────────────
# File export
# ─────────────────────────────────────────────────────────────────────────────

def export_txt(results: List[HostResult], path: str):
    with open(path, "w") as f:
        f.write(f"pyxmap Scan Report — {datetime.now()}\n\n")
        for host in results:
            f.write(render_host(host, verbose=True) + "\n")
    print(green(f"  [✓] Text saved  → {path}"))


def export_json(results: List[HostResult], path: str):
    data = []
    for h in results:
        entry = {
            "ip": h.ip, "hostname": h.hostname,
            "state": h.state, "latency_ms": h.latency_ms,
            "os_guess": h.os_guess, "os_confidence": h.os_confidence,
            "ttl": h.ttl,
            "ports": [
                {"port": p.port, "protocol": p.protocol,
                 "state": p.state, "service": p.service,
                 "version": p.version, "banner": p.banner}
                for p in h.ports
            ],
        }
        data.append(entry)
    with open(path, "w") as f:
        json.dump({"scan_time": datetime.now().isoformat(), "hosts": data},
                  f, indent=2)
    print(green(f"  [✓] JSON saved  → {path}"))


def export_xml(results: List[HostResult], path: str):
    root_el = ET.Element("pyxmaprun",
                         start=datetime.now().isoformat(),
                         version="2.0")
    for h in results:
        host_el = ET.SubElement(root_el, "host",
                                addr=h.ip, hostname=h.hostname,
                                state=h.state,
                                latency_ms=str(round(h.latency_ms, 2)),
                                os=h.os_guess,
                                os_conf=str(h.os_confidence),
                                ttl=str(h.ttl))
        ports_el = ET.SubElement(host_el, "ports")
        for p in h.ports:
            ET.SubElement(ports_el, "port",
                          portid=str(p.port),
                          protocol=p.protocol,
                          state=p.state,
                          service=p.service,
                          version=p.version)

    tree = ET.ElementTree(root_el)
    ET.indent(tree, space="  ")
    tree.write(path, encoding="unicode", xml_declaration=True)
    print(green(f"  [✓] XML  saved  → {path}"))
