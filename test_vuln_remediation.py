#!/usr/bin/env python3
"""Quick functional test for vulnerability remediation features."""
import sys
sys.path.insert(0, r"c:\Users\sujal\Downloads\pyxmaptoll-main")

from pyxmap import (
    PortResult, HostResult, WebReconResult,
    check_vulns, check_web_vulns,
    PORT_SECURITY_ADVICE, VULN_REMEDIATION, WEB_VULN_REMEDIATION
)

print("=" * 72)
print("TEST 1: check_vulns with known vulnerability patterns")
print("=" * 72)

# Mock host with SSH (outdated) + HTTP (Apache 2.2) + Redis + MySQL
host = HostResult(
    ip="192.168.1.100",
    hostname="testhost.local",
    state="up",
    ports=[
        PortResult(port=22, state="open", service="ssh", version="OpenSSH 5.3p1"),
        PortResult(port=80, state="open", service="http", version="Apache/2.2.34"),
        PortResult(port=6379, state="open", service="redis", version="Redis 3.0.6"),
        PortResult(port=3306, state="open", service="mysql", version="5.5.62"),
        PortResult(port=445, state="open", service="microsoft-ds", version=""),
    ]
)
check_vulns([host])

print("\n" + "=" * 72)
print("TEST 2: check_web_vulns with security header issues")
print("=" * 72)

web = WebReconResult(
    url="https://example.com",
    ip="93.184.216.34",
    status_code=200,
    server="nginx/1.18.0",
    security_issues=[
        "Missing HSTS (HTTP Strict Transport Security)",
        "Missing X-Frame-Options  -> clickjacking risk",
        "Missing Content-Security-Policy (CSP)",
        "Server version exposed: nginx/1.18.0",
    ],
    open_dirs=[
        "/admin [200]",
        "/phpmyadmin/ [403]",
    ],
)
check_web_vulns(web)

print("\n" + "=" * 72)
print("TEST 3: Database coverage counts")
print("=" * 72)
print(f"  PORT_SECURITY_ADVICE entries: {len(PORT_SECURITY_ADVICE)}")
print(f"  VULN_REMEDIATION entries:    {len(VULN_REMEDIATION)}")
print(f"  WEB_VULN_REMEDIATION entries: {len(WEB_VULN_REMEDIATION)}")
print("\nAll tests completed successfully!")
