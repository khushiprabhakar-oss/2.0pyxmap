#!/usr/bin/env python3
"""Test live CVE lookup via NVD API integration."""
import sys
sys.path.insert(0, r"c:\Users\sujal\Downloads\pyxmaptoll-main")

from pyxmap import fetch_nvd_cves, _extract_nvd_keyword, _NVD_CACHE

print("=" * 72)
print("TEST: Live NVD CVE Lookup")
print("=" * 72)

# Test keyword extraction
print("\n--- Keyword Extraction ---")
tests = [
    ("vsftpd 2.3.4 backdoor (CVE-2011-2523)", "ftp", "CVE-2011-2523"),
    ("Outdated OpenSSH -- multiple CVEs", "ssh", "OpenSSH"),
    ("RDP exposed -- BlueKeep/DejaBlue risk", "rdp", "RDP"),
]
for desc, svc, expected_kw in tests:
    kw = _extract_nvd_keyword(desc, svc)
    print(f"  desc='{desc[:45]}...'  keyword='{kw}'")

# Test live fetch (with short timeout)
print("\n--- Live NVD API Query ---")
print("  Querying NVD for 'OpenSSH 5' (max 3 results, timeout 10s)...")
cves = fetch_nvd_cves("OpenSSH 5", max_results=3, timeout=10)

if cves:
    first_err = next((c for c in cves if "error" in c), None)
    if first_err:
        print(f"  Error: {first_err['error']}")
    else:
        print(f"  Found {len(cves)} CVE(s)")
        for c in cves:
            print(f"\n  {c['id']}  CVSS: {c.get('score', 'N/A')}  Severity: {c.get('severity', 'N/A')}")
            print(f"    {c.get('description', 'No description.')[:120]}...")
            if c.get('references'):
                print(f"    Ref: {c['references'][0]}")
else:
    print("  No results returned.")

print("\n--- Cache Check ---")
print(f"  Cache entries: {len(_NVD_CACHE)}")
for k in list(_NVD_CACHE.keys())[:3]:
    print(f"    '{k}': {len(_NVD_CACHE[k])} record(s)")

print("\nAll live CVE tests completed!")
