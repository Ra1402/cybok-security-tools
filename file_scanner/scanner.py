"""
Static File Scanner
Checks a file (or folder) for signs of being malicious without running it:
  1. SHA-256 / MD5 hash, compared against a list of known-bad hashes
  2. URLs, IP addresses and suspicious commands pulled out of the file's strings
  3. A simple risk score

Usage:
    python scanner.py samples/suspicious_sample.txt
    python scanner.py samples/
    python scanner.py --eicar-test
"""
import argparse
import hashlib
import json
import re
from pathlib import Path

BAD_HASHES_FILE = Path(__file__).parent / "bad_hashes.txt"
REPORT_DIR = Path(__file__).parent / "reports"

URL_RE = re.compile(rb"https?://[^\s\"'<>]+")
IP_RE = re.compile(rb"\b(?:\d{1,3}\.){3}\d{1,3}\b")
STRING_RE = re.compile(rb"[\x20-\x7e]{5,}")   # printable runs, like the 'strings' tool

# Suspicious keywords, with a weight and a short reason (mapped to MITRE ATT&CK where possible)
SUSPICIOUS = {
    "powershell": (2, "PowerShell use (T1059.001)"),
    "-enc": (3, "Encoded PowerShell command (T1027)"),
    "executionpolicy bypass": (3, "Bypasses PowerShell script policy"),
    "cmd.exe /c": (2, "Runs a shell command (T1059.003)"),
    "schtasks": (3, "Creates a scheduled task for persistence (T1053.005)"),
    "currentversion\\run": (3, "Registry Run key persistence (T1547.001)"),
    "certutil -urlcache": (3, "Uses certutil to download files (T1105)"),
    "vssadmin delete shadows": (4, "Deletes backups, common in ransomware (T1490)"),
    ".exe": (1, "Reference to an executable"),
}

# The standard EICAR test string, split so this script is not itself flagged by antivirus
EICAR = b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$" + b"EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"


def load_bad_hashes():
    hashes = {}
    for line in BAD_HASHES_FILE.read_text().splitlines():
        if line.strip() and not line.startswith("#"):
            value, _, name = line.partition(" ")
            hashes[value.lower()] = name.strip()
    return hashes


def scan_bytes(data, name, bad_hashes):
    sha256 = hashlib.sha256(data).hexdigest()
    md5 = hashlib.md5(data).hexdigest()
    text = data.lower().decode(errors="ignore")

    findings, score = [], 0
    if sha256 in bad_hashes:
        findings.append(f"Hash matches known-bad list: {bad_hashes[sha256]}")
        score += 10
    for keyword, (weight, reason) in SUSPICIOUS.items():
        if keyword in text:
            findings.append(reason)
            score += weight

    urls = sorted({u.decode() for u in URL_RE.findall(data)})
    ips = sorted({i.decode() for i in IP_RE.findall(data)})
    score += len(urls) + len(ips)

    verdict = "MALICIOUS" if score >= 10 else "SUSPICIOUS" if score >= 4 else "CLEAN"
    return {
        "file": name, "size_bytes": len(data), "sha256": sha256, "md5": md5,
        "strings_found": len(STRING_RE.findall(data)),
        "urls": urls, "ips": ips, "findings": findings,
        "score": score, "verdict": verdict,
    }


def print_result(r):
    print("=" * 60)
    print(f"File:    {r['file']}  ({r['size_bytes']} bytes)")
    print(f"SHA-256: {r['sha256']}")
    print(f"MD5:     {r['md5']}")
    print(f"Strings: {r['strings_found']}")
    if r["urls"]:
        print("URLs:    " + ", ".join(r["urls"]))
    if r["ips"]:
        print("IPs:     " + ", ".join(r["ips"]))
    for f in r["findings"]:
        print(f"  [!] {f}")
    print(f"Score:   {r['score']}  ->  VERDICT: {r['verdict']}")


def main():
    parser = argparse.ArgumentParser(description="Static file scanner")
    parser.add_argument("target", nargs="?", type=Path, help="file or folder to scan")
    parser.add_argument("--eicar-test", action="store_true",
                        help="scan the EICAR test string in memory (no file is written)")
    args = parser.parse_args()

    bad_hashes = load_bad_hashes()
    results = []
    if args.eicar_test:
        results.append(scan_bytes(EICAR, "EICAR test string (in memory)", bad_hashes))
    if args.target:
        files = [p for p in args.target.rglob("*") if p.is_file()] if args.target.is_dir() else [args.target]
        for path in files:
            results.append(scan_bytes(path.read_bytes(), str(path), bad_hashes))
    if not results:
        parser.print_help()
        return

    for r in results:
        print_result(r)
    REPORT_DIR.mkdir(exist_ok=True)
    out = REPORT_DIR / "scan_results.json"
    out.write_text(json.dumps(results, indent=2))
    print(f"\nJSON report saved to {out}")


if __name__ == "__main__":
    main()
