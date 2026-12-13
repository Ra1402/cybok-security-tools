"""
SSH Log Analyser
Reads an OpenSSH log, finds failed login attempts and flags IP addresses
that look like they are brute forcing (MITRE ATT&CK T1110).

Usage:
    python analyser.py                      (uses data/OpenSSH_2k.log)
    python analyser.py path/to/auth.log --threshold 10 --window 60
"""
import argparse
import csv
import re
from collections import Counter, defaultdict
from datetime import datetime
from pathlib import Path

DEFAULT_LOG = Path(__file__).parent.parent / "data" / "OpenSSH_2k.log"
REPORT_DIR = Path(__file__).parent / "reports"

# Patterns for the log lines we care about
FAILED_PASSWORD = re.compile(
    r"Failed password for (invalid user )?(?P<user>\S+) from (?P<ip>\d+\.\d+\.\d+\.\d+)"
)
INVALID_USER = re.compile(r"Invalid user (?P<user>\S+) from (?P<ip>\d+\.\d+\.\d+\.\d+)")
ACCEPTED = re.compile(r"Accepted \w+ for (?P<user>\S+) from (?P<ip>\d+\.\d+\.\d+\.\d+)")
TIMESTAMP = re.compile(r"^(?P<ts>\w{3}\s+\d+\s+\d{2}:\d{2}:\d{2})")


def parse_time(line):
    """Syslog lines have no year, so the year is only used to make a datetime."""
    match = TIMESTAMP.match(line)
    if not match:
        return None
    return datetime.strptime("2026 " + match.group("ts"), "%Y %b %d %H:%M:%S")


def parse_log(path):
    failures = []        # (time, ip, user)
    invalid_users = []   # (ip, user)
    successes = []       # (time, ip, user)
    with open(path, "r", encoding="utf-8", errors="ignore") as f:
        for line in f:
            time = parse_time(line)
            if m := FAILED_PASSWORD.search(line):
                failures.append((time, m.group("ip"), m.group("user")))
            elif m := INVALID_USER.search(line):
                invalid_users.append((m.group("ip"), m.group("user")))
            elif m := ACCEPTED.search(line):
                successes.append((time, m.group("ip"), m.group("user")))
    return failures, invalid_users, successes


def max_burst(times, window_seconds):
    """Largest number of failures from one IP inside any time window."""
    times = sorted(t for t in times if t)
    best, start = 0, 0
    for end in range(len(times)):
        while (times[end] - times[start]).total_seconds() > window_seconds:
            start += 1
        best = max(best, end - start + 1)
    return best


def analyse(failures, invalid_users, successes, threshold, window):
    by_ip = defaultdict(list)
    users_tried = defaultdict(set)
    for time, ip, user in failures:
        by_ip[ip].append(time)
        users_tried[ip].add(user)
    for ip, user in invalid_users:
        users_tried[ip].add(user)

    success_ips = {ip for _, ip, _ in successes}
    results = []
    for ip, times in by_ip.items():
        burst = max_burst(times, window)
        results.append({
            "ip": ip,
            "failed_attempts": len(times),
            "max_in_window": burst,
            "usernames_tried": len(users_tried[ip]),
            "brute_force": burst >= threshold,
            "later_success": ip in success_ips,
        })
    results.sort(key=lambda r: r["failed_attempts"], reverse=True)
    return results


def write_reports(results, failures, invalid_users, successes, threshold, window, log_path):
    REPORT_DIR.mkdir(exist_ok=True)
    csv_path = REPORT_DIR / "ssh_report.csv"
    with open(csv_path, "w", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=results[0].keys())
        writer.writeheader()
        writer.writerows(results)

    flagged = [r for r in results if r["brute_force"]]
    top_users = Counter(u for _, _, u in failures).most_common(5)
    lines = [
        "SSH BRUTE-FORCE REPORT",
        "=" * 50,
        f"Log file:            {log_path.name}",
        f"Failed passwords:    {len(failures)}",
        f"Invalid usernames:   {len(invalid_users)}",
        f"Successful logins:   {len(successes)}",
        f"Unique source IPs:   {len(results)}",
        f"Rule: {threshold}+ failures from one IP within {window} seconds",
        f"IPs flagged:         {len(flagged)}  (MITRE ATT&CK T1110 Brute Force)",
        "",
        f"{'IP address':<18}{'Failures':>9}{'Max/window':>12}{'Users':>7}  Flag",
        "-" * 50,
    ]
    for r in results[:15]:
        flag = "BRUTE FORCE" if r["brute_force"] else ""
        if r["later_success"]:
            flag += " + SUCCESSFUL LOGIN"
        lines.append(f"{r['ip']:<18}{r['failed_attempts']:>9}{r['max_in_window']:>12}"
                     f"{r['usernames_tried']:>7}  {flag}")
    lines += ["", "Most targeted usernames:"]
    lines += [f"  {user:<15}{count} attempts" for user, count in top_users]
    if any(r["brute_force"] and r["later_success"] for r in results):
        lines += ["", "WARNING: a flagged IP later logged in successfully - investigate."]

    report = "\n".join(lines)
    (REPORT_DIR / "ssh_report.txt").write_text(report)
    return report, csv_path


def main():
    parser = argparse.ArgumentParser(description="Detect SSH brute-force attempts in a log file")
    parser.add_argument("logfile", nargs="?", default=DEFAULT_LOG, type=Path)
    parser.add_argument("--threshold", type=int, default=10, help="failures needed to flag an IP")
    parser.add_argument("--window", type=int, default=60, help="time window in seconds")
    args = parser.parse_args()

    failures, invalid_users, successes = parse_log(args.logfile)
    if not failures:
        print("No failed logins found.")
        return
    results = analyse(failures, invalid_users, successes, args.threshold, args.window)
    report, csv_path = write_reports(results, failures, invalid_users, successes,
                                     args.threshold, args.window, args.logfile)
    print(report)
    print(f"\nReports saved to {csv_path.parent}")


if __name__ == "__main__":
    main()
