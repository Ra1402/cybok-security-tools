"""
TCP Port Scanner with banner grabbing.
Only scan machines you own or have permission to test (e.g. your own VM or 127.0.0.1).

Usage:
    python scanner.py 127.0.0.1
    python scanner.py 192.168.56.101 --ports 1-1024 --threads 200 --timeout 0.5
"""
import argparse
import socket
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime
from pathlib import Path

COMMON_SERVICES = {
    21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 53: "dns", 80: "http",
    110: "pop3", 135: "msrpc", 139: "netbios-ssn", 143: "imap", 443: "https",
    445: "microsoft-ds", 3306: "mysql", 3389: "rdp", 5432: "postgresql",
    5900: "vnc", 6379: "redis", 8000: "http-alt", 8080: "http-proxy",
}
REPORT_DIR = Path(__file__).parent / "reports"


def parse_ports(text):
    """Turn '22,80,1000-1010' into a list of port numbers."""
    ports = set()
    for part in text.split(","):
        if "-" in part:
            start, end = part.split("-")
            ports.update(range(int(start), int(end) + 1))
        else:
            ports.add(int(part))
    return sorted(p for p in ports if 0 < p < 65536)


def grab_banner(sock, port):
    """Some services talk first (SSH, FTP); for web servers we have to ask."""
    try:
        if port in (80, 8000, 8080, 443):
            sock.sendall(b"HEAD / HTTP/1.0\r\n\r\n")
        data = sock.recv(1024).decode(errors="ignore").strip()
        for line in data.splitlines():
            if line.lower().startswith("server:"):
                return line
        return data.splitlines()[0] if data else ""
    except (socket.timeout, OSError):
        return ""


def scan_port(host, port, timeout):
    """Full TCP connect: if connect() succeeds the port is open."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.settimeout(timeout)
        if sock.connect_ex((host, port)) != 0:
            return None
        return port, grab_banner(sock, port)


def main():
    parser = argparse.ArgumentParser(description="Simple threaded TCP port scanner")
    parser.add_argument("host", help="target IP or hostname (only scan machines you own)")
    parser.add_argument("--ports", default="1-1024", help="e.g. 1-1024 or 22,80,443")
    parser.add_argument("--threads", type=int, default=100)
    parser.add_argument("--timeout", type=float, default=0.5)
    args = parser.parse_args()

    host = socket.gethostbyname(args.host)
    ports = parse_ports(args.ports)
    print(f"Scanning {host} ({len(ports)} ports) started {datetime.now():%Y-%m-%d %H:%M:%S}")
    start = time.time()

    with ThreadPoolExecutor(max_workers=args.threads) as pool:
        results = pool.map(lambda p: scan_port(host, p, args.timeout), ports)
        open_ports = [r for r in results if r]

    lines = [f"{'PORT':<10}{'STATE':<8}{'SERVICE':<15}BANNER"]
    for port, banner in open_ports:
        service = COMMON_SERVICES.get(port, "unknown")
        lines.append(f"{str(port) + '/tcp':<10}{'open':<8}{service:<15}{banner[:60]}")
    lines.append(f"\n{len(open_ports)} open ports found in {time.time() - start:.2f} seconds")
    output = "\n".join(lines)
    print(output)

    REPORT_DIR.mkdir(exist_ok=True)
    report = REPORT_DIR / f"scan_{host.replace('.', '_')}.txt"
    report.write_text(f"Target: {host}\nPorts: {args.ports}\n\n{output}\n")
    print(f"Saved to {report}")


if __name__ == "__main__":
    main()
