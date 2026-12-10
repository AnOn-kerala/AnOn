#!/usr/bin/env python3
"""
AnOn - a multithreaded TCP port scanner with banner grabbing.

For educational use and authorized security testing ONLY.
Only scan systems you own or have explicit written permission to test.
"""

import argparse
import json
import socket
import sys
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime

COMMON_PORTS = [
    21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 443, 445,
    993, 995, 1723, 3306, 3389, 5432, 5900, 6379, 8080, 8443, 27017,
]


def parse_ports(spec: str) -> list[int]:
    """Parse '22,80,443' or '1-1024' or a mix like '22,80,8000-8100'."""
    ports = set()
    for part in spec.split(","):
        part = part.strip()
        if not part:
            continue
        if "-" in part:
            start, end = part.split("-", 1)
            start, end = int(start), int(end)
            if start > end:
                raise ValueError(f"Invalid range: {part}")
            ports.update(range(start, end + 1))
        else:
            ports.add(int(part))
    bad = [p for p in ports if not 1 <= p <= 65535]
    if bad:
        raise ValueError(f"Ports out of range (1-65535): {bad[:5]}")
    return sorted(ports)


def grab_banner(sock: socket.socket, port: int) -> str:
    """Try to read a service banner. Sends a small probe for HTTP-like ports."""
    try:
        if port in (80, 8080, 8000, 8443):
            sock.sendall(b"HEAD / HTTP/1.0\r\n\r\n")
        data = sock.recv(256)
        return data.decode(errors="ignore").strip().splitlines()[0][:100] if data else ""
    except (socket.timeout, OSError, IndexError):
        return ""


def scan_port(host: str, port: int, timeout: float) -> dict | None:
    """Return a result dict if the port is open, otherwise None."""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.settimeout(timeout)
            if s.connect_ex((host, port)) != 0:
                return None
            try:
                service = socket.getservbyport(port, "tcp")
            except OSError:
                service = "unknown"
            banner = grab_banner(s, port)
            return {"port": port, "state": "open", "service": service, "banner": banner}
    except OSError:
        return None


def run_scan(host: str, ports: list[int], threads: int, timeout: float) -> list[dict]:
    results = []
    with ThreadPoolExecutor(max_workers=threads) as pool:
        futures = {pool.submit(scan_port, host, p, timeout): p for p in ports}
        for fut in as_completed(futures):
            res = fut.result()
            if res:
                results.append(res)
                print(f"  [+] {res['port']:<6} open   {res['service']:<12} {res['banner']}")
    return sorted(results, key=lambda r: r["port"])


def main() -> int:
    ap = argparse.ArgumentParser(
        description="AnOn - simple multithreaded TCP port scanner (authorized use only)."
    )
    ap.add_argument("target", help="Hostname or IP address to scan")
    ap.add_argument("-p", "--ports", default="1-1024",
                    help="Ports: '80,443' or '1-1024' (default: 1-1024)")
    ap.add_argument("--common", action="store_true", help="Scan only common ports")
    ap.add_argument("-t", "--threads", type=int, default=100, help="Worker threads (default: 100)")
    ap.add_argument("--timeout", type=float, default=1.0, help="Per-port timeout in seconds")
    ap.add_argument("-o", "--output", help="Save results to a JSON file")
    ap.add_argument("--i-have-permission", action="store_true",
                    help="Confirm you are authorized to scan this target (required for non-local targets)")
    args = ap.parse_args()

    try:
        ip = socket.gethostbyname(args.target)
    except socket.gaierror:
        print(f"Error: cannot resolve '{args.target}'", file=sys.stderr)
        return 1

    local = ip.startswith("127.") or args.target in ("localhost",)
    if not local and not args.i_have_permission:
        print("Refusing to scan a non-local target without --i-have-permission.\n"
              "Only scan systems you own or are explicitly authorized to test.\n"
              "Safe practice target: scanme.nmap.org (allowed by the Nmap project).",
              file=sys.stderr)
        return 2

    try:
        ports = COMMON_PORTS if args.common else parse_ports(args.ports)
    except ValueError as e:
        print(f"Error: {e}", file=sys.stderr)
        return 1

    print(f"AnOn | target: {args.target} ({ip}) | {len(ports)} ports | {args.threads} threads")
    print(f"Started: {datetime.now():%Y-%m-%d %H:%M:%S}\n")

    start = time.time()
    results = run_scan(ip, ports, args.threads, args.timeout)
    elapsed = time.time() - start

    print(f"\nDone in {elapsed:.2f}s - {len(results)} open port(s) found.")

    if args.output:
        report = {
            "target": args.target,
            "ip": ip,
            "scanned_at": datetime.now().isoformat(timespec="seconds"),
            "ports_scanned": len(ports),
            "duration_seconds": round(elapsed, 2),
            "open_ports": results,
        }
        with open(args.output, "w") as f:
            json.dump(report, f, indent=2)
        print(f"Report saved to {args.output}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
