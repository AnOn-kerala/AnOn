# AnOn

A multithreaded TCP port scanner with service detection and banner grabbing, written in pure Python (no external dependencies).

> **Legal / ethical notice:** Use only on systems you own or have written permission to test. Unauthorized port scanning may be illegal. The tool refuses non-local targets unless you pass `--i-have-permission`.

## Features

- TCP connect scanning with a configurable thread pool (fast)
- Flexible port selection: single ports, ranges, or mixed (`22,80,8000-8100`)
- `--common` mode for the most frequently used ports
- Service name lookup and basic banner grabbing (SSH, FTP, SMTP, HTTP, etc.)
- JSON report export for documentation
- Built-in authorization safeguard

## Requirements

- Python 3.10+

## Usage

```bash
# Scan your own machine (first 1024 ports)
python3 anon.py localhost

# Common ports only
python3 anon.py localhost --common

# Custom ports + save report
python3 anon.py 192.168.1.10 -p 22,80,443,8000-8100 -o report.json --i-have-permission

# Safe practice target (permitted by Nmap project)
python3 anon.py scanme.nmap.org --common --i-have-permission
```

## Install

```bash
pip install anon-portscanner
AnOn localhost --common
```

Or from source:

```bash
git clone https://github.com/<your-username>/AnOn.git
cd AnOn
pip install .
AnOn localhost --common
```

## Example output

```
AnOn | target: localhost (127.0.0.1) | 24 ports | 100 threads

  [+] 22     open   ssh          SSH-2.0-OpenSSH_9.6
  [+] 80     open   http         HTTP/1.0 200 OK

Done in 0.12s - 2 open port(s) found.
```

## How it works

1. Resolves the hostname to an IP.
2. Submits one `connect_ex()` task per port to a `ThreadPoolExecutor`.
3. A port that completes the TCP handshake is marked open.
4. Looks up the service name and tries to read a banner.
5. Prints results live and optionally writes a JSON report.

## Possible improvements

- UDP scanning
- SYN (half-open) scan using `scapy`
- CIDR / multi-host scanning
- CSV / HTML reports
- OS fingerprinting hints from banners

## What I learned

TCP three-way handshake, sockets, concurrency with thread pools, service enumeration, and responsible security-testing practices.
