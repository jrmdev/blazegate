#!/usr/bin/env python3
"""
Test DNS-over-TLS (DoT), DNS-over-HTTPS (DoH), and plain UDP DNS resolvers
by looking up example.com and reporting success/failure + latency.
"""

import ssl
import socket
import struct
import time
import urllib.request
import urllib.error
import json
import sys
import re
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

SCRIPT_DIR = Path(__file__).resolve().parent


def emit(*args, **kwargs):
    """Print progress immediately so long-running probes are visible."""
    kwargs.setdefault("flush", True)
    print(*args, **kwargs)


def build_dns_query(name: str = "example.com", qtype: int = 1) -> bytes:
    """Build a minimal DNS A-record query for *name*."""
    # Header: ID=0xABCD, QR=0 (query), OPCODE=0, RD=1, QDCOUNT=1
    header = struct.pack(">HHHHHH", 0xABCD, 0x0100, 1, 0, 0, 0)

    # Encode QNAME
    labels = b""
    for part in name.rstrip(".").split("."):
        encoded = part.encode()
        labels += bytes([len(encoded)]) + encoded
    labels += b"\x00"

    question = labels + struct.pack(">HH", qtype, 1)  # QTYPE=A, QCLASS=IN
    return header + question


def parse_dns_response(data: bytes) -> bool:
    """Return True if the response has RCODE=0 (NOERROR) and at least one answer."""
    if len(data) < 12:
        return False
    flags = struct.unpack(">H", data[2:4])[0]
    rcode = flags & 0x000F
    ancount = struct.unpack(">H", data[6:8])[0]
    return rcode == 0 and ancount > 0


# ---------------------------------------------------------------------------
# DoT
# ---------------------------------------------------------------------------

def test_dot(host: str, port: int, domain: str = "example.com", timeout: float = 0.6):
    """
    Test a DNS-over-TLS resolver.
    Returns (success: bool, latency_ms: float | None, error: str | None)
    """
    query = build_dns_query(domain)
    # DoT prefixes the query with a 2-byte length
    wire = struct.pack(">H", len(query)) + query

    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE          # speed > strict for a probe script

    start = time.perf_counter()
    try:
        with socket.create_connection((host, port), timeout=timeout) as raw:
            with ctx.wrap_socket(raw, server_hostname=host) as tls:
                tls.sendall(wire)

                # Read the 2-byte length prefix
                length_buf = b""
                while len(length_buf) < 2:
                    chunk = tls.recv(2 - len(length_buf))
                    if not chunk:
                        raise ConnectionError("Connection closed before length prefix")
                    length_buf += chunk

                resp_len = struct.unpack(">H", length_buf)[0]

                # Read the full response
                resp = b""
                while len(resp) < resp_len:
                    chunk = tls.recv(resp_len - len(resp))
                    if not chunk:
                        raise ConnectionError("Connection closed mid-response")
                    resp += chunk

        elapsed_ms = (time.perf_counter() - start) * 1000
        success = parse_dns_response(resp)
        return success, elapsed_ms, None

    except Exception as exc:
        elapsed_ms = (time.perf_counter() - start) * 1000
        return False, elapsed_ms, str(exc)


# ---------------------------------------------------------------------------
# DoH
# ---------------------------------------------------------------------------

def test_doh(url: str, domain: str = "example.com", timeout: float = 0.6):
    """
    Test a DNS-over-HTTPS resolver using RFC 8484 (application/dns-message).
    Returns (success: bool, latency_ms: float | None, error: str | None)
    """
    import base64

    query = build_dns_query(domain)
    dns_param = base64.urlsafe_b64encode(query).rstrip(b"=").decode()
    full_url = f"{url}?dns={dns_param}"

    req = urllib.request.Request(
        full_url,
        headers={
            "Accept": "application/dns-message",
            "User-Agent": "dns-resolver-tester/1.0",
        },
    )

    start = time.perf_counter()
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            data = resp.read()
        elapsed_ms = (time.perf_counter() - start) * 1000
        success = parse_dns_response(data)
        return success, elapsed_ms, None

    except Exception as exc:
        elapsed_ms = (time.perf_counter() - start) * 1000
        return False, elapsed_ms, str(exc)


# ---------------------------------------------------------------------------
# Plain UDP DNS
# ---------------------------------------------------------------------------

def test_udp(host: str, port: int = 53, domain: str = "example.com", timeout: float = 0.6):
    """
    Test a plain UDP DNS resolver.
    Returns (success: bool, latency_ms: float, error: str | None)
    """
    query = build_dns_query(domain)

    start = time.perf_counter()
    try:
        family = socket.AF_INET6 if ":" in host else socket.AF_INET
        with socket.socket(family, socket.SOCK_DGRAM) as sock:
            sock.settimeout(timeout)
            sock.sendto(query, (host, port))
            resp, _ = sock.recvfrom(4096)
        elapsed_ms = (time.perf_counter() - start) * 1000
        success = parse_dns_response(resp)
        return success, elapsed_ms, None

    except Exception as exc:
        elapsed_ms = (time.perf_counter() - start) * 1000
        return False, elapsed_ms, str(exc)


# ---------------------------------------------------------------------------
# Parsing resolver files
# ---------------------------------------------------------------------------

DOT_RE = re.compile(r"^tls://\[?([^\]/:]+)\]?:(\d+)$")

def parse_dot_line(line: str):
    """Parse DoT resolver lines and return ``(host, port)`` or ``None``."""
    line = line.strip()
    if not line or line.startswith("#"):
        return None
    m = DOT_RE.match(line)
    if m:
        return m.group(1), int(m.group(2))
    # Support the bare host/IP format used by dns/dot.txt and default to 853.
    return line, 853


def parse_udp_line(line: str):
    """Return the IP (v4 or v6) from a bare-address line, or None."""
    line = line.strip()
    if not line or line.startswith("#"):
        return None
    return line


def parse_doh_line(line: str):
    """Return the DoH endpoint URL if the line contains one, else ``None``."""
    line = line.strip()
    if not line or line.startswith("#"):
        return None
    if line.startswith("https://"):
        return line
    return None


def resolve_input_path(path_str: str) -> Path:
    """Prefer the provided path, then fall back to a path relative to this script."""
    path = Path(path_str)
    if path.is_absolute() or path.exists():
        return path
    return SCRIPT_DIR / path_str


# ---------------------------------------------------------------------------
# Pretty printing
# ---------------------------------------------------------------------------

GREEN  = "\033[32m"
RED    = "\033[31m"
YELLOW = "\033[33m"
RESET  = "\033[0m"
BOLD   = "\033[1m"

def status_str(success: bool) -> str:
    if success:
        return f"{GREEN}✓ SUCCESS{RESET}"
    return f"{RED}✗ FAILURE{RESET}"


def print_probe_result(label: str, success: bool, latency: float | None, err: str | None):
    """Print a single probe result."""
    tag = status_str(success)
    lat = f"{latency:7.1f} ms" if latency is not None else "       N/A"
    emit(f"  {tag}  {lat}  {label}")
    if err and not success:
        short_err = err if len(err) < 80 else err[:77] + "..."
        emit(f"             {YELLOW}{short_err}{RESET}")


def load_resolvers(path: Path, parser):
    """Return parsed resolvers from *path* using *parser*."""
    entries = []
    with path.open() as fh:
        for raw_line in fh:
            parsed = parser(raw_line)
            if parsed is not None:
                entries.append(parsed)
    return entries


def run_category(title: str, path: Path, entries, worker_fn, max_workers: int):
    """Run one resolver category concurrently and return successful timings."""
    emit(f"{BOLD}{'─'*60}{RESET}")
    emit(f"{BOLD}{title}  [{path}]{RESET}")
    emit(f"{BOLD}{'─'*60}{RESET}")

    if not entries:
        emit(f"  {YELLOW}No valid {title.split()[0]} resolvers found in {path}{RESET}")
        emit()
        return []

    results = []
    with ThreadPoolExecutor(max_workers=max_workers) as executor:
        future_to_label = {
            executor.submit(worker_fn, entry): label
            for label, entry in entries
        }
        for future in as_completed(future_to_label):
            label = future_to_label[future]
            success, latency, err = future.result()
            print_probe_result(label, success, latency, err)
            if success and latency is not None:
                results.append((label, latency))

    emit()
    return sorted(results, key=lambda item: item[1])


def print_summary(category_results):
    """Print the fastest successful resolvers per category."""
    emit(f"{BOLD}{'='*60}{RESET}")
    emit(f"{BOLD}Fastest Resolver Summary{RESET}")
    emit(f"{BOLD}{'='*60}{RESET}")

    for title, results in category_results:
        emit(f"{BOLD}{title}{RESET}")
        if not results:
            emit(f"  {YELLOW}No successful resolvers recorded.{RESET}")
            emit()
            continue

        for index, (label, latency) in enumerate(results[:10], start=1):
            emit(f"  {index:>2}. {latency:7.1f} ms  {label}")
        emit()


def run_tests(dot_file: str = "dot.txt", doh_file: str = "doh.txt",
              udp_file: str = "udp.txt", domain: str = "example.com",
              threads: int = 32):
    threads = max(1, threads)
    emit(f"{BOLD}DNS Resolver Tester — looking up {domain}{RESET}\n")
    category_results = []

    # --- DoT ---
    dot_path = resolve_input_path(dot_file)
    if dot_path.exists():
        dot_entries = [
            (f"tls://{host}:{port}", (host, port))
            for host, port in load_resolvers(dot_path, parse_dot_line)
        ]
        dot_results = run_category(
            "DNS-over-TLS (DoT)",
            dot_path,
            dot_entries,
            lambda entry: test_dot(entry[0], entry[1], domain),
            threads,
        )
        category_results.append(("DNS-over-TLS (DoT)", dot_results))
    else:
        emit(f"{YELLOW}Warning: {dot_path} not found, skipping DoT tests.{RESET}")
        emit()

    # --- DoH ---
    doh_path = resolve_input_path(doh_file)
    if doh_path.exists():
        doh_entries = [
            (url, url)
            for url in load_resolvers(doh_path, parse_doh_line)
        ]
        doh_results = run_category(
            "DNS-over-HTTPS (DoH)",
            doh_path,
            doh_entries,
            lambda entry: test_doh(entry, domain),
            threads,
        )
        category_results.append(("DNS-over-HTTPS (DoH)", doh_results))
    else:
        emit(f"{YELLOW}Warning: {doh_path} not found, skipping DoH tests.{RESET}")
        emit()

    # --- UDP ---
    udp_path = resolve_input_path(udp_file)
    if udp_path.exists():
        udp_entries = [
            (ip, ip)
            for ip in load_resolvers(udp_path, parse_udp_line)
        ]
        udp_results = run_category(
            "Plain UDP DNS",
            udp_path,
            udp_entries,
            lambda entry: test_udp(entry, 53, domain),
            threads,
        )
        category_results.append(("Plain UDP DNS", udp_results))
    else:
        emit(f"{YELLOW}Warning: {udp_path} not found, skipping UDP tests.{RESET}")
        emit()

    print_summary(category_results)


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------

if __name__ == "__main__":
    import argparse

    parser = argparse.ArgumentParser(description="Test DoT, DoH, and UDP DNS resolvers.")
    parser.add_argument("--dot",    default="dot.txt",     help="Path to DoT resolver list (default: dot.txt)")
    parser.add_argument("--doh",    default="doh.txt",     help="Path to DoH resolver list (default: doh.txt)")
    parser.add_argument("--udp",    default="udp.txt",  help="Path to UDP resolver list (default: udp.txt)")
    parser.add_argument("--domain", default="example.com", help="Domain to look up (default: example.com)")
    parser.add_argument("--threads", type=int, default=32, help="Number of worker threads per test category (default: 32)")
    args = parser.parse_args()

    run_tests(args.dot, args.doh, args.udp, args.domain, args.threads)
