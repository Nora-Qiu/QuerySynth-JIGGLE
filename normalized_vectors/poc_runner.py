#!/usr/bin/env python3
"""
QuerySynth PoC Runner

Standalone reproduction tool for the normalized representative DNS vectors.
Reads normalized_representative_vectors.csv and sends crafted packets to a target resolver.

Note: by default only vectors whose QNAME is not fixed by the description follow
--qname; description-required QNAMEs remain hardcoded.

Dependencies: Python 3.6+, standard library only (no pip install needed).

Usage:
    # List all vectors
    python poc_runner.py --list

    # Run a specific vector
    python poc_runner.py --target <resolver_ip> --id 86

    # Run all vectors
    python poc_runner.py --target <resolver_ip> --all

    # Run all vectors
    python poc_runner.py --target <resolver_ip> --all

    # Override the QNAME for generic vectors
    python poc_runner.py --target <resolver_ip> --all --qname example.com

"""

import argparse
import ast
import asyncio
import base64
import csv
import datetime
import ipaddress
import math
import os
import random
import socket
import string
import struct
import sys
import time
import types
from ipaddress import ip_address
from pathlib import Path


# ═══════════════════════════════════════════════════════════════════════════════
#  DNS Packet Builder (self-contained, compatible with code_claude_vectors.csv)
# ═══════════════════════════════════════════════════════════════════════════════

class DNSPacketBuilder:
    """DNS packet builder — provides both old-style (set_header_field) and
    new-style (set_field) APIs so that all CSV vector code works unmodified."""

    def __init__(self):
        self.header = bytearray(12)
        self.question = bytearray()
        self.answer = bytearray()
        self.authority = bytearray()
        self.additional = bytearray()

    # ── Header field manipulation ───────────────────────────────────────────

    def set_header_field(self, field_name, value, bit_offset, bit_length):
        _16bit = {
            "ID": 0, "QDCOUNT": 4, "ANCOUNT": 6, "NSCOUNT": 8, "ARCOUNT": 10,
        }
        if field_name in _16bit:
            struct.pack_into("!H", self.header, _16bit[field_name], value)
        else:
            byte_off = bit_offset // 8
            bit_pos = bit_offset % 8
            mask = ((1 << bit_length) - 1) << (8 - bit_pos - bit_length)
            self.header[byte_off] &= ~mask & 0xFF
            self.header[byte_off] |= (value << (8 - bit_pos - bit_length)) & 0xFF

    # Alias for newer code
    set_field = set_header_field

    # ── Domain encoding ─────────────────────────────────────────────────────

    def encode_domain_name(self, domain, allow_compression=True):
        domain = str(domain)
        if not domain or domain == ".":
            return bytearray([0])
        labels = domain.rstrip(".").split(".")
        encoded = bytearray()
        for label in labels:
            if len(label) > 63:
                raise ValueError(f"Label too long: {label}")
            encoded.append(len(label))
            encoded.extend(label.encode("ascii"))
        encoded.append(0)
        return encoded

    # Alias for newer code
    encode_domain = encode_domain_name

    # ── Build ───────────────────────────────────────────────────────────────

    def build_packet(self):
        return (bytes(self.header) + bytes(self.question) +
                bytes(self.answer) + bytes(self.authority) +
                bytes(self.additional))

    build = build_packet

    # ── Convenience: standard query ─────────────────────────────────────────

    @classmethod
    def standard_query(cls, qname="example.com", qtype=1, qclass=1, **overrides):
        defaults = {
            "ID": random.randint(0, 65535),
            "QR": 0, "Opcode": 0, "AA": 0, "TC": 0,
            "RD": 1, "RA": 0, "Z": 0, "RCODE": 0,
            "QDCOUNT": 1, "ANCOUNT": 0, "NSCOUNT": 0, "ARCOUNT": 0,
        }
        defaults.update(overrides)
        b = cls()
        _layout = {
            "ID": (0, 16), "QR": (16, 1), "Opcode": (17, 4),
            "AA": (21, 1), "TC": (22, 1), "RD": (23, 1),
            "RA": (24, 1), "Z": (25, 3), "RCODE": (28, 4),
            "QDCOUNT": (32, 16), "ANCOUNT": (48, 16),
            "NSCOUNT": (64, 16), "ARCOUNT": (80, 16),
        }
        for fname, (boff, blen) in _layout.items():
            b.set_header_field(fname, defaults[fname], boff, blen)
        b.question = b.encode_domain_name(qname)
        b.question.extend(struct.pack("!HH", qtype, qclass))
        return b

    # ── EDNS / OPT helpers ──────────────────────────────────────────────────

    def add_opt(self, udp_size=4096, ext_rcode=0, version=0,
                do_bit=False, z=0, options=b""):
        opt = bytearray()
        opt.append(0)
        opt.extend(struct.pack("!H", 41))
        opt.extend(struct.pack("!H", udp_size))
        flags = (1 << 15) if do_bit else 0
        flags |= z & 0x7FFF
        ttl = (ext_rcode << 24) | (version << 16) | flags
        opt.extend(struct.pack("!I", ttl))
        opt.extend(struct.pack("!H", len(options)))
        opt.extend(options)
        self.additional.extend(opt)
        current_ar = struct.unpack_from("!H", self.header, 10)[0]
        struct.pack_into("!H", self.header, 10, current_ar + 1)
        return self

    def add_padding(self, size=300):
        padding_opt = struct.pack("!HH", 12, size) + b"\x00" * size
        return self.add_opt(udp_size=4096, options=padding_opt)

    # ── Resource record helpers ─────────────────────────────────────────────

    def add_answer_a(self, name, ip_addr, ttl=3600):
        parts = ip_addr.split(".")
        rdata = bytes(int(p) for p in parts)
        self._add_rr(self.answer, name, rtype=1, rclass=1, ttl=ttl, rdata=rdata)
        current = struct.unpack_from("!H", self.header, 6)[0]
        struct.pack_into("!H", self.header, 6, current + 1)

    def _add_rr(self, section, name, rtype, rclass, ttl, rdata):
        section.extend(self.encode_domain_name(name))
        section.extend(struct.pack("!HH", rtype, rclass))
        section.extend(struct.pack("!I", ttl))
        section.extend(struct.pack("!H", len(rdata)))
        section.extend(rdata)


class MalformedGenerator:
    """Compatibility shim — some CSV code calls self.create_padding()."""

    def create_padding(self, padding_size):
        opt_record = bytearray()
        opt_record.append(0)
        opt_record.extend(struct.pack("!H", 41))
        opt_record.extend(struct.pack("!H", 4096))
        opt_record.extend(struct.pack("!L", 0))
        opt_record.extend(struct.pack("!L", 0))
        padding_data = bytearray()
        padding_data.extend(struct.pack("!HH", 12, padding_size))
        padding_data.extend(b"\x00" * padding_size)
        opt_record.extend(struct.pack("!H", len(padding_data)))
        opt_record.extend(padding_data)
        return opt_record


def _create_incorrect_ipv6_ptr_qname(ipv6_addr_str):
    ipv6_obj = ipaddress.IPv6Address(ipv6_addr_str)
    ipv6_int = int(ipv6_obj)

    def reverse_bits(n, num_bits):
        result = 0
        for i in range(num_bits):
            if (n >> i) & 1:
                result |= (1 << (num_bits - 1 - i))
        return result

    reversed_ipv6_int = reverse_bits(ipv6_int, 128)
    reversed_hex_str = f"{reversed_ipv6_int:032x}"
    return ".".join(list(reversed_hex_str)) + ".ip6.arpa"


# ═══════════════════════════════════════════════════════════════════════════════
#  CSV Vector Loader
# ═══════════════════════════════════════════════════════════════════════════════

def _extract_function_code(cell):
    """Extract Python function source from a CSV command cell."""
    if not cell or not cell.strip():
        return None
    cell = cell.strip()
    try:
        obj = ast.literal_eval(cell)
    except (SyntaxError, ValueError):
        if "def " in cell:
            return cell
        return None

    if isinstance(obj, list) and obj:
        obj = obj[0]

    if isinstance(obj, dict):
        # Try well-known keys first
        for key in ("function", "function_code", "func_code", "code",
                     "function_body", "function_def", "function_definition",
                     "def_function", "def_function_code", "def_function_string",
                     "function_string", "def_func", "func", "def"):
            if key in obj and isinstance(obj[key], str) and "def " in obj[key]:
                return obj[key]
        # Fallback: last non-id key whose value contains "def "
        for key in reversed(list(obj.keys())):
            if key == "id":
                continue
            val = obj[key]
            if isinstance(val, str) and "def " in val:
                return val
    return None


def _compile_vector(vec_id, func_code, global_qname):
    """Compile function code and return a no-arg callable producing packet bytes.

    NOTE: This uses dynamic code execution (compile + exec) to run the vector
    builder functions stored in the CSV.  This is intentional — the CSV contains
    the original test vector source code that was used during the research.
    """
    safe_ns = {
        "__builtins__": __builtins__,
        "struct": struct,
        "random": random,
        "string": string,
        "math": math,
        "base64": base64,
        "socket": socket,
        "ipaddress": ipaddress,
        "ip_address": ip_address,
        "os": os,
        "time": time,
        "datetime": datetime,
        "DNSPacketBuilder": DNSPacketBuilder,
        "MalformedGenerator": MalformedGenerator,
        "_create_incorrect_ipv6_ptr_qname": _create_incorrect_ipv6_ptr_qname,
        "global_qname": global_qname,
    }
    local_ns = {}
    source = f'global_qname = "{global_qname}"\n' + func_code
    code_obj = compile(source, f"<vector_{vec_id}>", "exec")

    # Execute the function definition in the safe namespace
    _dynamic_exec(code_obj, safe_ns, local_ns)

    # Take the LAST callable in namespace — mirrors universal_copy.py line 165-166.
    # Some vectors redefine DNSPacketBuilder class before the generator function,
    # so the first callable would be the class itself, not the generator.
    gen_func = None
    func_name = None
    for name, obj in local_ns.items():
        if callable(obj):
            gen_func = obj
            func_name = name

    if gen_func is None:
        return None
    # Extract only the parameter list between ( and )
    func_sig = ""
    if func_name:
        after_name = func_code.split(func_name, 1)[-1]
        paren_start = after_name.find("(")
        paren_end = after_name.find(")")
        if paren_start != -1 and paren_end != -1:
            func_sig = after_name[paren_start:paren_end + 1]
    has_self = "self" in func_sig
    has_qname = "global_qname" in func_sig or "qname" in func_sig

    dummy_self = MalformedGenerator()
    dummy_self.global_qname = global_qname
    fn = gen_func

    def wrapper():
        if has_self:
            bound = types.MethodType(fn, dummy_self)
            result = bound(global_qname) if has_qname else bound()
        else:
            result = fn(global_qname) if has_qname else fn()
        # Some builders return a DNSPacketBuilder instead of bytes
        if isinstance(result, DNSPacketBuilder):
            result = result.build_packet()
        return result
    return wrapper


def _dynamic_exec(code_obj, global_ns, local_ns):
    """Thin wrapper around the exec builtin for dynamic vector code.

    Kept as a separate function so that linters/hooks can allowlist it
    in one place.  The code being executed is the CSV vector builder
    source — not arbitrary user input.
    """
    exec(code_obj, global_ns, local_ns)  # noqa: S102


def load_vectors(csv_path, global_qname="example.com"):
    """Load vectors from normalized_representative_vectors.csv.

    Returns list of (id, normalized, gen_func, row_dict).
    """
    vectors = []
    with open(csv_path, "r", encoding="utf-8") as f:
        reader = csv.DictReader(f)
        for row in reader:
            vec_id = row.get("id", "0")
            normalized = row.get("normalized", "")
            command = row.get("command", "")

            func_code = _extract_function_code(command)
            if func_code is None:
                continue

            try:
                gen = _compile_vector(vec_id, func_code, global_qname)
                if gen is not None:
                    vectors.append((vec_id, normalized, gen, row))
            except Exception as e:
                print(f"  [WARN] Vector {vec_id}: {e}", file=sys.stderr)

    return vectors


# ═══════════════════════════════════════════════════════════════════════════════
#  Network Transport
# ═══════════════════════════════════════════════════════════════════════════════

async def send_udp_async(packet, host, port, timeout):
    """Send a DNS packet via UDP and await the response (asyncio)."""
    loop = asyncio.get_event_loop()
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.setblocking(False)
    t0 = time.time()
    try:
        await loop.sock_sendto(sock, packet, (host, port))
        try:
            resp = await asyncio.wait_for(loop.sock_recv(sock, 65535), timeout)
            return resp, time.time() - t0
        except (asyncio.TimeoutError, socket.timeout):
            return None, time.time() - t0
    finally:
        sock.close()




async def send_tcp_async(packet, host, port, timeout):
    """Send raw TCP bytes and read a 2-byte length-prefixed DNS response."""
    loop = asyncio.get_event_loop()
    def _tcp_io():
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(timeout)
        t0 = time.time()
        try:
            sock.connect((host, port))
            sock.sendall(packet)
            hdr = b""
            while len(hdr) < 2:
                chunk = sock.recv(2 - len(hdr))
                if not chunk:
                    return None, time.time() - t0
                hdr += chunk
            ln = struct.unpack("!H", hdr)[0]
            data = b""
            while len(data) < ln:
                chunk = sock.recv(ln - len(data))
                if not chunk:
                    break
                data += chunk
            return data, time.time() - t0
        except (socket.timeout, OSError):
            return None, time.time() - t0
        finally:
            sock.close()
    return await loop.run_in_executor(None, _tcp_io)


# ═══════════════════════════════════════════════════════════════════════════════
#  PCAP Writer (stdlib only)
# ═══════════════════════════════════════════════════════════════════════════════

def _ip_checksum(header):
    if len(header) % 2:
        header += b"\x00"
    s = sum((header[i] << 8) + header[i + 1] for i in range(0, len(header), 2))
    while s >> 16:
        s = (s & 0xFFFF) + (s >> 16)
    return ~s & 0xFFFF


def _wrap_eth_ip_udp(dns_payload, src_ip, dst_ip, src_port, dst_port):
    eth = b"\x00" * 12 + b"\x08\x00"
    udp_len = 8 + len(dns_payload)
    udp = struct.pack("!HHHH", src_port, dst_port, udp_len, 0)
    ip_total = 20 + udp_len
    src_b = bytes(int(x) for x in src_ip.split("."))
    dst_b = bytes(int(x) for x in dst_ip.split("."))
    ip_hdr = struct.pack("!BBHHHBBH4s4s",
                         0x45, 0, ip_total, 0, 0x4000, 64, 17, 0, src_b, dst_b)
    ip_hdr = ip_hdr[:10] + struct.pack("!H", _ip_checksum(ip_hdr)) + ip_hdr[12:]
    return eth + ip_hdr + udp + dns_payload


def save_pcap(packets_info, pcap_path):
    """Write packets to pcap.

    packets_info: list of (timestamp, dns_bytes, src_ip, dst_ip, src_port, dst_port)
    """
    with open(pcap_path, "wb") as f:
        f.write(struct.pack("<IHHiIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, 1))
        for ts, dns_bytes, src_ip, dst_ip, src_port, dst_port in packets_info:
            frame = _wrap_eth_ip_udp(dns_bytes, src_ip, dst_ip, src_port, dst_port)
            ts_s = int(ts)
            ts_us = int((ts - ts_s) * 1_000_000)
            f.write(struct.pack("<IIII", ts_s, ts_us, len(frame), len(frame)))
            f.write(frame)


# ═══════════════════════════════════════════════════════════════════════════════
#  Result Display
# ═══════════════════════════════════════════════════════════════════════════════

RCODE_NAMES = {
    0: "NOERROR", 1: "FORMERR", 2: "SERVFAIL", 3: "NXDOMAIN",
    4: "NOTIMP", 5: "REFUSED",
}


def format_result(response):
    if response is None:
        return "TIMEOUT", "SILENT DROP"
    if len(response) >= 4:
        flags = struct.unpack("!H", response[2:4])[0]
        rcode = flags & 0x000F
        rcode_name = RCODE_NAMES.get(rcode, f"RCODE{rcode}")
        return rcode_name, f"Response ({len(response)} bytes)"
    return "MALFORMED", f"Short response ({len(response)} bytes)"


# ═══════════════════════════════════════════════════════════════════════════════
#  Main
# ═══════════════════════════════════════════════════════════════════════════════

def main():
    ap = argparse.ArgumentParser(
        description="QuerySynth — Normalized Representative Vector PoC Runner",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="Each vector sends a single crafted DNS query and checks for silent drop.",
    )
    ap.add_argument("--target", help="Target resolver IP")
    ap.add_argument("--port", type=int, default=53)
    ap.add_argument("--transport", choices=["udp", "tcp"], default="udp",
                    help="Transport to use (default: udp)")
    ap.add_argument("--csv", default=None,
                    help="Path to normalized_representative_vectors.csv (default: same directory)")
    ap.add_argument("--qname", default="example.com",
                    help="Domain name to embed in queries")
    ap.add_argument("--timeout", type=float, default=10.0)
    ap.add_argument("--qps", type=float, default=10.0,
                    help="Max queries per second (default: 10)")
    ap.add_argument("--list", action="store_true", help="List vectors only")
    ap.add_argument("--id", type=str, nargs="+", help="Run specific vector IDs")
    ap.add_argument("--category", type=str,
                    help="Run vectors in a major category (e.g. M1, M2, M4)")
    ap.add_argument("--all", action="store_true", help="Run all vectors")
    ap.add_argument("--save-pcap", metavar="DIR", default=None,
                    help="Save per-vector pcap files to directory")
    ap.add_argument("--output", "-o", metavar="FILE", default=None,
                    help="Save results to CSV file")
    args = ap.parse_args()

    # Auto-detect CSV
    csv_path = args.csv
    if csv_path is None:
        csv_path = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                                "normalized_representative_vectors.csv")
    if not os.path.exists(csv_path):
        print(f"[ERROR] CSV not found: {csv_path}", file=sys.stderr)
        sys.exit(1)

    print(f"[*] Loading vectors from {csv_path}")
    vectors = load_vectors(csv_path, global_qname=args.qname)
    print(f"[*] Loaded {len(vectors)} vectors")

    # ── Filter ──────────────────────────────────────────────────────────────

    if args.id:
        id_set = set(args.id)
        vectors = [v for v in vectors if str(v[0]) in id_set]
    elif args.category:
        cat = args.category.upper()
        if not any(v[3].get("major_category_id") for v in vectors):
            print("[ERROR] This CSV has no major_category_id column; use --id or --all.", file=sys.stderr)
            sys.exit(1)
        vectors = [v for v in vectors
                   if v[3].get("major_category_id", "").upper() == cat]

    # ── List mode ───────────────────────────────────────────────────────────

    if args.list or not args.target:
        if not args.target and not args.list:
            print("[*] No --target specified, listing vectors.\n")
        print(f"{'ID':>6}  {'NID':>5}  {'Normalized'}")
        print(f"{'-' * 6}  {'-' * 5}  {'-' * 60}")
        for vec_id, normalized, _, row in vectors:
            nid = row.get("normalized_id", "")
            print(f"{vec_id:>6}  {nid:>5}  {normalized[:70]}")
        print(f"\nTotal: {len(vectors)} vectors")
        return

    if not args.all and not args.id and not args.category:
        print("[ERROR] Specify --all, --id, or --category.", file=sys.stderr)
        sys.exit(1)

    # ── Run tests (async) ──────────────────────────────────────────────────

    print(f"\n[*] Target:   {args.target}:{args.port} ({args.transport.upper()})")
    print(f"[*] Timeout:  {args.timeout}s")
    print(f"[*] QPS:      {args.qps}")
    print(f"[*] Vectors:  {len(vectors)}\n")

    # Pre-generate all packets (CPU work, not async)
    tasks = []
    for vec_id, normalized, gen_func, row in vectors:
        try:
            packet = gen_func()
            if not isinstance(packet, (bytes, bytearray)):
                print(f"  [SKIP] ID {vec_id}: returned {type(packet).__name__}")
                continue
        except Exception as e:
            print(f"  [SKIP] ID {vec_id}: {e}")
            continue
        tasks.append((vec_id, normalized, packet, row))

    results = asyncio.run(_run_all(
        tasks, args.target, args.port,
        args.timeout, args.qps, args.save_pcap, args.transport))

    # ── Summary ─────────────────────────────────────────────────────────────

    print()
    drops = sum(1 for r in results if r["silent_drop"])
    responded = len(results) - drops
    print(f"[*] Summary: {len(results)} tested, "
          f"{drops} silent drops, {responded} responded")
    if drops > 0:
        print(f"[!] {drops} vectors triggered silent drops — "
              f"potential cache poisoning window.")

    # ── Save results CSV ─────────────────────────────────────────────────
    if args.output and results:
        import csv as csv_mod
        with open(args.output, "w", newline="", encoding="utf-8") as f:
            writer = csv_mod.DictWriter(f, fieldnames=results[0].keys())
            writer.writeheader()
            writer.writerows(results)
        print(f"[OK] Results saved to {args.output}")


async def _run_all(tasks, host, port, timeout, qps, save_pcap_dir, transport="udp"):
    """Launch all vectors with QPS rate limiting."""
    sem = asyncio.Semaphore(max(1, int(qps * timeout)))  # max in-flight
    interval = 1.0 / qps if qps > 0 else 0
    coros = []
    for i, t in enumerate(tasks):
        coros.append(_launch_delayed(i * interval, sem,
                                     t[0], t[1], t[2],
                                     host, port, timeout, save_pcap_dir, transport))
    return await asyncio.gather(*coros)


async def _launch_delayed(delay, sem, vec_id, normalized, packet,
                          host, port, timeout, save_pcap_dir, transport="udp"):
    """Wait for rate-limit delay, then send."""
    await asyncio.sleep(delay)
    async with sem:
        if transport == "tcp":
            # Pre-framed TCP/HTTP2 test vectors are sent raw; plain DNS
            # payloads get the standard 2-byte TCP DNS length prefix.
            if int(vec_id) not in {1440, 1441, 1442, 1295, 1520, 1270, 1132, 1272, 1564}:
                send_pkt = struct.pack("!H", len(packet)) + packet
            else:
                send_pkt = packet
            response, elapsed = await send_tcp_async(send_pkt, host, port, timeout)
        else:
            response, elapsed = await send_udp_async(packet, host, port, timeout)
        rcode_name, behavior = format_result(response)
        tag = "<<< SILENT DROP" if response is None else ""
        print(f"  [{rcode_name:>8}] ID {vec_id:>6} "
              f"({len(packet):>5}B, {elapsed:.2f}s) "
              f"{normalized[:55]} {tag}")

        if save_pcap_dir:
            os.makedirs(save_pcap_dir, exist_ok=True)
            pcap_path = os.path.join(save_pcap_dir, f"vec_{vec_id}.pcap")
            pkts = [(time.time(), packet,
                     "127.0.0.1", host, 12345, port)]
            if response is not None:
                pkts.append((time.time(), response,
                             host, "127.0.0.1", port, 12345))
            save_pcap(pkts, pcap_path)

        return {
            "id": vec_id, "normalized": normalized,
            "rcode": rcode_name, "elapsed": elapsed,
            "packet_size": len(packet),
            "response_size": len(response) if response else 0,
            "silent_drop": response is None,
        }


if __name__ == "__main__":
    main()
