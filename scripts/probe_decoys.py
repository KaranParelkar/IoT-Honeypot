#!/usr/bin/env python3
"""Probe every decoy once, from the machine you run it on.

Run this on a SECOND host - not the honeypot - so the source address the decoys
record is the real attacker IP you want to see in the logs. It performs one
realistic, low-intensity interaction per decoy and prints what happened:

    python3 scripts/probe_decoys.py --host 192.168.1.50

Then, on the honeypot host:

    python3 scripts/verify_decoy_logs.py --client-ip <this host's IP>

Stdlib only (Python 3.8+), no offensive tooling: every packet is a single
well-formed protocol handshake, exactly what a scanner would send.
"""

from __future__ import annotations

import argparse
import json
import socket
import struct
import sys
import time
import uuid

# -----------------------------------------------------------------------------
# Helpers
# -----------------------------------------------------------------------------


def tcp_send(host: str, port: int, payload: bytes, read_first: int = 0, timeout: float = 4.0) -> bytes:
    """Open a TCP connection, optionally read a banner, send payload, read reply."""
    with socket.create_connection((host, port), timeout) as sock:
        sock.settimeout(timeout)
        data = b""
        if read_first:
            try:
                data += sock.recv(read_first)
            except socket.timeout:
                pass
        if payload:
            sock.sendall(payload)
        try:
            data += sock.recv(4096)
        except socket.timeout:
            pass
        return data


def local_ip_for(host: str) -> str:
    """The source address the target will see (no packets are sent)."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        sock.connect((host, 9))
        return sock.getsockname()[0]
    finally:
        sock.close()


# -----------------------------------------------------------------------------
# Per-decoy probes
# -----------------------------------------------------------------------------


def probe_ssh(host: str, port: int, timeout: float) -> str:
    banner = tcp_send(host, port, b"SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.6\r\n", read_first=256, timeout=timeout)
    text = banner.decode("latin-1", "replace").strip().splitlines()
    return f"banner: {text[0] if text else 'no banner'}"


def probe_telnet(host: str, port: int, timeout: float) -> str:
    with socket.create_connection((host, port), timeout) as sock:
        sock.settimeout(timeout)
        try:
            sock.recv(512)
        except socket.timeout:
            pass
        sock.sendall(b"root\r\n")
        time.sleep(0.4)
        sock.sendall(b"vizxv\r\n")
        time.sleep(0.4)
        sock.sendall(b"id\r\n")
        time.sleep(0.4)
        try:
            reply = sock.recv(2048)
        except socket.timeout:
            reply = b""
    return f"telnet login attempt sent ({len(reply)} bytes back)"


def probe_ftp(host: str, port: int, timeout: float) -> str:
    with socket.create_connection((host, port), timeout) as sock:
        sock.settimeout(timeout)
        try:
            banner = sock.recv(256).decode("latin-1", "replace").strip()
        except socket.timeout:
            banner = "no banner"
        sock.sendall(b"USER admin\r\n")
        time.sleep(0.2)
        sock.sendall(b"PASS admin\r\n")
        time.sleep(0.2)
        sock.sendall(b"QUIT\r\n")
    return f"banner: {banner}"


def probe_http_admin(host: str, port: int, timeout: float) -> str:
    body = "username=admin&password=admin&submit=Login"
    request = (
        f"POST /login.cgi HTTP/1.1\r\nHost: {host}\r\n"
        "User-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64)\r\n"
        "Content-Type: application/x-www-form-urlencoded\r\n"
        f"Content-Length: {len(body)}\r\nConnection: close\r\n\r\n{body}"
    ).encode()
    reply = tcp_send(host, port, request, timeout=timeout)
    status = reply.decode("latin-1", "replace").split("\r\n", 1)[0] or "no reply"
    return f"login POST -> {status}"


def probe_http_proxy(host: str, port: int, timeout: float) -> str:
    # A proxy request for a documentation-range address: nothing is dialled.
    request = (
        "GET http://192.0.2.10/ HTTP/1.1\r\n"
        "Host: 192.0.2.10\r\nUser-Agent: curl/8.5.0\r\nConnection: close\r\n\r\n"
    ).encode()
    reply = tcp_send(host, port, request, timeout=timeout)
    status = reply.decode("latin-1", "replace").split("\r\n", 1)[0] or "no reply"
    return f"proxy GET -> {status}"


def probe_modbus(host: str, port: int, timeout: float) -> str:
    # MBAP header + function 3 (read holding registers), unit 1, 4 registers.
    pdu = struct.pack(">HHHBBHH", 1, 0, 6, 1, 3, 0x0000, 4)
    reply = tcp_send(host, port, pdu, timeout=timeout)
    return f"{len(reply)} bytes back" if reply else "no reply (request sent)"


def probe_s7(host: str, port: int, timeout: float) -> str:
    # TPKT + COTP connection request (rack 0, slot 2) - the first packet any
    # S7 scanner sends.
    cotp = bytes.fromhex("0300001611e00000000100c1020100c2020102c00109")
    reply = tcp_send(host, port, cotp, timeout=timeout)
    return f"{len(reply)} bytes back" if reply else "no reply (request sent)"


def _ber(tag: int, value: bytes) -> bytes:
    length = len(value)
    if length < 0x80:
        return bytes([tag, length]) + value
    encoded = length.to_bytes((length.bit_length() + 7) // 8, "big")
    return bytes([tag, 0x80 | len(encoded)]) + encoded + value


def _ber_int(value: int) -> bytes:
    raw = value.to_bytes(max(1, (value.bit_length() + 8) // 8), "big")
    return _ber(0x02, raw)


def probe_snmp(host: str, port: int, timeout: float) -> str:
    # SNMPv1 GetRequest for sysDescr.0 with community "public".
    oid = bytes.fromhex("2b06010201010100")  # 1.3.6.1.2.1.1.1.0
    varbind = _ber(0x30, _ber(0x06, oid) + _ber(0x05, b""))
    pdu = _ber(0xA0, _ber_int(12345) + _ber_int(0) + _ber_int(0) + _ber(0x30, varbind))
    message = _ber(0x30, _ber_int(0) + _ber(0x04, b"public") + pdu)

    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.settimeout(timeout)
        sock.sendto(message, (host, port))
        try:
            data, _ = sock.recvfrom(2048)
        except socket.timeout:
            return "no reply (request sent)"
    return f"{len(data)} bytes back"


def probe_mqtt(host: str, port: int, timeout: float) -> str:
    client_id = f"probe-{uuid.uuid4().hex[:8]}".encode()
    vh = b"\x00\x04MQTT\x04\x02\x00\x3c"  # v3.1.1, clean session, 60s keepalive
    payload = struct.pack(">H", len(client_id)) + client_id
    remaining = len(vh) + len(payload)
    connect = b"\x10" + bytes([remaining]) + vh + payload

    topic = b"plant/line1/plc/cmd"
    command = b'{"cmd":"open_valve"}'
    pub_vh = struct.pack(">H", len(topic)) + topic + command
    publish = b"\x30" + bytes([len(pub_vh)]) + pub_vh

    with socket.create_connection((host, port), timeout) as sock:
        sock.settimeout(timeout)
        sock.sendall(connect)
        try:
            connack = sock.recv(4)
        except socket.timeout:
            connack = b""
        sock.sendall(publish)
        time.sleep(0.3)
    accepted = "accepted" if connack[:4] == b"\x20\x02\x00\x00" else f"connack={connack.hex() or 'none'}"
    return f"CONNECT {accepted}, PUBLISH sent"


PROBES = [
    ("cowrie-ssh", 22, probe_ssh),
    ("cowrie-telnet", 23, probe_telnet),
    ("opencanary-ftp", 21, probe_ftp),
    ("opencanary-http", 80, probe_http_admin),
    ("opencanary-proxy", 8080, probe_http_proxy),
    ("conpot-modbus", 502, probe_modbus),
    ("conpot-s7", 102, probe_s7),
    ("conpot-snmp", 161, probe_snmp),
    ("mosquitto-mqtt", 1883, probe_mqtt),
]


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--host", required=True, help="honeypot host/IP with the decoy ports published")
    parser.add_argument("--timeout", type=float, default=4.0, help="per-probe socket timeout (default 4s)")
    parser.add_argument("--only", action="append", default=[], help="run only these probes (repeatable)")
    parser.add_argument("--json", action="store_true", help="machine-readable output")
    args = parser.parse_args()

    source = local_ip_for(args.host)
    selected = [p for p in PROBES if not args.only or p[0] in args.only]
    results = []

    for name, port, fn in selected:
        started = time.time()
        try:
            detail, status = fn(args.host, port, args.timeout), "ok"
        except (OSError, socket.timeout) as exc:
            detail, status = f"{type(exc).__name__}: {exc}", "error"
        results.append(
            {
                "probe": name,
                "target": f"{args.host}:{port}",
                "status": status,
                "detail": detail,
                "seconds": round(time.time() - started, 2),
            }
        )

    if args.json:
        print(json.dumps({"source_ip": source, "results": results}, indent=2))
    else:
        print(f"source address as the decoys will see it: {source}\n")
        width = max(len(r["probe"]) for r in results)
        for r in results:
            print(f"  {r['probe']:<{width}}  {r['status']:<5}  {r['detail']}")
        print(f"\nNext, on the honeypot host:")
        print(f"  python3 scripts/verify_decoy_logs.py --client-ip {source}")

    return 0 if all(r["status"] == "ok" for r in results) else 1


if __name__ == "__main__":
    sys.exit(main())
