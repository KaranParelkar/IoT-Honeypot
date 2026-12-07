#!/usr/bin/env python3
"""Verify that every decoy recorded a given attacker IP in its own log dir.

Run on the honeypot host after scripts/probe_decoys.py ran somewhere else:

    python3 scripts/verify_decoy_logs.py --client-ip 192.168.1.77
    python3 scripts/verify_decoy_logs.py --client-ip 192.168.1.77 --since-minutes 10

Checks, per decoy, that at least one structured event carries the expected
source address. It also detects the OpenCanary-on-a-bridge failure mode where
src_host is the Docker gateway (172.31.240.1) instead of the client, and says
what to do about it.

Exit status: 0 all required checks passed, 1 otherwise (SKIP does not fail).
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import time
from pathlib import Path


class Check:
    def __init__(self, decoy: str, log: Path, required: bool = True) -> None:
        self.decoy = decoy
        self.log = log
        self.required = required


def _json_lines(path: Path, since: float | None):
    with path.open("r", encoding="utf-8", errors="replace") as fh:
        for line in fh:
            line = line.strip()
            if not line:
                continue
            try:
                yield json.loads(line)
            except json.JSONDecodeError:
                continue


def _fresh(path: Path, since: float | None) -> Path | None:
    if not path.exists():
        return None
    if since is not None and path.stat().st_mtime < since:
        return None
    return path


def check_cowrie(path: Path, ip: str, since: float | None) -> tuple[str, str]:
    ips: set[str] = set()
    hits = 0
    for event in _json_lines(path, since):
        src = event.get("src_ip")
        if src:
            ips.add(src)
            if src == ip:
                hits += 1
    if hits:
        return "PASS", f"{hits} events with src_ip={ip}"
    if ip in ips:
        return "PASS", f"src_ip={ip} present"
    return "FAIL", f"no src_ip={ip}; saw {sorted(ips)[:4] or 'nothing'}"


def check_conpot(path: Path, ip: str, since: float | None) -> tuple[str, str]:
    ips: set[str] = set()
    hits = 0
    for event in _json_lines(path, since):
        src = event.get("src_ip")
        if src:
            ips.add(src)
            if src == ip:
                hits += 1
    if hits:
        return "PASS", f"{hits} events with src_ip={ip}"
    return "FAIL", f"no src_ip={ip}; saw {sorted(ips)[:4] or 'nothing'}"


def check_opencanary(path: Path, ip: str, since: float | None) -> tuple[str, str]:
    ips: set[str] = set()
    hits = 0
    for event in _json_lines(path, since):
        src = event.get("src_host")
        if src:
            ips.add(src)
            if src == ip:
                hits += 1
    if hits:
        return "PASS", f"{hits} alerts with src_host={ip}"

    gateways = sorted(x for x in ips if x.startswith("172.31."))
    if gateways:
        return (
            "FAIL",
            f"src_host is the Docker gateway {gateways[0]}, not {ip} - "
            "OpenCanary is resolving the peer through the bridge; see docs/phase1-decoys.md"
        )
    return "FAIL", f"no src_host={ip}; saw {sorted(ips)[:4] or 'nothing'}"


def check_mosquitto(path: Path, ip: str, since: float | None) -> tuple[str, str]:
    needle = f"New client connected from {ip}"
    hits = 0
    with path.open("r", encoding="utf-8", errors="replace") as fh:
        for line in fh:
            if needle in line:
                hits += 1
    if hits:
        return "PASS", f"{hits} broker connections from {ip}"
    return "FAIL", "no 'New client connected from' line for that address"


def check_mqtt_messages(path: Path, ip: str, since: float | None) -> tuple[str, str]:
    # Publisher identity is not carried in MQTT PUBLISH, so this file proves the
    # JSON pipeline works rather than attribution. The broker log owns src_ip.
    count = sum(1 for _ in _json_lines(path, since))
    if count:
        return "PASS", f"{count} JSON messages recorded (attribution: mosquitto.log)"
    return "FAIL", "messages.jsonl is empty or missing"


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--client-ip", required=True, help="the source IP you expect in the logs")
    parser.add_argument("--logs", default=os.environ.get("DECOY_LOG_DIR", "./data/logs"), help="decoy log root (default ./data/logs)")
    parser.add_argument("--since-minutes", type=float, default=None, help="ignore files last modified longer ago than this")
    args = parser.parse_args()

    root = Path(args.logs)
    since = time.time() - args.since_minutes * 60 if args.since_minutes else None

    checks = [
        (Check("cowrie", root / "cowrie" / "cowrie.json"), check_cowrie),
        (Check("conpot", root / "conpot" / "conpot.json"), check_conpot),
        (Check("opencanary", root / "opencanary" / "opencanary.log"), check_opencanary),
        (Check("mosquitto", root / "mosquitto" / "mosquitto.log"), check_mosquitto),
        (Check("mqtt-fleet", root / "mqtt" / "messages.jsonl", required=False), check_mqtt_messages),
    ]

    failures = 0
    print(f"decoy logs under {root.resolve()}  (expecting {args.client_ip})\n")
    width = max(len(c.decoy) for c, _ in checks)

    for check, fn in checks:
        path = _fresh(check.log, since)
        if path is None:
            verdict, detail = ("FAIL", f"{check.log} missing") if check.required else ("SKIP", f"{check.log} missing")
        else:
            verdict, detail = fn(path, args.client_ip, since)
        if verdict == "FAIL":
            failures += 1
        colour = {"PASS": "\033[1;32m", "FAIL": "\033[1;31m", "SKIP": "\033[1;33m"}[verdict]
        print(f"  {colour}{verdict}\033[0m  {check.decoy:<{width}}  {detail}")

    print()
    if failures:
        print(f"{failures} check(s) failed.")
        return 1
    print("Every decoy recorded the expected attacker source address.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
