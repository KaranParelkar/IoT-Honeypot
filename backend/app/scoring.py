"""Severity, scoring and IOC extraction rules for normalized events."""

from __future__ import annotations

import ipaddress
import os
import re

SEVERITY_MEDIUM = int(os.environ.get("SEVERITY_MEDIUM", "30"))
SEVERITY_HIGH = int(os.environ.get("SEVERITY_HIGH", "60"))
SEVERITY_CRITICAL = int(os.environ.get("SEVERITY_CRITICAL", "90"))


def severity_for(score: int) -> str:
    if score >= SEVERITY_CRITICAL:
        return "critical"
    if score >= SEVERITY_HIGH:
        return "high"
    if score >= SEVERITY_MEDIUM:
        return "medium"
    return "low"


# Anything that turns a shell session from "logged in" into "building a botnet".
_DANGEROUS = re.compile(
    r"(wget|curl|tftp|/dev/tcp/|nc\s|ncat|busybox|chmod\s+\+x|base64\s+-d|"
    r"cd\s+/tmp|\.sh\b|mirai|botnet|rm\s+-rf\s+/|chattr|insmod|iptables)",
    re.IGNORECASE,
)

# Post-exploitation reconnaissance is suspicious, but not payload delivery.
_RECON = re.compile(
    r"(uname|cat\s+/proc|ifconfig|ip\s+a|ls\s|ps\s|whoami|id\b|netstat|"
    r"cat\s+/etc/(passwd|shadow|hostname)|mount|df\b)",
    re.IGNORECASE,
)


def score_command(command: str, base: int = 68) -> int:
    """Credential acceptance already scores 100; a shell command scores by intent."""
    if _DANGEROUS.search(command):
        return 92
    if _RECON.search(command):
        return 62
    return base


def attacker_score(
    max_event_score: int,
    event_count: int,
    decoy_count: int,
    credential_accepted: bool,
) -> int:
    """Aggregate one source IP into the 0-99 risk number the dashboard shows."""
    score = max_event_score
    score += min(8, event_count // 5)
    score += 8 * max(0, decoy_count - 1)
    if credential_accepted:
        score = max(score, 95)
    return max(0, min(99, score))


_IPV4 = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_URL = re.compile(r"\b(?:https?|ftp|tftp)://[^\s'\"<>]+", re.IGNORECASE)
_SHA256 = re.compile(r"\b[a-fA-F0-9]{64}\b")
_DOMAIN = re.compile(r"\b(?!(?:\d{1,3}\.){3}\d{1,3}\b)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}\b", re.IGNORECASE)

# Domains that show up in every shell session and mean nothing on their own.
_BENIGN_DOMAINS = {"localhost", "example.com", "example.org", "test.local"}


def extract_iocs(text: str) -> list[tuple[str, str]]:
    """Pull URLs, hashes, domains and public IPs out of captured text."""
    if not text:
        return []
    found: list[tuple[str, str]] = []
    seen: set[tuple[str, str]] = set()

    def add(kind: str, value: str) -> None:
        value = value.strip().rstrip(".,;)")
        key = (kind, value)
        if value and key not in seen:
            seen.add(key)
            found.append((kind, value))

    for url in _URL.findall(text):
        add("url", url)
    for digest in _SHA256.findall(text):
        add("sha256", digest.lower())
    # URLs contain hosts that would echo back as domains, so strip them first.
    without_urls = _URL.sub(" ", text)
    for domain in _DOMAIN.findall(without_urls):
        if domain.lower() not in _BENIGN_DOMAINS:
            add("domain", domain.lower())
    for ip in _IPV4.findall(without_urls):
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            continue
        if addr.is_global:
            add("ip", ip)
    return found


def geolocate(src_ip: str) -> tuple[str, str]:
    """Country/ASN label for an IP.

    No GeoIP database ships with the repo, so this is deliberately honest:
    private space is labelled as the lab and everything else stays unresolved.
    Drop a MaxMind DB in later without touching the schema.
    """
    try:
        addr = ipaddress.ip_address(src_ip)
    except ValueError:
        return ("Unknown", "unresolved")
    if addr.is_private or addr.is_loopback or addr.is_link_local:
        return ("LAN (private)", "lab-network")
    return ("Unknown", "unresolved")
