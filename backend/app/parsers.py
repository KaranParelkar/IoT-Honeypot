"""Per-decoy log parsers.

Every decoy writes a different shape; the collector only cares about this one
dataclass. A parser returns None for lines that are not attacker activity
(banners, keepalives, our own MQTT sensor fleet) so they never reach the DB.

Each parser is tolerant on purpose: decoy images get patched, and a honeypot
that stops ingesting because a log field moved is worse than a slightly noisy
one. Unknown lines still produce a low-severity event when a source IP is
visible, so nothing is silently dropped.
"""

from __future__ import annotations

import ast
import json
import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any

from .scoring import extract_iocs, score_command, severity_for


@dataclass(slots=True)
class Event:
    decoy: str
    service: str
    proto: str
    src_ip: str
    src_port: int
    dst_port: int
    event_type: str
    score: int
    message: str
    ts: datetime
    session_id: str | None = None
    username: str | None = None
    password: str | None = None
    command: str | None = None
    iocs: tuple[tuple[str, str], ...] = ()
    raw: str = ""

    @property
    def severity(self) -> str:
        return severity_for(self.score)


def _int(value: Any) -> int:
    try:
        return int(value)
    except (TypeError, ValueError):
        return 0


def _str(value: Any) -> str | None:
    if value is None:
        return None
    text = str(value)
    return text if text else None


def _parse_ts(value: Any) -> datetime:
    """Decoy logs use ISO-8601, epoch floats and '%Y-%m-%d %H:%M:%S,ms'."""
    if isinstance(value, (int, float)):
        return datetime.fromtimestamp(float(value), tz=timezone.utc)
    text = str(value or "").strip()
    if not text:
        return datetime.now(tz=timezone.utc)
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError:
        for fmt in ("%Y-%m-%d %H:%M:%S,%f", "%Y-%m-%d %H:%M:%S", "%Y-%m-%dT%H:%M:%S"):
            try:
                parsed = datetime.strptime(text, fmt)
                break
            except ValueError:
                continue
        else:
            return datetime.now(tz=timezone.utc)
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def _dig(obj: Any, *path: str) -> Any:
    for key in path:
        if not isinstance(obj, dict):
            return None
        obj = obj.get(key)
    return obj


def _first(obj: dict[str, Any], *keys: str) -> Any:
    for key in keys:
        value = obj.get(key)
        if value not in (None, ""):
            return value
    return None


# =============================================================================
# Cowrie - JSON lines, eventid-tagged
# =============================================================================

_COWRIE_DROP = {
    "cowrie.client.version",
    "cowrie.client.kex",
    "cowrie.client.fingerprint",
    "cowrie.client.size",
    "cowrie.session.params",
    "cowrie.log.closed",
    "cowrie.log.opened",
    "cowrie.direct-tcpip.request",
    "cowrie.direct-tcpip.data",
}


def parse_cowrie(line: str) -> Event | None:
    try:
        obj = json.loads(line)
    except json.JSONDecodeError:
        return None
    if not isinstance(obj, dict):
        return None

    eventid = str(obj.get("eventid") or "")
    if eventid in _COWRIE_DROP:
        return None

    src_ip = _str(obj.get("src_ip"))
    if not src_ip:
        return None

    dst_port = _int(obj.get("dst_port"))
    service = "telnet" if dst_port == 23 else "ssh"
    ts = _parse_ts(obj.get("timestamp"))
    session = _str(obj.get("session"))
    username = _str(obj.get("username"))
    password = _str(obj.get("password"))
    iocs: tuple[tuple[str, str], ...] = ()

    if eventid == "cowrie.session.connect":
        event_type, score = "session.connect", 12
        message = f"{service.upper()} connection from {src_ip}"
    elif eventid == "cowrie.login.success":
        event_type, score = "login.success", 100
        message = f"weak credential accepted: {username}/{password}"
        iocs = tuple(extract_iocs(f"{username} {password}"))
    elif eventid == "cowrie.login.failed":
        event_type, score = "login.failed", 42
        message = f"failed login attempt: {username}/{password}"
    elif eventid == "cowrie.command.input":
        command = _str(obj.get("input")) or ""
        event_type, score = "command.input", score_command(command)
        message = f"shell command executed: {command[:240]}"
        iocs = tuple(extract_iocs(command))
    elif eventid == "cowrie.session.file_download":
        url = _str(obj.get("url")) or ""
        shasum = _str(obj.get("shasum")) or ""
        event_type, score = "file.download", 90
        message = f"payload download: {url or shasum}"
        iocs = tuple(extract_iocs(f"{url} {shasum}"))
    elif eventid == "cowrie.session.file_upload":
        shasum = _str(obj.get("shasum")) or ""
        event_type, score = "file.upload", 88
        message = f"file uploaded to decoy: {shasum or 'unknown hash'}"
        iocs = tuple(extract_iocs(shasum))
    elif eventid == "cowrie.session.closed":
        event_type, score = "session.closed", 6
        message = f"session closed after {_int(obj.get('duration'))}s"
    else:
        event_type, score = eventid or "cowrie.event", 24
        message = _str(obj.get("message")) or event_type

    return Event(
        decoy="cowrie",
        service=service,
        proto="tcp",
        src_ip=src_ip,
        src_port=_int(obj.get("src_port")),
        dst_port=dst_port or (23 if service == "telnet" else 22),
        event_type=event_type,
        score=score,
        message=message,
        ts=ts,
        session_id=session,
        username=username,
        password=password,
        command=_str(obj.get("input")),
        iocs=iocs,
        raw=line,
    )


# =============================================================================
# Conpot - JSON lines from the OT decoy (Modbus / S7 / SNMP)
# =============================================================================

_CONPOT_PORT_SERVICE = {502: "modbus", 5020: "modbus", 102: "s7comm", 10201: "s7comm", 161: "snmp", 16100: "snmp"}
_CONPOT_HIGH = re.compile(r"(write|coil|register|request|data)", re.IGNORECASE)

# Modbus function codes that change the process vs. codes that only read it.
_MODBUS_WRITE_FC = {
    5: "write single coil",
    6: "write single register",
    15: "write multiple coils",
    16: "write multiple registers",
    22: "mask write register",
    23: "read/write multiple registers",
}
_MODBUS_READ_FC = {
    1: "read coils",
    2: "read discrete inputs",
    3: "read holding registers",
    4: "read input registers",
}


def _modbus_function_code(detail: Any) -> int | None:
    """Pull the function code out of a captured Modbus ADU/PDU.

    Conpot 1.0.0 logs the raw frame (bytes, or its repr/hex form) rather than a
    parsed function name, so a coil write is otherwise indistinguishable from a
    read: both arrive as `event_type: conpot.event`. The function code is the
    byte after the 7-byte MBAP header.
    """
    raw: bytes | None = None
    if isinstance(detail, (bytes, bytearray)):
        raw = bytes(detail)
    elif isinstance(detail, str):
        text = detail.strip()
        if text.startswith("b'") and text.endswith("'"):
            text = text[2:-1]
        text = text.replace("\\x", "")
        if re.fullmatch(r"[0-9a-fA-F]{12,}", text):
            try:
                raw = bytes.fromhex(text)
            except ValueError:
                raw = None
    if raw is None:
        return None
    # MBAP = transaction(2) protocol(2) length(2) unit(1), then the function code.
    offset = 7 if len(raw) >= 8 else 0
    if len(raw) <= offset:
        return None
    return raw[offset]


def parse_conpot(line: str) -> Event | None:
    try:
        obj = json.loads(line)
    except json.JSONDecodeError:
        return None
    if not isinstance(obj, dict):
        return None

    src_ip = (
        _first(obj, "src_ip", "remote_ip", "source_ip")
        or _dig(obj, "src", "ip")
        or _dig(obj, "source", "ip")
    )
    src_ip = _str(src_ip)
    if not src_ip:
        return None

    dst_port = _int(_first(obj, "dst_port", "local_port") or _dig(obj, "dst", "port"))
    proto = str(_first(obj, "protocol", "proto") or _CONPOT_PORT_SERVICE.get(dst_port, "tcp")).lower()
    event_type = str(_first(obj, "event_type", "data_type", "type") or "conpot.event")
    ts = _parse_ts(_first(obj, "timestamp", "time", "utc_time"))

    detail = _first(obj, "request", "request_name", "function_name", "detail")
    message = f"{event_type.lower()} on {proto}"
    if detail:
        message = f"{message}: {detail}"

    score = 40
    if event_type.upper() in {"REQUEST", "DATA", "WRITE"} or _CONPOT_HIGH.search(str(detail or "")):
        score = 72
    if proto == "modbus" and event_type.upper() == "REQUEST":
        score = 84  # a write/read against a PLC is deliberate OT interaction

    # Turn a captured Modbus frame into a real event type so write rules fire.
    if proto == "modbus":
        fc = _modbus_function_code(detail)
        if fc in _MODBUS_WRITE_FC:
            event_type = "write"
            message = f"modbus {_MODBUS_WRITE_FC[fc]} (fc={fc})"
            score = 90
        elif fc in _MODBUS_READ_FC:
            event_type = "read"
            message = f"modbus {_MODBUS_READ_FC[fc]} (fc={fc})"
            score = 60

    iocs = tuple(extract_iocs(str(detail or "")))

    return Event(
        decoy="conpot",
        service=proto if proto in {"modbus", "s7comm", "snmp", "http"} else "modbus",
        proto="udp" if proto == "snmp" else "tcp",
        src_ip=src_ip,
        src_port=_int(_first(obj, "src_port", "remote_port") or _dig(obj, "src", "port")),
        dst_port=dst_port or 502,
        event_type=event_type.lower(),
        score=score,
        message=message,
        ts=ts,
        session_id=_str(_first(obj, "session_id", "session")),
        iocs=iocs,
        raw=line,
    )


# =============================================================================
# Mosquitto - text broker log (connection_messages puts the client IP there)
# =============================================================================

_MOSQ_LINE = re.compile(r"^(?P<ts>\d{4}-\d{2}-\d{2}T[0-9:.]+Z|\d{10,13}):\s*(?P<msg>.*)$")
_MOSQ_CONN = re.compile(
    r"New connection from (?P<ip>[0-9a-fA-F:.]+):(?P<port>\d+) on port (?P<dport>\d+)"
)
_MOSQ_CLIENT = re.compile(
    r"New client connected from (?P<ip>[0-9a-fA-F:.]+):(?P<port>\d+) as (?P<client>\S+)"
)


def parse_mosquitto(line: str) -> Event | None:
    match = _MOSQ_LINE.match(line.strip())
    if not match:
        return None
    ts = _parse_ts(match.group("ts"))
    message_text = match.group("msg")

    # One TCP connection logs both lines: emit on the connection line only,
    # otherwise every MQTT client counts twice.
    conn = _MOSQ_CONN.search(message_text)
    if not conn:
        return None
    src_ip = conn.group("ip")
    if "New connection from" not in message_text:
        return None

    client = _MOSQ_CLIENT.search(message_text)
    suffix = f" as {client.group('client')}" if client else ""

    return Event(
        decoy="mosquitto",
        service="mqtt",
        proto="tcp",
        src_ip=src_ip,
        src_port=_int(conn.group("port")),
        dst_port=_int(conn.group("dport")) or 1883,
        event_type="mqtt.connect",
        score=34,
        message=f"MQTT client connected{suffix}",
        ts=ts,
        raw=line,
    )


# =============================================================================
# OpenCanary - JSON lines, Python dict repr, or plain text
# =============================================================================

_OC_PLAIN_IP = re.compile(r"(?P<ip>\d{1,3}(?:\.\d{1,3}){3}):(?P<port>\d+)")
_OC_LOG = {"ftp": "ftp", "http": "http", "httpproxy": "http-proxy"}
_OC_SCORES = {"login": 92, "auth": 92, "connect": 46, "scan": 30}


def _load_oc(line: str) -> dict[str, Any] | None:
    text = line.strip()
    if not text.startswith("{"):
        # "%(message)s" writes the event dict with Python repr quoting.
        marker = text.find("{")
        if marker < 0:
            return None
        text = text[marker:]
    for loader in (json.loads, ast.literal_eval):
        try:
            value = loader(text)
        except (ValueError, SyntaxError):
            continue
        if isinstance(value, dict):
            return value
    return None


def parse_opencanary(line: str) -> Event | None:
    obj = _load_oc(line)
    if obj is None:
        match = _OC_PLAIN_IP.search(line)
        if not match:
            return None
        return Event(
            decoy="opencanary",
            service="http",
            proto="tcp",
            src_ip=match.group("ip"),
            src_port=_int(match.group("port")),
            dst_port=0,
            event_type="opencanary.event",
            score=40,
            message=line.strip()[:240],
            ts=datetime.now(tz=timezone.utc),
            raw=line,
        )

    src_ip = _str(_first(obj, "src_host", "src_ip", "src"))
    if not src_ip:
        return None

    src_port = _int(_first(obj, "src_port"))
    dst_port = _int(_first(obj, "dst_port"))
    logdata = obj.get("logdata") or {}
    if not isinstance(logdata, dict):
        logdata = {}

    logtype = _int(_first(obj, "logtype", "log_type"))
    service = "ftp" if dst_port == 21 else "http"
    for key in ("FTP", "HTTP", "TELNET", "SSH", "SMB"):
        if any(str(k).upper().startswith(key) for k in logdata):
            service = key.lower()
            break

    username = _str(_first(logdata, "USERNAME", "username", "USER"))
    password = _str(_first(logdata, "PASSWORD", "password", "PASS"))
    payload = _str(_first(logdata, "PAYLOAD", "payload", "PATH", "HOSTNAME"))

    if username or password:
        event_type = f"{service}.login_attempt"
        score = 92
        message = f"{service.upper()} login attempt: {username or '-'}/{password or '-'}"
    else:
        event_type = f"{service}.request"
        score = 52
        detail = payload or _first(obj, "msg", "logmsg") or ""
        message = f"{service.upper()} request from {src_ip}" + (f": {str(detail)[:160]}" if detail else "")

    ts = _parse_ts(_first(obj, "utc_time", "local_time", "timestamp", "time"))

    return Event(
        decoy="opencanary",
        service=service,
        proto="tcp",
        src_ip=src_ip,
        src_port=src_port,
        dst_port=dst_port or (21 if service == "ftp" else 80),
        event_type=event_type,
        score=score,
        message=message,
        ts=ts,
        session_id=_str(_first(obj, "session")),
        username=username,
        password=password,
        iocs=tuple(extract_iocs(f"{payload or ''} {username or ''}")),
        raw=line,
    )


# =============================================================================
# Netdevice - camera / managed switch / branch router (decoys/netdevice)
# =============================================================================

_NETDEVICE_SCORES = {
    "http.login": 90,
    "http.request": 48,
    "http.scan": 40,
    "telnet.login": 96,
    "telnet.login_failed": 44,
    "telnet.command": 70,
    "rtsp.options": 32,
    "rtsp.describe": 40,
    "rtsp.setup": 44,
    "rtsp.play": 52,
}


def parse_netdevice(line: str) -> Event | None:
    """JSONL written by decoys/netdevice for its camera/switch/router profiles."""
    try:
        obj = json.loads(line)
    except json.JSONDecodeError:
        return None
    if not isinstance(obj, dict):
        return None

    src_ip = _str(_first(obj, "src", "src_ip", "remote_ip"))
    decoy = str(obj.get("decoy") or "camera")
    if not src_ip or decoy not in {"camera", "switch", "router"}:
        return None

    service = str(obj.get("service") or "http")
    event_type = str(obj.get("event") or f"{service}.request").lower()
    if event_type == "device.start":
        # Container start marker, not attacker activity.
        return None
    score = _NETDEVICE_SCORES.get(event_type, 46)
    command = _str(obj.get("command"))
    if event_type == "telnet.command" and command:
        score = score_command(command, base=70)

    message = _str(obj.get("message")) or f"{service.upper()} request from {src_ip}"
    username = _str(_first(obj, "username", "user"))
    password = _str(_first(obj, "password", "pass"))
    if event_type == "http.login" and username:
        message = f"{service.upper()} login attempt: {username}/{password or '-'}"

    return Event(
        decoy=decoy,
        service=service,
        proto=str(obj.get("proto") or "tcp"),
        src_ip=src_ip,
        src_port=_int(_first(obj, "sport", "src_port")),
        dst_port=_int(_first(obj, "dport", "dst_port")),
        event_type=event_type,
        score=score,
        message=message[:400],
        ts=_parse_ts(_first(obj, "ts", "timestamp")),
        session_id=_str(obj.get("session")),
        username=username,
        password=password,
        command=command,
        iocs=tuple(extract_iocs(f"{obj.get('path') or ''} {command or ''} {message}")),
        raw=line,
    )


PARSERS = {
    "cowrie": parse_cowrie,
    "conpot": parse_conpot,
    "mosquitto": parse_mosquitto,
    "opencanary": parse_opencanary,
    "camera": parse_netdevice,
    "switch": parse_netdevice,
    "router": parse_netdevice,
}

# log path (relative to LOG_DIR/file) -> (decoy id, parser)
LOG_FILES: tuple[tuple[str, str], ...] = (
    ("cowrie/cowrie.json", "cowrie"),
    ("conpot/conpot.json", "conpot"),
    ("mosquitto/mosquitto.log", "mosquitto"),
    ("opencanary/opencanary.log", "opencanary"),
    ("netdevice/camera.jsonl", "camera"),
    ("netdevice/switch.jsonl", "switch"),
    ("netdevice/router.jsonl", "router"),
)
