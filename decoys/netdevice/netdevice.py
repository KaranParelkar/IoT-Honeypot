#!/usr/bin/env python3
"""Interactive camera / managed-switch / branch-router decoy.

One small stdlib process per persona. It emulates just enough of the real
device for an attacker's tooling to keep going:

* HTTP admin login (vendor-styled page, credential capture, config-download
  paths) and a fake RTSP handshake for the camera,
* a telnet CLI for the switch and the router (`enable`, `show version`,
  `show running-config`, ...) that answers like the real thing,
* one JSON line per interaction, which the collector parses into events.

Safety properties, all enforced by the container as well:

* Python only - nothing here can execute a captured file or spawn a shell,
* no outbound sockets, so a decoy cannot be turned into a proxy,
* bounded concurrency and bounded request sizes,
* writes only to its own log file.

Configuration is environment-driven; see docker-compose.yml for the wiring.
"""

from __future__ import annotations

import json
import os
import re
import socketserver
import sys
import threading
import time
import urllib.parse
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

PROFILE = os.environ.get("DEVICE_PROFILE", "camera").strip().lower()
HOSTNAME = os.environ.get("DEVICE_HOSTNAME", f"{PROFILE}-01")
VENDOR = os.environ.get("DEVICE_VENDOR", "Generic")
MODEL = os.environ.get("DEVICE_MODEL", "unknown")
FIRMWARE = os.environ.get("DEVICE_FIRMWARE", "1.0.0")
LOG_PATH = os.environ.get("DEVICE_LOG", f"/data/logs/netdevice/{PROFILE}.jsonl")
HTTP_PORT = int(os.environ.get("DEVICE_HTTP_PORT", "8080"))
TELNET_PORT = int(os.environ.get("DEVICE_TELNET_PORT", "2323"))
RTSP_PORT = int(os.environ.get("DEVICE_RTSP_PORT", "8554"))
MAX_CONNECTIONS = int(os.environ.get("DEVICE_MAX_CONNECTIONS", "48"))
MAX_REQUEST = 8192

PROFILES: dict[str, dict[str, Any]] = {
    "camera": {
        "decoy": "camera",
        "title": "AXIS M3045-V Network Camera",
        "login_path": "/cgi-bin/login.cgi",
        "supports_telnet": False,
        "supports_rtsp": True,
        "users": {"root": "root", "admin": "admin"},
        "realm": "AXIS_ACCC8E3F2A71",
    },
    "switch": {
        "decoy": "switch",
        "title": "NETGEAR GS724Tv4 ProSAFE 24-Port Gigabit Smart Switch",
        "login_path": "/login",
        "supports_telnet": True,
        "supports_rtsp": False,
        "users": {"admin": "admin", "netgear": "password"},
        "realm": "GS724Tv4",
    },
    "router": {
        "decoy": "router",
        "title": "Cisco RV340 Router - Management Interface",
        "login_path": "/login",
        "supports_telnet": True,
        "supports_rtsp": False,
        "users": {"admin": "admin", "cisco": "cisco"},
        "realm": "RV340",
    },
}
CONFIG = PROFILES.get(PROFILE, PROFILES["camera"])

_write_lock = threading.Lock()
_connections = threading.BoundedSemaphore(MAX_CONNECTIONS)
_stats = {"events": 0, "http": 0, "telnet": 0, "rtsp": 0}


def now_iso() -> str:
    return datetime.now(tz=timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def log_event(event: str, **fields: Any) -> None:
    """Append one JSON line. Never raises: a logging bug must not kill the decoy."""
    record = {
        "ts": now_iso(),
        "decoy": CONFIG["decoy"],
        "hostname": HOSTNAME,
        "event": event,
        "proto": fields.pop("proto", "tcp"),
        **fields,
    }
    line = json.dumps(record, separators=(",", ":"), default=str)
    with _write_lock:
        try:
            with open(LOG_PATH, "a", encoding="utf-8") as handle:
                handle.write(line + "\n")
                handle.flush()
        except OSError as exc:  # pragma: no cover - log dir always exists in the image
            print(f"[netdevice] cannot write {LOG_PATH}: {exc}", file=sys.stderr, flush=True)
    _stats["events"] += 1


# =============================================================================
# HTTP admin surface
# =============================================================================

LOGIN_PAGE = """<!doctype html>
<html><head><meta charset="utf-8"><title>{title}</title>
<style>
 body{{background:#12161c;color:#cfd6df;font-family:Arial,Helvetica,sans-serif;margin:0}}
 .bar{{background:{bar};padding:10px 18px;font-size:13px;letter-spacing:.4px}}
 .box{{width:360px;margin:80px auto;background:#1a2029;border:1px solid #2b3440;border-radius:6px;padding:22px}}
 h1{{font-size:15px;margin:0 0 4px;color:#fff}}
 p.sub{{font-size:11px;color:#7d8794;margin:0 0 18px}}
 label{{display:block;font-size:11px;margin:12px 0 4px;color:#9aa5b1}}
 input{{width:100%;box-sizing:border-box;background:#0e1319;border:1px solid #313c4a;color:#e6edf3;padding:7px;border-radius:3px}}
 button{{margin-top:16px;width:100%;background:{bar};color:#fff;border:0;padding:9px;border-radius:3px;font-size:12px;cursor:pointer}}
 .foot{{margin-top:16px;font-size:10px;color:#5d6673;text-align:center}}
</style></head><body>
<div class="bar">{vendor} &nbsp;|&nbsp; {model} &nbsp;|&nbsp; firmware {firmware}</div>
<div class="box">
 <h1>{title}</h1><p class="sub">{hostname} — sign in to continue</p>
 <form method="POST" action="{login_path}">
  <label>User name</label><input name="username" autocomplete="off">
  <label>Password</label><input name="password" type="password" autocomplete="off">
  <button type="submit">Sign in</button>
 </form>
 <div class="foot">&copy; {vendor}. Unauthorised access is prohibited.</div>
</div></body></html>
"""


class AdminHandler(BaseHTTPRequestHandler):
    server_version = "Webs/4.0"
    sys_version = ""
    protocol_version = "HTTP/1.1"
    timeout = 20

    # -- helpers ------------------------------------------------------------
    def _body(self) -> bytes:
        try:
            length = min(int(self.headers.get("Content-Length") or 0), MAX_REQUEST)
        except ValueError:
            length = 0
        return self.rfile.read(length) if length > 0 else b""

    def _emit(self, code: int, body: bytes, content_type: str = "text/html; charset=utf-8") -> None:
        self.send_response(code)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        self.end_headers()
        try:
            self.wfile.write(body)
        except (BrokenPipeError, ConnectionResetError):
            pass

    def log_message(self, fmt: str, *args: Any) -> None:  # silence stdlib stderr noise
        return

    def _client(self) -> tuple[str, int]:
        return self.client_address[0], int(self.client_address[1])

    # -- verbs --------------------------------------------------------------
    def do_GET(self) -> None:  # noqa: N802 - stdlib naming
        if not _connections.acquire(blocking=False):
            self._emit(503, b"busy")
            return
        try:
            self._stats_http()
            _stats["http"] += 1
            path = urllib.parse.urlsplit(self.path).path
            query = urllib.parse.parse_qs(urllib.parse.urlsplit(self.path).query)
            src, sport = self._client()

            credentials = None
            if query.get("username") or query.get("password"):
                credentials = (
                    (query.get("username") or [""])[0],
                    (query.get("password") or [""])[0],
                )

            if credentials:
                self._login(src, sport, *credentials, path=self.path)
                self._emit(401, self._page("Invalid user name or password."))
                return

            if self._is_config_download(path):
                log_event(
                    "http.request",
                    src=src,
                    sport=sport,
                    dport=HTTP_PORT,
                    service="http",
                    path=self.path,
                    message=f"configuration download attempt: {path}",
                    user_agent=self.headers.get("User-Agent", ""),
                )
                self._emit(401, self._page("Authentication required."))
                return

            log_event(
                "http.request",
                src=src,
                sport=sport,
                dport=HTTP_PORT,
                service="http",
                path=self.path,
                message=f"HTTP GET {path}",
                user_agent=self.headers.get("User-Agent", ""),
            )
            self._emit(200, self._page())
        finally:
            _connections.release()

    def do_HEAD(self) -> None:  # noqa: N802
        self.do_GET()

    def do_POST(self) -> None:  # noqa: N802
        if not _connections.acquire(blocking=False):
            self._emit(503, b"busy")
            return
        try:
            self._stats_http()
            _stats["http"] += 1
            body = self._body()
            src, sport = self._client()
            fields = _parse_form(body)
            username = (fields.get("username") or fields.get("user") or [""])[0]
            password = (fields.get("password") or fields.get("pass") or [""])[0]
            self._login(src, sport, username, password, path=self.path)
            self._emit(401, self._page("Invalid user name or password."))
        finally:
            _connections.release()

    def do_PUT(self) -> None:  # noqa: N802 - firmware upload attempts land here
        self.do_POST()

    # -- behaviour ----------------------------------------------------------
    def _stats_http(self) -> None:
        return

    def _page(self, error: str = "") -> bytes:
        notice = ""
        if error:
            notice = f'<p style="color:#ff6b6b;font-size:11px;margin:0 0 10px">{error}</p>'
        html = LOGIN_PAGE.format(
            title=CONFIG["title"],
            bar="#2f6f4f" if PROFILE == "camera" else "#1f4e79",
            vendor=VENDOR,
            model=MODEL,
            firmware=FIRMWARE,
            hostname=HOSTNAME,
            login_path=CONFIG["login_path"],
        ).replace('<form method="POST"', notice + '<form method="POST"')
        return html.encode("utf-8")

    def _is_config_download(self, path: str) -> bool:
        return bool(re.search(r"(backup|\.cfg|config\.bin|running-config|startup-config)", path, re.I))

    def _login(self, src: str, sport: int, username: str, password: str, path: str) -> None:
        accepted = CONFIG["users"].get(username, None) == password and username != ""
        log_event(
            "http.login",
            src=src,
            sport=sport,
            dport=HTTP_PORT,
            service="http",
            path=path,
            username=username[:64],
            password=password[:64],
            message=(
                f"HTTP admin login {'accepted' if accepted else 'failed'}: "
                f"{username or '-'}/{(password or '-')[:32]}"
            ),
            user_agent=self.headers.get("User-Agent", "")[:200],
            result="success" if accepted else "failed",
        )


def _parse_form(body: bytes) -> dict[str, list[str]]:
    try:
        text = body.decode("utf-8", "replace")
    except Exception:  # noqa: BLE001
        return {}
    if "=" not in text:
        # JSON bodies show up in newer scanning tools.
        try:
            payload = json.loads(text or "{}")
            if isinstance(payload, dict):
                return {k: [str(v)] for k, v in payload.items()}
        except ValueError:
            return {}
    return urllib.parse.parse_qs(text, keep_blank_values=True)


# =============================================================================
# Telnet CLI (switch / router)
# =============================================================================

BANNERS = {
    "switch": "\r\nNETGEAR GS724Tv4 - 24-Port Gigabit Smart Switch\r\nCopyright (c) 1998-2021 NETGEAR, Inc.\r\n\r\n",
    "router": "\r\nCisco RV340 Router\r\nCopyright (c) 2019 Cisco Systems, Inc.\r\n\r\n",
}

PROMPTS = {"switch": f"{HOSTNAME}-sw", "router": f"{HOSTNAME}-rt"}

SHOW_VERSION = {
    "switch": (
        "System Description...................... NETGEAR GS724Tv4 ProSAFE 24-Port Gigabit Smart Switch\r\n"
        f"Machine Model.......................... GS724Tv4\r\n"
        f"Serial Number.......................... 4KT17{hash(HOSTNAME) % 100000:05d}\r\n"
        f"Software Version....................... {FIRMWARE}\r\n"
        "Boot Version........................... 1.0.0.14\r\n"
        "System Up Time......................... 41 days 3 hrs 12 mins 8 secs\r\n"
    ),
    "router": (
        "Cisco RV340 Router - Software Version 1.0.03.21\r\n"
        "Compiled Wed 21-Jul-2021 09:12 by builder\r\n"
        "System uptime: 17 weeks, 4 days, 2 hours, 11 minutes\r\n"
    ),
}

SHOW_RUNNING = {
    "switch": (
        "!Current Configuration:\r\n"
        "!System Description: NETGEAR GS724Tv4\r\n"
        "vlan database\r\n"
        "vlan 1\r\n"
        "vlan 10 name PLC\r\n"
        "vlan 20 name CAMERAS\r\n"
        "exit\r\n"
        "interface 0/1\r\n"
        "vlan pvid 10\r\n"
        "exit\r\n"
        "snmp-server community public\r\n"
    ),
    "router": (
        "Building configuration...\r\n\r\n"
        "hostname rtr-edge-01\r\n"
        "!\r\ninterface GigabitEthernet0/0\r\n"
        " ip address 172.31.240.1 255.255.255.0\r\n"
        " no shutdown\r\n"
        "!\r\nsnmp-server community public RO\r\n"
        "!\r\nend\r\n"
    ),
}

SHOW_INTERFACES = {
    "switch": (
        "Intf     Name                Status     Speed    Duplex\r\n"
        "0/1      PLC-HMI             Up         100M     Full\r\n"
        "0/2      CAMERA-07           Up         100M     Full\r\n"
        "0/3      MQTT-GW             Up         1000M    Full\r\n"
        "0/24     UPLINK-CORE         Up         1000M    Full\r\n"
    ),
    "router": (
        "Interface              IP-Address      OK? Method Status                Protocol\r\n"
        "GigabitEthernet0/0     172.31.240.1    YES DHCP   up                    up\r\n"
        "GigabitEthernet0/1     unassigned      YES unset  administratively down down\r\n"
    ),
}


class TelnetHandler(socketserver.BaseRequestHandler):
    def handle(self) -> None:  # pragma: no cover - exercised through sockets
        if not _connections.acquire(blocking=False):
            return
        try:
            self.request.settimeout(45)
            src, sport = self.client_address[0], int(self.client_address[1])
            profile = PROFILE if PROFILE in BANNERS else "switch"
            self._send(BANNERS[profile])
            self._send("Login: ")

            username = self._readline()
            if username is None:
                return
            self._send("Password: ")
            password = self._readline()
            if password is None:
                return

            accepted = CONFIG["users"].get(username.strip(), None) == password.strip() and username.strip() != ""
            log_event(
                "telnet.login" if accepted else "telnet.login_failed",
                src=src,
                sport=sport,
                dport=TELNET_PORT,
                service="telnet",
                username=username.strip()[:64],
                password=password.strip()[:64],
                message=(
                    f"TELNET login {'accepted' if accepted else 'failed'}: "
                    f"{username.strip() or '-'}/{(password.strip() or '-')[:32]}"
                ),
                result="success" if accepted else "failed",
            )

            if not accepted:
                self._send("\r\nLogin incorrect\r\n")
                return

            prompt = f"{PROMPTS[profile]}>"
            self._send(f"\r\nWelcome to {MODEL}\r\n\r\n{prompt} ")
            privileged = False
            commands = 0
            while commands < 60:
                line = self._readline()
                if line is None:
                    return
                command = line.strip()
                if not command:
                    self._send(f"{prompt} ")
                    continue
                commands += 1
                log_event(
                    "telnet.command",
                    src=src,
                    sport=sport,
                    dport=TELNET_PORT,
                    service="telnet",
                    command=command[:240],
                    message=f"CLI command: {command[:200]}",
                )
                lowered = command.lower()

                if lowered in {"exit", "quit", "logout"}:
                    self._send("\r\nConnection closed.\r\n")
                    return
                if lowered in {"enable", "en", "conf t", "configure terminal", "system-view"}:
                    privileged = True
                    prompt = f"{PROMPTS[profile]}#"
                    self._send(f"{prompt} ")
                    continue
                if lowered.startswith("show ver") or lowered == "show version":
                    self._send("\r\n" + SHOW_VERSION[profile] + f"{prompt} ")
                    continue
                if "running-config" in lowered or lowered in {"show run", "write memory", "wr mem"}:
                    self._send("\r\n" + SHOW_RUNNING[profile] + f"{prompt} ")
                    continue
                if "interface" in lowered and "show" in lowered:
                    self._send("\r\n" + SHOW_INTERFACES[profile] + f"{prompt} ")
                    continue
                if lowered.startswith("show"):
                    self._send(f"\r\n  % No such object\r\n{prompt} ")
                    continue
                self._send(f'\r\n  % Invalid input detected at "^" marker.\r\n{prompt} ')
            self._send("\r\nToo many commands.\r\n")
        except (OSError, TimeoutError):
            return
        finally:
            _connections.release()

    def _send(self, text: str) -> None:
        try:
            self.request.sendall(text.encode("utf-8", "replace"))
        except OSError:
            raise

    def _readline(self) -> str | None:
        buffer = bytearray()
        while len(buffer) < 512:
            try:
                chunk = self.request.recv(1)
            except (OSError, TimeoutError):
                return None
            if not chunk:
                return None
            if chunk in {b"\n", b"\r"}:
                if buffer:
                    return buffer.decode("utf-8", "replace")
                continue
            buffer.extend(chunk)
        return buffer.decode("utf-8", "replace")


class TelnetServer(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True
    request_queue_size = 32


# =============================================================================
# RTSP (camera only)
# =============================================================================

RTSP_REASONS = {
    "OPTIONS": "Public: OPTIONS, DESCRIBE, SETUP, PLAY, TEARDOWN, GET_PARAMETER",
    "DESCRIBE": "Content-Type: application/sdp",
    "SETUP": "Transport: RTP/AVP/TCP;unicast;interleaved=0-1",
    "PLAY": "Session: 1A2B3C4D;timeout=60",
    "TEARDOWN": "Session: 1A2B3C4D",
    "GET_PARAMETER": "Session: 1A2B3C4D",
}

SDP = (
    "v=0\r\n"
    "o=- 1600000000 1 IN IP4 172.31.240.13\r\n"
    "s=AXIS M3045-V Streaming\r\n"
    "c=IN IP4 0.0.0.0\r\n"
    "t=0 0\r\n"
    "m=video 0 RTP/AVP 96\r\n"
    "a=rtpmap:96 H264/90000\r\n"
    "a=control:trackID=1\r\n"
)


class RtspHandler(socketserver.BaseRequestHandler):
    def handle(self) -> None:  # pragma: no cover - exercised through sockets
        if not _connections.acquire(blocking=False):
            return
        try:
            self.request.settimeout(20)
            src, sport = self.client_address[0], int(self.client_address[1])
            head = b""
            while b"\r\n\r\n" not in head and len(head) < MAX_REQUEST:
                chunk = self.request.recv(1024)
                if not chunk:
                    return
                head += chunk
            request = head.decode("utf-8", "replace")
            first = request.split("\r\n", 1)[0].split(" ")
            method = first[0].upper() if first else ""
            uri = first[1] if len(first) > 1 else ""
            cseq = "0"
            for line in request.split("\r\n"):
                if line.lower().startswith("cseq:"):
                    cseq = line.split(":", 1)[1].strip()
            _stats["rtsp"] += 1
            log_event(
                f"rtsp.{method.lower()}" if method in RTSP_REASONS else "rtsp.request",
                src=src,
                sport=sport,
                dport=RTSP_PORT,
                service="rtsp",
                path=uri[:200],
                message=f"RTSP {method} {uri[:120]}",
            )

            body = SDP if method == "DESCRIBE" else ""
            response = (
                f"RTSP/1.0 200 OK\r\nCSeq: {cseq}\r\nServer: Axis RTSP Server\r\n"
                f"{RTSP_REASONS.get(method, 'Server: Axis RTSP Server')}\r\n"
                f"Content-Length: {len(body)}\r\n\r\n{body}"
            )
            self.request.sendall(response.encode("utf-8", "replace"))
        except (OSError, TimeoutError):
            return
        finally:
            _connections.release()


class RtspServer(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True
    request_queue_size = 32


# =============================================================================
# Entry point
# =============================================================================

def main() -> int:
    os.makedirs(os.path.dirname(LOG_PATH) or ".", exist_ok=True)
    servers: list[threading.Thread] = []

    http_server = ThreadingHTTPServer(("0.0.0.0", HTTP_PORT), AdminHandler)
    http_server.daemon_threads = True
    servers.append(threading.Thread(target=http_server.serve_forever, name="http", daemon=True))

    if CONFIG["supports_telnet"]:
        telnet_server = TelnetServer(("0.0.0.0", TELNET_PORT), TelnetHandler)
        servers.append(threading.Thread(target=telnet_server.serve_forever, name="telnet", daemon=True))

    if CONFIG["supports_rtsp"]:
        rtsp_server = RtspServer(("0.0.0.0", RTSP_PORT), RtspHandler)
        servers.append(threading.Thread(target=rtsp_server.serve_forever, name="rtsp", daemon=True))

    for thread in servers:
        thread.start()

    log_event(
        "device.start",
        service="system",
        message=f"{VENDOR} {MODEL} ({PROFILE}) listening",
        ports=[HTTP_PORT] + ([TELNET_PORT] if CONFIG["supports_telnet"] else []) + ([RTSP_PORT] if CONFIG["supports_rtsp"] else []),
    )
    print(
        f"[netdevice] {PROFILE} {HOSTNAME} {MODEL} http={HTTP_PORT} "
        f"telnet={TELNET_PORT if CONFIG['supports_telnet'] else '-'} "
        f"rtsp={RTSP_PORT if CONFIG['supports_rtsp'] else '-'}",
        flush=True,
    )

    try:
        while True:
            time.sleep(3600)
    except KeyboardInterrupt:
        return 0


if __name__ == "__main__":
    sys.exit(main())
