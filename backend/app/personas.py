"""Device inventory: what an attacker actually sees on the wire.

Every decoy container is pinned to a static address on `decoy-net` and gets a
vendor MAC address (OUI spoofing) so that recon tools report a believable fleet
of cameras, switches, routers and PLCs instead of five identical Docker boxes.

This module is the single source of truth for:

* the `/api/devices` inventory the dashboard and EDR feed report,
* the static IP + MAC values used by `docker-compose.yml`,
* the vendor/model strings embedded in the decoy banners.

Keep it in sync with `.env` (`DECOY_IP_*`, `DECOY_MAC_*`) - the compose file
uses those values so a lab can renumber without patching code.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass

# Vendor OUI -> manufacturer. Only the prefixes used below; a full IEEE registry
# is not needed to answer "whose MAC is this" on a lab capture.
OUI_VENDORS: dict[str, str] = {
    "bc:ad:28": "Hangzhou Hikvision Digital Technology",
    "3c:ef:8c": "Zhejiang Dahua Technology",
    "ac:cc:8e": "Axis Communications AB",
    "00:1b:1b": "Siemens AG (SIMATIC)",
    "00:90:e8": "Moxa Inc.",
    "24:0a:c4": "Espressif Systems (ESP32)",
    "00:1b:54": "Cisco Systems",
    "a0:40:a0": "NETGEAR",
    "f0:9f:c2": "Ubiquiti Inc.",
}


@dataclass(frozen=True, slots=True)
class Device:
    """One emulated device on the deception network."""

    decoy: str
    hostname: str
    device_class: str  # camera | nvr | switch | router | plc | gateway | sensor-hub
    vendor: str
    model: str
    firmware: str
    mac: str
    ip: str
    services: tuple[str, ...]
    banner: str
    note: str

    @property
    def mac_vendor(self) -> str:
        return OUI_VENDORS.get(self.mac[:8].lower(), "unknown")

    def as_dict(self) -> dict[str, object]:
        payload = asdict(self)
        payload["macVendor"] = self.mac_vendor
        payload["services"] = list(self.services)
        return payload


# The inventory. IPs are inside DECOY_NET_SUBNET (172.31.240.0/24) and MACs are
# real vendor prefixes with a lab-unique suffix, so `arp -a` / `nmap -sn` show a
# plausible multi-vendor IoT estate.
DEVICES: tuple[Device, ...] = (
    Device(
        decoy="cowrie",
        hostname="ipcam-gw-04",
        device_class="nvr",
        vendor="Hikvision",
        model="DS-7608NXI-K1/8P",
        firmware="V4.30.060 build 210626",
        mac="bc:ad:28:6c:1e:04",
        ip="172.31.240.11",
        services=("ssh/22", "telnet/23"),
        banner="SSH-2.0-OpenSSH_7.9p1 Raspbian-10+deb10u2~bpo9+1",
        note="8-channel NVR with the default ARM shell: the classic Mirai entry point.",
    ),
    Device(
        decoy="opencanary",
        hostname="camera-gw-01",
        device_class="camera",
        vendor="Dahua",
        model="IPC-HDW2231T-AS-S2",
        firmware="2.820.0000.0.R",
        mac="3c:ef:8c:4a:09:17",
        ip="172.31.240.12",
        services=("ftp/21", "http/80", "http-proxy/8080"),
        banner="Server: Webs 4.0 (Dahua embedded web server)",
        note="Vendor web login + FTP + proxy: credential capture surface.",
    ),
    Device(
        decoy="camera",
        hostname="ipcam-07",
        device_class="camera",
        vendor="Axis",
        model="M3045-V",
        firmware="9.80.3.5",
        mac="ac:cc:8e:3f:2a:71",
        ip="172.31.240.13",
        services=("http/80", "rtsp/554"),
        banner="RTSP/1.0 200 OK\r\nServer: Axis RTSP Server",
        note="ONVIF/RTSP camera; answers DESCRIBE and serves a vendor login page.",
    ),
    Device(
        decoy="switch",
        hostname="sw-core-01",
        device_class="switch",
        vendor="NETGEAR",
        model="GS724Tv4",
        firmware="6.0.1.20",
        mac="a0:40:a0:8a:44:19",
        ip="172.31.240.14",
        services=("http/80", "telnet/23", "snmp/161"),
        banner="NETGEAR GS724Tv4 - 24-port Gigabit Smart Switch",
        note="Managed switch: admin UI, telnet CLI (`show running-config`, `show vlan`).",
    ),
    Device(
        decoy="router",
        hostname="rtr-edge-01",
        device_class="router",
        vendor="Cisco",
        model="RV340",
        firmware="1.0.03.21",
        mac="00:1b:54:9e:12:6b",
        ip="172.31.240.15",
        services=("http/80", "telnet/23"),
        banner="Cisco RV340 Router - Management Interface",
        note="Branch router: setup page, telnet CLI (`show version`, `enable`).",
    ),
    Device(
        decoy="conpot",
        hostname="conpot-hmi-01",
        device_class="plc",
        vendor="Siemens",
        model="SIMATIC S7-1200 (6ES7 214-1AG40-0XB0)",
        firmware="V4.4.0",
        mac="00:1b:1b:7d:51:0a",
        ip="172.31.240.21",
        services=("modbus/502", "s7comm/102", "snmp/161udp"),
        banner="S7 protocol, order number 6ES7 214-1AG40-0XB0",
        note="PLC/HMI on the plant VLAN: Modbus and S7comm read/write.",
    ),
    Device(
        decoy="mosquitto",
        hostname="mqtt-gw-01",
        device_class="gateway",
        vendor="Moxa",
        model="MGate MB3180",
        firmware="1.3.0",
        mac="00:90:e8:2c:73:18",
        ip="172.31.240.31",
        services=("mqtt/1883",),
        banner="MQTT 3.1.1 broker (anonymous)",
        note="Protocol gateway bridging Modbus to MQTT; anonymous broker.",
    ),
    Device(
        decoy="mqtt-fleet",
        hostname="sensor-hub-01",
        device_class="sensor-hub",
        vendor="Espressif",
        model="ESP32-WROOM-32 sensor hub",
        firmware="AT 2.2.1.0",
        mac="24:0a:c4:1b:6e:52",
        ip="172.31.240.32",
        services=("mqtt-client/1883",),
        banner="ESP32 sensor hub publishing retained plant telemetry",
        note="Twelve virtual sensors publishing temperature/vibration telemetry.",
    ),
)

_BY_DECOY: dict[str, Device] = {device.decoy: device for device in DEVICES}


def by_decoy(decoy: str) -> Device | None:
    return _BY_DECOY.get(decoy)


def as_dicts() -> list[dict[str, object]]:
    return [device.as_dict() for device in DEVICES]


def mac_vendor(mac: str) -> str:
    return OUI_VENDORS.get(mac[:8].lower(), "unknown")
