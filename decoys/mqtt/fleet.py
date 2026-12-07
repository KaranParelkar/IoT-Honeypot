#!/usr/bin/env python3
"""Fake IoT sensor fleet for the MQTT decoy, plus a JSON view of broker traffic.

Publishes retained telemetry that looks like a small building-automation plant
(chiller, pumps, energy meters) so that anyone who subscribes to '#' on the
honeypot broker sees believable live data instead of an empty broker.

It also subscribes to '#' and appends every observed PUBLISH as one JSON object
per line to /data/logs/mqtt/messages.jsonl. Stock Mosquitto can only write a
text broker log; the attacker source IP comes from that broker log
(connection_messages), while this file preserves the payloads.

Read-only towards the network: it connects to nothing but MQTT_HOST.
"""

from __future__ import annotations

import json
import os
import random
import signal
import sys
import threading
import time
from pathlib import Path

import paho.mqtt.client as mqtt

MQTT_HOST = os.environ.get("MQTT_HOST", "decoy-mosquitto")
MQTT_PORT = int(os.environ.get("MQTT_PORT", "1883"))
INTERVAL_S = float(os.environ.get("MQTT_SENSOR_INTERVAL_S", "20"))
FLEET_SIZE = int(os.environ.get("MQTT_SENSOR_COUNT", "12"))
LOG_DIR = Path(os.environ.get("MQTT_LOG_DIR", "/data/logs/mqtt"))
MESSAGES_FILE = LOG_DIR / "messages.jsonl"

CLIENT_ID = f"sensorhub-{random.randint(0x1000, 0xFFFF):04x}"

# topic template, unit, base value, jitter
SENSOR_TYPES: list[tuple[str, str, float, float]] = [
    ("plant/chiller/{n}/temp_c", "C", 7.5, 0.6),
    ("plant/chiller/{n}/flow_lpm", "L/min", 42.0, 3.0),
    ("plant/ahu/{n}/supply_temp_c", "C", 18.0, 0.8),
    ("plant/ahu/{n}/co2_ppm", "ppm", 620.0, 45.0),
    ("plant/meter/{n}/power_kw", "kW", 12.4, 1.1),
    ("plant/meter/{n}/energy_kwh", "kWh", 18420.0, 0.05),
    ("plant/pump/{n}/pressure_bar", "bar", 3.1, 0.15),
    ("plant/pump/{n}/vibration_mm_s", "mm/s", 1.4, 0.2),
]

_write_lock = threading.Lock()


def _append(record: dict) -> None:
    """Append one JSON line, flushed immediately so tail -f sees it."""
    line = json.dumps(record, separators=(",", ":"), sort_keys=True)
    with _write_lock:
        with MESSAGES_FILE.open("a", encoding="utf-8") as fh:
            fh.write(line + "\n")
            fh.flush()


def on_connect(
    client: mqtt.Client,
    userdata: object,
    flags: object,
    reason_code: object,
    properties: object = None,
) -> None:
    if reason_code != 0:
        print(f"[fleet] connect refused: {reason_code}", file=sys.stderr, flush=True)
        return
    client.subscribe("#", qos=0)
    _append({"event": "fleet.connected", "client_id": CLIENT_ID, "ts": time.time()})


def on_message(client: mqtt.Client, userdata: object, msg: mqtt.MQTTMessage) -> None:
    payload = msg.payload.decode("utf-8", errors="replace")[:2048]
    _append(
        {
            "event": "mqtt.publish",
            "topic": msg.topic,
            "payload": payload,
            "qos": msg.qos,
            "retain": bool(msg.retain),
            "ts": time.time(),
        }
    )


def sensor_points() -> list[tuple[str, float, str]]:
    points: list[tuple[str, float, str]] = []
    for i in range(max(1, FLEET_SIZE)):
        topic_tpl, unit, base, jitter = SENSOR_TYPES[i % len(SENSOR_TYPES)]
        value = base + random.uniform(-jitter, jitter)
        points.append((topic_tpl.format(n=(i % 8) + 1), round(value, 2), unit))
    return points


def main() -> int:
    LOG_DIR.mkdir(parents=True, exist_ok=True)

    client = mqtt.Client(
        callback_api_version=mqtt.CallbackAPIVersion.VERSION2,
        client_id=CLIENT_ID,
        clean_session=True,
    )
    client.on_connect = on_connect
    client.on_message = on_message

    stop = threading.Event()

    def _shutdown(*_: object) -> None:
        stop.set()

    signal.signal(signal.SIGTERM, _shutdown)
    signal.signal(signal.SIGINT, _shutdown)

    # The broker may still be starting: retry instead of crash-looping.
    while not stop.is_set():
        try:
            client.connect(MQTT_HOST, MQTT_PORT, keepalive=45)
            break
        except OSError as exc:
            print(f"[fleet] broker not ready ({exc}); retrying", file=sys.stderr, flush=True)
            time.sleep(3)

    client.loop_start()

    try:
        while not stop.is_set():
            for topic, value, unit in sensor_points():
                payload = json.dumps({"value": value, "unit": unit, "ts": int(time.time())})
                # retain=True: a late subscriber immediately sees a full plant.
                client.publish(topic, payload, qos=0, retain=True)
            time.sleep(INTERVAL_S)
    finally:
        client.loop_stop()
        client.disconnect()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
