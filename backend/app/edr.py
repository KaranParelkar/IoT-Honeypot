"""EDR-facing export.

The only integration surface this project exposes is HTTP: an EDR (or a SOAR
playbook, or `curl`) polls `/api/edr/*` and gets a stable, self-describing JSON
document. There is no outbound push, no agent to install and no vendor SDK.

Every record answers the same questions: who (source IP), what (rule + captured
activity), where (decoy device, vendor, MAC, IP), how bad (severity, score) and
what the local model concluded (verdict, confidence, summary).

Auth: set `EDR_API_TOKEN` and the endpoints require
`Authorization: Bearer <token>` or `X-API-Key: <token>`. Unset means open, which
is only acceptable on the lab VLAN.
"""

from __future__ import annotations

import time
from datetime import datetime, timezone
from typing import Any

from . import db
from .personas import by_decoy

SCHEMA = "iot-honeypot.edr.v1"


def _iso(epoch: float) -> str:
    return datetime.fromtimestamp(epoch, tz=timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


def _device(decoy: str) -> dict[str, Any]:
    device = by_decoy(decoy)
    if device is None:
        return {"hostname": decoy, "vendor": "unknown", "model": "unknown", "mac": "", "ip": "", "class": "unknown"}
    return {
        "hostname": device.hostname,
        "class": device.device_class,
        "vendor": device.vendor,
        "model": device.model,
        "firmware": device.firmware,
        "mac": device.mac,
        "macVendor": device.mac_vendor,
        "ip": device.ip,
    }


def _analysis(record: dict[str, Any] | None) -> dict[str, Any] | None:
    if not record:
        return None
    return {
        "verdict": record.get("verdict", "unknown"),
        "confidence": record.get("confidence", 0),
        "summary": record.get("summary", ""),
        "activity": record.get("activity", ""),
        "tags": record.get("tags", []),
        "mitre": record.get("mitre", []),
        "recommendedAction": record.get("action", ""),
        "model": record.get("model", ""),
        "analysedAt": record.get("createdTs"),
    }


def detections(path, since_epoch: float = 0.0, limit: int = 200) -> dict[str, Any]:
    """One page of rule hits, enriched and ready for an EDR ingestion pipeline."""
    rows = db.list_detections(path, limit=limit, since_epoch=since_epoch)
    analysis = db.analysis_map(path)

    records: list[dict[str, Any]] = []
    for row in rows:
        records.append(
            {
                "schema": SCHEMA,
                "id": row["id"],
                "eventId": row["eventId"],
                "timestamp": row["ts"],
                "severity": row["severity"],
                "score": row["score"],
                "source": {"ip": row["srcIp"]},
                "target": _device(row["decoy"]),
                "rule": {
                    "id": row["ruleId"],
                    "name": row["ruleName"],
                    "description": row.get("description", ""),
                    "tags": row.get("tags", []),
                    "mitre": row.get("mitre", []),
                },
                "activity": {
                    "type": row["eventType"],
                    "service": row["service"],
                    "message": row["message"],
                    "occurrences": row.get("occurrences", 1),
                    "evidence": row.get("evidence", {}),
                },
                "analysis": _analysis(analysis.get(row["srcIp"])),
                "recommendedActions": row.get("response", []),
            }
        )

    newest = max((float(row["tsEpoch"]) for row in rows), default=0.0)
    return {
        "schema": SCHEMA,
        "kind": "detections",
        "generatedAt": _iso(time.time()),
        "since": _iso(since_epoch) if since_epoch else None,
        "count": len(records),
        "detections": records,
        # Cursor for the next poll. Detection ids are stable, so a client that
        # re-reads a second of overlap just de-duplicates on `id`.
        "nextSince": newest,
    }


def attackers(path, hours: int = 24, limit: int = 200) -> dict[str, Any]:
    """Per-source rollup: score, decoys touched, rules hit, model verdict."""
    rows = db.list_attackers(path, hours=hours, limit=limit)
    analysis = db.analysis_map(path)
    counts = db.detection_counts_by_ip(path, hours=hours)
    rules = db.rule_ids_by_ip(path, hours=hours)

    payload = []
    for row in rows:
        ip = row["ip"]
        payload.append(
            {
                "schema": SCHEMA,
                "ip": ip,
                "score": row["score"],
                "events": row["events"],
                "sessions": row["sessions"],
                "country": row["country"],
                "asn": row["asn"],
                "firstSeen": row["firstSeen"],
                "lastSeen": row["lastSeen"],
                "tags": row["tags"],
                "decoys": [{"id": decoy, **_device(decoy)} for decoy in row["decoys"]],
                "detections": counts.get(ip, 0),
                "rules": rules.get(ip, []),
                "analysis": _analysis(analysis.get(ip)),
            }
        )

    return {
        "schema": SCHEMA,
        "kind": "attackers",
        "generatedAt": _iso(time.time()),
        "windowHours": hours,
        "count": len(payload),
        "attackers": payload,
    }


def iocs(path, limit: int = 500) -> dict[str, Any]:
    return {
        "schema": SCHEMA,
        "kind": "iocs",
        "generatedAt": _iso(time.time()),
        "count": len(db.list_iocs(path, limit)),
        "iocs": db.list_iocs(path, limit),
    }


def health(
    path,
    collector_status: dict[str, Any] | None,
    analyzer_status: dict[str, Any] | None,
    rules_status: dict[str, Any] | None,
    auth_enabled: bool = False,
) -> dict[str, Any]:
    return {
        "schema": SCHEMA,
        "kind": "health",
        "generatedAt": _iso(time.time()),
        "status": "ok",
        "events": db.count_events(path, 0),
        "detections": db.count_detections(path),
        "collector": collector_status or {"running": False},
        "rules": rules_status or {},
        "analyzer": analyzer_status or {},
        "authMode": "bearer" if auth_enabled else "open",
        "endpoints": ["/api/edr/detections", "/api/edr/attackers", "/api/edr/iocs", "/api/edr/health"],
    }
