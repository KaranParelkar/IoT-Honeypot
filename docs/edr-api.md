# EDR pull API

The honeypot exposes **one** integration surface: read-only HTTP JSON under
`/api/edr/*`. There is no outbound push, no agent and no vendor SDK — an EDR,
SIEM, SOAR playbook or `curl` polls it. This document is the contract.

Base URL: `http://<honeypot-ip>:8000` (lab VLAN only).
Schema id: `iot-honeypot.edr.v1`.
All timestamps are ISO-8601 UTC. `score` is 0–99. `severity` is
`low | medium | high | critical`.

## Authentication

| `EDR_API_TOKEN` | Behaviour |
| --- | --- |
| empty (default) | endpoints are open — acceptable only on an isolated lab VLAN |
| set to a random string | every `/api/edr/*` call requires `Authorization: Bearer <token>` or `X-API-Key: <token>` |

```bash
TOKEN=$(grep '^EDR_API_TOKEN=' .env | cut -d= -f2)
curl -s -H "Authorization: Bearer $TOKEN" \
  "http://192.168.10.20:8000/api/edr/detections?limit=50"
```

A wrong or missing token returns `401 {"detail":"invalid or missing EDR token"}`.
The dashboard endpoints (`/api/*`) are not affected — keep them on the lab
VLAN and let the host firewall be the boundary.

## Endpoints

| Method | Path | Purpose |
| --- | --- | --- |
| GET | `/api/edr` | self-description, schema id, auth mode |
| GET | `/api/edr/detections?since=<epoch>&limit=200` | rule hits, enriched with device + model verdict |
| GET | `/api/edr/attackers?hours=24&limit=200` | per-source rollup |
| GET | `/api/edr/iocs?limit=500` | extracted indicators |
| GET | `/api/edr/health` | collector, rule engine, analyzer and counters |

`limit` is clamped to `EDR_MAX_LIMIT` (default 1000).

## Polling

Use the cursor, not a timestamp you invent:

```bash
since=0
while true; do
  page=$(curl -s -H "Authorization: Bearer $TOKEN" \
    "http://192.168.10.20:8000/api/edr/detections?since=$since&limit=500")
  echo "$page" | jq -c '.detections[] | {id, ts: .timestamp, ip: .source.ip, rule: .rule.id, sev: .severity}'
  since=$(echo "$page" | jq -r '.nextSince')
  sleep 15
done
```

* `nextSince` is the newest matching detection's epoch seconds; pass it back as
  `since`.
* Detection ids are `sha1(rule|event|occurrence)`, so re-reading an overlapping
  second is safe: de-duplicate on `id`.
* An empty page returns `count: 0` and `nextSince: 0` — keep the previous
  cursor in that case.

## `GET /api/edr/detections`

```json
{
  "schema": "iot-honeypot.edr.v1",
  "kind": "detections",
  "generatedAt": "2026-12-04T19:22:41Z",
  "since": "2026-12-04T18:00:00Z",
  "count": 1,
  "nextSince": 1796402561.442,
  "detections": [
    {
      "schema": "iot-honeypot.edr.v1",
      "id": "6b1f0f6c8a1d4f0f9c2e7a5b3d1c0e9f",
      "eventId": "d41d8cd98f00b204e9800998ecf8427e",
      "timestamp": "2026-12-04T19:22:41Z",
      "severity": "critical",
      "score": 99,
      "source": { "ip": "45.155.205.233" },
      "target": {
        "hostname": "ipcam-gw-04",
        "class": "nvr",
        "vendor": "Hikvision",
        "model": "DS-7608NXI-K1/8P",
        "firmware": "V4.30.060 build 210626",
        "mac": "bc:ad:28:6c:1e:04",
        "macVendor": "Hangzhou Hikvision Digital Technology",
        "ip": "172.31.240.11"
      },
      "rule": {
        "id": "IOT-1105",
        "name": "NVR shell credential accepted",
        "description": "Cowrie accepted a username/password on the camera gateway.",
        "tags": ["credential-access", "initial-access", "camera", "shell"],
        "mitre": ["T1078.001", "T1059.004"]
      },
      "activity": {
        "type": "login.success",
        "service": "telnet",
        "message": "weak credential accepted: admin/vizxv",
        "occurrences": 1,
        "evidence": {
          "eventType": "login.success",
          "message": "weak credential accepted: admin/vizxv",
          "username": "admin",
          "password": "vizxv"
        }
      },
      "analysis": {
        "verdict": "malicious",
        "confidence": 94,
        "summary": "Default Telnet credential accepted, followed by a Mirai loader download.",
        "activity": "iot botnet recruitment",
        "tags": ["mirai", "default-credential", "telnet"],
        "mitre": ["T1059.004", "T1105"],
        "recommendedAction": "Block the source and push the payload URL to the IOC feed.",
        "model": "qwen2.5:1.5b",
        "analysedAt": "2026-12-04T19:23:10Z"
      },
      "recommendedActions": [
        "Replay the session; every command is recorded.",
        "Extract any payload URL/hash into the IOC list."
      ]
    }
  ]
}
```

Field notes:

* `target` comes from the static deception inventory
  (`backend/app/personas.py`) — the same MAC/IP the device presents on the wire.
* `analysis` is `null` until the local model has triaged that source (or when
  the model is disabled/unreachable). Rules stand on their own.
* `activity.evidence` carries the captured credential, command or OT detail.
  Treat it as attacker-controlled text.
* `recommendedActions` is the rule's `response` list, verbatim.

### Mapping to a typical EDR schema

| EDR field | Source |
| --- | --- |
| event id / dedupe key | `id` |
| event time | `timestamp` |
| host / asset | `target.hostname`, `target.vendor`, `target.model` |
| asset MAC | `target.mac` |
| asset IP | `target.ip` |
| source IP | `source.ip` |
| technique | `rule.mitre[]` |
| rule name | `rule.name` (`rule.id` for a stable key) |
| severity | `severity`, `score` |
| description | `activity.message` + `rule.description` |
| analyst summary / AI | `analysis.summary`, `analysis.confidence` |
| response action | `recommendedActions[]` |

## `GET /api/edr/attackers`

```json
{
  "schema": "iot-honeypot.edr.v1",
  "kind": "attackers",
  "generatedAt": "2026-12-04T19:24:02Z",
  "windowHours": 24,
  "count": 1,
  "attackers": [
    {
      "schema": "iot-honeypot.edr.v1",
      "ip": "45.155.205.233",
      "score": 99,
      "events": 37,
      "sessions": 2,
      "country": "Unknown",
      "asn": "unresolved",
      "firstSeen": "2026-12-04T16:02:11Z",
      "lastSeen": "2026-12-04T19:22:41Z",
      "tags": ["credential-accepted", "multi-decoy"],
      "decoys": [
        { "id": "cowrie", "hostname": "ipcam-gw-04", "vendor": "Hikvision", "mac": "bc:ad:28:6c:1e:04", "ip": "172.31.240.11" }
      ],
      "detections": 6,
      "rules": ["IOT-1105", "IOT-1101", "IOT-9001", "IOT-9002"],
      "analysis": { "verdict": "malicious", "confidence": 94, "summary": "…" }
    }
  ]
}
```

Use this for case creation / entity risk scoring; use `/detections` for the
event-level stream.

## `GET /api/edr/iocs`

```json
{
  "schema": "iot-honeypot.edr.v1",
  "kind": "iocs",
  "generatedAt": "2026-12-04T19:24:10Z",
  "count": 2,
  "iocs": [
    {
      "id": "a1b2c3d4e5f60718",
      "type": "url",
      "value": "http://45.155.205.233/bins/mirai.arm7",
      "confidence": 92,
      "source": "cowrie",
      "firstSeen": "2026-12-04T19:22:41Z",
      "lastSeen": "2026-12-04T19:22:41Z",
      "tags": ["payload", "source:cowrie"],
      "exported": false
    }
  ]
}
```

`type` is `ip | domain | url | sha256`. Captured files are never stored,
executed or uploaded — only hashes and URLs become indicators.

## `GET /api/edr/health`

```json
{
  "schema": "iot-honeypot.edr.v1",
  "kind": "health",
  "generatedAt": "2026-12-04T19:24:12Z",
  "status": "ok",
  "events": 4210,
  "detections": 318,
  "collector": { "running": true, "cycles": 8621, "subscribers": 1 },
  "rules": { "rules": 30, "enabled": 30, "hits": 318, "error": null },
  "analyzer": { "running": true, "enabled": true, "model": "qwen2.5:1.5b", "analysed": 41 },
  "authMode": "bearer",
  "endpoints": ["/api/edr/detections", "/api/edr/attackers", "/api/edr/iocs", "/api/edr/health"]
}
```

Poll this before ingesting: `rules.error != null` means the rule file failed to
load, and `analyzer.client.lastError` explains a missing verdict column.

## Errors

| Status | Meaning |
| --- | --- |
| 401 | `EDR_API_TOKEN` set and the request did not present it |
| 422 | bad query parameter (e.g. `since` negative, `limit` 0) |
| 500 | SQLite unreadable — check `/api/health` (`dbOk`) and the container logs |

## Deliberate limits

* No write endpoints. An EDR cannot change honeypot state through this API.
* No PII beyond attacker-supplied text and source addresses.
* No GeoIP enrichment is shipped (country/ASN report `Unknown` / `unresolved`
  unless a MaxMind DB is added later).
* The API is HTTP. Put it behind the lab's TLS terminator if your EDR requires
  HTTPS on the wire; the token is the only authentication.
