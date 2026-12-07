# IoT Honeypot — Team Daemon

**Team Daemon — Sequretek Labs — TEQ TREK 2026**

## What this project is about

It is a **deception network for an IoT/OT lab**: a segment deliberately filled
with devices that are worth attacking, so that reconnaissance and exploitation
land on decoys instead of real hardware.

Eight hardened containers impersonate the equipment an attacker expects to find
in a small plant — two IP cameras, an NVR/camera gateway, a managed switch, a
branch router, a Siemens-flavoured PLC/HMI and an MQTT sensor gateway. Each one
has **its own IP address, its own vendor MAC** (Hikvision, Dahua, Axis, NETGEAR,
Cisco, Siemens, Moxa, Espressif OUIs) and **its own real management ports**, so
an `nmap`/`arp-scan` of the segment reports a plausible estate of eight devices
that all answer port 80, not one host with eight remapped ports.

Everything an attacker does is then turned into a pipeline:

1. **capture** — one collector tails every decoy log and normalizes it;
2. **flag** — **32 data-driven detection rules** score the behaviour and map it
   to MITRE ATT&CK (a rule hit is a fact);
3. **analyse** — a local Ollama model (`qwen2.5:1.5b`, CPU only) triages each
   source address and returns a verdict with confidence and next action;
4. **expose** — an EDR-ready HTTP API (`/api/edr/*`) serves the analysed data,
   and a React dashboard shows it live.

It exists because cheap cameras, unmanaged switches and PLCs cannot be
instrumented for a SOC: this gives that telemetry with none of the risk, and the
detection rules are written the way they would be tuned for real OT traffic.

> Defensive system for an isolated lab network. It never attacks anything,
> never executes a captured file, and the decoy network has no route to the
> internet, the host or the lab.

---

## Contents

- [What this project is about](#what-this-project-is-about)
- [What it does](#what-it-does)
- [Architecture](#architecture)
- [Deception inventory (what recon sees)](#deception-inventory-what-recon-sees)
- [Container hardening](#container-hardening)
- [Quick start](#quick-start)
- [Attack it and watch it flag](#attack-it-and-watch-it-flag)
- [Detection rules](#detection-rules)
- [Local LLM triage](#local-llm-triage)
- [EDR integration API](#edr-integration-api)
- [API reference](#api-reference)
- [Dashboard](#dashboard)
- [Data path and storage](#data-path-and-storage)
- [Ports](#ports)
- [Isolation model](#isolation-model)
- [Operations](#operations)
- [Troubleshooting](#troubleshooting)
- [Verification status and limitations](#verification-status-and-limitations)
- [Repository layout](#repository-layout)
- [Safety](#safety)

---

## What it does

| Stage | Implementation |
| --- | --- |
| **Deceive** | Cowrie (SSH/Telnet), OpenCanary (FTP/HTTP/proxy), Conpot (Modbus/S7/SNMP), Mosquitto + sensor fleet (MQTT), and a purpose-built camera/switch/router emulator with RTSP, vendor web UIs and an interactive telnet CLI |
| **Impersonate** | Each container has a static address on the deception subnet **and a vendor MAC address** (Hikvision, Dahua, Axis, NETGEAR, Cisco, Siemens, Moxa, Espressif OUIs) declared in `backend/app/personas.py` and applied by Compose |
| **Capture** | One collector thread tails all seven log files (1 s poll, persisted offsets, rotation-safe), parses per-decoy formats, deduplicates with a content hash |
| **Flag** | `backend/rules/detections.yml`: 32 rules across recon, credentials, camera RCE, network-device CLI, OT writes/PLC stop, MQTT and malware post-exploitation, with threshold windows for behavioural detections and hot reload on edit |
| **Analyse** | A local Ollama model (`qwen2.5:1.5b`) receives the normalized events of one source IP and returns a strict-JSON verdict, summary, tags and recommended action |
| **Expose** | `/api/edr/*` returns detections enriched with device identity, rule, MITRE, evidence and the model verdict; optional bearer token |
| **Show** | React/Vite SOC dashboard with live WebSocket feed, attacker scoring, IOC extraction, session replay and a health page showing flagged activity + rule catalog |

Design rules that shaped the code:

- **One writer.** Collector, rules and API live in one container and one
  process; SQLite runs in WAL mode so dashboard reads never block ingest.
- **Idempotent.** Every event id is `sha1(decoy|raw line)`, every detection id is
  `sha1(rule|event|occurrence)`. A restart or log replay cannot duplicate rows.
- **Degrade, never stall.** Missing Ollama, unreadable rule file, malformed log
  line, dead decoy — each is reported and skipped; ingest keeps running.

## Architecture

```
                    lab VLAN (only LAB_CIDR may connect)
                                 |
        +------------------------+-------------------------+
        |           honeypot host (Ubuntu, Docker)         |
        |                                                  |
        |   published ports -> decoy containers            |
        |                                                  |
        |   decoy-br0  172.31.240.0/24  (no egress)        |
        |   +-----------+-----------+-----------+-----+    |
        |   | cowrie    | opencanary| camera    | ... |    |
        |   | .11 HIK  | .12 DAHUA | .13 AXIS  |     |    |
        |   +-----+-----+-----+-----+-----+-----+-----+    |
        |         |           |           |                |
        |         +-----------+-----------+                |
        |                     | /data/logs (shared volume)  |
        |                     v                            |
        |   backend-br0  172.31.241.0/24                   |
        |   +------------------------------------------+   |
        |   | api container (uid 10001, read_only)     |   |
        |   |  collector -> parsers -> SQLite (WAL)    |   |
        |   |      |            |                      |   |
        |   |      |            +-> rule engine (32)    |   |
        |   |      |                -> detections       |   |
        |   |      +-> broadcaster -> /ws/events        |   |
        |   |  analyzer -> Ollama on host:11434        |   |
        |   |  REST: /api/*  +  /api/edr/*  +  SPA     |   |
        |   +------------------------------------------+   |
        +--------------------------------------------------+
                                 |
                         EDR / SIEM pulls /api/edr/*
```

## Deception inventory (what recon sees)

Declared once in [`backend/app/personas.py`](backend/app/personas.py), applied
by `docker-compose.yml` (static `ipv4_address` + `mac_address`), reported by
`GET /api/devices`:

| Hostname | Class | Vendor / model | IP | MAC (vendor OUI) | Ports |
| --- | --- | --- | --- | --- | --- |
| `ipcam-gw-04` | NVR | Hikvision DS-7608NXI | 172.31.240.11 | `bc:ad:28:6c:1e:04` | 22, 23 |
| `camera-gw-01` | camera | Dahua IPC-HDW2231T | 172.31.240.12 | `3c:ef:8c:4a:09:17` | 21, 80, 8080 |
| `ipcam-07` | camera | Axis M3045-V | 172.31.240.13 | `ac:cc:8e:3f:2a:71` | 80, 554 (RTSP) |
| `sw-core-01` | switch | NETGEAR GS724Tv4 | 172.31.240.14 | `a0:40:a0:8a:44:19` | 80, 23, 161 |
| `rtr-edge-01` | router | Cisco RV340 | 172.31.240.15 | `00:1b:54:9e:12:6b` | 80, 23 |
| `conpot-hmi-01` | PLC/HMI | Siemens SIMATIC S7-1200 | 172.31.240.21 | `00:1b:1b:7d:51:0a` | 502, 102, 161/udp |
| `mqtt-gw-01` | gateway | Moxa MGate MB3180 | 172.31.240.31 | `00:90:e8:2c:73:18` | 1883 |
| `sensor-hub-01` | sensor hub | Espressif ESP32 | 172.31.240.32 | `24:0a:c4:1b:6e:52` | MQTT client |

Verify the identities the way an attacker would:

```bash
curl -s localhost:8000/api/devices | jq '.devices[] | {hostname, ip, mac}'
docker inspect -f '{{.Name}} {{.Config.MacAddress}}' \
  iot-honeypot-camera iot-honeypot-switch iot-honeypot-cowrie
ip neigh show dev decoy-br0          # vendor OUIs on the deception bridge
```

Expected recon output from a lab host (against the published surface):

```
PORT     STATE SERVICE
21/tcp   open  ftp        Dahua FTP
22/tcp   open  ssh        OpenSSH 7.9p1 Raspbian (Hikvision NVR)
23/tcp   open  telnet     BusyBox telnetd
80/tcp   open  http       Webs 4.0 (Dahua) / NETGEAR GS724Tv4
554/tcp  open  rtsp       Axis RTSP Server
502/tcp  open  modbus     Siemens S7-1200
1883/tcp open  mqtt       MQTT 3.1.1 broker
```

`482/528` style HTTP fingerprinting returns vendor-specific pages and headers
(`Webs 4.0`, `NETGEAR`, `Axis RTSP Server`), and `telnet` on `sw-core-01` /
`rtr-edge-01` presents a real login prompt followed by `show version`,
`show running-config` and `enable`.

### About L2 realism (macvlan)

The vendor MAC is real on `decoy-br0` (and in `docker inspect`, the API and the
EDR feed). Attackers reaching the honeypot through published host ports see the
host's MAC, because that traffic is routed/NATed.

If you need per-device MACs *on the wire* of the lab VLAN, the usual approach is
a `macvlan` network with each decoy bound to the lab NIC. That is **not shipped**
on purpose: macvlan puts containers directly on the LAN, so the decoy network
loses the host-firewall egress controls described below. If your lab requires
it, apply an equivalent egress ACL on the switch/router first, then add a
macvlan network with the same static IPs/MACs. The default bridge deployment is
the one that preserves the isolation guarantee.

## Container hardening

Every decoy inherits `x-decoy-base` in `docker-compose.yml`; the API adds more.

| Control | Decoys | API container |
| --- | --- | --- |
| Non-root user | yes (999/1000/1883/65534 per image) | uid 10001 |
| Read-only rootfs | yes (`read_only: true`) | yes |
| `cap_drop: ALL` | yes | yes |
| Added capabilities | only OpenCanary needs `NET_BIND_SERVICE`/`SETUID`/`SETGID` to bind 80 and drop privileges | none |
| `no-new-privileges` | yes | yes |
| Writable paths | one log directory (+ `tmpfs /tmp`) | `tmpfs /tmp` + SQLite volume |
| PID / memory / CPU caps | `pids_limit: 256`, 96–384 MB, 0.25–0.5 CPU | 512 MB, 1.0 CPU |
| Egress | dropped in the host firewall (see below) | allowed (Ollama/XDR only) |
| Captured files | written `0444`, never executed, never re-uploaded | not stored |

Additional hardening in the new network-device decoy
(`decoys/netdevice`): Python stdlib only, no `pip`, no shell, binds unprivileged
the device's native ports (80/23/554) on its own ip, so it needs exactly one
capability (`NET_BIND_SERVICE`), bounded request size,
bounded concurrent connections and a bounded command loop per session.

## Quick start

Requirements: Ubuntu Server 22.04/24.04, 4 vCPU / 8 GB RAM, Docker Engine 26+
with Compose v2, no GPU. The host must sit on the lab VLAN only.

```bash
git clone <this-repo> iot-honeypot && cd iot-honeypot

sudo ./infra/setup_ubuntu.sh --verify     # docker, data tree, .env, firewall
sudo ./infra/setup_ollama.sh              # ollama + qwen2.5:1.5b (CPU)

# Cowrie owns 22: move the host sshd first, then reconnect to prove it works
sudo sed -i 's/^#\?Port .*/Port 22022/' /etc/ssh/sshd_config
sudo systemctl restart ssh
ssh -p 22022 <user>@<host>
```

Edit `.env` (at minimum `LAB_CIDR`, `DECOY_BIND_IP`, and `EDR_API_TOKEN` if an
EDR will connect), then:

```bash
sudo ./infra/verify_isolation.sh                  # every check PASS
docker compose --profile core up -d --build       # 8 decoys + api
docker compose ps
curl -s localhost:8000/api/health | jq '{status, events, rules: .rules.rules, llm: .llm.model}'
```

Dashboard: `http://<honeypot-ip>:8000/`.

### Running on Windows (Docker Desktop)

The whole stack also runs on Windows through Docker Desktop's Linux VM (this is
how it was first brought up end to end). Two things differ from the Linux host:

- **Recon sees one address.** Docker Desktop NATs container traffic, so the
decoys answer on the host's LAN IP with their published ports (21, 22, 23, 80,
102, 502, 554, 1883, 8001-8003, 8080, 2223, 2224) rather than appearing as
separate hosts. `nmap -sV <host-ip>` still fingerprints the RTSP server, the
Cisco/NETGEAR admin pages and the telnet CLIs. Separate IP + vendor MAC per
device needs macvlan, which Docker Desktop does not support — use a Linux host
for that.
- **Firewall.** Docker Desktop installs its own inbound allow rule; the scripts
in `infra/` are Linux-only and are not used here.

See the deception inventory itself from inside the decoy network:

```bash
docker run --rm --network iot-honeypot_decoy-net alpine:3.22 \
  sh -c 'apk add -q nmap && nmap -sn 172.31.240.0/24'
```

Confirm the model is reachable before trusting the AI column:

```bash
curl -s localhost:8000/api/llm | jq '{enabled, model, lastError}'
```

## Attack it and watch it flag

Run from a second lab host:

```bash
python3 scripts/attack_demo.py --host <honeypot-ip>
```

| Probe | Decoy | Expected flag |
| --- | --- | --- |
| SSH banner / KEX | Cowrie | IOT-0004 (noise, batched) |
| Telnet `root:vizxv` + 4 commands | Cowrie | IOT-1101, IOT-1105, IOT-9002, IOT-9003 |
| FTP + HTTP admin login | OpenCanary | IOT-1101, IOT-1203 |
| HTTP login to the camera UI | camera | IOT-1101 |
| RTSP `OPTIONS` + `DESCRIBE` | camera | IOT-1102 |
| Telnet `admin:admin`, `enable`, `show running-config` | switch | IOT-1201, IOT-1204, IOT-1205 |
| Same CLI flow | router | IOT-1201, IOT-1204, IOT-1205 |
| Modbus read (function 3) | Conpot | IOT-1304 on repetition |
| MQTT anonymous connect | Mosquitto | IOT-1401 |

Choose probes explicitly:

```bash
python3 scripts/attack_demo.py --host 192.168.10.20 --only rtsp,camera,switch,router
```

Within ~1 s each probe appears on **Live Feed**, and the corresponding rule hit
appears on **Health → Flagged activity** (and `/api/detections`). If the model
has run for that source, the AI verdict column is filled.

## Detection rules

The engine is **data, not code**: `backend/rules/detections.yml` holds 32 rules
evaluated synchronously on ingest, so a flag exists in SQLite the moment the
event does. The file is mounted into the API container and **hot-reloaded within
about three seconds** — edit a rule, save, watch it fire. No rebuild, no restart.

| Family | Ids | Covers |
| --- | --- | --- |
| Network behaviour | 0001-0004 | recon sweep, high volume, brute force, scanner noise |
| Cameras / NVR | 1101-1107 | default vendor credentials, RTSP discovery, **stream pulled**, traversal/RCE, firmware upload, shell accepted, SSH spraying |
| Switches / routers | 1201-1207 | web admin login, SNMP default community, config theft, CLI command, privileged escalation, telnet failures, **CLI login accepted** |
| OT / industrial | 1301-1304 | Modbus writes, PLC stop, S7comm engineering, OT enumeration |
| MQTT | 1401-1402 | anonymous connect, wildcard subscription |
| Post-exploitation | 9001-9008 | payload download, botnet loader, staging, persistence, credential harvest, lateral movement, exfiltration, destruction |

How the engine behaves:

- **Match, then threshold.** A rule is an AND of the fields it sets (`decoy`,
  `service`, `event_type`, `dst_port`, `min_score`/`max_score`, and
  message/command/username/password regexes); `any_of` is an OR group. An
  optional `threshold` fires when N matches land inside a window for one group
  key (`src_ip`, `decoy`, `username`) — and only on crossing, so a flood cannot
  produce one alert per packet.
- **Real globs.** `event_type`, `decoy` and `service` accept `*` and `?`
  anywhere: `login.*`, `*.login_attempt` and `*.login_*` all match. (Previously
  only a trailing `*` worked, which silently disabled every `*.login_attempt`
  rule — including default-credential detection on the cameras.)
- **Deterministic and non-blocking.** Patterns compile once at load; there is no
  network, model or filesystem call in the hot path. A malformed rule is logged
  and skipped, and a half-written file keeps the previous good rule set loaded.
- **Idempotent.** A detection id is `sha1(rule|event|occurrence)`, so replaying a
  log or restarting the container cannot duplicate a flag.

A self-test proves the catalogue still works after any edit — it asserts which
rule fires for each persona and which must stay quiet:

```bash
python scripts/rule_selftest.py        # ALL CHECKS PASSED, exit 0
python scripts/rule_selftest.py -v     # print every rule id that fired
```

```bash
curl -s localhost:8000/api/rules | jq '.status'
curl -s 'localhost:8000/api/detections?limit=10' | jq '.[] | {ruleId, severity, srcIp, decoy, ts}'
```

Rules run *before* the model and never depend on it. A rule hit is a fact; the
model verdict is context.

## Local LLM triage

The analyzer thread asks a small local model (`qwen2.5:1.5b` by default) for a
verdict per suspicious source address.

```
every LLM_INTERVAL_S (60 s)
  -> sources with max(score) >= LLM_MIN_SCORE (40) and new events in the window
  -> at most LLM_MAX_IPS (4) per pass, 40 most recent normalized events each
  -> Ollama /api/chat, format=json, temperature=0, num_predict=260
  -> verdict | confidence | summary | activity | tags | mitre | recommended_action
  -> analysis table (latest per IP) -> /api/analysis and /api/edr/*
```

Properties:

- The prompt contains **normalized events only** — never raw logs, never files,
  never other sources. One source address per request.
- Strict JSON output is validated and clamped; a malformed answer becomes
  `suspicious` with the raw text discarded rather than crashing the thread.
- Failure is non-fatal and backs off exponentially (up to 15 min). Rules and the
  dashboard continue; the EDR record simply carries `analysis: null`.
- No GPU required; the model runs on the host and is firewalled to the backend
  network.

```bash
# on the host
ollama list
ollama run qwen2.5:1.5b "reply with {}"

# from the honeypot
curl -s localhost:8000/api/analysis | jq '.[] | {srcIp, verdict, confidence, activity}'
```

Tuning: `LLM_ENABLED`, `OLLAMA_MODEL`, `OLLAMA_TIMEOUT_S`, `LLM_INTERVAL_S`,
`LLM_MIN_SCORE`, `LLM_WINDOW_MIN`, `LLM_MAX_IPS`. Set `LLM_ENABLED=false` on a
CPU-starved host — everything else keeps working.

## EDR integration API

Read-only HTTP. No outbound push, no agent. Full contract with schemas and
polling loop: [`docs/edr-api.md`](docs/edr-api.md).

```bash
export EDR_TOKEN=$(grep '^EDR_API_TOKEN=' .env | cut -d= -f2)

curl -s -H "Authorization: Bearer $EDR_TOKEN" \
  "http://192.168.10.20:8000/api/edr/detections?since=0&limit=50" | jq '.detections[0]'
```

Each detection carries:

```json
{
  "id": "…", "timestamp": "…", "severity": "critical", "score": 99,
  "source": { "ip": "45.155.205.233" },
  "target": { "hostname": "ipcam-gw-04", "vendor": "Hikvision",
              "model": "DS-7608NXI-K1/8P", "mac": "bc:ad:28:6c:1e:04",
              "ip": "172.31.240.11" },
  "rule": { "id": "IOT-9001", "name": "Malware payload download over shell",
            "mitre": ["T1105", "T1587.001"] },
  "activity": { "type": "file.download", "message": "payload download: …",
                "evidence": { "command": "wget …" } },
  "analysis": { "verdict": "malicious", "confidence": 94, "summary": "…" },
  "recommendedActions": ["Push the URL/hash to the EDR/IOC feed immediately."]
}
```

| Endpoint | Returns |
| --- | --- |
| `GET /api/edr` | schema id, endpoints, auth mode |
| `GET /api/edr/detections?since=&limit=` | rule hits + device + model verdict, with `nextSince` cursor |
| `GET /api/edr/attackers?hours=&limit=` | per-source rollup with detection/rule counts |
| `GET /api/edr/iocs?limit=` | ip / domain / url / sha256 indicators |
| `GET /api/edr/health` | collector, rule engine, analyzer state and counters |

Auth: set `EDR_API_TOKEN` in `.env` and every `/api/edr/*` call needs
`Authorization: Bearer <token>` or `X-API-Key: <token>`. Empty means open —
acceptable only on an isolated lab VLAN.

## API reference

| Endpoint | Returns |
| --- | --- |
| `GET /api/health` | status, events, detections, collector, rules, LLM |
| `GET /api/health/decoys` | per-decoy status, IP/MAC/vendor, events/min, log lag |
| `GET /api/health/pipeline` | ingest → rules → LLM → EDR stages |
| `GET /api/devices` | deception inventory |
| `GET /api/rules` | rule catalog + per-rule hit counters |
| `GET /api/detections?limit=&severity=&src=&minutes=` | flags, newest first |
| `GET /api/analysis?limit=` | latest model verdict per source |
| `GET /api/llm` | analyzer state, model, errors, latency |
| `GET /api/events?limit=&decoy=&src=&min_score=` | normalized events |
| `GET /api/attackers?hours=` | one row per source IP with a 24 h series |
| `GET /api/iocs` | extracted indicators |
| `GET /api/sessions` | Cowrie sessions with command steps |
| `GET /api/series` | hourly severity buckets |
| `WS /ws/events` | live event frames |k
| `GET /api/edr/*` | EDR surface (above) |

The dashboard API has no authentication by design: it is bound to the lab-facing
address and restricted to `LAB_CIDR` by the host firewall. The EDR surface has
its own optional token so it can be handed to another team.

## Dashboard

Six pages, all API-driven with a clearly labelled demo fallback:

| Page | Content |
| --- | --- |
| **Overview** | totals, severity mix, decoy health, live tail, top sources |
| **Live Feed** | WebSocket stream, per-event severity/score, filter by decoy |
| **Attackers** | aggregated per-IP risk, decoys touched, 24 h sparkline |
| **IOCs** | URLs, domains, hashes, attacking IPs, STIX 2.1 client export |
| **Replay** | Cowrie session reconstruction with every command |
| **Health** | decoy health, pipeline stages, **flagged activity with AI verdict**, rule catalog, deception inventory with MAC/IP |

Frontend development:

```bash
cd frontend && npm install
npm run dev        # http://127.0.0.1:5173, /api and /ws proxied to :8000
npm run build      # exactly what the api image serves
```

## Data path and storage

```
decoy writes JSON/log  ->  tailer (1 s, persisted offset, rotation-safe)
   ->  per-decoy parser  ->  score 0-99 + severity
   ->  SQLite (WAL): events / sessions / session_steps / iocs / ingest_offsets
   ->  rule engine  ->  detections (rule, MITRE, evidence, response)
   ->  analyzer     ->  analysis (verdict, confidence, summary per source)
   ->  /api/* reads + /ws/events push  ->  React dashboard
   ->  /api/edr/* pull                 ->  EDR / SIEM
```

- `data/db/honeypot.db` — WAL, one writer (collector thread), reader connections
  per request. Back it up with `sqlite3 honeypot.db ".backup …"` while running.
- `data/logs/<decoy>/` — raw decoy output, read-only to the API container.
- `EVENT_RETENTION_DAYS` (default 30) prunes events, IOCs and sessions hourly;
  detections and analyses follow the same window through their source events.
- Scoring: connect 12, MQTT connect 34, failed login 42, OT request 84, file
  download 90, dangerous command 92, credential accepted 100; attacker score adds
  volume and cross-decoy reuse, capped at 99.

## Ports

| Host | Proto | Service | Notes |
| --- | --- | --- | --- |
| 22 | tcp | Cowrie SSH | decoy (`ipcam-gw-04`) |
| 23 | tcp | Cowrie Telnet | decoy |
| 21 | tcp | OpenCanary FTP | decoy (`camera-gw-01`) |
| 80 | tcp | OpenCanary HTTP | Dahua camera admin |
| 8080 | tcp | OpenCanary proxy | decoy |
| 554 | tcp | camera RTSP | decoy (`ipcam-07`) |
| 8001 | tcp | camera HTTP admin | decoy |
| 8002 | tcp | switch HTTP admin | decoy (`sw-core-01`) |
| 2223 | tcp | switch telnet CLI | decoy |
| 8003 | tcp | router HTTP admin | decoy (`rtr-edge-01`) |
| 2224 | tcp | router telnet CLI | decoy |
| 502 / 102 | tcp | Conpot Modbus / S7 | OT decoy |
| 161 | udp | Conpot SNMP | OT decoy |
| 1883 | tcp | Mosquitto MQTT | decoy |
| 8000 | tcp | API + WebSocket + dashboard + EDR | lab-only |
| 22022 | tcp | **host sshd** | management, never a decoy |
| 11434 | tcp | Ollama | backend network only |
| 5173 | tcp | Vite dev server | development only |
| 9999 | tcp | mock Percept XDR | `--profile mock-xdr` |

## Isolation model

`decoy-net` is a normal pinned bridge (`172.31.240.0/24`, `decoy-br0`) —
**not** `internal: true`, because current Docker does not wire published ports on
internal networks (moby/moby#53256, #53960), which makes a honeypot unreachable.

Egress is blocked outside the container namespace, in the host firewall:

- `DOCKER-USER → HONEYPOT-EGRESS` drops FORWARD traffic sourced from the decoy
  subnet, except decoy-to-decoy and conntrack replies.
- `table inet honeypot` drops traffic arriving on `decoy-br0` at the host
  itself — the bridge gateway path that people forget (`172.31.240.1:11434`).
- Ingress to decoy ports, the dashboard and (separately) Ollama is restricted to
  `LAB_CIDR` / `BACKEND_NET_SUBNET`.
- No container is attached to both networks; decoys share only `/data/logs`.
- `honeypot-fw.service` reinstalls the rules after every Docker start, because
  Docker recreates its chains.

`sudo ./infra/verify_isolation.sh` proves it: every check must `PASS`, and the
in-container probe must fail to reach `1.1.1.1`, `8.8.8.8`, the host gateway and
the lab. Re-run it after changing subnets, ports or the firewall.

## Operations

```bash
docker compose ps
docker compose logs -f api
curl -s localhost:8000/api/health | jq '{status, events, detections, collector: .collector.cycles}'
curl -s localhost:8000/api/health/pipeline | jq -r '.[] | "\(.state)\t\(.name)\t\(.detail)"'
docker compose restart api          # reload rules / env
docker compose up -d --build        # rebuild api + netdevice images
```

Rule changes need only `docker compose restart api`. Persona (IP/MAC/vendor)
changes need `docker compose up -d` **and** a matching edit to
`backend/app/personas.py`, otherwise the wire and the API disagree.

Backup / restore:

```bash
sqlite3 data/db/honeypot.db ".backup /var/backups/honeypot-$(date +%F).db"
```

## Troubleshooting

| Symptom | Check |
| --- | --- |
| `netcheck` says a port is reachable | `sudo infra/firewall/honeypot-fw.sh`, then `systemctl status honeypot-fw` |
| DOCKER-USER chain missing | Docker not running, or `iptables=false` in `daemon.json` |
| Decoy ports refused from the LAN | `DECOY_BIND_IP`, `LAB_CIDR`, `docker compose ps` |
| Dashboard shows `api offline` | `docker compose logs -f api`, `curl :8000/api/health` |
| Attack happened, no event | `docker compose exec api ls -l /data/logs/<decoy>/`, then check `offset` grows in `/api/health` |
| Events arrive, **no flags** | `curl :8000/api/rules \| jq .status` — `error` non-null means the YAML failed to load; `hits: 0` with events means the rule conditions are too narrow |
| Flags but **no AI verdict** | `curl :8000/api/llm \| jq '{enabled, lastError}'`; check `ollama list`, `OLLAMA_BASE_URL`, `extra_hosts` |
| `401` from `/api/edr/*` | send `Authorization: Bearer $EDR_API_TOKEN` (or clear the token for lab use) |
| `permission denied` on a log | `docker compose up -d log-init` (fixes owner/group on log dirs) |
| Camera/switch decoy shows `degraded` | its log file does not exist yet — hit the device once, or check the container |
| Telnet CLI closes immediately | you are on the wrong port: switch `2223`, router `2224` (both are container port 23, on their own ip) |
| Ollama timeout | `systemctl status ollama`, `curl 127.0.0.1:11434/api/tags`, `OLLAMA_KEEP_ALIVE` |
| Locked out after the sshd change | console access; restore `Port 22` |

## Verification status and limitations

Verified on the development host (Windows, Python 3.12, Node 24):

- `python -m compileall backend decoys/netdevice scripts` — clean.
- Rule engine: 32 rules load; `scripts/rule_selftest.py` passes every check
  (default camera/FTP credentials, RTSP discovery vs. stream pulled, traversal,
  shell acceptance, CLI command/escalation/login, Modbus write vs. read,
  S7comm, MQTT, post-exploitation, and 8-failure brute force) with the expected
  quiet cases; threshold rules fire once per window, not per event.
- Ingest → SQLite → API: 5 events became 7 detections; `/api/devices`,
  `/api/rules`, `/api/detections`, `/api/health/decoys` returned the expected
  JSON.
- EDR surface: `401` without a token, `200` with `Authorization: Bearer` and with
  `X-API-Key`; records carried the vendor device identity, MITRE mapping,
  evidence and the `nextSince` cursor.
- Analyzer: triage/storage path tested with a stubbed model client; the real
  Ollama call could **not** be exercised here (no Ollama on this machine).
- New decoy: launched locally; RTSP `DESCRIBE` returned SDP, telnet accepted
  `admin:admin` and answered `show version` / `show running-config`; its JSONL
  parsed into normalized events.
- `docker compose --profile core config --quiet` — valid.
- `npm run typecheck` and `npm run build` — pass (768 kB JS, 228 kB gzip).

**Also verified in a full local run** (Windows 11, Docker Desktop 28.5.1 on the
WSL2 backend, Ollama 0.13.0 on the host with `qwen2.5:1.5b`):

- All six images build, and all eight decoys plus the API start and report
  healthy (`docker compose ps`), Conpot 1.0.0 and OpenCanary 0.9.10 included.
- `nmap -sn` inside `decoy-net` lists eight hosts with the expected vendor MACs
  (Hikvision, Dahua, Axis, NETGEAR, Cisco, Siemens, Moxa, Espressif).
- `scripts/attack_demo.py` (10 probes) produced 237 events and 166 detections
  through the real rule engine, and the analyzer returned real model verdicts
  (e.g. "modbus credential brute force attempt", confidence 90).
- `/api/edr/detections`: `401` without a token, `200` with.

**Not verified:** a true LAN-wide deception estate (one IP + vendor MAC per
decoy) needs macvlan on a Linux host; on Windows every decoy is reachable only
through the host's published ports.
- Decoy parsers were exercised against synthetic lines modelled on real formats,
  not against live container output. If a vendor image changes a field, adjust
  the matching parser in `backend/app/parsers.py`.
- No GeoIP database ships: public addresses render `Unknown` / `unresolved`
  (private ones show `LAN (private)`); the EDR `country`/`asn` fields are honest
  placeholders.
- Container CPU/memory in `/api/health/decoys` are `0` (no Docker stats source).
- **SweetCam is not included.** The upstream project (honeynet/sweetcam) is a
  23-container stack with MySQL, Grafana and separate per-vendor camera web
  frontends; it is not distributed as a single hardened image and would conflict
  with this project's isolation and non-root rules. The camera persona here
  provides the parts that matter for recon and capture — vendor HTTP login,
  RTSP/ONVIF-style handshake, credential and payload logging — inside one
  unprivileged container. If you want SweetCam as well, run it on its own lab
  host and point a second collector at its logs.

## Repository layout

```
docker-compose.yml          decoys + api, static IP/MAC, hardening
.env.example                every knob, no secrets
backend/
  app/                      config, personas, parsers, collector, rules, llm,
                            analyzer, db, edr, main (FastAPI)
  rules/detections.yml      32 detection rules (data, not code, hot-reloaded)
  Dockerfile                multi-stage: node build -> python runtime
decoys/
  cowrie/ conpot/ mosquitto/ opencanary/     upstream configs + personas
  mqtt/                     sensor fleet publisher
  netdevice/                camera / switch / router emulator (stdlib Python)
frontend/                   Vite + React + TS + Tailwind SOC dashboard
infra/
  setup_ubuntu.sh           idempotent host bootstrap
  setup_ollama.sh           local model, firewalled to backend-net
  verify_isolation.sh       end-to-end isolation proof
  firewall/                 iptables chain, nftables ingress policy, systemd unit
  netcheck/                 in-container probe used by the proof
scripts/                    attack_demo.py, rule_selftest.py, probe_decoys.py, verify_decoy_logs.py
docs/                       edr-api.md, detections.md, phase1-decoys.md
data/                       runtime only (git-ignored)
```

## Safety

- Nothing in `decoy-net` has a route to the internet, the host or the lab.
- Captured artefacts are hashed and written `0444`; they are never executed,
  unpacked or re-uploaded. Only hashes, URLs, domains and source IPs become IOCs.
- The netdevice decoy is Python: it cannot execute a payload even if one is
  uploaded to it.
- `scripts/attack_demo.py` is the only offensive tooling; it targets the host you
  pass to `--host` and sends no working exploit.
- Secrets live in `.env` (mode 0600, git-ignored). `EDR_API_TOKEN`,
  `ABUSEIPDB_API_KEY` and XDR credentials are optional; every integration
  degrades to "open"/"unknown"/"disabled" without them.
- Dashboard APIs are unauthenticated on purpose but firewalled to `LAB_CIDR`;
  the EDR API can additionally require a token.

---

**Team Daemon — Sequretek Labs — TEQ TREK 2026**
