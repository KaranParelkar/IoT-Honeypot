# Detection rules

The rule engine turns normalized decoy events into **flags**. Rules live in
[`backend/rules/detections.yml`](../backend/rules/detections.yml), are mounted
into the API container and **hot-reloaded** a few seconds after the file changes,
and run synchronously on the ingest path — a flag exists in SQLite the moment the
event does.

```
decoy log line -> parser -> event -> rule engine -> detections table
                                          |              |
                                          |              +-> /api/detections (dashboard)
                                          |              +-> /api/edr/detections (EDR)
                                          +-> threshold state (per rule, in memory)
```

Rules never call the network, the model or the filesystem, so a broken rule
cannot slow ingest. A malformed rule is logged and skipped; a rule file that
cannot be parsed disables the engine but the collector keeps ingesting
(`/api/health` shows `rules.error`).

## Editing rules

1. Edit `backend/rules/detections.yml` (mounted read-only at `/app/rules`).
2. Wait ~3 s: the engine stats the file and reloads the new set in place. No
   restart, no rebuild. A broken edit keeps the previous rules loaded and logs
   the parse error.
3. Prove it with the self-test: `python scripts/rule_selftest.py` (non-zero exit
   if any expectation breaks).
4. Confirm the catalog: `curl -s localhost:8000/api/rules | jq '.status'`
   (`reloads` counts successful reloads; `hits` is per API process).
5. Trigger it with `python3 scripts/attack_demo.py --host <honeypot-ip>`.
6. See the flag on **Health → Flagged activity** or `curl localhost:8000/api/detections`.

## Rule schema

```yaml
- id: IOT-1205                      # stable; never reuse
  name: Privileged-mode escalation on network device
  description: >-                    # operator-facing, goes into the EDR record
    'enable' or 'configure terminal' was typed on the CLI.
  severity: critical                 # low | medium | high | critical
  score: 93                          # 0-99, max(event score, rule score)
  decoys: [switch, router]           # optional allow-list
  tags: [privilege-escalation, network-device, cli]
  mitre: [T1548, T1059]
  response:                          # recommended actions in the EDR record
    - Treat as a configuration takeover attempt; isolate the VLAN segment.
  match:                             # every populated key must match (AND)
    command_regex: '^\s*(enable|conf\s+t|configure\s+terminal|system-view)\b'
  threshold:                         # optional, behavioural rules only
    count: 8
    window_s: 120
    group_by: src_ip                 # src_ip | decoy | username
```

### Match keys

| Key | Type | Behaviour |
| --- | --- | --- |
| `event_type` | string or list | exact, case-insensitive; a trailing `*` is a prefix wildcard (`*.login_attempt`) |
| `decoy` | string or list | `cowrie`, `opencanary`, `camera`, `switch`, `router`, `conpot`, `mosquitto` |
| `service` | string or list | `ssh`, `telnet`, `http`, `ftp`, `modbus`, `s7comm`, `snmp`, `rtsp`, `mqtt` |
| `proto` | string | `tcp` or `udp` |
| `severity` | string or list | the event severity derived from its score |
| `dst_port` | int or list | destination port as seen by the decoy (internal container port) |
| `min_score` / `max_score` | int | event score bounds |
| `message_regex` | regex | normalized message |
| `command_regex` | regex | captured shell / CLI command |
| `username_regex` | regex | captured username |
| `password_regex` | regex | captured password |
| `any_of` | list of match maps | OR group; combined with the keys above as AND |

Regexes use Python syntax, are compiled once with `re.IGNORECASE`, and are
searched (not anchored) — anchor them yourself (`^`, `$`) when precision matters.

### Threshold rules

A threshold rule fires when the count is reached inside `window_s` for one
group key, and then once per additional `count` events (never once per packet).
The detection records `occurrences` (the window count), which the dashboard
shows as `xN`.

State lives in memory, per container lifetime. A restart resets windows; the
detections themselves are durable.

## Catalog (32 rules)

### Network behaviour

| ID | Name | Severity | Scope |
| --- | --- | --- | --- |
| IOT-0001 | Recon sweep against multiple decoy services | medium | any, 12 events / 120 s per source |
| IOT-0002 | Sustained high-volume probing | high | any, 40 events / 300 s per source |
| IOT-0003 | Credential brute force | high | any, 8 auth failures / 120 s per source |
| IOT-0004 | Single-packet scanner fingerprint | low | any event with score ≤ 30 |

### Cameras and NVRs

| ID | Name | Severity | Decoys |
| --- | --- | --- | --- |
| IOT-1101 | Camera admin login with vendor default credential | critical | opencanary, camera, cowrie |
| IOT-1102 | Unauthenticated RTSP stream probe | medium | camera |
| IOT-1103 | Camera web path traversal or command injection | critical | opencanary, camera |
| IOT-1104 | Camera firmware upload attempt | high | opencanary, camera |
| IOT-1105 | NVR shell credential accepted | critical | cowrie |
| IOT-1106 | SSH credential spraying on the NVR | medium | cowrie |
| IOT-1107 | Camera RTSP stream opened (SETUP/PLAY) | high | camera |

### Switches and routers

| ID | Name | Severity | Decoys |
| --- | --- | --- | --- |
| IOT-1201 | Router or switch admin login attempt | high | switch, router |
| IOT-1202 | SNMP default community string | medium | conpot, switch |
| IOT-1203 | Device configuration download attempt | high | switch, router, opencanary |
| IOT-1204 | Interactive CLI command on network device | high | switch, router |
| IOT-1205 | Privileged-mode escalation on network device | critical | switch, router |
| IOT-1206 | Telnet login failure on network device | medium | switch, router |
| IOT-1207 | Network device CLI login accepted | critical | switch, router |

### OT / industrial

| ID | Name | Severity | Decoys |
| --- | --- | --- | --- |
| IOT-1301 | Modbus write to coil or register | critical | conpot |
| IOT-1302 | PLC stop or cold/warm restart | critical | conpot |
| IOT-1303 | S7comm engineering interaction | high | conpot |
| IOT-1304 | OT protocol enumeration | medium | conpot, 6 events / 60 s |

### MQTT

| ID | Name | Severity | Decoys |
| --- | --- | --- | --- |
| IOT-1401 | Anonymous MQTT client connected | medium | mosquitto |
| IOT-1402 | MQTT wildcard subscription | high | mosquitto |

### Payload, post-exploitation and malware

| ID | Name | Severity | Decoys |
| --- | --- | --- | --- |
| IOT-9001 | Malware payload download over shell | critical | cowrie |
| IOT-9002 | Botnet loader command | critical | cowrie, switch, router, camera |
| IOT-9003 | Dropper staging in `/tmp` | high | cowrie |
| IOT-9004 | Persistence attempt | critical | cowrie |
| IOT-9005 | Credential and secret harvesting | high | cowrie |
| IOT-9006 | Lateral movement tooling | high | cowrie |
| IOT-9007 | Outbound data transfer attempt | high | cowrie |
| IOT-9008 | Destructive command | critical | cowrie, switch, router |

MITRE mapping is per rule in the YAML and is copied into every detection and
EDR record (`rule.mitre`).

## False positives and tuning

The lab is a honeypot: almost everything is hostile by definition. The rules
most likely to be noisy are behavioural ones:

* **IOT-0001** fires on any legitimate vulnerability scan of the lab VLAN.
  Raise `count`, or add the scanner to a source exclusion by adding
  `not`-style regexes — the engine has no negation, so prefer narrowing with
  `event_type` or `min_score`.
* **IOT-1101 / IOT-1201** match vendor defaults. If your lab intentionally
  uses a documentation credential, extend the regex list instead of deleting
  the rule.
* **IOT-9006** matches `ssh` in any command, including an attacker typing
  `ssh` into the fake shell. That is intended.

Rule weights feed the EDR score. Keep `score` aligned with `severity`
thresholds (30 / 60 / 90 by default, see `SEVERITY_*` in `.env`).

## What a rule is not

Rules are deterministic signatures, not a substitute for the local model. The
model summarises *why* a source is hostile across events; the rules decide
*that* it is. Both are reported separately in the EDR record
(`rule` vs `analysis`), so a consumer can trust one without the other.
