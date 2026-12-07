# Decoys

Four decoys, each on `decoy-net` only, each writing to exactly one directory
under `data/logs/`. Nothing here can talk to the host, the lab or the internet
(see `infra/firewall/`).

| Service | Persona | Host ports | Log (host path) | Structured? |
| --- | --- | --- | --- | --- |
| `decoy-cowrie` | `ipcam-gw-04`, ARM IP-camera gateway | 22, 23 | `data/logs/cowrie/cowrie.json` | JSON, one event per line |
| `decoy-conpot` | `conpot-hmi-01`, Siemens-flavoured PLC/HMI | 502, 102, 161/udp | `data/logs/conpot/conpot.json` | JSON, schema v1 |
| `decoy-mosquitto` | `mqtt-gw-01`, sensor gateway | 1883 | `data/logs/mosquitto/mosquitto.log` | text broker log (has client IP) |
| `decoy-mqtt-fleet` | the sensors behind that gateway | — | `data/logs/mqtt/messages.jsonl` | JSON |
| `decoy-opencanary` | `camera-gw-01`, camera/router admin | 21, 80, 8080 | `data/logs/opencanary/opencanary.log` | JSON, one alert per line |

## cowrie/

- `etc/cowrie.cfg` is mounted read-only over the image's `/cowrie/cowrie-git/etc/cowrie.cfg`.
  No `COWRIE_*` environment variables are set, because Cowrie gives them
  precedence over the file.
- `etc/userdb.txt` is a short list of classic camera defaults (`admin/admin`,
  `root/vizxv`, ...). Deliberately **not** `*:x:*`: a successful login is a
  signal and the attempted password is an IOC, so accepting everything would
  destroy both.
- Telnet is enabled on purpose. The field data behind this project showed heavy
  scanning of 23/tcp and no service listening there.
- Log: `/data/logs/cowrie/cowrie.json` (`[output_jsonlog]`), plus `cowrie.log`.
- Host keys, tty logs and downloads live in the `cowrie-state` volume at
  `/cowrie/cowrie-git/var`, so the fake host identity survives restarts.

**Not done yet:** the fake filesystem is the stock Cowrie `fs.pickle`
(Ubuntu-ish). A true camera filesystem (`/etc/rtsp.conf`, ARM `/proc/cpuinfo`,
busybox applets) needs a rebuilt pickle via `createfs` in a custom image; the
persona currently shows at the `uname`/banner/prompt level (`[shell]` keys,
Dropbear banner). Tracked for the polish phase.

**LLM backend** is off. Cowrie sits on `decoy-net`, which has no route to the
host, so it cannot reach Ollama on `127.0.0.1:11434`/`172.31.240.1:11434`. The
`[llm]` stanza is already in `cowrie.cfg`; it gets a host the day a narrow,
allowlisted LLM proxy exists (the same phase as the summariser). Until then
unknown commands use Cowrie's static emulation, which is the required fallback.

## conpot/

Built from the pinned upstream tag (`CONPOT_VERSION=1.0.0`, Dockerfile clones
`v1.0.0`) because the Docker Hub `honeynet/conpot` image is ~8 years old and
1.0.0 is a platform rewrite: asyncio runtime, TOML templates, new log sinks.
The `default` template emulates a Siemens S7-200 with Modbus, S7comm, SNMP and
HTTP.

- `conpot.cfg` is passed with `--config`; `[json]` writes schema-v1 events to
  `/data/logs/conpot/conpot.json` with `src_ip`, `src_port`, `dst_ip`,
  `dst_port`, `protocol`, `event_type`, `session_id`.
- `[fetch_public_ip] enabled = False` matters: with it on, Conpot tries to
  resolve its public IP over HTTP at startup and would hang on a network with
  no egress.
- Conpot's own HTTP (8800) is intentionally **not** published; OpenCanary owns
  the host's web surface.
- Only the ports we publish are dropped/allowed by the host firewall.

## mosquitto/ + mqtt/

- `mosquitto.conf`: anonymous listener on 1883, `connection_messages true`, so
  the broker log records `New client connected from <ip>:<port>`. Persistence is
  off and the container filesystem is read-only (the image entrypoint chowns
  `/mosquitto/data` and `/mosquitto/log`, hence the tmpfs mounts).
- `mqtt/fleet.py` publishes **retained** telemetry for a small plant (chiller,
  AHU, meters, pumps) every `MQTT_SENSOR_INTERVAL_S` seconds, so a scanner that
  subscribes to `#` sees a live site rather than an empty broker. It also
  subscribes to `#` and appends every observed PUBLISH as JSON to
  `messages.jsonl`.
- MQTT PUBLISH carries no publisher identity, so attacker attribution for this
  decoy comes from `mosquitto.log`; `messages.jsonl` preserves the payloads.

## opencanary/

- `opencanary.conf` is mounted at `/etc/opencanaryd/opencanary.conf`, the
  standard path. It must be world-readable: OpenCanary drops to `nobody`
  before it loads its config, and `/root` (0700) is unreadable for that uid.
- Its log directory is created `0777` in `log-init`. OpenCanary starts as root
  with `cap_drop: ALL`, so it has no `CAP_DAC_OVERRIDE` and cannot traverse a
  `0750` directory owned by `nobody`.
- FTP 21, HTTP 80 (`nasLogin` skin, router/NAS-looking admin page) and the HTTP
  proxy 8080 (`squid` skin). Portscan is off: it needs the host kernel log,
  which does not exist inside a container.
- The image starts as root to bind port 80 and then drops to `nobody` itself,
  so the container needs `NET_BIND_SERVICE` (bind) plus `SETUID`/`SETGID`
  (drop) even though everything else is dropped.
- Logs go to `/data/logs/opencanary/opencanary.log` as one JSON alert per line
  with `src_host`, `dst_port`, `logtype` and `logdata`.

**Unverified until Phase 1 is run:** whether `src_host` is the real client or
the Docker gateway on a bridge network. Upstream's README says the host network
engine is required for accurate network information. Test from a second host
with `scripts/probe_decoys.py`, then `scripts/verify_decoy_logs.py`; if the
gateway address shows up, `docs/phase1-decoys.md` has the fix.

## netdevice (camera / switch / router)

`netdevice/` is a stdlib-Python decoy image that emulates three device classes
from one codebase (`DEVICE_PROFILE=camera|switch|router`):

| Profile | Surface | Log |
| --- | --- | --- |
| `camera` | vendor HTTP admin login, RTSP `OPTIONS`/`DESCRIBE`/`SETUP`/`PLAY` with SDP | `data/logs/netdevice/camera.jsonl` |
| `switch` | NETGEAR-style HTTP admin, telnet CLI (`enable`, `show version`, `show running-config`, `show interfaces`) | `data/logs/netdevice/switch.jsonl` |
| `router` | Cisco-style HTTP admin, telnet CLI with the same command set | `data/logs/netdevice/router.jsonl` |

Each line is one JSON object (`ts`, `decoy`, `event`, `service`, `src`, `sport`,
`dport`, optional `username`/`password`/`command`/`path`/`user_agent`) which
`backend/app/parsers.py::parse_netdevice` normalizes into an event.

It binds the device's native ports (80/23/554) on its own container ip and runs
as uid 1000, so the only capability it needs is `NET_BIND_SERVICE`:
`read_only`, `cap_drop: ALL`, `no-new-privileges` and a memory cap apply.
