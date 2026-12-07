# Phase 1 - decoys running and logging

## What this proves

1. The four decoys start on `decoy-net` with the pinned images/tag.
2. Each writes structured events into **its own** directory under `data/logs/`.
3. The source address in those events is the **real client** seen from a second
   host, not a Docker gateway.

## Run it

On the honeypot host:

```bash
# 1. build the two images we build ourselves (Conpot 1.0.0, MQTT fleet)
docker compose --profile core build

# 2. start: log-init first, then the decoys
docker compose --profile core up -d

# 3. every service healthy?
docker compose --profile core ps

# 4. what did they write?
ls -l data/logs/*/
tail -n 3 data/logs/cowrie/cowrie.json
tail -n 3 data/logs/conpot/conpot.json
tail -n 3 data/logs/opencanary/opencanary.log
tail -n 5 data/logs/mosquitto/mosquitto.log
```

From a **second host** on the lab VLAN (any Linux/macOS/WSL box; Python 3.8+,
no dependencies):

```bash
python3 scripts/probe_decoys.py --host <honeypot-ip>
# prints: source address as the decoys will see it: 192.168.1.77
```

Back on the honeypot host:

```bash
python3 scripts/verify_decoy_logs.py --client-ip 192.168.1.77 --since-minutes 10
```

Expected: five `PASS` lines. `mqtt-fleet` is informational (MQTT does not carry
publisher identity); `mosquitto` supplies the attribution.

Finally, confirm the decoys are still isolated with traffic flowing:

```bash
sudo ./infra/verify_isolation.sh
docker compose --profile tools run --rm netcheck
```

## What each probe produces

| Probe | Decoy | Event you should see |
| --- | --- | --- |
| `cowrie-ssh` | Cowrie | `cowrie.client.version` with `src_ip` |
| `cowrie-telnet` | Cowrie | `cowrie.client.connect` / login attempt |
| `opencanary-ftp` | OpenCanary | `logtype` 2000 with `src_host` |
| `opencanary-http` | OpenCanary | `logtype` 3000 (POST /login.cgi) |
| `opencanary-proxy` | OpenCanary | `logtype` 4000 (proxy request) |
| `conpot-modbus` | Conpot | `protocol: modbus`, function 3 |
| `conpot-s7` | Conpot | `protocol: s7comm`, COTP CR |
| `conpot-snmp` | Conpot | `protocol: snmp`, GetRequest |
| `mosquitto-mqtt` | Mosquitto | `New client connected from <ip>` |

## If OpenCanary logs the Docker gateway

Symptom: `verify_decoy_logs.py` reports `src_host` as `172.31.240.1` (or another
`172.31.240.x`) instead of the client. That is OpenCanary resolving the peer on
a bridge rather than the original client.

First confirm it is real and not a stale log line:

```bash
tail -n 5 data/logs/opencanary/opencanary.log
# rerun the probe, then watch the newest entries
docker exec iot-honeypot-opencanary sh -c 'ss -tn | head'
```

Docker's iptables DNAT normally preserves the client address, so a rewrite
means something in the path is proxying. If the fresh probe still shows the
gateway, stop publishing OpenCanary's ports and give it **host networking** -
the deployment model upstream documents:
   ```yaml
   decoy-opencanary:
     network_mode: host
     # remove: ports: and networks:
   ```
   Then the decoy is no longer behind the `decoy-br0` DROP rules, so add its
   ports to the `host-input.nft` ingress allow-list (they already are) and
   accept that this one decoy shares the host stack. Do **not** do this for the
   other decoys.
3. Re-run the probe + verifier from the second host.

Whatever you choose, record it in `README.md` so the pitch documents the real
setup rather than the intended one.

## Known gaps after Phase 1

- Cowrie's fake filesystem is stock, not camera-specific (see `decoys/README.md`).
- Cowrie LLM responses are off until the LLM proxy exists (no egress from
  `decoy-net` by design).
- Conpot runs the stock `default` template; device identity is the template's,
  not yet a custom utility-substation profile.
