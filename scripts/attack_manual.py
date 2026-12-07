"""Manual attacker playbook: telnet CLI transcript for switch + router.

Run from the project root:
    python scripts/attack_manual.py

Works on Windows (no telnet client needed). The commands typed into each
decoy CLI are the ones that fire IOT-1207 (login accepted), IOT-1205 (enable),
IOT-1203 (config download) and IOT-1204 (arbitrary CLI command).
"""
import socket, time

DEVICES = [("switch", 2223), ("router", 2224)]


def rd(s, delay=0.7):
    time.sleep(delay)
    try:
        return s.recv(4096).decode("latin1", "replace")
    except Exception:
        return ""


def session(port):
    print("=" * 70)
    print(f"TARGET 127.0.0.1:{port}")
    print("=" * 70)
    s = socket.create_connection(("127.0.0.1", port), 5)
    s.settimeout(3)
    print(rd(s, 1.0).strip())
    for line in ["admin", "admin", "enable", "show running-config", "show vlan"]:
        s.sendall((line + "\r\n").encode())
        print(f"\n> {line}\n{rd(s).strip()}")
    s.close()


if __name__ == "__main__":
    for name, port in DEVICES:
        try:
            session(port)
        except Exception as e:
            print(f"[{name}] error: {e}")