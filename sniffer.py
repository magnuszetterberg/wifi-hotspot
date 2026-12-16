#!/usr/bin/env python3
"""Root helper for hotspot.py: passively learn which IPv4 addresses clients use.

Devices with a static IP outside the hotspot subnet never answer the app's ARP
probes, but they still send traffic (ARP for their own gateway, mDNS, ...). This
watches frames received on the hotspot's interfaces (the Wi-Fi AP and, when
bridged, the bridge's ports) and records source MAC -> IPv4 addresses.

Usage (as root, started by hotspot.py through pkexec):
    sniffer.py WIFI_IFACE IP_IFACE GATEWAY OUT_JSON UID

Writes {mac: {ip: last_seen_unix_time}} to OUT_JSON (owned by UID) every couple
of seconds. Exits on its own once GATEWAY disappears from IP_IFACE, i.e. when
the hotspot stops, or if it never shows up within 90 s.

Standard library only; no GTK, so it is cheap to run as root.
"""

import json
import os
import signal
import socket
import struct
import subprocess
import sys
import time
from pathlib import Path

ETH_P_ALL = 0x0003
PACKET_OUTGOING = 4
CHECK_SECONDS = 3
WRITE_SECONDS = 2
FORGET_SECONDS = 3600
STARTUP_GRACE = 90


def parse_frame(frame: bytes):
    """Return (mac, ip) for the sender of an ARP or IPv4 Ethernet frame, else None."""
    if len(frame) < 14:
        return None
    ethertype = struct.unpack("!H", frame[12:14])[0]
    if ethertype == 0x0806 and len(frame) >= 42:
        # ARP: htype(2) ptype(2) hlen plen oper(2) sha(6) spa(4) tha(6) tpa(4)
        if frame[14:16] != b"\x00\x01" or frame[16:18] != b"\x08\x00":
            return None
        mac, ip = frame[22:28], frame[28:32]
    elif ethertype == 0x0800 and len(frame) >= 34:
        mac, ip = frame[6:12], frame[26:30]
    else:
        return None
    if mac[0] & 1 or ip == b"\0\0\0\0" or ip[0] >= 224:  # multicast MAC, unset/multicast IP
        return None
    return ":".join(f"{b:02x}" for b in mac), socket.inet_ntoa(ip)


def watched_ifaces(wifi_iface, bridge):
    names = {wifi_iface}
    if bridge:
        for p in Path("/sys/class/net").iterdir():
            master = p / "master"
            if master.exists() and master.resolve().name == bridge:
                names.add(p.name)
    return names


def has_address(iface, address):
    out = subprocess.run(["ip", "-4", "-j", "addr", "show", "dev", iface],
                         capture_output=True, text=True).stdout
    try:
        return any(a.get("local") == address
                   for i in json.loads(out or "[]") for a in i.get("addr_info", []))
    except ValueError:
        return False


def write_json(path: Path, data, uid: int):
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps(data))
    os.chown(tmp, uid, -1)
    os.chmod(tmp, 0o600)
    tmp.replace(path)


def take_over(pid_path: Path):
    """Stop an older helper (e.g. from a quick stop/start), then record our pid."""
    try:
        old = int(pid_path.read_text())
        if b"sniffer.py" in Path(f"/proc/{old}/cmdline").read_bytes():
            os.kill(old, signal.SIGTERM)
    except (OSError, ValueError):
        pass
    pid_path.write_text(str(os.getpid()))


def main():
    wifi_iface, ip_iface, gateway, out, uid = sys.argv[1:6]
    out_path, uid = Path(out), int(uid)
    pid_path = out_path.with_suffix(".pid")
    bridge = ip_iface if ip_iface != wifi_iface else None
    take_over(pid_path)
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(0))

    sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(ETH_P_ALL))
    sock.settimeout(1.0)
    seen = {}
    started = time.monotonic()
    was_up = False
    last_check = last_write = 0.0
    watch = set()
    dirty = True
    try:
        while True:
            now = time.monotonic()
            if now - last_check >= CHECK_SECONDS:
                last_check = now
                if has_address(ip_iface, gateway):
                    was_up = True
                elif was_up or now - started > STARTUP_GRACE:
                    break
                watch = watched_ifaces(wifi_iface, bridge)
            try:
                frame, addr = sock.recvfrom(2048)
            except (socket.timeout, OSError):
                frame = None
            if frame and addr[0] in watch and addr[2] != PACKET_OUTGOING:
                hit = parse_frame(frame)
                if hit:
                    mac, ip = hit
                    seen.setdefault(mac, {})[ip] = int(time.time())
                    dirty = True
            if dirty and now - last_write >= WRITE_SECONDS:
                cutoff = time.time() - FORGET_SECONDS
                seen = {m: kept for m, ips in seen.items()
                        if (kept := {ip: t for ip, t in ips.items() if t >= cutoff})}
                write_json(out_path, seen, uid)
                last_write, dirty = now, False
    finally:
        try:
            if pid_path.read_text() == str(os.getpid()):  # not replaced by a newer helper
                out_path.unlink(missing_ok=True)
                pid_path.unlink()
        except OSError:
            pass


if __name__ == "__main__":
    main()
