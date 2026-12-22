"""Stand-in for the device that sends commands: works through a list, over and over.
Like many real ones it also sends a constant stream of pings, each one different.

    controller.py DEVICE_IP SECOND_DEVICE_IP
"""

import json
import socket
import sys
import threading
import time
import urllib.request

DEVICE, SECOND_DEVICE = sys.argv[1:3]
PAUSE = 3
PING_PAUSE = 0.5


def http(path, data=None, device=DEVICE):
    body = None if data is None else json.dumps(data).encode()
    request = urllib.request.Request(f"http://{device}{path}", data=body,
                                     headers={"Content-Type": "application/json"} if body else {})
    with urllib.request.urlopen(request, timeout=5) as response:
        return response.read()


def set_color(rgb):
    frame = b"\xaa\x01\x03" + bytes.fromhex(rgb)
    with socket.create_connection((DEVICE, 9000), timeout=5) as s:
        s.sendall(frame + bytes([sum(frame) % 256]))
        return s.recv(16)


def blink():
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.settimeout(5)
        s.sendto(b"BLINK", (DEVICE, 9001))
        return s.recv(16)


ACTIONS = [
    ("power on", lambda: http("/api/power", {"on": True})),
    ("second lamp on", lambda: http("/api/power", {"on": True}, SECOND_DEVICE)),
    ("brightness 80", lambda: http("/api/brightness", {"value": 80})),
    ("color red", lambda: set_color("ff0000")),
    ("blink", blink),
    ("read state", lambda: http("/api/state")),
    ("color blue", lambda: set_color("0000ff")),
    ("power off", lambda: http("/api/power", {"on": False})),
]


def ping_forever():
    n = 0
    while True:
        n += 1
        try:
            http(f"/api/ping?n={n}")
        except OSError:
            pass
        time.sleep(PING_PAUSE)


threading.Thread(target=ping_forever, daemon=True).start()
while True:
    for name, action in ACTIONS:
        try:
            print(f"{name}: {action()}", flush=True)
        except OSError as e:
            print(f"{name}: failed, {e}", flush=True)
        time.sleep(PAUSE)
