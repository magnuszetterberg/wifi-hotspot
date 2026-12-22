"""Stand-in for the device that receives commands: a made-up smart lamp.

HTTP on port 80, a small binary protocol on TCP 9000, text datagrams on UDP 9001.
Replace the protocols with something closer to your real device as you learn it.
"""

import http.server
import json
import socketserver
import threading

state = {"on": False, "brightness": 50, "color": "ffffff"}
lock = threading.Lock()


def change(source, **values):
    with lock:
        state.update(values)
        print(f"{source}: {values} -> {state}", flush=True)


def checksum(data):
    return sum(data) % 256


class Http(http.server.BaseHTTPRequestHandler):
    def reply(self, status, data):
        body = json.dumps(data).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path.startswith("/api/ping?"):
            self.reply(200, {"pong": True})
        elif self.path == "/api/state":
            self.reply(200, state)
        else:
            self.reply(404, {"error": "not found"})

    def do_POST(self):
        try:
            data = json.loads(self.rfile.read(int(self.headers.get("Content-Length") or 0)))
            if self.path == "/api/power":
                change("http", on=bool(data["on"]))
            elif self.path == "/api/brightness":
                change("http", brightness=int(data["value"]))
            else:
                return self.reply(404, {"error": "not found"})
        except (ValueError, KeyError, TypeError):
            return self.reply(400, {"error": "bad request"})
        self.reply(200, {"ok": True})

    def log_message(self, *_):
        pass


class Binary(socketserver.StreamRequestHandler):
    """AA, command, payload length, payload, checksum. Command 01 sets the color (RGB)."""

    def handle(self):
        while head := self.rfile.read(3):
            rest = self.rfile.read(head[2] + 1) if len(head) == 3 else b""
            frame = head + rest
            ok = (len(head) == 3 and head[0] == 0xAA and head[1:3] == b"\x01\x03"
                  and len(rest) == 4 and checksum(frame[:-1]) == frame[-1])
            if ok:
                change("tcp", color=rest[:3].hex())
            self.wfile.write(b"\xaa\x06" if ok else b"\xaa\x15")  # ACK or NAK
            if not ok:
                return


class Datagram(socketserver.BaseRequestHandler):
    def handle(self):
        data, sock = self.request
        if data == b"BLINK":
            print("udp: blink", flush=True)
        sock.sendto(b"OK" if data == b"BLINK" else b"ERR", self.client_address)


socketserver.ThreadingTCPServer.allow_reuse_address = True
servers = [http.server.ThreadingHTTPServer(("", 80), Http),
           socketserver.ThreadingTCPServer(("", 9000), Binary),
           socketserver.ThreadingUDPServer(("", 9001), Datagram)]
for server in servers[1:]:
    threading.Thread(target=server.serve_forever, daemon=True).start()
print("Fake device ready", flush=True)
servers[0].serve_forever()
