#!/usr/bin/env python3
"""Web page that sends recorded requests to a device again, in place of its controller.

    ./lab/replay.py DEVICE_IP [--log traffic.jsonl] [--port 7430]

Lists the different requests traffic.py recorded going to DEVICE_IP. Each one is
sent over its own new connection, byte for byte. There is no login, so it only
listens on this machine by default. Standard library only.
"""

import argparse
import base64
import hashlib
import http.server
import json
import socket
from pathlib import Path

HERE = Path(__file__).resolve().parent
FIRST_BYTE_SECONDS = 5
IDLE_SECONDS = 0.5
MAX_ANSWER = 1024 * 1024
FILES = {"/": ("replay.html", "text/html; charset=utf-8"),
         "/replay.js": ("replay.js", "text/javascript; charset=utf-8")}


def readable(data: bytes) -> str:
    try:
        text = data.decode()
        if all(c.isprintable() or c in "\r\n\t" for c in text):
            return text.replace("\r\n", "\n")
    except UnicodeDecodeError:
        pass
    return data.hex(" ")


def recorded_requests(log: Path, device: str) -> dict:
    """{id: request} of the different requests to device, in the order first seen."""
    try:
        lines = log.read_text().splitlines()
    except FileNotFoundError:
        return {}
    found = {}
    for line in lines:
        try:
            event = json.loads(line)
        except ValueError:
            continue  # still being written
        if event["dst"] != device or not event["request"] or event["incomplete"]:
            continue
        data = base64.b64decode(event["request"])
        key = hashlib.sha256(f"{event['proto']} {event['dport']} ".encode() + data).hexdigest()[:16]
        entry = found.setdefault(key, {
            "id": key, "proto": event["proto"], "port": event["dport"],
            "summary": event["summary"], "data": data, "count": 0})
        entry["count"] += 1
        entry["last"] = event["time"]
        entry["response"] = base64.b64decode(event["response"])
    return found


def send(device, entry) -> bytes:
    """Send the recorded bytes and return the answer (empty if none came)."""
    answer = b""
    if entry["proto"] == "udp":
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.connect((device, entry["port"]))
    else:
        sock = socket.create_connection((device, entry["port"]), timeout=FIRST_BYTE_SECONDS)
    with sock:
        sock.settimeout(FIRST_BYTE_SECONDS)
        sock.sendall(entry["data"])
        try:
            while len(answer) < MAX_ANSWER and (chunk := sock.recv(65535)):
                answer += chunk
                sock.settimeout(IDLE_SECONDS)
        except socket.timeout:
            pass
    return answer


class Handler(http.server.BaseHTTPRequestHandler):
    device: str
    log: Path

    def reply(self, status, body, content_type="application/json"):
        if not isinstance(body, bytes):
            body = json.dumps(body).encode()
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Security-Policy",
                         "default-src 'self'; style-src 'unsafe-inline'; frame-ancestors 'none'")
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path in FILES:
            name, content_type = FILES[self.path]
            return self.reply(200, (HERE / name).read_bytes(), content_type)
        if self.path == "/api/requests":
            found = recorded_requests(self.log, self.device)
            return self.reply(200, {"device": self.device, "requests": [
                {**r, "data": readable(r["data"]), "response": readable(r["response"])}
                for r in found.values()]})
        self.reply(404, {"error": "Not found"})

    def do_POST(self):
        # Other websites can't add this header, so they can't trigger commands.
        if self.headers.get("X-Requested-With") != "replay":
            return self.reply(403, {"error": "Missing X-Requested-With header."})
        prefix, _, key = self.path.rpartition("/")
        entry = recorded_requests(self.log, self.device).get(key) if prefix == "/api/send" else None
        if not entry:
            return self.reply(404, {"error": "No such recorded request."})
        try:
            answer = send(self.device, entry)
        except OSError as e:
            return self.reply(502, {"error": f"Couldn't reach {self.device}:{entry['port']}: {e}"})
        print(f"Sent {entry['summary']}: {len(answer)} B back", flush=True)
        self.reply(200, {"response": readable(answer)})

    def log_request(self, *_):
        pass


def main():
    parser = argparse.ArgumentParser(description="Send recorded requests to a device again.")
    parser.add_argument("device", help="IPv4 address, as it was when recording")
    parser.add_argument("--log", type=Path, default=Path("traffic.jsonl"))
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=7430)
    args = parser.parse_args()
    handler = type("BoundHandler", (Handler,), {"device": args.device, "log": args.log})
    server = http.server.ThreadingHTTPServer((args.host, args.port), handler)
    print(f"Open http://localhost:{args.port}/ to control {args.device}", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
