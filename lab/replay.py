#!/usr/bin/env python3
"""Web page that sends recorded requests again, in place of the device that sent them.

    ./lab/replay.py [DEVICE_IP] [--log traffic.jsonl] [--port 7430]

Lists the different requests traffic.py recorded, or only those to DEVICE_IP, with a
filter (search.py) to find the interesting ones. Each one goes to its original address,
sent over its own new connection, byte for byte. There is no login, so it only
listens on this machine by default. Standard library only.
"""

import argparse
import base64
import hashlib
import http.server
import ipaddress
import json
import os
import socket
import threading
import time
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

from search import SYNTAX, parse, readable, similar

HERE = Path(__file__).resolve().parent
FIRST_BYTE_SECONDS = 5
IDLE_SECONDS = 0.5
MAX_ANSWER = 1024 * 1024
MAX_SHOWN = 200     # requests on the page at once
MAX_NOTE = 200
MAX_PREVIEW = 4000  # characters of each request and answer shown
FILES = {"/": ("replay.html", "text/html; charset=utf-8"),
         "/replay.js": ("replay.js", "text/javascript; charset=utf-8")}


class Recording:
    """The different requests, to one device or all, in traffic.py's log, which may still be growing."""

    def __init__(self, path: Path, device: str | None):
        self.path, self.device = path, device
        self.lock = threading.Lock()
        self.position = 0
        self.requests = {}  # id -> request, in the order first seen

    def update(self) -> dict:
        """Read what was added since last time and return all requests, as copies."""
        with self.lock:
            try:
                with self.path.open("rb") as f:
                    if f.seek(0, 2) < self.position:  # the log was replaced: start over
                        self.position, self.requests = 0, {}
                    f.seek(self.position)
                    for line in f:
                        if not line.endswith(b"\n"):
                            break  # still being written
                        self.position += len(line)
                        self.add(json.loads(line))
            except FileNotFoundError:
                self.position, self.requests = 0, {}
            return {key: {**r, "srcs": set(r["srcs"])} for key, r in self.requests.items()}

    def add(self, event):
        if self.device not in (None, event["dst"]) or not event["request"] or event["incomplete"]:
            return
        data = base64.b64decode(event["request"])
        key = hashlib.sha256(f"{event['proto']} {event['dst']} {event['dport']} ".encode() + data).hexdigest()[:16]
        entry = self.requests.setdefault(key, {
            "id": key, "proto": event["proto"], "dst": event["dst"], "srcs": set(), "port": event["dport"], "summary": event["summary"],
            "data": data, "text": readable(data), "similar": similar(data),
            "first": event["time"], "count": 0, "times": []})
        entry["count"] += 1
        entry["srcs"].add(event["src"])
        entry["last"] = event["time"]
        entry["times"].append(event["time"])
        entry["response"] = base64.b64decode(event["response"])

    def search(self, query, seen_after=0.0, new_after=0.0) -> dict:
        """What the page shows: newest first, at most MAX_SHOWN. ValueError for a bad query."""
        match = parse(query)
        everything = self.update()
        found = [r for r in everything.values()
                 if r["last"] >= seen_after and r["first"] >= new_after and match(r)]
        found.sort(key=lambda r: r["first"], reverse=True)
        return {"device": self.device, "total": len(everything), "matching": len(found), "requests": [
            {**{k: r[k] for k in ("id", "proto", "dst", "port", "summary", "similar", "count", "last")},
             "srcs": sorted(r["srcs"], key=ipaddress.IPv4Address),
             "data": r["text"][:MAX_PREVIEW], "response": readable(r["response"])[:MAX_PREVIEW]}
            for r in found[:MAX_SHOWN]]}


def notes_file(log: Path) -> Path:
    return log.with_name(f"{log.stem}-notes.jsonl")


def add_note(log: Path, text: str):
    fd = os.open(notes_file(log), os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
    with os.fdopen(fd, "a") as f:
        f.write(json.dumps({"time": round(time.time(), 3), "text": text}) + "\n")


def load_notes(log: Path) -> list:
    try:
        return [json.loads(line) for line in notes_file(log).read_text().splitlines()]
    except FileNotFoundError:
        return []


def send(entry) -> bytes:
    """Send the recorded bytes and return the answer (empty if none came)."""
    answer = b""
    if entry["proto"] == "udp":
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.connect((entry["dst"], entry["port"]))
    else:
        sock = socket.create_connection((entry["dst"], entry["port"]), timeout=FIRST_BYTE_SECONDS)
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
    recording: Recording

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
        url = urlsplit(self.path)
        if url.path == "/api/requests":
            args = {k: v[0] for k, v in parse_qs(url.query).items()}
            try:
                return self.reply(200, self.recording.search(
                    args.get("q", ""), float(args.get("seen_after", 0)), float(args.get("new_after", 0))))
            except ValueError as e:
                return self.reply(400, {"error": str(e)})
        if url.path == "/api/notes":
            return self.reply(200, load_notes(self.recording.path)[::-1])
        if url.path == "/api/syntax":
            return self.reply(200, SYNTAX)
        if url.path == "/api/time":  # the page's clock may differ from the recorder's
            return self.reply(200, time.time())
        self.reply(404, {"error": "Not found"})

    def do_POST(self):
        # Other websites can't add this header, so they can't trigger commands.
        if self.headers.get("X-Requested-With") != "replay":
            return self.reply(403, {"error": "Missing X-Requested-With header."})
        if self.path == "/api/notes":
            try:
                length = min(int(self.headers.get("Content-Length") or 0), 4 * MAX_NOTE)
                text = " ".join(self.rfile.read(length).decode().split())[:MAX_NOTE]
            except ValueError:
                text = ""
            if not text:
                return self.reply(400, {"error": "Write something in the note first."})
            try:
                add_note(self.recording.path, text)
            except OSError as e:
                return self.reply(500, {"error": f"Couldn't save the note: {e}"})
            return self.reply(200, {"ok": True})
        prefix, _, key = self.path.rpartition("/")
        entry = self.recording.update().get(key) if prefix == "/api/send" else None
        if not entry:
            return self.reply(404, {"error": "No such recorded request."})
        try:
            answer = send(entry)
        except OSError as e:
            return self.reply(502, {"error": f"Couldn't reach {entry['dst']}:{entry['port']}: {e}"})
        print(f"Sent {entry['summary']} to {entry['dst']}: {len(answer)} B back", flush=True)
        self.reply(200, {"response": readable(answer)})

    def log_request(self, *_):
        pass


def main():
    parser = argparse.ArgumentParser(description="Send recorded requests again.")
    parser.add_argument("device", nargs="?", help="only list requests to this IPv4 address")
    parser.add_argument("--log", type=Path, default=Path("traffic.jsonl"))
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=7430)
    args = parser.parse_args()
    handler = type("BoundHandler", (Handler,), {"recording": Recording(args.log, args.device)})
    server = http.server.ThreadingHTTPServer((args.host, args.port), handler)
    print(f"Open http://localhost:{args.port}/ to replay requests to {args.device or 'any device'}", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
