#!/usr/bin/env python3
"""Web page that sends recorded requests again, in place of the device that sent them.

    ./lab/replay.py [DEVICE_IP] [--log traffic.jsonl] [--port 7430]

Lists the different requests traffic.py recorded, or only those to DEVICE_IP, with a
filter (search.py) to find the interesting ones. Each one goes to its original address,
sent over its own new connection, byte for byte. There is no login, so it only
listens on this machine by default. Standard library only.
"""

import argparse
import http.server
import json
import sys
import time
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))

from recordings import MAX_NOTE, Recording, add_note, load_notes, send  # noqa: E402
from search import SYNTAX, readable  # noqa: E402

FILES = {"/": ("replay.html", "text/html; charset=utf-8"),
         "/replay.js": ("replay.js", "text/javascript; charset=utf-8")}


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
                add_note(self.recording.path, self.rfile.read(length).decode())
            except ValueError as e:
                return self.reply(400, {"error": str(e)})
            except OSError as e:
                return self.reply(500, {"error": f"Couldn't save the note: {e}"})
            return self.reply(200, {"ok": True})
        prefix, _, key = self.path.rpartition("/")
        entry = self.recording.update().get(key) if prefix == "/api/send" else None
        if not entry or entry["pushed"]:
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
