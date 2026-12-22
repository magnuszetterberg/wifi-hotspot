"""Traffic recordings: making them with traffic.py, reading them, sending requests again.

Used by the Traffic tab (hotspot.py), report.py and lab/replay.py. A recording made by
the app is a directory in RECORDINGS with traffic.jsonl (the exchanges), raw.pcap (every
packet, opens in Wireshark) and traffic-notes.jsonl.
"""

import base64
import hashlib
import ipaddress
import json
import os
import re
import shutil
import socket
import subprocess
import sys
import threading
import time
from collections import deque
from pathlib import Path

from search import parse, readable, similar

HERE = Path(__file__).resolve().parent
RECORDINGS = (Path(os.environ.get("XDG_DATA_HOME") or Path.home() / ".local/share")
              / "wifi-hotspot" / "recordings")
NAME_RE = re.compile(r"\d{4}-\d\d-\d\d_\d\d-\d\d-\d\d")
FIRST_BYTE_SECONDS = 5
IDLE_SECONDS = 0.5
SEND_SECONDS = 9    # give up on an answer that never ends
MAX_ANSWER = 1024 * 1024
MAX_SHOWN = 200     # requests on the page at once
MAX_NOTE = 200
MAX_PREVIEW = 4000  # characters of each request and answer shown
MAX_KEPT = 48 * 1024 * 1024  # bytes of different requests to keep in memory


# ---- reading ---------------------------------------------------------------

class Recording:
    """The different requests, to one device or all, in traffic.py's log, which may still be growing."""

    def __init__(self, path: Path, device: str | None = None):
        self.path, self.device = path, device
        self.lock = threading.Lock()
        self.clear()

    def clear(self):
        self.position = 0
        self.requests = {}  # id -> request, in the order first seen
        self.flows = {}     # (proto, address, port) -> {id: size}, to find what to forget
        self.kept = {}      # (proto, address, port) -> total size
        self.total = 0      # of all those
        self.forgotten = self.incomplete = 0

    def update(self) -> dict:
        """Read what was added since last time and return all requests, as copies."""
        with self.lock:
            try:
                with self.path.open("rb") as f:
                    if f.seek(0, 2) < self.position:  # the log was replaced: start over
                        self.clear()
                    f.seek(self.position)
                    for line in f:
                        if not line.endswith(b"\n"):
                            break  # still being written
                        self.position += len(line)
                        self.add(json.loads(line))
            except FileNotFoundError:
                self.clear()
            return {key: {**r, "srcs": set(r["srcs"])} for key, r in self.requests.items()}

    def add(self, event):
        request, response = (base64.b64decode(event[k]) for k in ("request", "response"))
        # A device that connects somewhere and is sent something without asking: a command
        # may arrive that way. It can't be sent again, because it needs that connection.
        pushed = not request
        data = response if pushed else request
        src, dst = (event["dst"], event["src"]) if pushed else (event["src"], event["dst"])
        if self.device not in (None, dst) or not data:
            return
        if event["incomplete"] and not pushed:
            self.incomplete += 1
            return
        flow = (event["proto"], dst, event["dport"], pushed)
        prefix = f"{event['proto']} {dst} {event['dport']} {'pushed ' if pushed else ''}"
        key = hashlib.sha256(prefix.encode() + data).hexdigest()[:16]
        if key not in self.requests:
            self.requests[key] = {
                "id": key, "proto": event["proto"], "dst": dst, "srcs": set(), "port": event["dport"],
                "summary": event["summary"], "pushed": pushed, "data": data, "text": readable(data),
                "similar": similar(data), "first": event["time"], "count": 0, "times": []}
            self.flows.setdefault(flow, {})[key] = len(data)
            self.kept[flow] = self.kept.get(flow, 0) + len(data)
            self.total += len(data)
        entry = self.requests[key]
        entry["count"] += 1
        entry["srcs"].add(src)
        entry["last"] = event["time"]
        entry["times"].append(event["time"])
        entry["response"] = b"" if pushed else response
        while self.total > MAX_KEPT:
            self.forget_one()

    def forget_one(self):
        """Forget the oldest request of whatever takes most room, such as a video stream."""
        flow = max(self.kept, key=self.kept.get)
        key = next(iter(self.flows[flow]))
        size = self.flows[flow].pop(key)
        self.kept[flow] -= size
        self.total -= size
        del self.requests[key]
        self.forgotten += 1

    def search(self, query, seen_after=0.0, new_after=0.0) -> dict:
        """What the page shows: newest first, at most MAX_SHOWN. ValueError for a bad query."""
        match = parse(query)
        everything = self.update()
        found = [r for r in everything.values()
                 if r["last"] >= seen_after and r["first"] >= new_after and match(r)]
        found.sort(key=lambda r: r["first"], reverse=True)
        return {"device": self.device, "total": len(everything), "matching": len(found),
                "forgotten": self.forgotten, "incomplete": self.incomplete, "requests": [
                    {**{k: r[k] for k in ("id", "proto", "dst", "port", "summary", "similar", "count", "last",
                                          "pushed")},
                     "srcs": sorted(r["srcs"], key=ipaddress.IPv4Address),
                     "data": r["text"][:MAX_PREVIEW], "response": readable(r["response"])[:MAX_PREVIEW]}
                    for r in found[:MAX_SHOWN]]}


def notes_file(log: Path) -> Path:
    return log.with_name(f"{log.stem}-notes.jsonl")


def add_note(log: Path, text: str):
    """ValueError if there is nothing in it."""
    text = " ".join(text.split())[:MAX_NOTE]
    if not text:
        raise ValueError("Write something in the note first.")
    fd = os.open(notes_file(log), os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
    with os.fdopen(fd, "a") as f:
        f.write(json.dumps({"time": round(time.time(), 3), "text": text}) + "\n")


def load_notes(log: Path) -> list:
    try:
        return [json.loads(line) for line in notes_file(log).read_text().splitlines()]
    except FileNotFoundError:
        return []


# ---- sending ---------------------------------------------------------------

def send(entry) -> bytes:
    """Send the recorded bytes and return the answer (empty if none came)."""
    answer = b""
    deadline = time.monotonic() + SEND_SECONDS
    if entry["proto"] == "udp":
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.connect((entry["dst"], entry["port"]))
    else:
        sock = socket.create_connection((entry["dst"], entry["port"]), timeout=FIRST_BYTE_SECONDS)
    with sock:
        sock.settimeout(FIRST_BYTE_SECONDS)
        sock.sendall(entry["data"])
        try:
            while (len(answer) < MAX_ANSWER and time.monotonic() < deadline
                   and (chunk := sock.recv(65535))):
                answer += chunk
                sock.settimeout(IDLE_SECONDS)
        except socket.timeout:
            pass
    return answer


# ---- the app's recordings ----------------------------------------------------

def log_path(name: str) -> Path:
    """The exchanges of a saved recording. ValueError if there is no such recording."""
    if not NAME_RE.fullmatch(name) or not (RECORDINGS / name).is_dir():
        raise ValueError("That recording no longer exists.")
    return RECORDINGS / name / "traffic.jsonl"


def list_recordings() -> list:
    """[{name, bytes}], newest first."""
    try:
        found = [d for d in RECORDINGS.iterdir() if NAME_RE.fullmatch(d.name) and d.is_dir()]
    except FileNotFoundError:
        return []
    return [{"name": d.name, "bytes": sum(f.stat().st_size for f in d.iterdir())}
            for d in sorted(found, reverse=True)]


def report(name: str, query: str) -> str:
    """report.py's text about a saved recording."""
    p = subprocess.run([sys.executable, str(HERE / "report.py"), "--log", str(log_path(name)), "--", query],
                       capture_output=True, text=True, timeout=60)
    return p.stdout or p.stderr.strip()


class Recorder:
    """Runs traffic.py as root, for one recording at a time.

    pkexec asks for the admin password. traffic.py gives up root once it can capture, and
    stops when its standard input closes, so it never outlives this process.
    """

    def __init__(self, on_problem):
        self.on_problem = on_problem  # called with (heading, text)
        self.lock = threading.Lock()
        self.process = None
        self.info = None        # what status() shows while there is a process
        self.stopping = False

    def status(self):
        with self.lock:
            return dict(self.info) if self.info else None

    def start(self, iface, devices, ignore):
        """ValueError if one is already running."""
        with self.lock:
            if self.process:
                raise ValueError("A recording is already running.")
            name = time.strftime("%Y-%m-%d_%H-%M-%S")
            folder = RECORDINGS / name
            RECORDINGS.mkdir(parents=True, exist_ok=True)
            folder.mkdir(mode=0o700)
            cmd = [*self.root_command(), sys.executable, "-I", str(HERE / "traffic.py"), iface, *devices,
                   "--out", str(folder / "traffic.jsonl"), "--raw", str(folder / "raw.pcap"),
                   "--ignore", ignore, "--until-eof"]
            try:
                self.process = subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                                stderr=subprocess.STDOUT, text=True, errors="replace")
            except OSError:
                folder.rmdir()
                raise
            self.stopping = False
            self.info = {"name": name, "state": "starting", "devices": devices, "started": time.time()}
            threading.Thread(target=self.watch, args=(self.process, folder), daemon=True).start()

    @staticmethod
    def root_command():
        return ["pkexec"]

    def watch(self, process, folder):
        started, tail = False, deque(maxlen=5)
        for line in process.stdout:
            if not started and line.startswith("Recording "):
                started = True
                with self.lock:
                    self.info.update(state="on", started=time.time())
            else:
                tail.append(line.strip())
        code = process.wait()
        with self.lock:
            asked, self.process, self.info = self.stopping, None, None
        if not started:
            shutil.rmtree(folder, ignore_errors=True)
        if asked:
            return
        text = "\n".join(tail) or f"traffic.py exited with status {code}."
        if started:
            self.on_problem("The recording stopped", f"{text}\n\nWhat was recorded until then is saved.")
        else:
            self.on_problem("Couldn't start recording",
                            "Authentication was cancelled." if code == 126 else text)

    def stop(self, wait=5):
        """Stop, or cancel a start that is still waiting for the password."""
        with self.lock:
            process = self.process
            if not process:
                return
            self.stopping = True
            waiting = self.info["state"] == "starting"
            try:
                process.stdin.close()
            except OSError:
                pass
        if waiting:
            try:
                process.terminate()
            except OSError:  # it just became root; it sees the closed input instead
                pass
        try:
            process.wait(wait)
        except subprocess.TimeoutExpired:
            pass
