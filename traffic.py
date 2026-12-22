#!/usr/bin/env python3
"""Record what devices on the hotspot say to each other.

    sudo ./traffic.py IFACE [DEVICE [DEVICE]] [--out traffic.jsonl]

One DEVICE (an IPv4 address) records everything it says to anyone, including the
internet. Two record only what they say to each other. None records everybody.

IFACE is the interface the traffic crosses: hotspotbr0 when the
hotspot runs with its LAN port on, otherwise the Wi-Fi interface. Traffic
between two Wi-Fi clients is normally relayed inside the Wi-Fi driver or card
and never shows up here.

Listens only; it never sends or changes traffic. Prints one line per exchange (what the
connecting side sent, and the answer) and appends it to a JSON Lines file with
the full bytes, which lab/replay.py can send again. The file can contain
passwords, so it is only readable by you.

IPv4 TCP and UDP only; fragmented packets are skipped. Standard library only.
"""

import argparse
import base64
import ipaddress
import json
import os
import signal
import socket
import struct
import sys
import time

ETH_P_ALL = 0x0003
SOL_PACKET = 263
PACKET_ADD_MEMBERSHIP = 1
PACKET_MR_PROMISC = 1
FIN, SYN, RST, ACK = 0x01, 0x02, 0x04, 0x10
ANSWERED_IDLE = 1.0    # an answered exchange is over after this much silence
UNANSWERED_IDLE = 5.0  # wait longer for an answer that hasn't come
FORGET_SECONDS = 3600  # drop connections that went quiet without closing
MAX_MESSAGE = 1024 * 1024
MAX_PENDING = 64       # out-of-order segments to hold before giving up on a lost one


def parse_packet(frame: bytes):
    """(proto, src, sport, dst, dport, seq, flags, payload) of a TCP/UDP frame, else None."""
    if len(frame) < 34 or frame[12:14] != b"\x08\x00":
        return None
    ip = frame[14:]
    header = (ip[0] & 0x0F) * 4
    total, fragment = struct.unpack("!H2xH", ip[2:8])
    if ip[0] >> 4 != 4 or header < 20 or fragment & 0x3FFF:
        return None
    src, dst = socket.inet_ntoa(ip[12:16]), socket.inet_ntoa(ip[16:20])
    body = ip[header:total or None]  # total cuts off Ethernet padding; 0 with some offloads
    if ip[9] == 6 and len(body) >= 20:
        sport, dport, seq = struct.unpack("!HHI", body[:8])
        return "tcp", src, sport, dst, dport, seq, body[13], body[(body[12] >> 4) * 4:]
    if ip[9] == 17 and len(body) >= 8:
        sport, dport = struct.unpack("!HH", body[:4])
        return "udp", src, sport, dst, dport, 0, 0, body[8:]
    return None


class Stream:
    """One direction of a TCP connection: puts segments in order, drops repeats."""

    def __init__(self):
        self.next = None
        self.pending = {}

    def feed(self, seq, data):
        """Return (bytes now in order, whether some were lost)."""
        if self.next is None:
            self.next = seq
        if len(data) > len(self.pending.get(seq, b"")):
            self.pending[seq] = data
        out, lost = b"", False
        while self.pending:
            seq = min(self.pending, key=self.offset)
            offset = self.offset(seq)
            if offset > 0:
                if len(self.pending) <= MAX_PENDING:
                    break
                self.next, offset, lost = seq, 0, True
            new = self.pending.pop(seq)[-offset:]
            out += new
            self.next = (self.next + len(new)) % 2**32
        return out, lost

    def offset(self, seq):
        """Distance from the next expected byte; sequence numbers wrap at 2**32."""
        return (seq - self.next + 2**31) % 2**32 - 2**31


class Conversation:
    """A TCP connection or UDP port pair, cut into request/answer exchanges."""

    def __init__(self, proto, client, server, emit):
        self.proto, self.client, self.server, self.emit = proto, client, server, emit
        self.streams = {client: Stream(), server: Stream()}
        self.last = time.monotonic()
        self.reset()

    def reset(self):
        self.request, self.response = bytearray(), bytearray()
        self.started, self.incomplete = None, False

    def add(self, sender, data, lost=False):
        self.last = time.monotonic()
        if not data:
            return
        if sender == self.client and (self.response or (self.proto == "udp" and self.request)):
            self.flush()  # the client moved on to its next request
        if self.started is None:
            self.started = time.time()
        buffer = self.request if sender == self.client else self.response
        room = MAX_MESSAGE - len(buffer)
        buffer += data[:room]
        self.incomplete |= lost or len(data) > room

    def flush(self):
        if self.started is not None:
            self.emit({
                "time": round(self.started, 3), "proto": self.proto,
                "src": self.client[0], "sport": self.client[1],
                "dst": self.server[0], "dport": self.server[1],
                "summary": summarize(bytes(self.request or self.response)),
                "request": base64.b64encode(self.request).decode(),
                "response": base64.b64encode(self.response).decode(),
                "incomplete": self.incomplete,
            })
        self.reset()

    def flush_if_idle(self, now):
        if now - self.last > (ANSWERED_IDLE if self.response else UNANSWERED_IDLE):
            self.flush()


def summarize(data: bytes) -> str:
    if data[:2] == b"\x16\x03":
        return "TLS handshake (encrypted connection)"
    if data[:1] == b"\x17" and data[1:2] == b"\x03":
        return "TLS data (encrypted)"
    line = data.split(b"\n", 1)[0].strip()[:100]
    if line and all(32 <= b < 127 for b in line):
        body = data.partition(b"\r\n\r\n")[2][:80] if b"HTTP/1." in line else b""
        return " ".join((line + b"  " + body).decode("ascii", "replace").split())
    return data[:24].hex(" ") + (" …" if len(data) > 24 else "")


class Recorder:
    def __init__(self, devices, emit):
        """devices: up to two addresses that must all take part in recorded traffic."""
        self.devices, self.emit = set(devices), emit
        self.conversations = {}

    def packet(self, frame):
        parsed = parse_packet(frame)
        if not parsed or not self.devices <= {parsed[1], parsed[3]}:
            return
        proto, src, sport, dst, dport, seq, flags, payload = parsed
        sender, receiver = (src, sport), (dst, dport)
        key = (proto, *sorted((sender, receiver)))
        opening = proto == "tcp" and flags & (SYN | ACK) == SYN
        conv = self.conversations.get(key)
        if conv and opening and conv.streams[sender].next not in (None, (seq + 1) % 2**32):
            conv.flush()  # the same ports used for a new connection
            conv = None
        if conv is None:
            if proto == "tcp" and not payload and not flags & SYN:
                return  # tail of a connection that is already closed
            # The side that opens the connection is the client. For one that was open
            # before we started, guess: servers have the lower port number.
            client_first = opening or (proto == "udp") or (sport > dport and not flags & SYN)
            client, server = (sender, receiver) if client_first else (receiver, sender)
            conv = self.conversations[key] = Conversation(proto, client, server, self.emit)
        if proto == "udp":
            conv.add(sender, payload)
            return
        if flags & SYN:
            conv.streams[sender].next = (seq + 1) % 2**32
            return
        if payload:
            conv.add(sender, *conv.streams[sender].feed(seq, payload))
        if flags & RST or (flags & FIN and sender == conv.server):
            conv.flush()
            if flags & RST:
                del self.conversations[key]

    def tick(self):
        now = time.monotonic()
        for key, conv in list(self.conversations.items()):
            conv.flush_if_idle(now)
            if now - conv.last > FORGET_SECONDS:
                del self.conversations[key]

    def finish(self):
        for conv in self.conversations.values():
            conv.flush()


def open_log(path):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_APPEND | os.O_NOFOLLOW, 0o600)
    if os.geteuid() == 0 and "SUDO_UID" in os.environ:  # give it to the user, not root
        os.fchown(fd, int(os.environ["SUDO_UID"]), int(os.environ["SUDO_GID"]))
    os.fchmod(fd, 0o600)
    return os.fdopen(fd, "a")


def main():
    def ipv4(text):
        return str(ipaddress.IPv4Address(text))
    parser = argparse.ArgumentParser(description="Record what devices say to each other.")
    parser.add_argument("iface", help="e.g. hotspotbr0")
    parser.add_argument("devices", type=ipv4, nargs="*", metavar="device",
                        help="IPv4 address; one: all its traffic, two: only between them, none: everything")
    parser.add_argument("--out", default="traffic.jsonl", help="file to append to (default: %(default)s)")
    args = parser.parse_args()
    if len(args.devices) > 2 or len(set(args.devices)) < len(args.devices):
        parser.error("give at most two devices, and different ones")

    try:
        index = socket.if_nametoindex(args.iface)
        sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(ETH_P_ALL))
        sock.bind((args.iface, 0))
        # A bridge only shows us frames between its ports in promiscuous mode.
        sock.setsockopt(SOL_PACKET, PACKET_ADD_MEMBERSHIP,
                        struct.pack("iHH8s", index, PACKET_MR_PROMISC, 0, b""))
        log = open_log(args.out)
    except PermissionError as e:
        sys.exit(f"{e}. Capturing needs root: sudo ./traffic.py …")
    except OSError as e:
        sys.exit(f"Can't record on {args.iface}: {e}")
    sock.settimeout(0.5)

    def emit(event):
        log.write(json.dumps(event) + "\n")
        log.flush()
        clock = time.strftime("%H:%M:%S", time.localtime(event["time"]))
        sizes = [len(base64.b64decode(event[k])) for k in ("request", "response")]
        print(f"{clock} {event['src']} -> {event['dst']}:{event['dport']}/{event['proto']}  "
              f"{event['summary']}  ({sizes[0]} B sent, {sizes[1]} B back)", flush=True)

    signal.signal(signal.SIGTERM, lambda *_: sys.exit(0))
    recorder = Recorder(args.devices, emit)
    who = " <-> ".join(args.devices) if len(args.devices) != 1 else f"{args.devices[0]} <-> anyone"
    print(f"Recording {who or 'everything'} on {args.iface} to {args.out}. Ctrl+C to stop.",
          flush=True)
    last_tick = time.monotonic()
    try:
        while True:
            try:
                recorder.packet(sock.recv(256 * 1024))
            except socket.timeout:
                pass
            except OSError:  # interface went down; it may come back
                time.sleep(0.5)
            if time.monotonic() - last_tick > 0.5:
                last_tick = time.monotonic()
                recorder.tick()
    except KeyboardInterrupt:
        pass
    finally:
        recorder.finish()
        log.close()


if __name__ == "__main__":
    main()
