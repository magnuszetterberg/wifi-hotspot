#!/usr/bin/env python3
"""Wi-Fi Hotspot: control a local debug access point on this Linux machine from
any browser (Linux, Windows, macOS, phone).

    ./hotspot.py [--host 0.0.0.0] [--port 7420] [--cert FILE --key FILE]

Serves the page in web/ and a small JSON API on top of core.py. Standard
library only. Logging in needs the password stored in
~/.config/wifi-hotspot/web-password (generated on first run, printed at start).

Admin steps (firewall, reservation setup, the sniffer helper, recording) go through
pkexec, so their password prompt appears on this machine's desktop: run the
server from your desktop session.
"""

import sys

if not sys.platform.startswith("linux"):
    sys.exit("The hotspot runs on Linux (NetworkManager). Start this server on the Linux "
             "machine and open the page it prints from any browser, including on Windows.")

import argparse  # noqa: E402
import hmac  # noqa: E402
import http.server  # noqa: E402
import ipaddress  # noqa: E402
import json  # noqa: E402
import os  # noqa: E402
import secrets  # noqa: E402
import shutil  # noqa: E402
import socket  # noqa: E402
import ssl  # noqa: E402
import threading  # noqa: E402
import time  # noqa: E402
import traceback  # noqa: E402
from collections import deque  # noqa: E402
from dataclasses import asdict  # noqa: E402
from http.cookies import SimpleCookie  # noqa: E402
from pathlib import Path  # noqa: E402
from urllib.parse import parse_qs, unquote, urlsplit  # noqa: E402

import core  # noqa: E402
import recordings  # noqa: E402
import search  # noqa: E402
from core import (  # noqa: E402
    AP_PROFILE, BRIDGE_PROFILE, CHANNELS, DHCP_CONF, HOSTS_DIR, LAN_PROFILE, LEASE_RANGE,
    PREFIX_RANGE, PRESETS, REFRESH_SECONDS, SECURITY, SEEN_FILE, SWEEP_SECONDS, CommandError,
    activate, apply_profiles, arp_sweep, check_reservation, close_firewall, config_from_dict,
    current_connection, deactivate, ethernet_devices, hotspot_network, list_clients, load_config,
    load_state, normalize_mac, prepare_reservations, privileged_start, profile_names,
    reservation_issue, reservations_ready, reservations_setup_needed, save_config, sniffer_running,
    suggest_ip, sync_reservations, ufw_active, ufw_command_lines, ufw_rules, validate,
    wifi_devices,
)

WEB_DIR = Path(__file__).resolve().with_name("web")
PASSWORD_FILE = core.CONFIG_DIR / "web-password"
DEFAULT_PORT = 7420
SESSION_COOKIE = "hotspot_session"
SESSION_SECONDS = 7 * 24 * 3600
IDLE_SECONDS = 60       # stop polling the system when no browser has asked for this long
MAX_BODY = 64 * 1024
CSRF_HEADER = "X-Requested-With"  # browsers can't send custom headers cross-site without CORS
STATIC = {
    "/": ("index.html", "text/html; charset=utf-8"),
    "/index.html": ("index.html", "text/html; charset=utf-8"),
    "/app.js": ("app.js", "text/javascript; charset=utf-8"),
    "/traffic.js": ("traffic.js", "text/javascript; charset=utf-8"),
    "/style.css": ("style.css", "text/css; charset=utf-8"),
    "/icon.svg": ("icon.svg", "image/svg+xml"),
}
SECURITY_HEADERS = {
    "Content-Security-Policy": ("default-src 'self'; img-src 'self' data:; script-src 'self'; "
                                "style-src 'self'; connect-src 'self'; frame-ancestors 'none'; "
                                "base-uri 'none'; form-action 'self'"),
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
}


class ApiError(Exception):
    def __init__(self, status, message, heading=None):
        super().__init__(message)
        self.status, self.message, self.heading = status, message, heading


def busy_error(message):
    return ApiError(409, f"Busy: {message} Try again in a moment.")


# --------------------------------------------------------------------------
# Hotspot controller: state shared by every open browser
# --------------------------------------------------------------------------

class Hotspot:
    """Shared by every browser. self.cfg is the saved settings: what is running
    while the hotspot is on, and what the form shows (autosaved) while it's off."""

    def __init__(self):
        self.lock = threading.Lock()
        self.refresh_lock = threading.Lock()
        self.wake = threading.Event()
        self.cfg = load_config()
        self.busy = None          # message while start/stop/cleanup runs
        self.snapshot = None      # system state from the last refresh
        self.events = deque(maxlen=100)
        self.event_id = 0
        self.last_sweep = 0.0
        self.last_request = time.monotonic()
        self.has_ufw = ufw_active()
        self.host = socket.gethostname()
        self.port = DEFAULT_PORT  # of the control page
        self.recorder = recordings.Recorder(self.alert)
        self.opened = {}          # name -> Recording being looked at

    # ---- events: toasts and alerts every open browser shows ---------------

    def emit(self, kind, heading, body="", commands=None):
        with self.lock:
            self.event_id += 1
            self.events.append({"id": self.event_id, "kind": kind, "heading": heading,
                                "body": body, "commands": commands or []})

    def toast(self, text):
        self.emit("toast", text)

    def alert(self, heading, body, commands=None):
        self.emit("alert", heading, body, commands)

    def firewall_alert(self, error, command_lines):
        if not command_lines:
            self.alert("Admin step failed", f"{error}\n\nThe admin features are off until the next start.")
        else:
            self.alert("Admin step failed",
                       f"{error}\n\nRun these firewall commands yourself if you need them:",
                       ["sudo " + c for c in command_lines])

    # ---- background tasks ---------------------------------------------------

    def set_busy(self, message):
        with self.lock:
            self.busy = message

    def password_prompt_message(self):
        return f"Waiting for the admin password on {self.host}’s screen…"

    def spawn(self, fn, error_heading):
        """Run fn on a worker thread. The caller has set self.busy already."""
        def worker():
            try:
                fn()
            except Exception as e:  # noqa: BLE001 - surfaced to the user
                self.alert(error_heading, str(e))
            finally:
                # Stay busy until the new state is known, so nobody sees the old one.
                with self.refresh_lock:
                    snap = self.take_snapshot(self.cfg)
                    with self.lock:
                        self.snapshot, self.busy = snap, None
        threading.Thread(target=worker, daemon=True).start()

    def begin(self, message):
        """Claim the busy slot (caller holds self.lock)."""
        if self.busy:
            raise busy_error(self.busy)
        self.busy = message

    # ---- periodic refresh ---------------------------------------------------

    def refresh(self, wait=False):
        if not self.refresh_lock.acquire(blocking=wait):
            return
        try:
            with self.lock:
                if self.busy:
                    return
                cfg = self.cfg
            snap = self.take_snapshot(cfg)
            with self.lock:
                if not self.busy:
                    self.snapshot = snap
            if not snap.get("active") and not snap.get("error") and self.recorder.status():
                # Without a LAN port it would go on recording the normal Wi-Fi network.
                self.recorder.stop()
                self.toast("The hotspot is off, so the recording was stopped")
        finally:
            self.refresh_lock.release()

    def take_snapshot(self, cfg):
        try:
            return self.collect(cfg)
        except Exception as e:  # noqa: BLE001 - shown in the page
            if not isinstance(e, CommandError):
                traceback.print_exc()
            # Keep the last known state: a running hotspot must not look "off".
            return {**(self.snapshot or {}), "error": str(e)}

    def collect(self, cfg):
        now = time.monotonic()
        names = profile_names(active=True)
        active = AP_PROFILE in names
        bridged = BRIDGE_PROFILE in names
        if active and now - self.last_sweep >= SWEEP_SECONDS:
            self.last_sweep = now
            arp_sweep(cfg)
            time.sleep(0.5)  # let ARP replies arrive before reading the table
        devices = ethernet_devices()
        return {
            "active": active,
            "bridged": bridged,
            "lan_dev": next((d for d in devices if d["mac"] == cfg.lan_mac), None),
            "lan_joined": LAN_PROFILE in names,
            "ethernet": devices,
            "wifi": wifi_devices(),
            "current": "" if active else current_connection(cfg.iface),
            "clients": list_clients(cfg, bridged) if active else [],
            "leftover_fw": bool(load_state().get("ufw_rules")) and not active,
            "sniffing": active and sniffer_running(),
            "res_pending": active and sync_reservations(cfg, write=False),
        }

    def poll_forever(self):
        while True:
            self.wake.wait(REFRESH_SECONDS)
            self.wake.clear()
            if time.monotonic() - self.last_request < IDLE_SECONDS or self.recorder.status():
                self.refresh()

    def is_active(self):
        return bool(self.snapshot and self.snapshot.get("active"))

    # ---- status for the browser ---------------------------------------------

    def status(self, since=None):
        stale = time.monotonic() - self.last_request > REFRESH_SECONDS
        self.last_request = time.monotonic()
        if self.snapshot is None:
            self.refresh(wait=True)
        elif stale:
            self.wake.set()  # nobody was watching; refresh now rather than in 3 s
        with self.lock:
            snap = dict(self.snapshot or {})
            cfg, busy = self.cfg, self.busy
            events = [e for e in self.events if since is not None and e["id"] > since]
            event_id = self.event_id
        active = bool(snap.get("active"))
        net, gw = hotspot_network(cfg)

        if busy:
            summary = busy
        elif active:
            n = len(snap.get("clients", []))
            summary = f"On · “{cfg.ssid}” · {n} client{'s' if n != 1 else ''}"
        elif snap.get("current"):
            summary = f"Off · starting it disconnects {self.host} from “{snap['current']}”"
        else:
            summary = "Off"

        lan_status = None
        if active and snap.get("bridged"):
            dev = snap.get("lan_dev")
            name = dev["name"] if dev else cfg.lan_name or "Adapter"
            if dev is None:
                state = "adapter not plugged in; plug it in to join"
            elif snap.get("lan_joined"):
                state = "bridged into the hotspot network"
            elif dev["state"] == "unavailable":
                state = "waiting for a cable"
            else:
                state = f"joining… ({dev['state']})"
            lan_status = f"{name}: {state}"

        adapters = list(snap.get("ethernet", []))
        if cfg.lan_mac and not any(d["mac"] == cfg.lan_mac for d in adapters):
            adapters.append({"name": cfg.lan_name or "Ethernet adapter", "mac": cfg.lan_mac,
                             "state": "absent"})

        def res_key(r):
            try:
                return (0, int(ipaddress.IPv4Address(r["ip"])))
            except ValueError:
                return (1, 0)
        reservations = [{**r, "issue": reservation_issue(r["ip"], net, gw)}
                        for r in sorted(cfg.reservations, key=res_key)]

        return {
            "host": self.host,
            "busy": busy,
            "error": snap.get("error"),
            "active": active,
            "summary": summary,
            "current": snap.get("current", ""),
            "lan_status": lan_status,
            "leftover_fw": bool(snap.get("leftover_fw")),
            "sniffing": bool(snap.get("sniffing")),
            "has_ufw": self.has_ufw,
            "config": asdict(cfg),
            "wifi_devices": snap.get("wifi") or [cfg.iface],
            "lan_adapters": adapters,
            "clients": snap.get("clients", []),
            "reservations": reservations,
            "res_net": str(net) if net else None,
            "recording": self.recorder.status(),
            "recordings": recordings.list_recordings(),
            "res_notice": self.reservation_notice(cfg, active, snap.get("res_pending")),
            "options": {
                "presets": [{"label": label, "gateway": g, "prefix": p} for label, g, p in PRESETS],
                "channels": CHANNELS,
                "security": [{"key": k, "label": label} for k, label in SECURITY],
                "prefix_range": PREFIX_RANGE,
                "lease_range": LEASE_RANGE,
                "sweep_seconds": SWEEP_SECONDS,
            },
            "events": events,
            "event_id": event_id,
        }

    @staticmethod
    def reservation_notice(cfg, active, pending):
        if active and pending:
            if (load_state().get("dhcp") or {}).get("live"):
                return {"level": "warning", "title": "Some changes apply after a restart",
                        "subtitle": "The DHCP server keeps removed or moved addresses until it "
                                    "restarts. Turn the hotspot off and on."}
            return {"level": "warning", "title": "Reserved addresses apply after a restart",
                    "subtitle": "The hotspot started before they were set up. Turn it off and on "
                                "(asks for the admin password once)."}
        if not active and cfg.reservations and not reservations_ready():
            return {"level": "info", "title": "Starting the hotspot asks for the admin password once",
                    "subtitle": "to let its DHCP server read reserved addresses."}
        return None

    # ---- settings -----------------------------------------------------------

    def save_settings(self, data):
        with self.lock:
            if self.busy:
                raise busy_error(self.busy)
            if self.is_active():
                raise ApiError(409, "Stop the hotspot to change its settings.")
            self.cfg = config_from_dict(data, self.cfg)
            save_config(self.cfg)

    # ---- start / stop -------------------------------------------------------

    def start(self, data):
        with self.lock:
            if self.busy:
                raise busy_error(self.busy)
            if self.is_active():
                raise ApiError(409, "The hotspot is already running.")
            try:
                cfg = config_from_dict(data, self.cfg)
                net = validate(cfg)
            except ValueError as e:
                raise ApiError(400, str(e), heading="Can't start the hotspot")
            save_config(cfg)
            self.cfg = cfg
            self.last_sweep = 0.0  # probe for clients right after start
            self.begin("Starting…")

        def work():
            rules = ufw_rules(cfg.ip_iface, net, bridged=cfg.lan_enabled)
            want_rules = rules if cfg.open_firewall and self.has_ufw else []
            sniff_args = ([cfg.iface, cfg.ip_iface, cfg.gateway.strip(), str(SEEN_FILE), str(os.getuid())]
                          if cfg.detect_static else None)
            setup = reservations_setup_needed(cfg, bool(want_rules or sniff_args))
            # Before apply_profiles: the LAN profile autoconnects as soon as it's added,
            # which starts dnsmasq while the password prompt is still open.
            warnings = prepare_reservations(cfg) if reservations_ready() and not setup else None
            apply_profiles(cfg, net)
            fw_error = None
            if want_rules or sniff_args or setup:
                self.set_busy(self.password_prompt_message())
            try:
                privileged_start(want_rules, sniff_args, setup)
            except CommandError as e:
                fw_error = e
            self.set_busy("Starting…")
            if DHCP_CONF.exists() and not HOSTS_DIR.is_dir():
                # dnsmasq refuses to start without its reservations directory.
                raise RuntimeError(
                    f"The reservations directory {HOSTS_DIR} is missing, so the hotspot's DHCP "
                    f"server can't start. Start again and enter the admin password to recreate "
                    f"it, or run: sudo rm {DHCP_CONF}")
            if warnings is None:
                warnings = prepare_reservations(cfg)
            try:
                warnings += activate(cfg)
            except CommandError:
                deactivate()  # don't leave a half-up bridge or an autoconnecting LAN profile
                raise
            if warnings:
                self.alert("Hotspot is up, with a warning", "\n".join(warnings))
            else:
                self.toast(f"Hotspot “{cfg.ssid}” is up")
            if fw_error:
                self.firewall_alert(fw_error, ufw_command_lines(want_rules))

        self.spawn(work, "Couldn't start the hotspot")

    def stop(self):
        with self.lock:
            self.begin("Stopping…")

        def work():
            self.recorder.stop()
            deactivate()
            if load_state().get("ufw_rules"):
                self.set_busy(self.password_prompt_message())
            try:
                close_firewall()
            except CommandError as e:
                self.firewall_alert(e, ufw_command_lines(load_state().get("ufw_rules") or [], delete=True))
            self.toast("Hotspot stopped")

        self.spawn(work, "Couldn't stop the hotspot")

    def cleanup_firewall(self):
        with self.lock:
            self.begin(self.password_prompt_message())

        def work():
            try:
                close_firewall()
            except CommandError as e:
                self.firewall_alert(e, ufw_command_lines(load_state().get("ufw_rules") or [], delete=True))
            else:
                self.toast("Firewall rules removed")

        self.spawn(work, "Couldn't remove the firewall rules")

    def scan(self):
        self.last_sweep = 0.0
        self.wake.set()

    # ---- traffic recordings -------------------------------------------------

    def start_recording(self, devices):
        try:
            devices = [str(ipaddress.IPv4Address(d)) for d in devices]
        except ValueError:
            raise ApiError(400, "Choose devices by their IPv4 address.")
        if len(devices) > 2 or len(set(devices)) < len(devices):
            raise ApiError(400, "Choose at most two devices, and different ones.")
        with self.lock:
            if self.busy:
                raise busy_error(self.busy)
            if not self.is_active():
                raise ApiError(409, "Enable the hotspot first.")
            cfg = self.cfg
        # Leave this page out: it polls all the time, and its login password would be recorded.
        self.recorder.start(cfg.ip_iface, devices, f"{cfg.gateway.strip()}:{self.port}")

    def recording(self, name) -> recordings.Recording:
        path = recordings.log_path(name)
        with self.lock:
            opened = self.opened.pop(name, None) or recordings.Recording(path)
            self.opened[name] = opened  # last used comes last
            while len(self.opened) > 2:
                del self.opened[next(iter(self.opened))]
        return opened

    def send_recorded(self, name, key):
        entry = self.recording(name).update().get(key)
        if not entry:
            raise ApiError(404, "That request is no longer in the recording.")
        if entry["pushed"]:
            raise ApiError(400, "This was sent over a connection the device had opened itself, "
                                "so it can't be sent again.")
        try:
            return search.readable(recordings.send(entry))
        except OSError as e:
            raise ApiError(502, f"Couldn't reach {entry['dst']}:{entry['port']}: {e}")

    def delete_recording(self, name):
        folder = recordings.log_path(name).parent
        if (self.recorder.status() or {}).get("name") == name:
            raise ApiError(409, "Stop the recording first.")
        with self.lock:
            self.opened.pop(name, None)
        shutil.rmtree(folder)

    # ---- reserved addresses -------------------------------------------------

    def reservation_context(self):
        """(net, gw, dhcp_start, dhcp_end) of the saved settings. Caller holds self.lock."""
        net, gw = hotspot_network(self.cfg)
        try:
            start, end = (ipaddress.IPv4Address(t.strip()) for t in (self.cfg.dhcp_start, self.cfg.dhcp_end))
        except ValueError:
            start = end = None
        return net, gw, start, end

    def suggest(self, prefer, mac):
        with self.lock:
            net, gw, start, end = self.reservation_context()
            taken = {r["ip"] for r in self.cfg.reservations if r["mac"] != mac}
            return {"ip": suggest_ip(net, gw, start, end, taken, prefer=prefer or None),
                    "net": str(net) if net else None}

    def save_reservation(self, mac_text, ip_text, name, original):
        with self.lock:
            if self.busy:
                raise busy_error(self.busy)
            existing = None
            if original:
                existing = next((r for r in self.cfg.reservations if r["mac"] == original), None)
                if existing is None:
                    raise ApiError(404, "That reservation no longer exists.")
            others = [r for r in self.cfg.reservations if r is not existing]
            net, gw, _start, _end = self.reservation_context()
            mac, ip = check_reservation(mac_text, ip_text, net, gw, others)
            entry = {"mac": mac, "ip": ip, "name": name.strip()[:64]}
            if existing:
                self.cfg.reservations = [entry if r is existing else r for r in self.cfg.reservations]
            else:
                self.cfg.reservations = self.cfg.reservations + [entry]
            return self.apply_reservations(f"Reserved {ip} for {entry['name'] or mac}")

    def remove_reservation(self, mac):
        with self.lock:
            if self.busy:
                raise busy_error(self.busy)
            doomed = next((r for r in self.cfg.reservations if r["mac"] == mac), None)
            if doomed is None:
                raise ApiError(404, "That reservation no longer exists.")
            self.cfg.reservations = [r for r in self.cfg.reservations if r is not doomed]
            return self.apply_reservations(f"Removed the reservation for {doomed['name'] or mac}")

    def apply_reservations(self, message):
        """Save reservation edits and push them to the running DHCP server. Caller holds self.lock."""
        save_config(self.cfg)
        pending = False
        if self.is_active():
            try:
                pending = sync_reservations(self.cfg)
            except OSError as e:
                return {"alert": {"heading": "Couldn't update the DHCP server", "body": str(e)}}
            self.snapshot = {**self.snapshot, "res_pending": pending}
        return {"toast": message + (" · restart the hotspot to apply" if pending else "")}


# --------------------------------------------------------------------------
# Login
# --------------------------------------------------------------------------

def load_password(reset=False) -> str:
    password = ""
    if not reset:
        try:
            password = PASSWORD_FILE.read_text().strip()
        except OSError:
            pass
    if not password:
        password = core.random_password(16)
        core.CONFIG_DIR.mkdir(parents=True, exist_ok=True)
        fd = os.open(PASSWORD_FILE, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w") as f:
            f.write(password + "\n")
    return password


class Sessions:
    def __init__(self, password):
        self.password = password.encode()
        self.tokens = {}  # token -> expiry (unix time)
        self.lock = threading.Lock()
        self.guess_lock = threading.Lock()

    def login(self, attempt) -> str | None:
        with self.guess_lock:  # one guess at a time, and a failed one costs a second
            ok = isinstance(attempt, str) and hmac.compare_digest(attempt.encode(), self.password)
            if not ok:
                time.sleep(1)
                return None
        token = secrets.token_urlsafe(32)
        now = time.time()
        with self.lock:
            self.tokens = {t: exp for t, exp in self.tokens.items() if exp > now}
            self.tokens[token] = now + SESSION_SECONDS
        return token

    def valid(self, token) -> bool:
        if not token:
            return False
        with self.lock:
            exp = self.tokens.get(token)
            return exp is not None and exp > time.time()

    def logout(self, token):
        with self.lock:
            self.tokens.pop(token, None)


# --------------------------------------------------------------------------
# HTTP
# --------------------------------------------------------------------------

class Handler(http.server.BaseHTTPRequestHandler):
    server_version = "wifi-hotspot"
    protocol_version = "HTTP/1.1"
    timeout = 60  # drop idle or stalled connections
    hotspot: Hotspot
    sessions: Sessions
    secure = False

    def do_GET(self):
        self.dispatch("GET")

    def do_POST(self):
        self.dispatch("POST")

    def do_PUT(self):
        self.dispatch("PUT")

    def do_DELETE(self):
        self.dispatch("DELETE")

    def log_request(self, code="-", size="-"):
        if isinstance(code, int) and code >= 400 and code != 401:
            super().log_request(code, size)

    # ---- plumbing ---------------------------------------------------------

    def send_body(self, status, body: bytes, content_type, headers=None):
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        if self.close_connection:
            self.send_header("Connection", "close")
        for k, v in {**SECURITY_HEADERS, **(headers or {})}.items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def send_json(self, status, data, headers=None):
        self.send_body(status, json.dumps(data).encode(), "application/json",
                       {"Cache-Control": "no-store", **(headers or {})})

    def read_json(self):
        try:
            length = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            raise ApiError(400, "Bad Content-Length.")
        if length < 0 or self.headers.get("Transfer-Encoding"):
            raise ApiError(400, "Send a Content-Length.")
        if length > MAX_BODY:
            raise ApiError(413, "Request too large.")
        raw = self.rfile.read(length) if length else b""
        if not raw:
            return {}
        try:
            data = json.loads(raw)
        except ValueError:
            raise ApiError(400, "Request body is not valid JSON.")
        if not isinstance(data, dict):
            raise ApiError(400, "Request body must be a JSON object.")
        return data

    def session_token(self):
        cookie = SimpleCookie()
        try:
            cookie.load(self.headers.get("Cookie") or "")
        except Exception:  # noqa: BLE001 - malformed cookie header
            return None
        morsel = cookie.get(SESSION_COOKIE)
        return morsel.value if morsel else None

    def session_cookie(self, token, max_age):
        parts = [f"{SESSION_COOKIE}={token}", "Path=/", "HttpOnly", "SameSite=Strict",
                 f"Max-Age={max_age}"]
        if self.secure:
            parts.append("Secure")
        return {"Set-Cookie": "; ".join(parts)}

    def send_static(self, name, content_type):
        try:
            body = (WEB_DIR / name).read_bytes()
        except OSError:
            raise ApiError(404, "Not found")
        self.send_body(200, body, content_type, {"Cache-Control": "no-cache"})

    def dispatch(self, method):
        url = urlsplit(self.path)
        path = url.path
        # Until the body has been read, don't reuse the connection: leftover bytes
        # would be parsed as the next request.
        has_body = self.headers.get("Transfer-Encoding") or self.headers.get("Content-Length", "0") != "0"
        keep_alive = not self.close_connection
        if has_body:
            self.close_connection = True
        try:
            if method == "GET" and path in STATIC:
                return self.send_static(*STATIC[path])
            if not path.startswith("/api/"):
                raise ApiError(404, "Not found")
            if method != "GET" and self.headers.get(CSRF_HEADER) != "hotspot":
                raise ApiError(403, f"Missing {CSRF_HEADER} header.")
            body = {}
            if method in ("POST", "PUT"):
                body = self.read_json()
                self.close_connection = not keep_alive

            if (method, path) == ("POST", "/api/login"):
                token = self.sessions.login(body.get("password"))
                if not token:
                    raise ApiError(401, "Wrong password.")
                return self.send_json(200, {"ok": True}, self.session_cookie(token, SESSION_SECONDS))

            token = self.session_token()
            if not self.sessions.valid(token):
                raise ApiError(401, "Log in first.")
            self.route(method, path, url.query, body, token)
        except ApiError as e:
            data = {"error": e.message}
            if e.heading:
                data["heading"] = e.heading
            self.send_json(e.status, data)
        except ValueError as e:  # check_reservation, config_from_dict
            self.send_json(400, {"error": str(e)})
        except (BrokenPipeError, ConnectionResetError):
            pass
        except Exception:  # noqa: BLE001
            traceback.print_exc()
            self.send_json(500, {"error": "Internal error; see the server's terminal."})

    def route(self, method, path, query, body, token):
        hs = self.hotspot

        def reply(extra=None, status=200):
            self.send_json(status, {"status": hs.status(), **(extra or {})})

        def text(key):
            value = body.get(key, "")
            if value is None:
                return ""
            if not isinstance(value, str) or len(value) > 256:
                raise ApiError(400, f"“{key}” must be text.")
            return value

        if (method, path) == ("GET", "/api/status"):
            since = parse_qs(query).get("since", [None])[0]
            try:
                since = int(since) if since not in (None, "") else None
            except ValueError:
                since = None
            return self.send_json(200, hs.status(since))
        if (method, path) == ("POST", "/api/logout"):
            self.sessions.logout(token)
            return self.send_json(200, {"ok": True}, self.session_cookie("", 0))
        if (method, path) == ("PUT", "/api/config"):
            hs.save_settings(body)
            return reply()
        if (method, path) == ("POST", "/api/start"):
            hs.start(body.get("config"))
            return reply(status=202)
        if (method, path) == ("POST", "/api/stop"):
            hs.stop()
            return reply(status=202)
        if (method, path) == ("POST", "/api/firewall/cleanup"):
            hs.cleanup_firewall()
            return reply(status=202)
        if (method, path) == ("POST", "/api/scan"):
            hs.scan()
            return reply(status=202)
        if path == "/api/recordings" or path.startswith("/api/recordings/"):
            return self.route_recordings(method, path.split("/")[3:], query, body, text, reply)
        if (method, path) == ("POST", "/api/reservations/suggest"):
            return self.send_json(200, hs.suggest(text("prefer").strip(), normalize_mac(text("mac"))))
        if (method, path) == ("POST", "/api/reservations"):
            original = text("original_mac")
            result = hs.save_reservation(text("mac"), text("ip"), text("name"),
                                         normalize_mac(original) if original else None)
            return reply(result)
        if method == "DELETE" and path.startswith("/api/reservations/"):
            mac = normalize_mac(unquote(path.rsplit("/", 1)[1]))
            if not mac:
                raise ApiError(400, "Not a MAC address.")
            return reply(hs.remove_reservation(mac))
        raise ApiError(404, "Not found")

    def route_recordings(self, method, parts, query, body, text, reply):
        """/api/recordings[/stop | /syntax | /NAME[/requests | /notes | /report | /send]]"""
        hs = self.hotspot
        args = {k: v[0] for k, v in parse_qs(query).items()}
        name = parts[0] if parts else ""
        match method, *parts:
            case ["POST"]:
                devices = body.get("devices", [])
                if not isinstance(devices, list) or not all(isinstance(d, str) for d in devices):
                    raise ApiError(400, "“devices” must be a list of addresses.")
                hs.start_recording(devices)
                return reply(status=202)
            case ["POST", "stop"]:
                hs.recorder.stop()
                return reply()
            case ["GET", "syntax"]:
                return self.send_json(200, search.SYNTAX)
            case ["DELETE", _]:
                hs.delete_recording(name)
                return reply({"toast": "Recording deleted"})
            case ["GET", _, "requests"]:
                found = hs.recording(name).search(
                    args.get("q", ""), float(args.get("seen_after", 0)), float(args.get("new_after", 0)))
                path = recordings.log_path(name)
                return self.send_json(200, {**found, "now": time.time(), "folder": str(path.parent),
                                            "notes": recordings.load_notes(path)[::-1]})
            case ["POST", _, "notes"]:
                recordings.add_note(recordings.log_path(name), text("text"))
                return self.send_json(200, {"ok": True})
            case ["GET", _, "report"]:
                return self.send_json(200, {"text": recordings.report(name, args.get("q", ""))})
            case ["POST", _, "send"]:
                return self.send_json(200, {"response": hs.send_recorded(name, text("id"))})
        raise ApiError(404, "Not found")


class Server(http.server.ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True


def local_addresses():
    """IPv4 addresses of this machine, for the startup message."""
    out = core.run(["ip", "-4", "-j", "addr", "show"], check=False)
    try:
        return [a["local"] for i in json.loads(out or "[]") for a in i.get("addr_info", [])
                if not a["local"].startswith("127.")]
    except (ValueError, KeyError):
        return []


def main():
    parser = argparse.ArgumentParser(description="Serve the Wi-Fi hotspot control page.")
    parser.add_argument("--host", default="0.0.0.0",
                        help="address to listen on (default: all; 127.0.0.1 for this machine only)")
    parser.add_argument("--port", type=int, default=DEFAULT_PORT, help=f"default {DEFAULT_PORT}")
    parser.add_argument("--cert", help="TLS certificate (PEM) to serve HTTPS")
    parser.add_argument("--key", help="TLS private key (PEM) for --cert")
    parser.add_argument("--reset-password", action="store_true",
                        help="generate a new login password (logs everyone out)")
    args = parser.parse_args()
    if bool(args.cert) != bool(args.key):
        parser.error("--cert and --key go together")
    if os.geteuid() == 0:
        # As root, settings would end up in root's home and reservations owned by root.
        sys.exit("Don't run this with sudo or as root. Start it as your normal user:\n"
                 "  ./hotspot.py\n"
                 "It asks for the admin password itself when it needs it.")

    password = load_password(reset=args.reset_password)
    hotspot = Hotspot()
    handler = type("BoundHandler", (Handler,), {
        "hotspot": hotspot, "sessions": Sessions(password), "secure": bool(args.cert)})
    try:
        httpd = Server((args.host, args.port), handler)
    except OSError as e:
        sys.exit(f"Can't listen on {args.host}:{args.port}: {e}")
    hotspot.port = args.port
    if args.cert:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(args.cert, args.key)
        # Handshake in the request thread, so a slow client can't block accept().
        httpd.socket = ctx.wrap_socket(httpd.socket, server_side=True, do_handshake_on_connect=False)

    threading.Thread(target=hotspot.poll_forever, daemon=True).start()

    scheme = "https" if args.cert else "http"
    hosts = local_addresses() if args.host in ("0.0.0.0", "") else [args.host]
    print("Wi-Fi Hotspot control page:")
    for h in hosts or ["localhost"]:
        print(f"  {scheme}://{h}:{args.port}/")
    print(f"Password: {password}   (stored in {PASSWORD_FILE})")
    if hotspot.has_ufw and args.host not in ("127.0.0.1", "localhost"):
        print(f"ufw is active: to reach the page from other machines, run "
              f"`sudo ufw allow {args.port}/tcp` (hotspot clients can reach it while it runs).")
    if not args.cert:
        print("Tip: the password travels unencrypted over plain HTTP; use --cert/--key on shared networks.")
    print("Stopping this server leaves the hotspot running, but ends a traffic recording. Ctrl+C to quit.")
    sys.stdout.flush()
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        hotspot.recorder.stop()
        httpd.server_close()


if __name__ == "__main__":
    main()
