#!/usr/bin/env python3
"""Wi-Fi Hotspot: a small GTK4/libadwaita panel for running a local debug
access point through NetworkManager.

The app owns a few NetworkManager profiles. Starting the hotspot recreates
them from the form, optionally opens ufw for the hotspot subnet (via pkexec),
and activates them. Stopping deactivates them and removes the firewall rules.

Wi-Fi only:      AP_PROFILE (wifi, mode ap, ipv4 shared)
With LAN port:   BRIDGE_PROFILE (bridge, ipv4 shared)
                   ├─ AP_PROFILE  (wifi AP as bridge port)
                   └─ LAN_PROFILE (ethernet as bridge port, matched by MAC)
so Wi-Fi and wired clients share one subnet and DHCP server.
"""

import ipaddress
import json
import os
import re
import secrets
import shlex
import shutil
import socket
import string
import subprocess
import sys
import threading
import time
from dataclasses import asdict, dataclass, field, fields
from pathlib import Path

import gi

gi.require_version("Gtk", "4.0")
gi.require_version("Adw", "1")
from gi.repository import Adw, GLib, Gtk  # noqa: E402

APP_ID = "local.WifiHotspot"
AP_PROFILE = "debug-ap"
BRIDGE_PROFILE = "debug-br"
LAN_PROFILE = "debug-lan"
BRIDGE_IFACE = "hotspotbr0"
CONFIG_DIR = Path(os.environ.get("XDG_CONFIG_HOME", Path.home() / ".config")) / "wifi-hotspot"
CONFIG_FILE = CONFIG_DIR / "config.json"
STATE_FILE = CONFIG_DIR / "state.json"  # firewall rules we added, so we can remove them
ENV = {**os.environ, "LC_ALL": "C"}  # stable, English tool output
SNIFFER = Path(__file__).resolve().with_name("sniffer.py")
SEEN_FILE = Path(os.environ.get("XDG_RUNTIME_DIR") or f"/run/user/{os.getuid()}") / "wifi-hotspot-seen.json"
SEEN_SECONDS = 600  # show sniffed addresses seen within this window
OLD_ADDRESS_SECONDS = 60  # a device's address unused this long, while it uses another, is "old"
REFRESH_SECONDS = 3
SWEEP_SECONDS = 20  # how often to ARP-probe the subnet for devices with static IPs
SWEEP_LIMIT = 512   # max addresses per probe round (kernel neighbour table is ~1024)

# Fixed DHCP addresses. NetworkManager starts the hotspot's dnsmasq with
# --conf-dir=/etc/NetworkManager/dnsmasq-shared.d; a one-time root setup puts a file
# there pointing dnsmasq at a directory this user owns, holding one dhcp-host file per
# reservation. dnsmasq watches it with inotify, so new reservations and changed IPs
# apply while the hotspot runs. It only forgets entries when it restarts, though: a
# removed reservation, or an IP moved to another device, waits for the next start.
# dnsmasq won't start if the directory is missing, so start() repairs it first.
DHCP_CONF = Path("/etc/NetworkManager/dnsmasq-shared.d/wifi-hotspot.conf")
HOSTS_DIR = Path("/var/lib/wifi-hotspot/dhcp-hosts")
DHCP_CONF_TEXT = ("# Written by wifi-hotspot: fixed DHCP addresses for NetworkManager hotspots.\n"
                  "# Remove together with the directory below.\n"
                  f"dhcp-hostsdir={HOSTS_DIR}\n")

# (label, gateway, prefix)
PRESETS = [
    ("10.42.0.0/24 (NetworkManager default)", "10.42.0.1", 24),
    ("192.168.50.0/24", "192.168.50.1", 24),
    ("192.168.100.0/24", "192.168.100.1", 24),
    ("172.20.0.0/24", "172.20.0.1", 24),
    ("10.0.0.0/16 (large)", "10.0.0.1", 16),
]
CHANNELS = [str(c) for c in range(1, 14)]
SECURITY = [("wpa2", "WPA2 (password)"), ("open", "Open (no password)")]


# --------------------------------------------------------------------------
# Config
# --------------------------------------------------------------------------

def random_password(n=12):
    alphabet = string.ascii_lowercase + string.digits
    return "".join(secrets.choice(alphabet) for _ in range(n))


@dataclass
class Config:
    iface: str = "wlan0"
    ssid: str = ""
    security: str = "wpa2"
    password: str = ""
    channel: int = 6
    gateway: str = "10.42.0.1"
    prefix: int = 24
    dhcp_start: str = "10.42.0.100"
    dhcp_end: str = "10.42.0.200"
    lease_minutes: int = 60
    open_firewall: bool = True
    detect_static: bool = True  # root helper that learns client IPs from their traffic
    lan_enabled: bool = False
    lan_name: str = ""  # interface name when last seen (USB names depend on the port)
    lan_mac: str = ""   # what the profile is bound to
    reservations: list = field(default_factory=list)  # [{"mac", "ip", "name"}]

    @property
    def ip_iface(self) -> str:
        """Interface that carries the gateway address, DHCP and the firewall rules."""
        return BRIDGE_IFACE if self.lan_enabled else self.iface


def load_config() -> Config:
    cfg = Config()
    try:
        data = json.loads(CONFIG_FILE.read_text())
        known = {f.name for f in fields(Config)}
        cfg = Config(**{k: v for k, v in data.items() if k in known})
    except (OSError, ValueError, TypeError):
        pass
    cfg.reservations = [
        {"mac": r["mac"], "ip": r["ip"], "name": str(r.get("name") or "")}
        for r in cfg.reservations
        if isinstance(r, dict) and isinstance(r.get("mac"), str) and isinstance(r.get("ip"), str)]
    if not cfg.ssid:
        cfg.ssid = f"{socket.gethostname()}-debug"[:32]
    if not cfg.password:
        cfg.password = random_password()
    return cfg


def _write_private(path: Path, data: dict):
    CONFIG_DIR.mkdir(parents=True, exist_ok=True)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f:
        json.dump(data, f, indent=2)


def save_config(cfg: Config):
    _write_private(CONFIG_FILE, asdict(cfg))


def load_state() -> dict:
    try:
        return json.loads(STATE_FILE.read_text())
    except (OSError, ValueError):
        return {}


def save_state(state: dict):
    _write_private(STATE_FILE, state)


def default_range(net: ipaddress.IPv4Network, gateway: ipaddress.IPv4Address):
    """A sensible DHCP range inside net that leaves room for static addresses."""
    if net.num_addresses >= 256:
        start, end = net[100], net[200]
    else:
        start, end = net[2], net[-2]
    if start <= gateway <= end:  # gateway sits in the middle: hand out what's above it
        start = gateway + 1
    return start, end


def validate(cfg: Config) -> ipaddress.IPv4Network:
    """Return the hotspot network, or raise ValueError listing every problem."""
    errors = []
    if not 1 <= len(cfg.ssid.encode()) <= 32:
        errors.append("Network name must be 1–32 bytes.")
    if cfg.security == "wpa2" and not 8 <= len(cfg.password) <= 63:
        errors.append("WPA2 password must be 8–63 characters.")
    if not cfg.iface:
        errors.append("No Wi-Fi interface selected.")
    if cfg.lan_enabled and not cfg.lan_mac:
        errors.append("LAN port is on, but no Ethernet adapter is selected.")

    try:
        gw = ipaddress.IPv4Address(cfg.gateway.strip())
    except ValueError:
        raise ValueError("\n".join(errors + [f"“{cfg.gateway}” is not an IPv4 address."]))
    net = ipaddress.IPv4Interface(f"{gw}/{cfg.prefix}").network
    if not gw.is_private:
        errors.append(f"{gw} is not a private address; use 10.x, 172.16–31.x or 192.168.x.")
    if gw in (net.network_address, net.broadcast_address):
        errors.append(f"{gw} is the network/broadcast address of {net}; pick a host address.")

    try:
        start = ipaddress.IPv4Address(cfg.dhcp_start.strip())
        end = ipaddress.IPv4Address(cfg.dhcp_end.strip())
    except ValueError:
        errors.append("DHCP range start and end must be IPv4 addresses.")
    else:
        hosts = (net.network_address, net.broadcast_address)
        if start not in net or end not in net or start in hosts or end in hosts:
            errors.append(f"DHCP range must be host addresses inside {net}.")
        elif start > end:
            errors.append("DHCP range start must not be after its end.")
        elif start <= gw <= end:
            errors.append(f"DHCP range must not include the laptop's own address {gw}.")

    if errors:
        raise ValueError("\n".join(errors))
    return net


# ---- reservations (pure helpers) ---------------------------------------------

def normalize_mac(text: str):
    """aa:bb:cc:dd:ee:ff from common spellings (dashes, dots, no separators), else None."""
    hexs = re.sub(r"[\s:.\-]", "", text.strip().lower())
    if not re.fullmatch(r"[0-9a-f]{12}", hexs):
        return None
    return ":".join(hexs[i:i + 2] for i in range(0, 12, 2))


def hotspot_network(cfg: Config):
    """(network, gateway) from the config, or (None, None) if the gateway is invalid."""
    try:
        gw = ipaddress.IPv4Address(cfg.gateway.strip())
    except ValueError:
        return None, None
    return ipaddress.IPv4Interface(f"{gw}/{cfg.prefix}").network, gw


def reservation_issue(ip_text: str, net, gw) -> str:
    """Why this IP can't be handed out on the network, or "" if it can."""
    try:
        ip = ipaddress.IPv4Address(ip_text.strip())
    except ValueError:
        return "IP address should look like 10.42.0.50."
    if net is None:
        return "The laptop (gateway) address is invalid."
    if ip not in net or ip in (net.network_address, net.broadcast_address):
        return f"Not a host address in the hotspot subnet {net}."
    if ip == gw:
        return f"{ip} is the laptop's own address."
    return ""


def check_reservation(mac_text, ip_text, net, gw, others):
    """Normalised (mac, ip), or raise ValueError. others: the remaining reservations."""
    mac = normalize_mac(mac_text)
    if not mac:
        raise ValueError("MAC address should look like aa:bb:cc:dd:ee:ff.")
    if int(mac[:2], 16) & 1:
        raise ValueError("That is a multicast MAC address, not a device.")
    issue = reservation_issue(ip_text, net, gw)
    if issue:
        raise ValueError(issue)
    ip = str(ipaddress.IPv4Address(ip_text.strip()))
    for r in others:
        if r["mac"] == mac:
            raise ValueError(f"This device already has a reservation ({r['ip']}).")
        if r["ip"] == ip:
            raise ValueError(f"{ip} is already reserved for {r['name'] or r['mac']}.")
    return mac, ip


def suggest_ip(net, gw, start, end, taken, prefer=None) -> str:
    """prefer if it's free, else the first free address outside the DHCP range."""
    if net is None:
        return ""
    if prefer and not reservation_issue(prefer, net, gw) and prefer not in taken:
        return prefer
    for i, ip in enumerate(net.hosts()):
        if i > 4096:
            break
        in_range = start is not None and end is not None and start <= ip <= end
        if ip != gw and not in_range and str(ip) not in taken:
            return str(ip)
    return ""


def desired_hosts(cfg: Config) -> dict:
    """{mac: ip} of the reservations that fit the configured subnet."""
    net, gw = hotspot_network(cfg)
    return {r["mac"]: r["ip"] for r in cfg.reservations if not reservation_issue(r["ip"], net, gw)}


# --------------------------------------------------------------------------
# System commands
# --------------------------------------------------------------------------

class CommandError(Exception):
    def __init__(self, cmd, code, message):
        super().__init__(message or f"{cmd[0]} exited with status {code}")
        self.cmd, self.code = cmd, code


def run(cmd, check=True, timeout=60) -> str:
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, env=ENV, timeout=timeout)
    except FileNotFoundError:
        raise CommandError(cmd, 127, f"{cmd[0]} is not installed")
    except subprocess.TimeoutExpired:
        raise CommandError(cmd, -1, f"{shlex.join(cmd)} timed out")
    if check and p.returncode != 0:
        raise CommandError(cmd, p.returncode, (p.stderr or p.stdout).strip())
    return p.stdout


def nmcli(*args, **kw) -> str:
    return run(["nmcli", *args], **kw)


def split_terse(line: str):
    """Split one line of `nmcli -t` output (':' separated, '\\:' escaped)."""
    return [p.replace("\\:", ":").replace("\\\\", "\\") for p in re.split(r"(?<!\\):", line)]


def wifi_devices():
    out = nmcli("-t", "-f", "DEVICE,TYPE", "device", check=False)
    return [d for d, t, *_ in map(split_terse, out.splitlines()) if t == "wifi"]


def ethernet_devices():
    """Physical Ethernet adapters as dicts {name, mac, state}."""
    out = nmcli("-t", "-f", "DEVICE,TYPE,STATE", "device", check=False)
    devices = []
    for name, kind, state, *_ in map(split_terse, out.splitlines()):
        sys_dir = Path("/sys/class/net") / name
        if kind != "ethernet" or not (sys_dir / "device").exists():  # skip veth/docker etc.
            continue
        try:
            mac = (sys_dir / "address").read_text().strip().lower()
        except OSError:
            continue
        devices.append({"name": name, "mac": mac, "state": state})
    return devices


def profile_names(active=False) -> set:
    args = ["-t", "-f", "NAME", "connection", "show"] + (["--active"] if active else [])
    return {split_terse(l)[0] for l in nmcli(*args, check=False).splitlines()}


def profile_active(name=AP_PROFILE) -> bool:
    return name in profile_names(active=True)


def current_connection(iface: str) -> str:
    out = nmcli("-t", "-f", "GENERAL.CONNECTION", "device", "show", iface, check=False)
    for line in out.splitlines():
        _, _, value = line.partition(":")
        return value.replace("\\:", ":").strip()
    return ""


def delete_profiles(*names):
    existing = profile_names()
    doomed = [n for n in names if n in existing]
    if doomed:
        nmcli("connection", "delete", *doomed, check=False)


def apply_profiles(cfg: Config, net: ipaddress.IPv4Network):
    """Recreate our profiles from cfg. Only call while they are inactive."""
    delete_profiles(AP_PROFILE, BRIDGE_PROFILE, LAN_PROFILE)

    ip_props = [
        "ipv4.method", "shared",
        "ipv4.addresses", f"{cfg.gateway.strip()}/{net.prefixlen}",
        "ipv4.shared-dhcp-range", f"{cfg.dhcp_start.strip()},{cfg.dhcp_end.strip()}",
        "ipv4.shared-dhcp-lease-time", str(cfg.lease_minutes * 60),
        "ipv6.method", "disabled",
    ]
    ap_props = [
        "802-11-wireless.mode", "ap",
        "802-11-wireless.band", "bg",
        "802-11-wireless.channel", str(cfg.channel),
    ]
    if cfg.security == "wpa2":
        # CCMP-only RSN: what `nmcli device wifi hotspot` uses; avoids TKIP trouble with iwlwifi
        ap_props += [
            "wifi-sec.key-mgmt", "wpa-psk",
            "wifi-sec.proto", "rsn",
            "wifi-sec.pairwise", "ccmp",
            "wifi-sec.group", "ccmp",
            "wifi-sec.psk", cfg.password,
        ]

    if cfg.lan_enabled:
        nmcli("connection", "add", "type", "bridge", "con-name", BRIDGE_PROFILE,
              "ifname", BRIDGE_IFACE, "autoconnect", "no", "bridge.stp", "no", *ip_props)
        port = ["controller", BRIDGE_PROFILE, "port-type", "bridge"]
        nmcli("connection", "add", "type", "wifi", "con-name", AP_PROFILE, "ifname", cfg.iface,
              "autoconnect", "no", "ssid", cfg.ssid, *port, *ap_props)
        # Matched by MAC, so the dongle works in any USB port. Autoconnect (with a
        # priority above the default wired profile) makes it join the bridge when a
        # cable is plugged in later; the profile is deleted again on stop.
        nmcli("connection", "add", "type", "ethernet", "con-name", LAN_PROFILE,
              "autoconnect", "yes", "connection.autoconnect-priority", "100",
              "802-3-ethernet.mac-address", cfg.lan_mac, *port)
    else:
        nmcli("connection", "add", "type", "wifi", "con-name", AP_PROFILE, "ifname", cfg.iface,
              "autoconnect", "no", "ssid", cfg.ssid, *ap_props, *ip_props)


def activate(cfg: Config) -> list:
    """Bring the hotspot up. Returns non-fatal warnings."""
    warnings = []
    if cfg.lan_enabled:
        nmcli("connection", "up", BRIDGE_PROFILE, timeout=30)  # returns at once: waits for ports
    nmcli("--wait", "30", "connection", "up", AP_PROFILE, timeout=45)
    if cfg.lan_enabled:
        dev = next((d for d in ethernet_devices() if d["mac"] == cfg.lan_mac), None)
        if dev is None:
            warnings.append("Ethernet adapter isn't plugged in; it joins the network when it is.")
        elif dev["state"] == "unavailable":
            pass  # no cable yet; autoconnect picks it up when one is plugged in
        else:
            try:
                nmcli("--wait", "15", "connection", "up", LAN_PROFILE, "ifname", dev["name"], timeout=25)
            except CommandError as e:
                warnings.append(f"LAN port didn't come up: {e}")
    return warnings


def deactivate():
    # Deleting the LAN profile also stops it from autoconnecting later.
    delete_profiles(LAN_PROFILE)
    if profile_active(AP_PROFILE):
        nmcli("connection", "down", AP_PROFILE, timeout=30)
    if profile_active(BRIDGE_PROFILE):  # may already be gone with its last port
        nmcli("connection", "down", BRIDGE_PROFILE, timeout=30, check=False)


# ---- firewall ------------------------------------------------------------

def ufw_active() -> bool:
    if not shutil.which("ufw"):
        return False
    return subprocess.run(["systemctl", "is-active", "--quiet", "ufw"]).returncode == 0


def ufw_rules(iface: str, net: ipaddress.IPv4Network, bridged=False):
    # DHCP requests come from 0.0.0.0, so they need their own rule.
    rules = [
        ["allow", "in", "on", iface, "to", "any", "port", "67", "proto", "udp"],
        ["allow", "in", "on", iface, "from", str(net)],
    ]
    if bridged:
        # Wi-Fi <-> wired traffic is bridged; if br_netfilter gets loaded (Docker
        # does that) it passes through ufw's FORWARD chain, which drops by default.
        rules.append(["route", "allow", "in", "on", iface, "out", "on", iface])
    return rules


def ufw_args(rule, delete=False):
    if not delete:
        return rule
    return ["route", "delete", *rule[1:]] if rule[0] == "route" else ["delete", *rule]


def ufw_command_lines(rules, delete=False):
    return [shlex.join(["ufw", *ufw_args(r, delete)]) for r in rules]


def pkexec_sh(script: str):
    try:
        run(["pkexec", "/bin/sh", "-c", script], timeout=300)
    except CommandError as e:
        if e.code == 126:
            raise CommandError(e.cmd, e.code, "Authentication was cancelled.")
        raise


def privileged_start(rules, sniff_args=None, setup_reservations=False):
    """One pkexec prompt: reservation setup, firewall rules and/or the sniffer helper.

    The helper is detached with setsid so pkexec returns at once; it exits by
    itself when the hotspot's gateway address goes away. A failed reservation
    setup shows up as reservations_ready() staying False.
    """
    if not rules and not sniff_args and not setup_reservations:
        return
    parts = []
    if setup_reservations:
        parts.append("{ " + reservations_setup_sh() + "; }")
    if rules:
        ufw = shutil.which("ufw")
        parts.append(" && ".join(shlex.join([ufw] + r) for r in rules) + "; rc=$?")
    else:
        parts.append("rc=0")
    if sniff_args:
        parts.append(shlex.join(["setsid", "-f", sys.executable, "-I", str(SNIFFER), *sniff_args])
                     + " </dev/null >/dev/null 2>&1")
    parts.append("exit $rc")
    pkexec_sh("; ".join(parts))
    if rules:
        save_state({**load_state(), "ufw_rules": rules})


def sniffer_running() -> bool:
    try:
        pid = int(SEEN_FILE.with_suffix(".pid").read_text())
        return b"sniffer.py" in Path(f"/proc/{pid}/cmdline").read_bytes()
    except (OSError, ValueError):
        return False


def load_seen() -> dict:
    """{mac: {ip: last_seen}} from the sniffer helper, limited to recent sightings."""
    try:
        data = json.loads(SEEN_FILE.read_text())
    except (OSError, ValueError):
        return {}
    cutoff = time.time() - SEEN_SECONDS
    seen = {}
    for mac, ips in data.items():
        recent = {ip: t for ip, t in ips.items() if t >= cutoff}
        if recent:
            seen[mac] = recent
    return seen


def close_firewall():
    rules = load_state().get("ufw_rules") or []
    if not rules:
        return
    ufw = shutil.which("ufw")
    # Keep going if a rule is already gone; only auth failures should abort.
    pkexec_sh("; ".join(shlex.join([ufw, *ufw_args(r, delete=True)]) for r in rules) + "; exit 0")
    state = load_state()
    state.pop("ufw_rules", None)
    save_state(state)


# ---- DHCP reservations ---------------------------------------------------

def reservations_ready() -> bool:
    """The dnsmasq drop-in is in place and we can write the reservations directory."""
    try:
        return (DHCP_CONF.read_text() == DHCP_CONF_TEXT and HOSTS_DIR.is_dir()
                and os.access(HOSTS_DIR, os.W_OK | os.X_OK))
    except OSError:
        return False


def reservations_setup_needed(cfg: Config, other_admin_steps: bool) -> bool:
    """Whether start() should run the one-time setup in its password prompt.

    Always when the drop-in exists but is broken (dnsmasq would fail to start),
    otherwise only when it's useful and there's a prompt anyway or reservations exist.
    """
    if reservations_ready():
        return False
    return DHCP_CONF.exists() or bool(cfg.reservations) or other_admin_steps


def reservations_setup_sh() -> str:
    return " && ".join([
        shlex.join(["install", "-d", "-m", "755", "-o", str(os.getuid()), "-g", str(os.getgid()),
                    str(HOSTS_DIR)]),
        shlex.join(["install", "-d", "-m", "755", str(DHCP_CONF.parent)]),
        f"printf %s {shlex.quote(DHCP_CONF_TEXT)} > {shlex.quote(str(DHCP_CONF))}",
    ])


def host_file(mac: str) -> Path:
    return HOSTS_DIR / mac.replace(":", "")


def write_host(mac: str, ip: str):
    line = f"{mac},{ip}\n"
    try:
        if host_file(mac).read_text() == line:
            return  # unchanged; rewriting makes a running dnsmasq log a duplicate
    except OSError:
        pass
    # dnsmasq skips dotfiles, so it only ever sees the finished file.
    tmp = HOSTS_DIR / f".{mac.replace(':', '')}.tmp"
    tmp.write_text(line)
    tmp.chmod(0o644)  # dnsmasq reads it after dropping root
    tmp.replace(host_file(mac))


def prepare_reservations(cfg: Config) -> list:
    """Before the hotspot (and its dnsmasq) starts: write every reservation.

    Records what dnsmasq will load in state["dhcp"], so later edits can tell
    which changes apply live. Returns warnings.
    """
    warnings = []
    net, _gw = hotspot_network(cfg)
    desired = desired_hosts(cfg)
    skipped = [r for r in cfg.reservations if r["mac"] not in desired]
    if skipped:
        warnings.append(f"Reserved addresses outside {net} are skipped: "
                        + ", ".join(f"{r['name'] or r['mac']} ({r['ip']})" for r in skipped))
    if reservations_ready():
        keep = {host_file(mac).name for mac in desired}
        for f in HOSTS_DIR.iterdir():
            if f.name not in keep:
                f.unlink(missing_ok=True)
        for mac, ip in desired.items():
            write_host(mac, ip)
        dhcp = {"live": True, "effective": desired, "held": {ip: mac for mac, ip in desired.items()}}
    else:
        dhcp = {"live": False, "effective": {}, "held": {}}
        if desired:
            warnings.append("Reserved addresses aren't active: their one-time setup needs your "
                            "password. Restart the hotspot to try again.")
    save_state({**load_state(), "dhcp": dhcp})
    return warnings


def sync_reservations(cfg: Config, write=True) -> bool:
    """Push reservation edits to the running DHCP server.

    Returns True if some changes have to wait for a hotspot restart. dnsmasq
    picks up new and changed files at once but never forgets an entry, so an
    IP it has seen for one device can't go to another until it restarts.
    """
    desired = desired_hosts(cfg)
    dhcp = load_state().get("dhcp") or {}
    if not dhcp.get("live") or not reservations_ready():
        return bool(desired)
    effective, held = dhcp["effective"], dhcp["held"]
    if write:
        for f in HOSTS_DIR.iterdir():
            if not f.name.startswith(".") and f.name not in {host_file(m).name for m in desired}:
                f.unlink(missing_ok=True)  # dnsmasq keeps it until restart; tidy for the next one
        for mac, ip in desired.items():
            if effective.get(mac) == ip or held.get(ip, mac) != mac:
                continue  # already live, or dnsmasq would reject the duplicate IP
            write_host(mac, ip)
            effective[mac] = ip
            held[ip] = mac
        save_state({**load_state(), "dhcp": dhcp})
    return effective != desired


# ---- clients -------------------------------------------------------------

def json_cmd(cmd):
    try:
        return json.loads(run(cmd, check=False) or "[]")
    except ValueError:
        return []


def hotspot_addressing(cfg: Config):
    """(network, gateway, dhcp_start, dhcp_end) of the running hotspot, or None."""
    try:
        gw = ipaddress.IPv4Address(cfg.gateway.strip())
        net = ipaddress.IPv4Interface(f"{gw}/{cfg.prefix}").network
        return (net, gw, ipaddress.IPv4Address(cfg.dhcp_start.strip()),
                ipaddress.IPv4Address(cfg.dhcp_end.strip()))
    except ValueError:
        return None


def sweep_targets(net, gw, start, end, limit=SWEEP_LIMIT):
    """Addresses to probe: the whole subnet when small, else gateway's /24 + DHCP range."""
    if net.num_addresses - 2 <= limit:
        return [ip for ip in net.hosts() if ip != gw]
    targets = {ip for ip in ipaddress.IPv4Interface(f"{gw}/24").network.hosts() if ip in net}
    ip = start
    while ip <= end and len(targets) < limit:
        targets.add(ip)
        ip += 1
    targets.discard(gw)
    return sorted(targets)


def arp_sweep(cfg: Config):
    """Make the kernel ARP every address in the subnet so silent devices with static
    IPs land in the neighbour table (and refresh the bridge's MAC table).

    Sending a UDP datagram to an unresolved on-link address triggers an ARP request;
    devices answer ARP even when their firewall drops the datagram. No root needed.
    """
    addressing = hotspot_addressing(cfg)
    if not addressing:
        return
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.setblocking(False)
        for ip in sweep_targets(*addressing):
            try:
                s.sendto(b"", (str(ip), 9))  # discard port
            except OSError:  # e.g. EHOSTUNREACH for entries that just failed
                pass


NEIGH_VALID = {"REACHABLE", "STALE", "DELAY", "PROBE", "PERMANENT"}


def address_kind(ip, addressing) -> str:
    if not addressing:
        return ""
    net, _gw, start, end = addressing
    ip = ipaddress.IPv4Address(ip)
    if ip not in net:
        return "outside hotspot subnet"
    return "in DHCP range" if start <= ip <= end else "static"


def list_clients(cfg: Config, bridged: bool):
    """Connected devices, whether they got their address by DHCP or not.

    Wi-Fi: every associated station (iw), with or without an IP.
    Wired (bridged mode): MACs the bridge has learned on the Ethernet port, plus
    anything answering ARP on the bridge that isn't a Wi-Fi station.
    IPs come from the neighbour table, which arp_sweep() keeps populated.
    """
    wifi_iface = cfg.iface
    ip_iface = BRIDGE_IFACE if bridged else cfg.iface
    clients = {}

    out = run(["iw", "dev", wifi_iface, "station", "dump"], check=False)
    mac = None
    for line in out.splitlines():
        m = re.match(r"Station ([0-9a-fA-F:]{17})", line)
        if m:
            mac = m.group(1).lower()
            clients[mac] = {"mac": mac, "wired": False, "ips": []}
            continue
        if mac:
            key, _, value = line.strip().partition(":")
            value = value.strip()
            if key == "signal" and value:
                clients[mac]["signal"] = value.split()[0]
            elif key == "connected time" and value:
                clients[mac]["seconds"] = int(value.split()[0])

    ports = {}  # mac -> bridge port it was learned on
    if bridged:
        for entry in json_cmd(["bridge", "-j", "fdb", "show", "br", ip_iface]):
            m = (entry.get("mac") or "").lower()
            port = entry.get("ifname")
            if (m and port and port != wifi_iface
                    and "permanent" not in (entry.get("state") or "")
                    and not int(m[:2], 16) & 1):  # skip multicast addresses
                ports[m] = port
        for m, port in ports.items():
            if m not in clients:
                clients[m] = {"mac": m, "wired": True, "port": port, "ips": []}

    for n in json_cmd(["ip", "-4", "-j", "neigh", "show", "dev", ip_iface]):
        m = (n.get("lladdr") or "").lower()
        ip = n.get("dst")
        if not m or not ip or not NEIGH_VALID & set(n.get("state") or []):
            continue
        if m not in clients:
            if not bridged:
                continue  # Wi-Fi only: associated stations are the ground truth
            clients[m] = {"mac": m, "wired": True, "port": ports.get(m, ""), "ips": []}
        if ip not in clients[m]["ips"]:
            clients[m]["ips"].append(ip)
        if "REACHABLE" in (n.get("state") or []):
            clients[m].setdefault("confirmed", set()).add(ip)

    # Addresses the root helper saw clients use, including static IPs outside the subnet.
    now = time.time()
    seen = load_seen()
    for m, ips in seen.items():
        if m not in clients:
            # Wired devices only (Wi-Fi stations are listed by iw), and only while
            # recently active, like the bridge's own MAC table.
            if not bridged or now - max(ips.values()) > 300:
                continue
            clients[m] = {"mac": m, "wired": True, "port": ports.get(m, ""), "ips": []}
        for ip in ips:
            if ip not in clients[m]["ips"]:
                clients[m]["ips"].append(ip)

    # NetworkManager's dnsmasq lease file has hostnames, but it is usually root-only.
    try:
        leases = Path(f"/var/lib/NetworkManager/dnsmasq-{ip_iface}.leases").read_text()
    except OSError:
        leases = ""
    for line in leases.splitlines():
        parts = line.split()
        if len(parts) >= 4 and parts[1].lower() in clients:
            c = clients[parts[1].lower()]
            if parts[2] not in c["ips"]:
                c["ips"].append(parts[2])
            if parts[3] != "*":
                c["hostname"] = parts[3]

    addressing = hotspot_addressing(cfg)
    reserved = {r["mac"]: r for r in cfg.reservations}
    for c in clients.values():
        # An address the device stopped using (e.g. after switching from DHCP to a
        # hardcoded IP) lingers in the sniffer's window; flag it as old once another
        # address of the same device is clearly newer.
        times = seen.get(c["mac"], {})
        newest = max(times.values(), default=0)
        c["old"] = {ip: int(now - t) for ip, t in times.items()
                    if ip in c["ips"] and ip not in c.get("confirmed", ())
                    and now - t > OLD_ADDRESS_SECONDS and newest - t > OLD_ADDRESS_SECONDS}
        c["ips"].sort(key=lambda ip: (ip in c["old"], ipaddress.IPv4Address(ip)))
        c["kinds"] = [address_kind(ip, addressing) for ip in c["ips"]]
        r = reserved.get(c["mac"])
        if r:
            c["reservation"] = r
            c["kinds"] = ["reserved" if ip == r["ip"] else kind for ip, kind in zip(c["ips"], c["kinds"])]

    def order(c):  # devices with an address first, by (current) address
        return (not c["ips"], c["ips"][0] in c["old"] if c["ips"] else 0,
                ipaddress.IPv4Address(c["ips"][0]) if c["ips"] else 0, c["mac"])
    return sorted(clients.values(), key=order)


def fmt_duration(seconds: int) -> str:
    if seconds < 60:
        return f"{seconds}s"
    if seconds < 3600:
        return f"{seconds // 60}m"
    return f"{seconds // 3600}h {seconds % 3600 // 60}m"


# --------------------------------------------------------------------------
# UI
# --------------------------------------------------------------------------

class Window(Adw.ApplicationWindow):
    def __init__(self, app):
        super().__init__(application=app, title="Wi-Fi Hotspot", default_width=540, default_height=820)
        self.cfg = load_config()
        self.active = False
        self.busy = False
        self.refreshing = False
        self.syncing = False  # suppress signal handlers while we set widgets
        self.client_rows = []
        self.res_rows = []
        self.res_pending = False
        self.lan_items = []  # adapters behind lan_row: dicts {name, mac, state}
        self.last_sweep = 0.0  # monotonic time of the last ARP probe round
        self.has_ufw = ufw_active()

        self.toasts = Adw.ToastOverlay()
        view = Adw.ToolbarView()
        view.add_top_bar(Adw.HeaderBar())
        self.banner = Adw.Banner(
            title="Firewall rules from an earlier hotspot session are still open",
            button_label="Remove")
        self.banner.connect("button-clicked", self.on_cleanup_firewall)
        view.add_top_bar(self.banner)
        page = Adw.PreferencesPage()
        view.set_content(page)
        self.toasts.set_child(view)
        self.set_content(self.toasts)

        self.build_status(page)
        self.build_network(page)
        self.build_lan(page)
        self.build_addressing(page)
        self.build_reservations(page)
        self.build_firewall(page)
        self.build_clients(page)

        self.load_form(self.cfg)
        self.refresh()
        GLib.timeout_add_seconds(REFRESH_SECONDS, self.refresh)

    # ---- layout ----------------------------------------------------------

    def build_status(self, page):
        group = Adw.PreferencesGroup()
        self.switch_row = Adw.SwitchRow(title="Hotspot")
        self.switch_row.connect("notify::active", self.on_switch)
        self.spinner = Adw.Spinner(visible=False)
        self.switch_row.add_suffix(self.spinner)
        group.add(self.switch_row)

        self.addr_row = Adw.ActionRow(title="Clients reach this laptop at", subtitle_selectable=True)
        copy = Gtk.Button(icon_name="edit-copy-symbolic", valign=Gtk.Align.CENTER,
                          tooltip_text="Copy address", css_classes=["flat"])
        copy.connect("clicked", lambda *_: self.copy_text(self.cfg.gateway.strip()))
        self.addr_row.add_suffix(copy)
        group.add(self.addr_row)

        self.lan_status_row = Adw.ActionRow(title="LAN port", visible=False)
        self.lan_status_row.add_prefix(Gtk.Image(icon_name="network-wired-symbolic"))
        group.add(self.lan_status_row)
        page.add(group)

    def build_network(self, page):
        self.network_group = Adw.PreferencesGroup(title="Network")

        self.iface_list = Gtk.StringList()
        self.iface_row = Adw.ComboRow(title="Wi-Fi interface", model=self.iface_list)
        self.network_group.add(self.iface_row)

        self.ssid_row = Adw.EntryRow(title="Network name (SSID)")
        self.network_group.add(self.ssid_row)

        self.security_row = Adw.ComboRow(
            title="Security", model=Gtk.StringList.new([label for _, label in SECURITY]))
        self.security_row.connect("notify::selected", self.on_security_changed)
        self.network_group.add(self.security_row)

        self.password_row = Adw.PasswordEntryRow(title="Password")
        regen = Gtk.Button(icon_name="view-refresh-symbolic", valign=Gtk.Align.CENTER,
                           tooltip_text="Generate a new password", css_classes=["flat"])
        regen.connect("clicked", lambda *_: self.password_row.set_text(random_password()))
        self.password_row.add_suffix(regen)
        self.network_group.add(self.password_row)

        self.channel_row = Adw.ComboRow(
            title="Channel", subtitle="2.4 GHz (most laptop cards can't host an AP on 5 GHz)",
            model=Gtk.StringList.new(CHANNELS))
        self.network_group.add(self.channel_row)
        page.add(self.network_group)

    def build_lan(self, page):
        self.lan_group = Adw.PreferencesGroup(
            title="LAN port (Ethernet)",
            description="Devices plugged into the Ethernet port join the same network as "
                        "Wi-Fi clients. Use a switch to connect several.")
        self.lan_switch = Adw.SwitchRow(title="Share the hotspot on Ethernet")
        self.lan_switch.connect("notify::active", self.on_lan_toggled)
        self.lan_group.add(self.lan_switch)

        self.lan_list = Gtk.StringList()
        self.lan_row = Adw.ComboRow(title="Adapter", model=self.lan_list)
        self.lan_row.connect("notify::selected", lambda *_: self.update_lan_subtitle())
        self.lan_group.add(self.lan_row)
        page.add(self.lan_group)

    def build_addressing(self, page):
        self.addr_group = Adw.PreferencesGroup(
            title="Client addressing",
            description="The laptop is the gateway and DNS server; clients get addresses by DHCP.")

        self.preset_row = Adw.ComboRow(
            title="Subnet preset",
            model=Gtk.StringList.new([label for label, *_ in PRESETS] + ["Custom"]))
        self.preset_row.connect("notify::selected", self.on_preset_selected)
        self.addr_group.add(self.preset_row)

        self.gateway_row = Adw.EntryRow(title="Laptop (gateway) address")
        self.gateway_row.connect("changed", self.on_subnet_edited)
        self.addr_group.add(self.gateway_row)

        self.prefix_row = Adw.SpinRow.new_with_range(16, 30, 1)
        self.prefix_row.set_title("Prefix length")
        self.prefix_row.connect("notify::value", self.on_subnet_edited)
        self.addr_group.add(self.prefix_row)

        self.start_row = Adw.EntryRow(title="DHCP range start")
        self.start_row.connect("changed", self.on_range_edited)
        self.addr_group.add(self.start_row)
        self.end_row = Adw.EntryRow(title="DHCP range end")
        self.end_row.connect("changed", self.on_range_edited)
        self.addr_group.add(self.end_row)

        self.lease_row = Adw.SpinRow.new_with_range(2, 10080, 5)
        self.lease_row.set_title("Lease time (minutes)")
        self.addr_group.add(self.lease_row)
        page.add(self.addr_group)

    def build_reservations(self, page):
        self.res_group = Adw.PreferencesGroup(
            title="Reserved addresses",
            description="Devices with these MAC addresses always get the same IP by DHCP. "
                        "The pin button on a connected client reserves its address.")
        add = Gtk.Button(icon_name="list-add-symbolic", valign=Gtk.Align.CENTER,
                         tooltip_text="Add reservation", css_classes=["flat"])
        add.connect("clicked", lambda *_: self.edit_reservation())
        self.res_group.set_header_suffix(add)
        self.res_notice_row = Adw.ActionRow(visible=False)
        self.res_notice_icon = Gtk.Image(icon_name="dialog-warning-symbolic")
        self.res_notice_row.add_prefix(self.res_notice_icon)
        self.res_group.add(self.res_notice_row)
        self.res_empty_row = Adw.ActionRow(title="No reserved addresses", css_classes=["dim-label"])
        self.res_group.add(self.res_empty_row)
        page.add(self.res_group)

    def build_firewall(self, page):
        self.fw_group = Adw.PreferencesGroup(
            title="Admin features",
            description="These ask for your password once when the hotspot starts.")
        self.fw_row = Adw.SwitchRow(
            title="Open ufw for hotspot clients", visible=self.has_ufw,
            subtitle="Allows DHCP and all traffic from the hotspot subnet. "
                     "Removed when the hotspot stops (asks again).")
        self.fw_group.add(self.fw_row)
        self.sniff_row = Adw.SwitchRow(
            title="Detect static IPs outside the subnet",
            subtitle="A small root helper (sniffer.py) watches client traffic for the addresses "
                     "they use. Read-only; it exits when the hotspot stops.")
        self.fw_group.add(self.sniff_row)
        page.add(self.fw_group)

    def build_clients(self, page):
        self.clients_group = Adw.PreferencesGroup(
            title="Connected clients",
            description=self.clients_description(False))
        scan = Gtk.Button(icon_name="view-refresh-symbolic", valign=Gtk.Align.CENTER,
                          tooltip_text="Probe the subnet now", css_classes=["flat"])
        scan.connect("clicked", self.on_scan)
        self.clients_group.set_header_suffix(scan)
        self.no_clients_row = Adw.ActionRow(title="Hotspot is off", css_classes=["dim-label"])
        self.clients_group.add(self.no_clients_row)
        page.add(self.clients_group)

    # ---- form <-> config -------------------------------------------------

    def load_form(self, cfg: Config):
        self.syncing = True
        devices = wifi_devices() or [cfg.iface]
        if cfg.iface not in devices:
            cfg.iface = devices[0]
        self.iface_list.splice(0, self.iface_list.get_n_items(), devices)
        self.iface_row.set_selected(devices.index(cfg.iface))
        self.ssid_row.set_text(cfg.ssid)
        self.security_row.set_selected(next(
            (i for i, (key, _) in enumerate(SECURITY) if key == cfg.security), 0))
        self.password_row.set_text(cfg.password)
        self.password_row.set_visible(cfg.security == "wpa2")
        self.channel_row.set_selected(max(0, min(cfg.channel, 13) - 1))
        self.gateway_row.set_text(cfg.gateway)
        self.prefix_row.set_value(cfg.prefix)
        self.start_row.set_text(cfg.dhcp_start)
        self.end_row.set_text(cfg.dhcp_end)
        self.lease_row.set_value(cfg.lease_minutes)
        self.fw_row.set_active(cfg.open_firewall)
        self.sniff_row.set_active(cfg.detect_static)
        self.lan_switch.set_active(cfg.lan_enabled)
        self.syncing = False
        self.set_lan_devices(ethernet_devices(), prefer_mac=cfg.lan_mac, prefer_name=cfg.lan_name)
        self.on_lan_toggled()
        self.sync_preset()
        self.update_subnet_info()
        self.show_reservations()

    def selected_lan(self):
        i = self.lan_row.get_selected()
        return self.lan_items[i] if 0 <= i < len(self.lan_items) else None

    def set_lan_devices(self, devices, prefer_mac=None, prefer_name=""):
        """Fill the adapter list; keep the chosen adapter even while it is unplugged."""
        current = self.selected_lan()
        mac = prefer_mac if prefer_mac is not None else (current["mac"] if current else "")
        name = prefer_name or (current["name"] if current else "")
        items = list(devices)
        if mac and not any(d["mac"] == mac for d in items):
            items.append({"name": name or "Ethernet adapter", "mac": mac, "state": "absent"})

        if [(d["name"], d["mac"]) for d in items] != [(d["name"], d["mac"]) for d in self.lan_items]:
            self.syncing = True
            self.lan_items = items
            self.lan_list.splice(0, self.lan_list.get_n_items(),
                                 [f"{d['name']} ({d['mac']})" for d in items] or ["No Ethernet adapter found"])
            index = next((i for i, d in enumerate(items) if d["mac"] == mac), 0)
            self.lan_row.set_selected(index)
            self.syncing = False
        else:
            self.lan_items = items  # states may have changed
        self.update_lan_subtitle()

    def update_lan_subtitle(self):
        dev = self.selected_lan()
        if dev is None:
            text = "Plug in the USB Ethernet adapter"
        elif dev["state"] == "absent":
            text = "Not plugged in"
        elif dev["state"] == "unavailable":
            text = "No cable"
        else:
            text = f"Cable connected · {dev['state']}"
        self.lan_row.set_subtitle(text)

    def on_lan_toggled(self, *_):
        self.lan_row.set_visible(self.lan_switch.get_active())

    def read_form(self) -> Config:
        iface_item = self.iface_row.get_selected_item()
        lan = self.selected_lan()
        return Config(
            lan_enabled=self.lan_switch.get_active(),
            lan_name=lan["name"] if lan else "",
            lan_mac=lan["mac"] if lan else "",
            iface=iface_item.get_string() if iface_item else "",
            ssid=self.ssid_row.get_text(),
            security=SECURITY[self.security_row.get_selected()][0],
            password=self.password_row.get_text(),
            channel=self.channel_row.get_selected() + 1,
            gateway=self.gateway_row.get_text().strip(),
            prefix=int(self.prefix_row.get_value()),
            dhcp_start=self.start_row.get_text().strip(),
            dhcp_end=self.end_row.get_text().strip(),
            lease_minutes=int(self.lease_row.get_value()),
            open_firewall=self.fw_row.get_active(),
            detect_static=self.sniff_row.get_active(),
            reservations=list(self.cfg.reservations),  # edited live, not through the form
        )

    def current_network(self):
        try:
            gw = ipaddress.IPv4Address(self.gateway_row.get_text().strip())
        except ValueError:
            return None, None
        return gw, ipaddress.IPv4Interface(f"{gw}/{int(self.prefix_row.get_value())}").network

    def update_subnet_info(self):
        gw, net = self.current_network()
        if net:
            self.prefix_row.set_subtitle(f"{net} · netmask {net.netmask} · {net.num_addresses - 2} hosts")
            self.addr_row.set_subtitle(f"{gw} — bind your server to 0.0.0.0 or {gw}, not localhost")
        else:
            self.prefix_row.set_subtitle("")
            self.addr_row.set_subtitle("(invalid gateway address)")
        for row in (self.gateway_row, self.start_row, self.end_row):
            row.remove_css_class("error")
        if not gw:
            self.gateway_row.add_css_class("error")
            return
        for row in (self.start_row, self.end_row):
            try:
                ip = ipaddress.IPv4Address(row.get_text().strip())
                ok = ip in net and ip not in (net.network_address, net.broadcast_address, gw)
            except ValueError:
                ok = False
            if not ok:
                row.add_css_class("error")

    def sync_preset(self):
        gw, net = self.current_network()
        index = len(PRESETS)  # Custom
        for i, (_, p_gw, p_prefix) in enumerate(PRESETS):
            if gw and str(gw) == p_gw and net.prefixlen == p_prefix:
                index = i
        self.syncing = True
        self.preset_row.set_selected(index)
        self.syncing = False

    # ---- form signals ----------------------------------------------------

    def on_security_changed(self, *_):
        self.password_row.set_visible(SECURITY[self.security_row.get_selected()][0] == "wpa2")

    def on_preset_selected(self, *_):
        if self.syncing or self.preset_row.get_selected() >= len(PRESETS):
            return
        _, gw, prefix = PRESETS[self.preset_row.get_selected()]
        self.syncing = True
        self.gateway_row.set_text(gw)
        self.prefix_row.set_value(prefix)
        self.syncing = False
        self.on_subnet_edited(force_range=True)

    def on_subnet_edited(self, *_, force_range=False):
        if self.syncing:
            return
        GLib.idle_add(lambda: self.show_reservations() and False)
        gw, net = self.current_network()
        if net:
            # Move the DHCP range along when it no longer fits the subnet.
            try:
                start = ipaddress.IPv4Address(self.start_row.get_text().strip())
                end = ipaddress.IPv4Address(self.end_row.get_text().strip())
                fits = start in net and end in net and not (start <= gw <= end)
            except ValueError:
                fits = False
            if force_range or not fits:
                start, end = default_range(net, gw)
                self.syncing = True
                self.start_row.set_text(str(start))
                self.end_row.set_text(str(end))
                self.syncing = False
        self.sync_preset()
        self.update_subnet_info()

    def on_range_edited(self, *_):
        if not self.syncing:
            self.update_subnet_info()

    # ---- start / stop ----------------------------------------------------

    def on_switch(self, *_):
        if self.syncing:
            return
        if self.switch_row.get_active():
            self.start()
        else:
            self.stop()

    def set_switch(self, active: bool):
        self.syncing = True
        self.switch_row.set_active(active)
        self.syncing = False

    def set_busy(self, message=None):
        self.busy = message is not None
        self.spinner.set_visible(self.busy)
        self.switch_row.set_sensitive(not self.busy)
        if message:
            self.switch_row.set_subtitle(message)
        self.update_sensitivity()

    def update_sensitivity(self):
        editable = not (self.active or self.busy)
        for group in (self.network_group, self.lan_group, self.addr_group, self.fw_group):
            group.set_sensitive(editable)

    def start(self):
        cfg = self.read_form()
        try:
            net = validate(cfg)
        except ValueError as e:
            self.set_switch(False)
            self.alert("Can't start the hotspot", str(e))
            return
        self.cfg = cfg
        save_config(cfg)
        self.last_sweep = 0.0  # probe for clients right after start
        self.set_busy("Starting…")
        rules = ufw_rules(cfg.ip_iface, net, bridged=cfg.lan_enabled)
        want_rules = rules if cfg.open_firewall and self.has_ufw else []
        sniff_args = ([cfg.iface, cfg.ip_iface, cfg.gateway.strip(), str(SEEN_FILE), str(os.getuid())]
                      if cfg.detect_static else None)
        setup = reservations_setup_needed(cfg, bool(want_rules or sniff_args))

        def work():
            # Before apply_profiles: the LAN profile autoconnects as soon as it's added,
            # which starts dnsmasq while the password prompt is still open.
            warnings = prepare_reservations(cfg) if reservations_ready() and not setup else None
            apply_profiles(cfg, net)
            fw_error = None
            try:
                privileged_start(want_rules, sniff_args, setup)
            except CommandError as e:
                fw_error = e
            if DHCP_CONF.exists() and not HOSTS_DIR.is_dir():
                # dnsmasq refuses to start without its reservations directory.
                raise RuntimeError(
                    f"The reservations directory {HOSTS_DIR} is missing, so the hotspot's DHCP "
                    f"server can't start. Start again and enter your password to recreate it, "
                    f"or run: sudo rm {DHCP_CONF}")
            if warnings is None:
                warnings = prepare_reservations(cfg)
            try:
                warnings += activate(cfg)
            except CommandError:
                deactivate()  # don't leave a half-up bridge or an autoconnecting LAN profile
                raise
            return fw_error, warnings

        def done(result, error):
            self.set_busy(None)
            if error:
                self.set_switch(False)
                self.alert("Couldn't start the hotspot", str(error))
            else:
                fw_error, warnings = result
                if warnings:
                    self.alert("Hotspot is up, with a warning", "\n".join(warnings))
                else:
                    self.toast(f"Hotspot “{cfg.ssid}” is up")
                if fw_error:
                    self.firewall_alert(fw_error, ufw_command_lines(want_rules))
            self.refresh()

        self.run_async(work, done)

    def stop(self):
        self.set_busy("Stopping…")

        def work():
            deactivate()
            try:
                close_firewall()
            except CommandError as e:
                return e
            return None

        def done(fw_error, error):
            self.set_busy(None)
            if error:
                self.set_switch(True)
                self.alert("Couldn't stop the hotspot", str(error))
            else:
                self.toast("Hotspot stopped")
                if fw_error:
                    self.firewall_alert(fw_error, ufw_command_lines(
                        load_state().get("ufw_rules") or [], delete=True))
            self.refresh()

        self.run_async(work, done)

    def on_cleanup_firewall(self, *_):
        def done(_result, error):
            if error:
                self.firewall_alert(error, ufw_command_lines(
                    load_state().get("ufw_rules") or [], delete=True))
            else:
                self.toast("Firewall rules removed")
            self.refresh()
        self.run_async(close_firewall, done)

    # ---- periodic refresh ------------------------------------------------

    def on_scan(self, *_):
        self.last_sweep = 0.0
        self.refresh()

    def refresh(self):
        if self.refreshing or self.busy:
            return GLib.SOURCE_CONTINUE
        self.refreshing = True
        cfg = self.cfg  # what is running (or last ran); the form may differ
        now = time.monotonic()
        sweep = now - self.last_sweep >= SWEEP_SECONDS

        def work():
            active_names = profile_names(active=True)
            active = AP_PROFILE in active_names
            bridged = BRIDGE_PROFILE in active_names
            if active and sweep:
                self.last_sweep = now
                arp_sweep(cfg)
                time.sleep(0.5)  # let ARP replies arrive before reading the table
            devices = ethernet_devices()
            lan_dev = next((d for d in devices if d["mac"] == cfg.lan_mac), None)
            return {
                "active": active,
                "bridged": bridged,
                "lan_dev": lan_dev,
                "lan_joined": LAN_PROFILE in active_names,
                "devices": devices,
                "current": "" if active else current_connection(cfg.iface),
                "clients": list_clients(cfg, bridged) if active else [],
                "leftover_fw": bool(load_state().get("ufw_rules")) and not active,
                "sniffing": active and sniffer_running(),
                "res_pending": active and sync_reservations(cfg, write=False),
            }

        def done(info, error):
            self.refreshing = False
            if error or self.busy:
                return
            was_active, self.active = self.active, info["active"]
            self.res_pending = info["res_pending"]
            self.set_switch(self.active)
            if was_active != self.active:
                self.show_reservations()  # checked against the running subnet vs the form
            else:
                self.update_res_notice()
            if self.active:
                n = len(info["clients"])
                self.switch_row.set_subtitle(
                    f"On · “{cfg.ssid}” · {n} client{'s' if n != 1 else ''}")
            elif info["current"]:
                self.switch_row.set_subtitle(
                    f"Off · starting it disconnects this laptop from “{info['current']}”")
            else:
                self.switch_row.set_subtitle("Off")
            self.addr_row.set_visible(self.active)
            self.lan_status_row.set_visible(self.active and info["bridged"])
            if info["bridged"]:
                dev = info["lan_dev"]
                name = dev["name"] if dev else cfg.lan_name or "Adapter"
                if dev is None:
                    status = "adapter not plugged in; plug it in to join"
                elif info["lan_joined"]:
                    status = "bridged into the hotspot network"
                elif dev["state"] == "unavailable":
                    status = "waiting for a cable"
                else:
                    status = f"joining… ({dev['state']})"
                self.lan_status_row.set_subtitle(f"{name}: {status}")
            if not self.active:
                self.set_lan_devices(info["devices"])
            self.banner.set_revealed(info["leftover_fw"])
            self.clients_group.set_description(self.clients_description(info["sniffing"]))
            self.update_sensitivity()
            self.show_clients(info["clients"])

        self.run_async(work, done)
        return GLib.SOURCE_CONTINUE

    def show_clients(self, clients):
        for row in self.client_rows:
            self.clients_group.remove(row)
        self.client_rows = []
        self.no_clients_row.set_visible(not clients)
        self.no_clients_row.set_title(
            "No clients connected yet" if self.active else "Hotspot is off")
        for c in clients:
            if c["ips"]:
                details = []
                for ip, kind in zip(c["ips"], c["kinds"]):
                    notes = [kind] if kind else []
                    if ip in c["old"]:
                        notes.append(f"old, last used {fmt_duration(c['old'][ip])} ago")
                    details.append(f"{ip} ({', '.join(notes)})" if notes else ip)
            else:
                details = ["IP unknown (static outside the subnet, or still getting one)"]
            r = c.get("reservation")
            if r and r["ip"] not in c["ips"]:
                details.append(f"reserved {r['ip']}: switches when it reconnects or renews its lease")
            details.append(c["mac"])
            if c.get("wired"):
                details.append(f"wired via {c['port']}" if c.get("port") else "wired")
            if "signal" in c:
                details.append(f"{c['signal']} dBm")
            if "seconds" in c:
                details.append(f"connected {fmt_duration(c['seconds'])}")
            ip = c["ips"][0] if c["ips"] and c["ips"][0] not in c["old"] else None
            row = Adw.ActionRow(title=c.get("hostname") or (r and r["name"]) or ip or c["mac"],
                                subtitle=" · ".join(details), subtitle_selectable=True)
            row.add_prefix(Gtk.Image(
                icon_name="network-wired-symbolic" if c.get("wired") else "network-wireless-symbolic"))
            if ip:
                copy = Gtk.Button(icon_name="edit-copy-symbolic", valign=Gtk.Align.CENTER,
                                  tooltip_text="Copy IP", css_classes=["flat"])
                copy.connect("clicked", lambda _b, ip=ip: self.copy_text(ip))
                row.add_suffix(copy)
            pin = Gtk.Button(icon_name="view-pin-symbolic", valign=Gtk.Align.CENTER, css_classes=["flat"],
                             tooltip_text="Edit reservation" if r else "Reserve an IP for this device")
            pin.connect("clicked", lambda _b, c=c: self.reserve_client(c))
            row.add_suffix(pin)
            self.clients_group.add(row)
            self.client_rows.append(row)

    # ---- reserved addresses ----------------------------------------------

    def reservation_context(self):
        """(net, gw, dhcp_start, dhcp_end) to check reservations against:
        the running hotspot's, or the form's while it is off."""
        if self.active:
            net, gw = hotspot_network(self.cfg)
            texts = (self.cfg.dhcp_start, self.cfg.dhcp_end)
        else:
            gw, net = self.current_network()
            texts = (self.start_row.get_text(), self.end_row.get_text())
        try:
            start, end = (ipaddress.IPv4Address(t.strip()) for t in texts)
        except ValueError:
            start = end = None
        return net, gw, start, end

    def show_reservations(self):
        for row in self.res_rows:
            self.res_group.remove(row)
        self.res_rows = []
        net, gw, _start, _end = self.reservation_context()

        def key(r):
            try:
                return (0, int(ipaddress.IPv4Address(r["ip"])))
            except ValueError:
                return (1, 0)
        for r in sorted(self.cfg.reservations, key=key):
            issue = reservation_issue(r["ip"], net, gw)
            details = [r["ip"]] + ([r["mac"]] if r["name"] else []) + ([issue] if issue else [])
            row = Adw.ActionRow(title=r["name"] or r["mac"], subtitle=" · ".join(details),
                                activatable=True, subtitle_selectable=True)
            row.add_prefix(Gtk.Image(icon_name="dialog-warning-symbolic" if issue else "view-pin-symbolic"))
            delete = Gtk.Button(icon_name="user-trash-symbolic", valign=Gtk.Align.CENTER,
                                tooltip_text="Remove reservation", css_classes=["flat"])
            delete.connect("clicked", lambda _b, r=r: self.remove_reservation(r))
            row.add_suffix(delete)
            row.connect("activated", lambda _row, r=r: self.edit_reservation(existing=r))
            self.res_group.add(row)
            self.res_rows.append(row)
        self.res_empty_row.set_visible(not self.cfg.reservations)
        self.update_res_notice()

    def update_res_notice(self):
        notice = None
        if self.active and self.res_pending:
            if (load_state().get("dhcp") or {}).get("live"):
                notice = ("Some changes apply after a restart",
                          "The DHCP server keeps removed or moved addresses until it restarts. "
                          "Turn the hotspot off and on.", "dialog-warning-symbolic")
            else:
                notice = ("Reserved addresses apply after a restart",
                          "The hotspot started before they were set up. Turn it off and on "
                          "(asks for your password once).", "dialog-warning-symbolic")
        elif not self.active and self.cfg.reservations and not reservations_ready():
            notice = ("Starting the hotspot asks for your password once",
                      "to let its DHCP server read reserved addresses.", "dialog-information-symbolic")
        self.res_notice_row.set_visible(notice is not None)
        if notice:
            title, subtitle, icon = notice
            self.res_notice_row.set_title(title)
            self.res_notice_row.set_subtitle(subtitle)
            self.res_notice_icon.set_from_icon_name(icon)

    def reserve_client(self, client):
        existing = next((r for r in self.cfg.reservations if r["mac"] == client["mac"]), None)
        if existing:
            self.edit_reservation(existing=existing)
            return
        net, gw, _start, _end = self.reservation_context()
        current = next((ip for ip in client["ips"]
                        if ip not in client.get("old", {}) and not reservation_issue(ip, net, gw)), "")
        self.edit_reservation(mac=client["mac"], ip=current, name=client.get("hostname", ""))

    def edit_reservation(self, existing=None, mac="", ip="", name=""):
        net, gw, start, end = self.reservation_context()
        others = [r for r in self.cfg.reservations if r is not existing]
        if existing:
            mac, ip, name = existing["mac"], existing["ip"], existing["name"]
        else:
            ip = suggest_ip(net, gw, start, end, {r["ip"] for r in others}, prefer=ip or None)

        dialog = Adw.AlertDialog(
            heading="Edit reservation" if existing else "Reserve an address",
            body="The device gets this IP whenever it asks for one by DHCP. If it already has "
                 "another address, it switches when it reconnects or renews its lease. "
                 "Devices with a manually set IP ignore this.")
        rows = Gtk.ListBox(selection_mode=Gtk.SelectionMode.NONE, css_classes=["boxed-list"])
        mac_row = Adw.EntryRow(title="MAC address", text=mac, activates_default=True)
        ip_row = Adw.EntryRow(title=f"IP address in {net}" if net else "IP address", text=ip,
                              activates_default=True)
        name_row = Adw.EntryRow(title="Name (optional)", text=name, activates_default=True)
        for row in (mac_row, ip_row, name_row):
            rows.append(row)
        error = Gtk.Label(wrap=True, xalign=0, visible=False, margin_top=8, css_classes=["error"])
        content = Gtk.Box(orientation=Gtk.Orientation.VERTICAL)
        content.append(rows)
        content.append(error)
        dialog.set_extra_child(content)
        dialog.add_response("cancel", "Cancel")
        dialog.add_response("save", "Save" if existing else "Reserve")
        dialog.set_response_appearance("save", Adw.ResponseAppearance.SUGGESTED)
        dialog.set_default_response("save")
        dialog.set_close_response("cancel")

        def check(*_):
            try:
                result = check_reservation(mac_row.get_text(), ip_row.get_text(), net, gw, others)
            except ValueError as e:
                result = None
                error.set_text(str(e))
            # Don't nag about a field the user hasn't filled in yet.
            error.set_visible(result is None and bool(mac_row.get_text().strip())
                              and bool(ip_row.get_text().strip()))
            dialog.set_response_enabled("save", result is not None)
            return result

        for row in (mac_row, ip_row):
            row.connect("changed", check)
        check()

        def on_response(_dialog, response):
            result = check() if response == "save" else None
            if not result:
                return
            entry = {"mac": result[0], "ip": result[1], "name": name_row.get_text().strip()}
            if existing:
                self.cfg.reservations = [entry if r is existing else r for r in self.cfg.reservations]
            else:
                self.cfg.reservations = self.cfg.reservations + [entry]
            self.apply_reservations(f"Reserved {entry['ip']} for {entry['name'] or entry['mac']}")

        dialog.connect("response", on_response)
        dialog.present(self)

    def remove_reservation(self, reservation):
        self.cfg.reservations = [r for r in self.cfg.reservations if r is not reservation]
        self.apply_reservations(f"Removed the reservation for {reservation['name'] or reservation['mac']}")

    def apply_reservations(self, message):
        """Save reservation edits and push them to the running DHCP server."""
        save_config(self.cfg)
        if self.active:
            try:
                self.res_pending = sync_reservations(self.cfg)
            except OSError as e:
                self.alert("Couldn't update the DHCP server", str(e))
        self.show_reservations()
        self.toast(message + (" · restart the hotspot to apply" if self.active and self.res_pending else ""))

    # ---- helpers ---------------------------------------------------------

    def clients_description(self, sniffing: bool) -> str:
        text = (f"Includes devices with static IPs: the subnet is probed every {SWEEP_SECONDS} s.")
        if sniffing:
            return text + " The traffic watcher also picks up addresses outside the subnet."
        return text + " Static IPs outside the subnet need “Detect static IPs” (below)."

    def run_async(self, fn, on_done):
        """Run fn() on a worker thread; call on_done(result, error) on the main loop."""
        def worker():
            try:
                result, error = fn(), None
            except Exception as e:  # noqa: BLE001 - surfaced to the user
                result, error = None, e
            GLib.idle_add(lambda: on_done(result, error) and False)
        threading.Thread(target=worker, daemon=True).start()

    def toast(self, text):
        self.toasts.add_toast(Adw.Toast(title=text, timeout=3))

    def copy_text(self, text):
        self.get_clipboard().set(text)
        self.toast(f"Copied {text}")

    def alert(self, heading, body, extra=None):
        dialog = Adw.AlertDialog(heading=heading, body=body)
        if extra:
            dialog.set_extra_child(extra)
        dialog.add_response("ok", "OK")
        dialog.present(self)

    def firewall_alert(self, error, command_lines):
        if not command_lines:
            self.alert("Admin step failed", f"{error}\n\nThe admin features are off until the next start.")
            return
        label = Gtk.Label(label="\n".join("sudo " + c for c in command_lines),
                          selectable=True, wrap=True, xalign=0, css_classes=["monospace"])
        self.alert("Admin step failed",
                   f"{error}\n\nRun these firewall commands yourself if you need them:", extra=label)


class App(Adw.Application):
    def __init__(self):
        super().__init__(application_id=APP_ID)

    def do_activate(self):
        win = self.get_active_window() or Window(self)
        win.present()


if __name__ == "__main__":
    sys.exit(App().run(sys.argv))
