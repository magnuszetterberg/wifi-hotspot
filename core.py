"""Wi-Fi Hotspot core: everything except the user interface.

Runs a local debug access point through NetworkManager. The app owns a few
NetworkManager profiles. Starting the hotspot recreates them from the
settings, optionally opens ufw for the hotspot subnet (via pkexec), and
activates them. Stopping deactivates them and removes the firewall rules.
hotspot.py serves the browser UI on top of this module.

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
import time
from dataclasses import asdict, dataclass, field, fields
from pathlib import Path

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
CHANNELS = list(range(1, 14))
SECURITY = [("wpa2", "WPA2 (password)"), ("open", "Open (no password)")]
PREFIX_RANGE = (16, 30)
LEASE_RANGE = (2, 10080)  # minutes
IFACE_RE = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.:@-]{0,14}")  # Linux interface names (IFNAMSIZ - 1)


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


def config_from_dict(data, base: Config) -> Config:
    """Settings from untrusted JSON on top of base. Unknown keys are ignored;
    reservations are edited separately and always kept from base.
    Raises ValueError for a value of the wrong type."""
    if not isinstance(data, dict):
        raise ValueError("Settings must be a JSON object.")
    values = asdict(base)
    for f in fields(Config):
        if f.name == "reservations" or f.name not in data:
            continue
        value, default = data[f.name], values[f.name]
        if isinstance(default, bool):
            ok = isinstance(value, bool)
        elif isinstance(default, int):
            ok = isinstance(value, int) and not isinstance(value, bool)
        else:
            ok = isinstance(value, str) and len(value) <= 256
        if not ok:
            raise ValueError(f"Setting “{f.name}” has the wrong type.")
        values[f.name] = value
    if not PREFIX_RANGE[0] <= values["prefix"] <= PREFIX_RANGE[1]:
        raise ValueError(f"Prefix length must be {PREFIX_RANGE[0]}–{PREFIX_RANGE[1]}.")
    values["reservations"] = list(base.reservations)
    return Config(**values)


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
    if cfg.security not in {key for key, _ in SECURITY}:
        errors.append("Unknown security mode.")
    if not cfg.iface:
        errors.append("No Wi-Fi interface selected.")
    elif not IFACE_RE.fullmatch(cfg.iface):
        errors.append(f"“{cfg.iface}” is not a valid interface name.")
    if cfg.channel not in CHANNELS:
        errors.append("Channel must be 1–13.")
    if not LEASE_RANGE[0] <= cfg.lease_minutes <= LEASE_RANGE[1]:
        errors.append(f"Lease time must be {LEASE_RANGE[0]}–{LEASE_RANGE[1]} minutes.")
    if cfg.lan_enabled and not cfg.lan_mac:
        errors.append("LAN port is on, but no Ethernet adapter is selected.")
    elif cfg.lan_enabled and normalize_mac(cfg.lan_mac) != cfg.lan_mac:
        errors.append(f"“{cfg.lan_mac}” is not a valid Ethernet adapter address.")
    if not PREFIX_RANGE[0] <= cfg.prefix <= PREFIX_RANGE[1]:
        raise ValueError("\n".join(errors + [f"Prefix length must be {PREFIX_RANGE[0]}–{PREFIX_RANGE[1]}."]))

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
        return ipaddress.IPv4Interface(f"{gw}/{cfg.prefix}").network, gw
    except ValueError:
        return None, None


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
    return {split_terse(l)[0] for l in nmcli(*args).splitlines()}  # raises: a failure isn't "none"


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
        c.pop("confirmed", None)  # internal; keep the result JSON-serialisable

    def order(c):  # devices with an address first, by (current) address
        return (not c["ips"], c["ips"][0] in c["old"] if c["ips"] else 0,
                ipaddress.IPv4Address(c["ips"][0]) if c["ips"] else 0, c["mac"])
    return sorted(clients.values(), key=order)

