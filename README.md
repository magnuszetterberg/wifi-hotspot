# wifi-hotspot

Turn a Linux laptop's Wi-Fi card into an access point for local debugging, and
control it from a browser on any machine: Linux, Windows, macOS or a phone.

The hotspot itself runs on Linux, through NetworkManager. Other machines only
need a browser.

![The Clients tab with the hotspot on: five connected devices with their IP and MAC addresses, and a Disable hotspot button at the top right](docs/screenshots/clients.png)

<details>
<summary>More screenshots</summary>

**Settings, with the hotspot off**

![The Network tab: Wi-Fi interface, network name, security, password and channel](docs/screenshots/network.png)

**Reserving an address for a connected device**

![The Reserve an address dialog, with a dropdown of connected devices that fills in the MAC and IP address](docs/screenshots/reserve.png)

**On a phone, in dark mode**

<img src="docs/screenshots/phone.png" width="320" alt="The Clients tab on a phone-width screen in dark mode">

</details>

The devices and networks in the screenshots are made up.

## Running it

On the Linux machine, from a terminal in your desktop session:

```sh
./hotspot.py
```

It prints the addresses to open and the login password. Run it as your normal user:
it refuses to start with `sudo`, and asks for the admin password itself when needed.

Options:

| Option | |
|---|---|
| `--host ADDR` | Address to listen on. Default: all. `127.0.0.1` allows this machine only. |
| `--port N` | Default 7420. |
| `--cert FILE --key FILE` | Serve HTTPS with your own certificate (PEM). |
| `--reset-password` | Generate a new login password. |

### Required packages

Most desktop systems have the majority of these already. There are no Python packages to install.

| System | Install |
|---|---|
| Ubuntu, Debian | `sudo apt install python3 network-manager wpasupplicant dnsmasq-base iw iproute2 pkexec` |
| Fedora | `sudo dnf install python3 NetworkManager NetworkManager-wifi dnsmasq iw iproute polkit` |
| Arch | `sudo pacman -S --needed python networkmanager dnsmasq iw iproute2 polkit` |

- Python must be 3.10 or newer.
- NetworkManager must be the service that manages your Wi-Fi.
- `pkexec` needs a polkit agent to show its password prompt. Desktop environments have one.
- Optional: `ufw`. If it's active, the app can open the firewall for hotspot clients.

### Opening it from another machine

- **Firewall:** if ufw is active, allow the page's port: `sudo ufw allow 7420/tcp`.
- **Admin password prompts appear on the Linux machine's screen**, not in the browser.
  Someone has to be there to answer them when the hotspot starts with admin features
  on, and when it stops and its firewall rules are removed. If nobody does within 5 minutes, the
  hotspot still starts, without those features.
- **You may lose the page when the hotspot starts.** With a single Wi-Fi card the laptop
  leaves its current network. Reach it over Ethernet, or join the hotspot and open
  `http://<gateway address>:7420/` (with the default subnet, `http://10.42.0.1:7420/`).
- **Security:** anyone with the login password can control the hotspot and read its Wi-Fi
  password. Plain HTTP sends both unencrypted, so use `--cert`/`--key` on networks you
  don't trust. The login password is in `~/.config/wifi-hotspot/web-password` (mode 600).

## What it does

- Manages NetworkManager profiles that are recreated from the settings each time you
  start the hotspot:
  - Wi-Fi only: `debug-ap` (mode `ap`, `ipv4.method shared`, autoconnect off).
  - With the LAN port on: a bridge `debug-br` (`hotspotbr0`, `ipv4.method shared`)
    with the Wi-Fi AP (`debug-ap`) and the Ethernet adapter (`debug-lan`) as ports,
    so wired and Wi-Fi clients share one subnet and DHCP server and can reach each
    other. The Ethernet profile is bound to the adapter's MAC (works in any USB
    port), autoconnects while the hotspot runs (so you can plug a cable in later),
    and is deleted on stop so the adapter goes back to its normal profile.
- Settings: interface, SSID, WPA2/open, 2.4 GHz channel, gateway address,
  prefix length, DHCP range, lease time.
- If ufw is active, it can allow DHCP (udp/67) and all traffic from the hotspot
  subnet on the interface (plus forwarding within the bridge) while the hotspot runs, and remove the rules on stop.
  Leftover rules (e.g. hotspot stopped some other way) show a banner to remove them.
- Lists connected clients, not just DHCP leases:
  - Wi-Fi: every associated station (`iw station dump`), with signal and connected time.
  - Wired: MACs the bridge learned on the Ethernet port.
  - IPs: the app ARP-probes the subnet every 20 s (unprivileged UDP trick), so
    silent devices with static IPs inside the subnet show up. Each address is
    labelled DHCP / static (outside the DHCP range) / outside hotspot subnet.
  - Static IPs in *other* subnets never answer those probes. With "Detect static
    IPs outside the subnet" on, `sniffer.py` runs as root (started in the same
    pkexec prompt as the firewall rules) and passively records the source
    MAC/IP of ARP and IPv4 frames clients send. It only reads, writes
    `$XDG_RUNTIME_DIR/wifi-hotspot-seen.json`, and exits by itself when the
    hotspot's gateway address goes away.

- Reserved addresses: fixed DHCP IPs per MAC address. Add them with
  "Add reservation" (pick a connected device or type a MAC address), or with the pin button on a connected client, which proposes its
  current IP.
  - How: NetworkManager starts the hotspot's dnsmasq with
    `--conf-dir=/etc/NetworkManager/dnsmasq-shared.d`. A one-time setup, run in
    the start password prompt, writes `wifi-hotspot.conf` there
    (`dhcp-hostsdir=/var/lib/wifi-hotspot/dhcp-hosts`) and creates that directory
    owned by you. The app writes one `MAC,IP` file per reservation into it.
  - dnsmasq watches the directory, so adding a reservation or changing a device's
    IP works while the hotspot runs. dnsmasq never forgets an entry before it
    restarts, though, so removing one or moving an IP to another device shows
    "apply after a restart". (Tested against dnsmasq 2.93.)
  - A device that already has a different lease switches when it reconnects or
    renews (half the lease time). Devices with a manually set IP ignore DHCP.
  - Reservations outside the current subnet are kept but skipped, and marked in the list.
  - To uninstall: `sudo rm /etc/NetworkManager/dnsmasq-shared.d/wifi-hotspot.conf && sudo rm -r /var/lib/wifi-hotspot`.
    Remove both together: dnsmasq won't start if the conf points at a missing
    directory. The app repairs that case on start.

### Recording traffic

The **Traffic** tab records what devices say to each other, so you can find the request
behind a button press and send it again from the page.

1. With the hotspot on, choose what to record and press **Start recording**. It asks for the
   admin password every time.
2. Write a note such as "pressed ON", then press the button within a few seconds. Leave about
   15 seconds between actions, and do each one a few times.
3. **Summary** lists which requests appeared around each note. Or press **Hide similar** on
   background traffic until the list is quiet. **What you can type in the filter** has the rest.
4. **Send** sends a request again, byte for byte, over a new connection. It acts at once.

- **Two Wi-Fi devices usually can't be recorded:** the Wi-Fi card passes their traffic on by
  itself. Connect one of them by cable, through the LAN port.
- **Sending again doesn't always work:** not with encrypted traffic (shown as TLS), a login,
  counter or one-time token, or when the device opened the connection itself.
- **Files:** each recording is a folder in `~/.local/share/wifi-hotspot/recordings`, with
  `traffic.jsonl` (requests and answers), `raw.pcap` (every packet, for Wireshark) and
  `traffic-notes.jsonl`. They can contain passwords. Only your user can read the folder, but
  anyone with the login password can see the requests and send them.
- Recording ends when the hotspot or `hotspot.py` stops, or when less than 1 GB of disk space is left.
- This page's own traffic through the gateway address is left out.

[lab/README.md](lab/README.md) has fake devices to try this on, and how to record without the page.

Settings are saved as you edit them, so every open browser shows the same. They live in
`~/.config/wifi-hotspot/config.json` (mode 600, includes the Wi-Fi password).

## Notes

- With a single Wi-Fi card the laptop leaves its current network while the hotspot
  runs; NetworkManager reconnects to it after stopping.
- Most Intel cards refuse to start an AP on 5 GHz (all channels are "No IR"),
  hence 2.4 GHz only.
- Servers you want to reach from clients must listen on `0.0.0.0` or the gateway
  address, not `localhost`.
- Closing the page or stopping `hotspot.py` leaves the hotspot running; start it again to stop the hotspot.
  Stopping `hotspot.py` does end a traffic recording.

## Code

- `hotspot.py`: web server, login and JSON API.
- `core.py`: everything that touches the system.
- `web/`: the page. Plain HTML, CSS and JavaScript, no build step, nothing loaded from the internet.
- `sniffer.py`: the optional root helper.
- `traffic.py`: records traffic. The Traffic tab runs it as root; it gives root up once it is listening.
- `recordings.py`: starts `traffic.py`, reads recordings and sends requests again.
- `search.py`: the filter language. Test it with `python3 test_search.py`.
- `report.py`: the summary, also usable from a terminal.
- `lab/`: fake devices in containers to try recording on, with a replay page of their own. See [lab/README.md](lab/README.md).
