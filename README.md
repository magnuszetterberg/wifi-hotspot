# wifi-hotspot

A small GTK4/libadwaita panel for turning the laptop's Wi-Fi card into an access
point for local debugging, through NetworkManager.

```sh
./hotspot.py
```

Needs: `python-gobject`, `gtk4`, `libadwaita`, NetworkManager (with `dnsmasq`), `iw`, `iproute2`.
Optional: `ufw` (firewall rules are opened/closed via `pkexec`).

## What it does

- Manages NetworkManager profiles that are recreated from the form each time you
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
  Leftover rules (e.g. hotspot stopped outside the app) show a banner to remove them.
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

- Reserved addresses: fixed DHCP IPs per MAC address. Add them with the `+`
  button, or with the pin button on a connected client, which proposes its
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

Settings live in `~/.config/wifi-hotspot/config.json` (mode 600, includes the password).

## Notes

- With a single Wi-Fi card the laptop leaves its current network while the hotspot
  runs; NetworkManager reconnects to it after stopping.
- Most Intel cards refuse to start an AP on 5 GHz (all channels are "No IR"),
  hence 2.4 GHz only.
- Servers you want to reach from clients must listen on `0.0.0.0` or the gateway
  address, not `localhost`.
- Closing the window leaves the hotspot running; reopen the app to stop it.
