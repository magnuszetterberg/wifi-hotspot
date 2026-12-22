# Traffic lab

Record the commands one device sends another, then send them yourself from a web
page, so the sending device is no longer needed. Try it here on fake devices in
containers.

For real devices, use the Traffic tab of the hotspot page instead: it does all of this
without a terminal. See [Recording traffic](../README.md#recording-traffic).

## Try it

On Linux with Docker and its Compose plugin, or on Windows with Docker Desktop running
(the same commands work in PowerShell):

```sh
cd lab
docker compose up -d
docker compose logs -f capture      # one line per recorded exchange; Ctrl+C to leave
```

After about 25 seconds every command has been recorded. Now remove the controller
and take over from the page:

```sh
docker compose stop controller
docker compose logs -f device       # watch it obey
```

Open <http://localhost:7430/> and press **Send**. To clean up, including the recording:
`docker compose down -v`.

### Finding the right request

Real devices often send a lot of background traffic. The fake controller does too: a
ping twice a second, each one different. To find what one button does:

1. Press **Hide similar** on background requests until the list is quiet.
2. Press **Show only from now on**, then the button on the controller.
3. What appears within a few seconds is your request. If nothing does, it may have been
   recorded before: switch from "never seen before" to "everything sent".

The filter box takes words, phrases, exclusions, bytes, regular expressions and more,
for example `method:POST -ping` or `hex:"aa 01" OR proto:udp`. The page lists it all
under "What you can type". Hide similar just adds an exclusion there, so you can edit
or delete it.

To filter by IP address:

| Filter | Shows |
|---|---|
| `to:10.77.0.104` | Requests to that address |
| `from:10.77.0.101` | Requests from that address |
| `ip:10.77.0.104` | Requests to or from it |
| `answeredby:10.77.0.104` | Requests that address answered |

Ranges work too, like `to:10.77.0.0/24`, and a `-` in front leaves the address out.

### The containers

| Container | Role |
|---|---|
| `controller` (10.77.0.101) | Fake sender: works through a list of commands, over and over, plus constant pings |
| `device` (10.77.0.102) | Fake smart lamp: HTTP on 80, a binary protocol on TCP 9000, text on UDP 9001 |
| `device2` (10.77.0.104) | A second lamp, which the controller only switches on |
| `capture` | `../traffic.py`, recording everything the controller says to anyone |
| `replay` | `replay.py`, the web page |

The capture container uses the host's network, so it needs regular (not rootless) Docker.

## With real devices, without the Traffic tab

This part needs the Linux machine that runs the hotspot.

Turn the hotspot on, find both IP addresses in its Clients tab, and reserve them so
they don't change. Then, from the repository's main folder:

```sh
sudo ./traffic.py hotspotbr0 CONTROLLER_IP
```

That records everything the controller says to anyone, which also shows whether it talks
to the device directly or through a server on the internet. Add `DEVICE_IP` to record only
what those two say to each other, or leave out both addresses to record everybody.

Start it before the controller connects, and leave it running. In a **second terminal**,
in the same folder and without `sudo`, start the page:

```sh
./lab/replay.py
```

Open <http://localhost:7430/> while you record: requests show up as they happen, and you
can only note what you're doing at the time you do it. Do one thing at a time on the
controller. When you have what you need, stop the recorder with Ctrl+C, disconnect the
controller and use the page to send the requests yourself.

**Send** goes to the address the request was recorded going to. Add `DEVICE_IP` to list only
requests to that device.

- `hotspotbr0` exists when the hotspot runs with its LAN port on. It sees traffic between
  a wired and a Wi-Fi device. **Two Wi-Fi devices normally talk to each other without
  Linux seeing it**, so connect one of them by cable. The lab doesn't show this
  limitation: its containers are always on a bridge.
- `traffic.jsonl` holds everything sent, including any passwords. Git ignores it.
- The replay page has no login. It listens on your own machine only, unless you pass `--host`.

## Getting help to find the right traffic

While recording, write a note on the replay page, such as "pressed ON", press **Add note**,
then do it within a few seconds.
Leave about 15 seconds between actions, and repeat each one a couple of times. Then:

```sh
./report.py                          # summary: who talks to whom, and what happened around each note
./report.py "to:10.42.0.50 -ping"    # the same, filtered
./report.py --full "path:/api/power" # whole requests and answers
```

For the containers, run it inside the replay one:
`docker compose exec replay python /app/report.py --log /data/traffic.jsonl`.

The report is short enough to give to an AI assistant such as Claude, or to let Claude Code
run itself. It can contain passwords and tokens from the recording, so read it before
sharing it.

## What replaying can't do

Each request is sent unchanged over a new connection. That isn't enough when the device
expects a login first on the same connection, a counter, a timestamp or a one-time
token, or when the traffic is encrypted (shown as TLS). Those need code that speaks the
protocol; the recording is the starting point for writing it.
