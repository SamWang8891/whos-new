# whos-new

A desktop app that continuously pings an IP range and shows real-time online/offline notifications with MAC addresses.

![Python 3.12+](https://img.shields.io/badge/python-3.12%2B-blue)

## Requirements

Python 3.12+ with Tkinter. On macOS, use Homebrew:

```bash
brew install python@3.12 python-tk@3.12
```

## Usage

```bash
python3.12 monitor.py
```

Enter an IP range, set a scan interval, and click **Start** (or press Enter in the IP range box).

**Supported range formats:**
- CIDR: `192.168.1.0/24`
- Start–end: `192.168.1.1-192.168.1.254`

## UI

```
┌─────────────────────────────────────────────────────┐
│  IP Range: [192.168.1.0/24]  Interval: [5s]  [Start]│
├─────────────────────────────────────────────────────┤
│  [14:32:01] 192.168.1.42   ONLINE    aa:bb:cc:dd:ee │  ← Events log
│  [14:32:05] 192.168.1.10   OFFLINE   —              │
├─────────────────────────────────────────────────────┤
│  IP          Hostname  Status  MAC         Last Seen │  ← Live host table
│  192.168.1.1 nas.local ONLINE  aa:bb:cc:…  14:32:01  │
└─────────────────────────────────────────────────────┘
```

- **Events log** — timestamped history of status changes (green = online, red = offline)
- **Hosts table** — live view of all IPs in the range with hostname, current status, MAC address and brand

A host is online if it answers ping or has an ARP entry, so devices that block ping still show up. The OS keeps ARP entries for a while, so a device that leaves can take about a minute to go offline on Linux, and possibly longer on macOS and Windows. ARP only works on your own subnet; other subnets rely on ping alone.

Hostnames come from mDNS, then regular DNS; devices that publish neither show `—`. On Linux this uses `avahi-resolve` (`avahi-tools` on Fedora, `avahi-utils` on Debian/Ubuntu).

Brands come from the IEEE manufacturer list. If it isn't on disk, the app downloads Wireshark's copy (3 MB) once and saves it as `oui.txt` next to `monitor.py`; delete that file to get a newer one. Fedora already ships the list in its `hwdata` package, so nothing is downloaded there.

`(private MAC)` means the device made its address up, as most phones do, so it has no brand.

## Development

```bash
uv sync --dev
uv run pytest
```
