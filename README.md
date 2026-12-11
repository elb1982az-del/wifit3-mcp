# wifit3 MCP server

`wifit3_mcp.py` is a Model Context Protocol (MCP) server that exposes the same 13
tools as `/opt/aircrack-mcp/aircrackmcp.py`, backed by the **wifit3** engine in
`/opt/wifit3` (run with `/opt/wifit3/.venv/bin/python`).

It speaks JSON-RPC 2.0 over stdio. stdout is protocol-only; all logs go to
stderr. It negotiates the MCP protocol version (`2024-11-05`, `2025-03-26`,
`2025-06-18`) and every tool's `name` and `inputSchema` is byte-compatible with
aircrack-mcp.

## ⚠️ LEGAL WARNING — READ BEFORE USE

**This is offensive wireless security tooling. Running it against a network or
device you do not own, or do not have explicit written permission to test, is a
crime in most countries. There is no "just checking" exception.**

- **Authorization is mandatory.** Use only on equipment you own or under a signed
  engagement that names the in-scope SSIDs/BSSIDs, subnets, test window and
  permitted techniques. Keep that document available. A verbal "go ahead" is not
  authorization.
- **Criminal law.** Unauthorized access to, or interception of, communications is
  prosecuted under laws including the U.S. Computer Fraud and Abuse Act
  (18 U.S.C. §1030), the UK Computer Misuse Act 1990, EU Directive 2013/40/EU and
  its national implementations, Canada's Criminal Code s.342.1, and Australia's
  Criminal Code Part 10.7. This list is illustrative, not exhaustive.
- **Radio transmission.** `deauth`, `create_evil_twin`, `fake_auth`, `arp_replay`
  and `auto_crack_wep` transmit frames. Doing so can disrupt nearby networks and
  may violate radio regulations (e.g. FCC 47 CFR, Ofcom). Transmit only where you
  are licensed and authorized; when in doubt, stay passive.
- **Personal data.** Captures, handshakes and credentials can contain personal
  data. GDPR, CCPA and similar regimes apply to how you store, process and delete
  them. Minimize collection, secure the evidence, and delete it when the
  engagement ends.
- **No warranty; no liability.** This software is provided "as is", without
  warranty of any kind. The authors and contributors accept no liability for
  misuse, damage, service disruption, legal consequences or data loss arising
  from its use. You are solely responsible for your actions and agree to indemnify
  the authors against claims resulting from them.
- **Prohibited uses.** Stalking, harassment, fraud, credential theft, traffic
  interception, attacking third-party or critical-infrastructure networks, and
  any use intended to harm people or organizations are expressly forbidden.
- **Not legal advice.** Laws differ by jurisdiction and change. Consult a lawyer
  before testing anything you do not own.

## Quick start

```bash
sudo wifit3-mcp list                                  # supported adapters
sudo wifit3-mcp "scan for wifi for 10 seconds"        # scan
sudo wifit3-mcp chain "start monitor" "scan for 30 seconds" "stop monitor"
```

Requires root and a supported USB adapter; wifit3 drives the card over raw USB,
so no Linux monitor interface is created. For MCP-client setup, see
[Connect from other MCP clients](#connect-from-other-mcp-clients).

## How it maps to wifit3

| Tool | wifit3 implementation |
|---|---|
| `start_monitor` | Detaches kernel drivers from the card's USB interfaces via sysfs, picks a supported `DeviceID` from `wifit3.device.manager.devices()`, builds `wlan_iface(..., name="wifit3-mcp")`, calls `await iface.connect()`, then `WlanArray().attach(iface)`. The session is created lazily on first use. |
| `stop_monitor` | Stops hopping, closes the interface, clears the session, and rebinds every interface that `start_monitor` unbound. |
| `list_interfaces` | Lists `devices()` with VID:PID, chipset, product names, bus.address, and any kernel driver currently bound (read from `/sys/bus/usb/devices`). |
| `scan_wifi` | `array.start_hopping()`, sleeps the clamped timeout, `array.stop_hopping()`, then formats `array.get_access_points()` (BSSID, channel, `ap.signal` dBm, encryption, WPS, SSID). |
| `capture_handshake` | Leases the target channel, passively collects for the timeout, looks up the AP, and writes `Handshake.messages[*].raw` with their timestamps using `wifit3.persist.pcap.write_pcap`. Reports crackable pairs from `crackable_captures(ap)`. |
| `deauth` | Finds/scans for the AP, leases its channel, and calls `deauth_client(...)` or `deauth_broadcast(...)`. Reports frames sent/ACKed. |
| `crack_wifi` | Reads `.hc22000`/`.22000` with `read_hc22000`, or a `.pcap`/`.cap` with `pcap_frames` + `read_access_points` then `crackable_pairs` + `hc22000_line`. Tests wordlist entries with `psk_matches` under a deadline. |
| `fake_auth` | Requires a WEP AP. Leases its channel, runs `WepFakeAuth.start()`, awaits `ensure_associated()`, reports `state`/`stats`, and stops it. |
| `arp_replay` | Requires a WEP AP. Runs `WepCampaign(array, ap)` for the timeout, then reports IVs, replay inject/cycle stats, and any recovered key. |
| `decrypt_capture` | **Unsupported by wifit3** (see below). |
| `create_evil_twin` | Finds a previously seen AP by SSID or BSSID, refuses if no beacon/SSID was captured, builds `EvilTwinInput(..., punt_modes=(), punt_period_sec=None)`, runs `EvilTwinCampaign`, sleeps the timeout, stops it, and reports twin BSSID/channel plus fake-AP stats. |
| `auto_crack_wep` | Scans for a WEP AP (or uses the supplied BSSID), runs `WepCampaign` until the key is recovered or the timeout expires, and reports the key/state. |
| `clean_capture` | **Unsupported by wifit3** (see below). |

### The two unsupported tools

wifit3 has no packet decryption module and no pcap cleaner, so these return
`isError: true` instead of pretending:

- `decrypt_capture` — use `airdecap-ng` (or `tshark`) externally with the
  recovered key.
- `clean_capture` — use `wpaclean` or `hcxpcapngtool` externally. wifit3 can
  export hc22000, but does not rewrite pcap files.

### Session architecture

One `asyncio` event loop runs in a daemon thread. The synchronous stdio loop
submits each async tool with
`asyncio.run_coroutine_threadsafe(...).result(timeout)`.

Before opening the card, the server walks `/sys/bus/usb/devices/*`, matches
`idVendor`/`idProduct` against `wifit3.device.manager.supported_ids()`, and
writes each bound USB interface's bus ID to
`/sys/bus/usb/drivers/<driver>/unbind`. This is needed on Android/NetHunter,
where udev/modprobe are unavailable. `stop_monitor` writes those same interface
IDs back to `/sys/bus/usb/drivers/<driver>/bind`.

## Requirements

- Python 3.11+
- wifit3 and its dependencies (already installed in `/opt/wifit3/.venv`)
- root (USB access and sysfs unbind/bind)
- a supported USB Wi-Fi card

No new dependencies are added.

## Run

```bash
sudo /opt/wifit3/.venv/bin/python /opt/wifit3-mcp/wifit3_mcp.py
```

The server reads one JSON-RPC request per line from stdin and writes one response
per line to stdout. Set `WIFIT3_CRACK_BUDGET_SEC` to change the default
`crack_wifi` deadline (default `120`).

## Protocol

Standard MCP over **stdio**, line-delimited JSON-RPC 2.0 — the same transport
Claude Desktop, Claude Code, Cursor, VS Code, opencode and any other MCP client
speak. No Hermes-specific extension, no SDK dependency.

- `initialize` negotiates the protocol version (`2024-11-05`, `2025-03-26`,
  `2025-06-18`; anything else is answered with `2025-03-26`) and advertises the
  `tools` capability only.
- Notifications (`notifications/initialized`, `notifications/cancelled`, any
  other notification) get no response, per spec.
- `ping` and `logging/setLevel` are answered; unknown methods return JSON-RPC
  `-32601`; an unknown tool returns `-32602`.
- Tool failures are `content` + `isError: true`, never a transport error.

`test_protocol.sh` pipes a real initialize / notifications / tools/list /
tools/call / ping / setLevel sequence and asserts the envelope.

## Connect from other MCP clients

Any client that can spawn a stdio server works. In every example the command is
the venv interpreter that already has wifit3 installed.

Claude Desktop (`claude_desktop_config.json`):

```json
{
  "mcpServers": {
    "wifit3": {
      "command": "/opt/wifit3/.venv/bin/python",
      "args": ["/opt/wifit3-mcp/wifit3_mcp.py"]
    }
  }
}
```

Claude Code:

```bash
claude mcp add wifit3 -- /opt/wifit3/.venv/bin/python /opt/wifit3-mcp/wifit3_mcp.py
```

Cursor (`~/.cursor/mcp.json`) and most clients use the same `mcpServers` shape as
Claude Desktop.

VS Code (`.vscode/mcp.json`):

```json
{
  "servers": {
    "wifit3": {
      "type": "stdio",
      "command": "/opt/wifit3/.venv/bin/python",
      "args": ["/opt/wifit3-mcp/wifit3_mcp.py"]
    }
  }
}
```

opencode (`opencode.json`):

```json
{
  "$schema": "https://opencode.ai/config.json",
  "mcp": {
    "wifit3": {
      "type": "local",
      "command": ["/opt/wifit3/.venv/bin/python", "/opt/wifit3-mcp/wifit3_mcp.py"],
      "enabled": true
    }
  }
}
```

Any other agent (including one driving a DeepSeek model) uses the same stdio
contract: spawn the command, send `initialize`, then `tools/list` / `tools/call`.

Privileges: the client process inherits its own uid. Desktop clients started as a
normal user cannot write `/sys/bus/usb/...`, so either launch that client as root
or point it at a root-run wrapper. The server exits with a clear tool error, not a
crash, when it lacks permission.

## Authentication

There is none, by design. This is a stdio-only server: Hermes spawns the process
as the invoking OS user and speaks JSON-RPC over its stdin/stdout. No TCP port is
opened and no username/password is exchanged, so there is no credential to set.

- The trust boundary is the OS account that starts the process. The card paths
  (`/sys/bus/usb/...`) require root, so in practice that account is root.
- Do not put this server behind a network transport as-is. If you ever add
  HTTP/SSE, put a random bearer token in front of it first (generated once into
  `.env`, not committed) — this server can transmit deauth frames and clone APs.

## Command line wrapper

`/usr/local/bin/wifit3-mcp` runs one tool per invocation and feeds the JSON-RPC
to the server for you. Tool name first, then flags or positionals:

```bash
wifit3-mcp list
wifit3-mcp scan_wifi wlan0 10
wifit3-mcp deauth --bssid AA:BB:CC:DD:EE:FF --count 5
wifit3-mcp crack /root/captures/cap.pcap /root/wordlist.txt
wifit3-mcp tools          # list the 13 tools
wifit3-mcp help
```

Channels come from wifit3's driver plan (`Driver.CHANNELS_2G/5G/DFS`: 2.4 GHz 1-14,
5 GHz 36-64 / 100-144 / 149-165) and are checked again against the attached card's
`supported_channels` before the radio is tuned.

Plain English works too — the wrapper maps verbs, MACs, channels, seconds, paths
and quoted SSIDs onto the tool arguments:

```bash
wifit3-mcp "list the wireless interfaces"
wifit3-mcp "scan for wifi for 10 seconds"
wifit3-mcp "capture handshake AA:BB:CC:DD:EE:FF channel 6 for 60 seconds"
wifit3-mcp "deauth AA:BB:CC:DD:EE:FF 5 times"
wifit3-mcp "evil twin for 'ExampleNet' on channel 6 for 30 seconds"
wifit3-mcp "crack /root/captures/cap.22000 with /root/wordlist.txt"
```

A plain call is one shot: the server starts, the tool runs, then the wrapper calls
`stop_monitor` so the kernel driver is rebound before it exits.

### Multi-step without an AI

Chain commands against one server process so session state (the USB claim, tuning,
an open monitor session) carries between steps:

```bash
wifit3-mcp chain "start monitor" "scan for 10 seconds" "deauth AA:BB:CC:DD:EE:FF 5"
wifit3-mcp chain --file steps.txt        # one command per line, # comments allowed
```

`steps.txt` example:

```
start monitor
scan for 10 seconds
capture handshake AA:BB:CC:DD:EE:FF channel 6 for 60 seconds
stop monitor
```

Or use the interactive shell; it reads stdin, so it also works piped:

```bash
wifit3-mcp session
wifit3> scan for 10 seconds
wifit3> deauth AA:BB:CC:DD:EE:FF 5
wifit3> quit
```

In both modes the session is closed (`stop_monitor`) when the last command
finishes. `--keep-going` continues after a failed step; without it the chain stops
at the first failure. `-v` prints each parsed call plus the server's stderr log;
`--dry-run` prints the mapped tool calls without touching hardware.

## Hermes `mcp_servers` config

Add this to the Hermes configuration:

```yaml
mcp_servers:
  wifit3:
    command: /opt/wifit3/.venv/bin/python
    args:
      - /opt/wifit3-mcp/wifit3_mcp.py
    env:
      WIFIT3_CRACK_BUDGET_SEC: "120"
```

Run Hermes itself with the privileges needed to open the USB card (typically
root or a suitable udev rule plus sysfs permissions).

## Verification

Protocol surface only (does not open USB, unbind a driver, or transmit frames):

```bash
bash /opt/wifit3-mcp/test_protocol.sh
```

Syntax check:

```bash
/opt/wifit3/.venv/bin/python -m py_compile /opt/wifit3-mcp/wifit3_mcp.py
```

The hardware tools have **not** been exercised against a card during
development; only the JSON-RPC surface (`initialize`, `tools/list`, `ping`, and
an unknown tool) and pure helpers were tested.
