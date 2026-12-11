# Task: wifit3 MCP server

Build `/opt/wifit3-mcp/wifit3_mcp.py`: a Model Context Protocol server that exposes the
**same 13 tools** as `/opt/aircrack-mcp/aircrackmcp.py`, but backed by the **wifit3** engine
(`/opt/wifit3`, installed in `/opt/wifit3/.venv`). Read `/opt/aircrack-mcp/aircrackmcp.py` first:
copy its JSON-RPC stdio protocol, tool names, input schemas, validation helpers and response shape
(`{"content":[{"type":"text","text":...}],"isError":bool}`; `initialize` returns protocolVersion
`2024-11-05`). Adapt the descriptions to wifit3.

## Hard constraints

- Do NOT modify anything under `/opt/wifit3` or `/opt/aircrack-mcp`.
- Do NOT run hardware operations while developing or testing: no USB open, no sysfs unbind, no frame
  TX. The operator's card is in use. Test only the JSON-RPC surface (`initialize`, `tools/list`,
  `ping`, an unknown tool) and pure helpers with mocks.
- Python 3.11+ syntax; the server runs under `/opt/wifit3/.venv/bin/python`, which already has
  wifit3 and its deps. No new dependencies.
- One file is preferred. Keep every tool's `name` and input schema byte-compatible with aircrack-mcp.

## Architecture

- One `asyncio` event loop in a daemon thread; tool handlers submit coroutines with
  `asyncio.run_coroutine_threadsafe(...).result(timeout)` because the stdio loop is synchronous.
- Lazily create a session: pick a supported USB device with
  `wifit3.device.manager.devices()` -> `DeviceID`, build an interface with
  `wifit3.device.manager.wlan_iface(device_id, name="wifit3-mcp")`, `await iface.connect()`,
  then `WlanArray().attach(iface)`.
- Before opening, detach any kernel driver bound to the card's interfaces (Android/NetHunter has no
  udev/modprobe). Iterate `/sys/bus/usb/devices/*`, match `idVendor`/`idProduct` against
  `wifit3.device.manager.supported_ids()` (hex without 0x), and for each `dev:N.M` with a `driver`
  symlink write the interface name to `/sys/bus/usb/drivers/<driver>/unbind`. Remember what was
  unbound and rebind it on `stop_monitor`.
- `stop_monitor` closes the interface, clears the session, and rebinds the remembered interfaces.

## Verified wifit3 API facts (use these, do not invent others)

- `devices() -> list[DeviceID]`; `DeviceID` has `vid, pid, chipset, products, bus, address`,
  `.instance_key`, `.product_names`.
- `wlan_iface(device_id, name=...) -> WlanInterface | None` (unconnected).
- `await WlanInterface.connect() -> bool`; `await iface.close()`.
- `WlanArray()`; `.attach(iface)`; `.start_hopping(channels=None, interval=0.5)`; `.stop_hopping()`;
  `.get_access_points(include_eviltwin=True) -> list[AccessPoint]`; `.access_points` dict by BSSID;
  `.lease(channel=None, fake_mac=False, bssid=None, ack_tally=False)` async context manager;
  `.wait_until(cond, timeout)`.
- `AccessPoint`: `bssid, ssid, ssid_bytes, channel, encryption, akms, akm_suites, wps, wps_version,
  beacons, last_seen, pmf_posture?` (pmf fields exist; read with getattr).
- Handshakes: `ap.handshakes` dict client -> `Handshake`; `wifit3.crack.handshake.crackable_captures(ap)`
  returns `set[(client, instance_key)]`; `hc22000_line(ssid_bytes, hs, pair)` builds a hashcat line;
  `crackable_pairs(hs)`.
- Pcap writing: `wifit3.persist.pcap.write_pcap(path, records)` where records are `(raw_frame, timestamp)`.
  Each `Handshake.messages` item has `.raw` and `.timestamp`.
- Deauth helpers: `wifit3.campaigns.deauth.deauth_broadcast(iface, bssid, count=20)` and
  `deauth_client(iface, bssid, client_bssid, rounds=10) -> DeauthResult(.total_acked, .total_sent)`.
- Campaigns (engine-pure, asyncio):
  `DeauthCampaign(array, ap)`; `EvilTwinCampaign(array, ap, EvilTwinInput(...))`;
  `WepCampaign(array, ap)`; base class `Campaign` has `.run()`, `.request_stop()`, `.done`, `.stop()`.
  `EvilTwinInput` fields: `twin_iface, punt_iface, twin_channel, twin_bssid, ssid_bytes, punt_modes=(),
  csa_channel=None, punt_period_sec=None, punt_once=False`. EvilTwinCampaign requires
  `ap.last_beacon_frame` and `ap.ssid` (it clones a seen AP; it cannot invent an ESSID).
- WEP primitives: `wifit3.campaigns.wep.fake_auth.WepFakeAuth(iface, ap, source_mac=None).start()`,
  `.stats`, `.state`, `await .ensure_associated()`; `WepArpReplay` exists but WepCampaign wires it.
- Cracking: `wifit3.crack.hc22000_format.parse_hc22000(line) -> Hc22000Line | None`;
  `wifit3.crack.wpa_psk.psk_matches(psk, line) -> bool` (PBKDF2 per candidate: cap the loop with a
  deadline and report attempts/rate). For `.pcap/.cap`, `wifit3.persist.pcap.read_access_points(name,
  pcap_frames([path]))` then build lines from `ap.handshakes` + `crackable_pairs` + `hc22000_line`.

## Tool-by-tool mapping

1. `start_monitor(interface)` — detach kernel driver + open/connect the card (session). Report the
   device description and that wifit3 uses raw USB (no monitor interface is created).
2. `stop_monitor(interface)` — close session, rebind the kernel drivers, report.
3. `list_interfaces` — list `devices()` (VID:PID, chipset, product, bus.addr) plus whether a kernel
   driver is currently bound to each.
4. `scan_wifi(interface, timeout<=120)` — ensure session, `start_hopping`, sleep, `stop_hopping`,
   return a table (BSSID, CH, RSSI/dBm if exposed, ENC, WPS, SSID) and counts. AccessPoint may expose
   signal strength via `identity`/`power`-like fields; inspect `/opt/wifit3/src/wifit3/models/access_point.py`
   and use only fields that exist (getattr fallback).
5. `capture_handshake(interface, bssid, channel, output_file, timeout)` — ensure session, tune the
   card to `channel` (via a lease), sleep the timeout, then look up the AP and its crackable captures.
   Write a pcap of the EAPOL messages to `output_file` (append `.pcap` if no suffix) with
   `write_pcap`, and report the number of crackable pairs and clients.
6. `deauth(interface, bssid, count, client?)` — find the AP (scan if needed), lease its channel,
   call `deauth_client` for the named client or `deauth_broadcast`; report frames sent/ACKed.
7. `create_evil_twin(interface, essid, channel, bssid?, timeout)` — find a seen AP with that SSID (or
   BSSID); error clearly if none (wifit3 clones, it cannot fabricate). Build `EvilTwinInput` with
   `punt_modes=()`, `punt_period_sec=None`, run the campaign, sleep the timeout, stop it, report the
   twin BSSID/channel and any fake-AP stats available.
8. `fake_auth(interface, bssid, source_mac, reassoc_delay)` — WEP AP only; lease the channel, run
   `WepFakeAuth`, call `ensure_associated()`, report state/stats, stop.
9. `arp_replay(interface, bssid, source_mac?, timeout)` — run `WepCampaign(array, ap)` for the timeout,
   stop it, report IVs/replay stats and any recovered key.
10. `crack_wifi(capture_file, wordlist)` — accept `.hc22000`/`.22000` or `.pcap/.cap`; parse to
    `Hc22000Line`s; loop the wordlist with `psk_matches`, honoring a deadline (default 120s), and
    return the PSK on a hit or attempts/rate and a "not found within budget" note.
11. `decrypt_capture(capture_file, key, essid?, is_wep?)` — wifit3 has **no** decryption module:
    return `isError=True` with a one-line reason (use airdecap-ng externally). Do not fake it.
12. `clean_capture(input_file, output_file)` — wifit3 has no pcap-cleaner (only hc22000 export):
    return `isError=True` with a one-line reason. Do not fake it.
13. `auto_crack_wep(interface, bssid?, timeout)` — scan (or use the given BSSID) for a WEP AP, run
    `WepCampaign` until it recovers a key or the timeout, report key/state. If no WEP AP, say so.

## Deliverables

- `/opt/wifit3-mcp/wifit3_mcp.py`.
- `/opt/wifit3-mcp/README.md`: how it maps to wifit3, the two unsupported tools, how to run, and the
  Hermes `mcp_servers` config snippet.
- A protocol test `/opt/wifit3-mcp/test_protocol.sh` that pipes `initialize` + `tools/list` and
  asserts 13 tools; run it and show it passing.
- `python -m py_compile` clean.

Do not claim the hardware tools were exercised; they were not. Report what you actually ran.
