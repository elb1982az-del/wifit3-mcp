"""
wifit3 MCP Server
=================
A Model Context Protocol (MCP) server that exposes the aircrack-mcp tool surface
through the wifit3 engine.  wifit3 drives supported USB Wi-Fi cards directly over
raw USB; it does not create a Linux monitor interface.

Communicates via JSON-RPC 2.0 over stdio.  stdout is protocol-only; logs go to
stderr.  Tool names and input schemas match /opt/aircrack-mcp/aircrackmcp.py.

Tools:
  - start_monitor     : Detach kernel drivers and open the wifit3 USB session
  - stop_monitor      : Close the session and rebind kernel drivers
  - scan_wifi         : Hop channels and list nearby access points
  - capture_handshake : Tune to a target and save captured EAPOL frames as pcap
  - deauth            : Send broadcast or client-directed deauth frames
  - crack_wifi        : Test a wordlist against hc22000 or pcap handshakes (PBKDF2)
  - list_interfaces   : List supported wifit3 USB devices and bound kernel drivers
  - fake_auth         : WEP fake authentication / association
  - arp_replay        : WEP fake-auth + ARP replay campaign
  - decrypt_capture   : Unsupported by wifit3 (use airdecap-ng externally)
  - create_evil_twin  : Clone a seen AP as a WPA2 evil twin
  - auto_crack_wep    : Find a WEP AP and run the WEP campaign until key/timeout
  - clean_capture     : Unsupported by wifit3 (use wpaclean/hcxpcapngtool)

Requires root/admin privileges for USB access.  Authorized security testing only.
"""

import asyncio
import concurrent.futures
import json
import logging
import os
import re
import sys
import threading
import time
from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import Path

# ---------------------------------------------------------------------------
# Logging - MCP spec: stdout is protocol-only, logs go to stderr
# ---------------------------------------------------------------------------
logging.basicConfig(
    stream=sys.stderr,
    level=logging.DEBUG,
    format="[wifit3-mcp] %(levelname)s %(message)s",
)
log = logging.getLogger("wifit3-mcp")

# ---------------------------------------------------------------------------
# Constants & branding
# ---------------------------------------------------------------------------
SERVER_NAME = "wifit3-mcp"
SERVER_VERSION = "1.1.0"
PROTOCOL_VERSION = "2025-03-26"          # what we reply when the client asks for something unknown
SUPPORTED_PROTOCOLS = ("2024-11-05", "2025-03-26", "2025-06-18")

IFACE_RE = re.compile(r"^[a-zA-Z0-9_-]{1,32}$")
BSSID_RE = re.compile(r"^([0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}$")

# Channels are read from wifit3's driver plan (CHANNELS_2G / CHANNELS_5G / CHANNELS_DFS);
# the per-card check happens against the attached device's supported_channels.
@lru_cache(maxsize=1)
def channel_plan() -> frozenset[int]:
    """Every channel any wifit3 driver can tune to, straight from the engine."""
    from wifit3.chips.driver import Driver

    return frozenset(Driver.CHANNELS_2G) | frozenset(Driver.CHANNELS_5G) | frozenset(Driver.CHANNELS_DFS)


def _channel_ranges(channels: list[int]) -> str:
    from wifit3.wlan.channels import band_ranges

    parts = [f"{name} {ranges}" for name, ranges in band_ranges(channels)]
    return ", ".join(parts) if parts else "none"


def channel_help() -> str:
    return _channel_ranges(sorted(channel_plan()))


def _reject_unsupported_channel(channel: int, supported: list[int]) -> dict | None:
    """Tool error when the attached card cannot tune to ``channel``, else None."""
    if channel in supported:
        return None
    return {
        "isError": True,
        "text": f"Channel {channel} is not supported by the attached card. It tunes: {_channel_ranges(supported)}.",
    }

DEFAULT_SCAN_TIMEOUT = 30
DEFAULT_CRACK_BUDGET = 120.0
SESSION_NAME = "wifit3-mcp"

SYS_USB_DEVICES = Path("/sys/bus/usb/devices")
SYS_USB_DRIVERS = Path("/sys/bus/usb/drivers")


# ---------------------------------------------------------------------------
# Tool definitions (MCP tool schema - names and schemas match aircrack-mcp)
# ---------------------------------------------------------------------------
TOOLS = [
    {
        "name": "start_monitor",
        "description": (
            "Open a wifit3 session on a supported USB Wi-Fi card. Detaches any bound "
            "kernel drivers first. wifit3 uses raw USB, so no monitor interface is created."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "interface": {
                    "type": "string",
                    "description": "Wireless interface name, e.g. wlan0",
                }
            },
            "required": ["interface"],
        },
    },
    {
        "name": "stop_monitor",
        "description": (
            "Close the wifit3 session and rebind any kernel drivers detached by start_monitor."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "interface": {
                    "type": "string",
                    "description": "Monitor interface name, e.g. wlan0mon",
                }
            },
            "required": ["interface"],
        },
    },
    {
        "name": "scan_wifi",
        "description": (
            "Scan nearby WiFi networks with wifit3 channel hopping. "
            "Runs for a limited time (default 30s) then returns results."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "interface": {
                    "type": "string",
                    "description": "Monitor-mode interface, e.g. wlan0mon",
                },
                "timeout": {
                    "type": "integer",
                    "description": "Scan duration in seconds (default 30, max 120)",
                },
            },
            "required": ["interface"],
        },
    },
    {
        "name": "capture_handshake",
        "description": (
            "Capture WPA/WPA2 handshake EAPOL frames for a specific BSSID with wifit3 "
            "and write them to a pcap file."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "interface": {
                    "type": "string",
                    "description": "Monitor-mode interface, e.g. wlan0mon",
                },
                "bssid": {
                    "type": "string",
                    "description": "Target BSSID (MAC), e.g. AA:BB:CC:DD:EE:FF",
                },
                "channel": {
                    "type": "integer",
                    "description": "WiFi channel: 2.4 GHz 1-14 or 5 GHz 36-64 / 100-144 / 149-165; must be supported by the attached card",
                },
                "output_file": {
                    "type": "string",
                    "description": "Output capture file prefix (no extension)",
                },
                "timeout": {
                    "type": "integer",
                    "description": "Capture duration in seconds (default 60, max 300)",
                },
            },
            "required": ["interface", "bssid", "channel", "output_file"],
        },
    },
    {
        "name": "deauth",
        "description": (
            "Send deauthentication frames with wifit3 to a target AP or client. "
            "Used to force clients to reconnect so a handshake can be captured."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "interface": {
                    "type": "string",
                    "description": "Monitor-mode interface, e.g. wlan0mon",
                },
                "bssid": {
                    "type": "string",
                    "description": "Target access point BSSID",
                },
                "count": {
                    "type": "integer",
                    "description": "Number of deauth packets to send (default 10, max 100)",
                },
                "client": {
                    "type": "string",
                    "description": "Optional: specific client MAC to deauth",
                },
            },
            "required": ["interface", "bssid"],
        },
    },
    {
        "name": "crack_wifi",
        "description": (
            "Attempt to crack a WPA key from an hc22000 file or a .pcap/.cap capture "
            "using wifit3 PBKDF2 verification and a wordlist."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "capture_file": {
                    "type": "string",
                    "description": "Path to .cap capture file",
                },
                "wordlist": {
                    "type": "string",
                    "description": "Path to wordlist file",
                },
            },
            "required": ["capture_file", "wordlist"],
        },
    },
    {
        "name": "list_interfaces",
        "description": (
            "List supported wifit3 USB Wi-Fi devices, their VID:PID, chipset, bus "
            "address, product names, and any currently bound kernel driver."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {},
        },
    },
    {
        "name": "fake_auth",
        "description": (
            "Perform WEP fake authentication against a WEP AP with wifit3. "
            "Required before ARP replay or other WEP injection attacks."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "interface": {
                    "type": "string",
                    "description": "Monitor-mode interface, e.g. wlan0mon",
                },
                "bssid": {
                    "type": "string",
                    "description": "Target access point BSSID",
                },
                "source_mac": {
                    "type": "string",
                    "description": "Your wireless adapter MAC address",
                },
                "reassoc_delay": {
                    "type": "integer",
                    "description": "Reassociation timing in seconds (default 0)",
                },
            },
            "required": ["interface", "bssid", "source_mac"],
        },
    },
    {
        "name": "arp_replay",
        "description": (
            "WEP ARP request replay campaign with wifit3. "
            "Runs fake-auth and reinjects ARP packets to generate WEP IVs rapidly."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "interface": {
                    "type": "string",
                    "description": "Monitor-mode interface, e.g. wlan0mon",
                },
                "bssid": {
                    "type": "string",
                    "description": "Target access point BSSID",
                },
                "source_mac": {
                    "type": "string",
                    "description": "Your wireless adapter MAC address",
                },
                "timeout": {
                    "type": "integer",
                    "description": "Duration in seconds (default 60, max 300)",
                },
            },
            "required": ["interface", "bssid"],
        },
    },
    {
        "name": "decrypt_capture",
        "description": (
            "Decrypt a WEP or WPA capture file. wifit3 has no decryption module; "
            "use airdecap-ng externally. This tool returns an error."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "capture_file": {
                    "type": "string",
                    "description": "Path to .cap capture file",
                },
                "key": {
                    "type": "string",
                    "description": "WEP key (hex) or WPA passphrase",
                },
                "essid": {
                    "type": "string",
                    "description": "Network ESSID (required for WPA)",
                },
                "is_wep": {
                    "type": "boolean",
                    "description": "True for WEP, false for WPA (default false)",
                },
            },
            "required": ["capture_file", "key"],
        },
    },
    {
        "name": "create_evil_twin",
        "description": (
            "Clone a previously seen access point as a WPA2 evil twin with wifit3. "
            "wifit3 cannot fabricate an ESSID from nothing, so the AP must be in scan results."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "interface": {
                    "type": "string",
                    "description": "Monitor-mode interface, e.g. wlan0mon",
                },
                "essid": {
                    "type": "string",
                    "description": "SSID name for the fake AP",
                },
                "channel": {
                    "type": "integer",
                    "description": "WiFi channel: 2.4 GHz 1-14 or 5 GHz 36-64 / 100-144 / 149-165; must be supported by the attached card",
                },
                "bssid": {
                    "type": "string",
                    "description": "Optional: spoof this BSSID",
                },
                "timeout": {
                    "type": "integer",
                    "description": "Duration in seconds (default 60, max 300)",
                },
            },
            "required": ["interface", "essid", "channel"],
        },
    },
    {
        "name": "auto_crack_wep",
        "description": (
            "Scan for a WEP access point and run the wifit3 WEP campaign until a key "
            "is recovered or the timeout expires."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "interface": {
                    "type": "string",
                    "description": "Monitor-mode interface, e.g. wlan0mon",
                },
                "bssid": {
                    "type": "string",
                    "description": "Optional: target specific BSSID only",
                },
                "timeout": {
                    "type": "integer",
                    "description": "Duration in seconds (default 120, max 600)",
                },
            },
            "required": ["interface"],
        },
    },
    {
        "name": "clean_capture",
        "description": (
            "Clean a WPA capture file. wifit3 has no pcap cleaner; use wpaclean or "
            "hcxpcapngtool externally. This tool returns an error."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "input_file": {
                    "type": "string",
                    "description": "Path to input .cap file",
                },
                "output_file": {
                    "type": "string",
                    "description": "Path for cleaned output .cap file",
                },
            },
            "required": ["input_file", "output_file"],
        },
    },
]


# ---------------------------------------------------------------------------
# Validation helpers
# ---------------------------------------------------------------------------
def validate_interface(name: str) -> str | None:
    if not IFACE_RE.match(name):
        return f"Invalid interface name: '{name}'. Must be alphanumeric, 1-32 chars."
    return None


def validate_bssid(bssid: str) -> str | None:
    if not BSSID_RE.match(bssid):
        return f"Invalid BSSID: '{bssid}'. Expected format AA:BB:CC:DD:EE:FF."
    return None


def validate_file_exists(path: str) -> str | None:
    if not os.path.isfile(path):
        return f"File not found: '{path}'."
    return None


def clamp(value: int, lo: int, hi: int) -> int:
    return max(lo, min(hi, value))


class ToolError(Exception):
    """A user-facing tool failure (returned as MCP content with isError=True)."""


# ---------------------------------------------------------------------------
# Event loop in a daemon thread
# ---------------------------------------------------------------------------
_loop: asyncio.AbstractEventLoop | None = None
_loop_thread: threading.Thread | None = None
_loop_guard = threading.Lock()


def _run_loop(loop: asyncio.AbstractEventLoop) -> None:
    asyncio.set_event_loop(loop)
    loop.run_forever()


def _get_loop() -> asyncio.AbstractEventLoop:
    global _loop, _loop_thread
    with _loop_guard:
        if _loop is None:
            loop = asyncio.new_event_loop()
            thread = threading.Thread(
                target=_run_loop,
                args=(loop,),
                name="wifit3-mcp-loop",
                daemon=True,
            )
            thread.start()
            _loop = loop
            _loop_thread = thread
        return _loop


def _run(coro, timeout: float):
    """Run an async tool on the daemon loop and block the stdio thread for its result."""
    loop = _get_loop()
    future = asyncio.run_coroutine_threadsafe(coro, loop)
    try:
        return future.result(timeout)
    except concurrent.futures.TimeoutError:
        future.cancel()
        raise ToolError(f"Operation timed out after {timeout:.0f}s.")


def _tool_timeout(args: dict) -> float:
    value = args.get("timeout")
    if isinstance(value, (int, float)):
        return max(120.0, min(1320.0, float(value) + 120.0))
    return 300.0


# ---------------------------------------------------------------------------
# Session and sysfs kernel-driver handling
# ---------------------------------------------------------------------------
@dataclass
class UnboundInterface:
    driver: str
    interface_id: str
    net_names: list[str] = field(default_factory=list)


@dataclass
class Session:
    iface: object
    array: object
    device_id: object
    name: str
    unbound: list[UnboundInterface] = field(default_factory=list)


_session: Session | None = None


def _read_text(path: Path) -> str:
    try:
        return path.read_text(encoding="ascii", errors="replace").strip()
    except OSError:
        return ""


def _usb_roots(vid: int, pid: int, bus: int | None = None,
               address: int | None = None) -> list[Path]:
    """Root USB device entries in sysfs matching vid:pid, optionally one bus/address."""
    if not SYS_USB_DEVICES.is_dir():
        return []
    matches: list[tuple[Path, int | None, int | None]] = []
    try:
        entries = list(SYS_USB_DEVICES.iterdir())
    except OSError:
        return []
    for entry in entries:
        if ":" in entry.name:
            continue
        try:
            evid = int(_read_text(entry / "idVendor"), 16)
            epid = int(_read_text(entry / "idProduct"), 16)
        except ValueError:
            continue
        if (evid, epid) != (vid, pid):
            continue
        try:
            busnum = int(_read_text(entry / "busnum"))
        except ValueError:
            busnum = None
        try:
            devnum = int(_read_text(entry / "devnum"))
        except ValueError:
            devnum = None
        matches.append((entry, busnum, devnum))
    if bus is not None and address is not None:
        exact = [e for e, b, d in matches if b == bus and d == address]
        if exact:
            return exact
    return [e for e, _b, _d in matches]


def _interface_entries(root: Path) -> list[Path]:
    out: list[Path] = []
    try:
        children = list(root.iterdir())
    except OSError:
        return out
    prefix = root.name + ":"
    for child in children:
        if child.name.startswith(prefix):
            out.append(child)
    return out


def _driver_name(entry: Path) -> str | None:
    link = entry / "driver"
    try:
        if not link.exists():
            return None
        return os.path.basename(os.path.realpath(link))
    except OSError:
        return None


def _net_names(entry: Path) -> list[str]:
    net = entry / "net"
    try:
        if net.is_dir():
            return sorted(p.name for p in net.iterdir())
    except OSError:
        pass
    return []


def _matching_interfaces(device_id) -> list[tuple[Path, Path]]:
    pairs: list[tuple[Path, Path]] = []
    for root in _usb_roots(device_id.vid, device_id.pid,
                           device_id.bus, device_id.address):
        for iface in _interface_entries(root):
            pairs.append((root, iface))
    return pairs


def _write_sysfs(path: Path, value: str) -> None:
    path.write_text(value, encoding="ascii")


def _rebind(unbound: list[UnboundInterface]) -> list[str]:
    errors: list[str] = []
    for item in reversed(unbound):
        bind = SYS_USB_DRIVERS / item.driver / "bind"
        try:
            if not bind.exists():
                errors.append(f"{item.driver}: no bind file for {item.interface_id}")
                continue
            _write_sysfs(bind, item.interface_id)
            log.info("Rebound %s to %s", item.interface_id, item.driver)
        except OSError as exc:
            errors.append(f"{item.driver}/{item.interface_id}: {exc}")
    return errors


def _detach_kernel_drivers(device_id) -> list[UnboundInterface]:
    """Unbind every kernel driver from the selected card's USB interfaces."""
    unbound: list[UnboundInterface] = []
    try:
        for _root, iface in _matching_interfaces(device_id):
            driver = _driver_name(iface)
            if driver is None:
                continue
            names = _net_names(iface)
            record = UnboundInterface(driver=driver, interface_id=iface.name, net_names=names)
            unbind = SYS_USB_DRIVERS / driver / "unbind"
            if not unbind.exists():
                raise OSError(f"unbind path missing for driver {driver}")
            _write_sysfs(unbind, iface.name)
            unbound.append(record)
            log.info("Unbound %s from %s", iface.name, driver)
    except OSError as exc:
        # Put back anything already detached; report the first failure.
        _rebind(unbound)
        raise ToolError(
            f"Could not detach kernel driver: {exc}. Run as root and retry."
        ) from exc
    return unbound


def _kernel_drivers_for(device_id) -> str:
    """Human-readable bound driver list for one DeviceID (reads sysfs only)."""
    seen: list[str] = []
    found = False
    for _root, iface in _matching_interfaces(device_id):
        driver = _driver_name(iface)
        if driver is None:
            continue
        found = True
        nets = _net_names(iface)
        label = driver + (f" ({', '.join(nets)})" if nets else "")
        if label not in seen:
            seen.append(label)
    if seen:
        return ", ".join(seen)
    return "none (driverless)" if found or _usb_roots(
        device_id.vid, device_id.pid, device_id.bus, device_id.address
    ) else "unknown (not in sysfs)"


async def _ensure_session() -> Session:
    """Lazily pick a supported card, detach its kernel driver, and open wifit3."""
    global _session
    if _session is not None:
        return _session

    from wifit3.device import manager
    from wifit3.wlan.array import WlanArray

    try:
        devices = manager.devices()
    except Exception as exc:
        raise ToolError(f"Could not enumerate USB devices: {exc}") from exc

    usable = [d for d in devices if d.bus is not None and d.address is not None]
    if not usable:
        usable = devices
    if not usable:
        raise ToolError(
            "No supported wifit3 USB device found. Plug in a supported card and run as root."
        )

    device_id = usable[0]
    unbound = _detach_kernel_drivers(device_id)
    iface = None
    try:
        iface = manager.wlan_iface(device_id, name=SESSION_NAME)
        if iface is None:
            raise ToolError(
                f"Could not construct a wifit3 interface for {device_id.description}."
            )
        connected = await iface.connect()
        if not connected:
            raise ToolError(
                f"wifit3 failed to open {device_id.description} (USB permissions or device busy)."
            )
        array = WlanArray()
        array.attach(iface)
    except BaseException:
        if iface is not None:
            try:
                await iface.close()
            except Exception:
                log.debug("cleanup close failed", exc_info=True)
        _rebind(unbound)
        raise

    _session = Session(
        iface=iface,
        array=array,
        device_id=device_id,
        name=SESSION_NAME,
        unbound=unbound,
    )
    return _session


async def _require_session() -> Session:
    session = _session
    if session is None:
        raise ToolError("No active wifit3 session. Call start_monitor first.")
    return session


def _unbound_text(unbound: list[UnboundInterface]) -> str:
    if not unbound:
        return "none"
    parts = []
    for item in unbound:
        nets = f" ({', '.join(item.net_names)})" if item.net_names else ""
        parts.append(f"{item.driver} <- {item.interface_id}{nets}")
    return "; ".join(parts)


async def _stop_session() -> str:
    global _session
    session = _session
    if session is None:
        raise ToolError("No active wifit3 session to stop.")

    _session = None
    errors: list[str] = []
    try:
        await session.array.stop_hopping()
    except Exception:
        log.debug("stop_hopping during stop failed", exc_info=True)
    try:
        await session.iface.close()
    except Exception as exc:
        errors.append(f"close failed: {exc}")
    bind_errors = _rebind(session.unbound)
    errors.extend(bind_errors)

    lines = [
        f"wifit3 session closed for {session.device_id.description}.",
        f"Kernel drivers rebound: {_unbound_text(session.unbound) if not bind_errors else 'with errors'}",
    ]
    if errors:
        lines.append("Errors: " + "; ".join(errors))
    else:
        lines.append("All detached kernel drivers were rebound.")
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# Shared scan / lookup / formatting helpers
# ---------------------------------------------------------------------------
def _clamp_timeout(args: dict, default: int, lo: int, hi: int) -> int:
    return clamp(int(args.get("timeout", default) or default), lo, hi)


async def _hop_scan(session: Session, seconds: float) -> None:
    await session.array.start_hopping()
    try:
        await asyncio.sleep(seconds)
    finally:
        await session.array.stop_hopping()


async def _find_ap_by_bssid(session: Session, bssid: str,
                            scan_seconds: float = 8.0):
    bssid = bssid.lower()
    ap = session.array.access_points.get(bssid)
    if ap is not None:
        return ap
    await _hop_scan(session, scan_seconds)
    return session.array.access_points.get(bssid)


async def _find_aps_by_ssid(session: Session, essid: str,
                            scan_seconds: float = 10.0):
    def matching():
        out = []
        for ap in session.array.get_access_points():
            if ap.ssid == essid or ap.ssid_displayable == essid:
                out.append(ap)
        return out

    found = matching()
    if found:
        return found
    await _hop_scan(session, scan_seconds)
    return matching()


def _safe_ssid(ap) -> str:
    text = getattr(ap, "ssid_displayable", None) or getattr(ap, "ssid", None)
    if not text:
        return "<hidden>"
    clean = "".join(ch if ch.isprintable() else "." for ch in str(text))
    return clean[:32]


def _ap_signal(ap) -> int:
    try:
        return int(getattr(ap, "signal", -100))
    except (TypeError, ValueError):
        return -100


def _table(headers: list[str], rows: list[list[str]]) -> str:
    widths = [len(h) for h in headers]
    for row in rows:
        for i, cell in enumerate(row):
            widths[i] = max(widths[i], len(cell))
    fmt = "  ".join("{:<" + str(w) + "}" for w in widths)
    lines = [fmt.format(*headers), fmt.format(*["-" * w for w in widths])]
    lines.extend(fmt.format(*row) for row in rows)
    return "\n".join(lines)


def _scan_text(aps: list) -> str:
    rows = []
    for ap in sorted(aps, key=lambda a: (a.channel, a.bssid)):
        rows.append([
            ap.bssid,
            str(ap.channel),
            str(_ap_signal(ap)),
            str(ap.encryption or "?"),
            "yes" if getattr(ap, "wps", False) else "no",
            _safe_ssid(ap),
        ])
    table = _table(["BSSID", "CH", "RSSI/dBm", "ENC", "WPS", "SSID"], rows)
    enc = [(ap.encryption or "").upper() for ap in aps]
    wep = sum(1 for e in enc if e == "WEP")
    open_n = sum(1 for e in enc if e in ("", "OPEN", "NONE"))
    wpa = sum(1 for e in enc if "WPA" in e)
    wps = sum(1 for ap in aps if getattr(ap, "wps", False))
    hidden = sum(1 for ap in aps if not getattr(ap, "ssid", None))
    counts = (
        f"Total APs: {len(aps)}  |  WEP: {wep}  |  WPA/WPA2/WPA3: {wpa}  |  "
        f"Open: {open_n}  |  WPS: {wps}  |  Hidden: {hidden}"
    )
    return table + "\n\n" + counts


def _key_text(key: bytes | None) -> str:
    if not key:
        return "not recovered"
    hex_key = key.hex()
    if all(0x20 <= b < 0x7F for b in key):
        return f"{hex_key} ({key.decode('ascii')!r})"
    return hex_key


# ---------------------------------------------------------------------------
# Tool handlers (async; submitted to the daemon event loop)
# ---------------------------------------------------------------------------
async def handle_start_monitor(args: dict) -> dict:
    iface = args["interface"]
    if err := validate_interface(iface):
        return {"isError": True, "text": err}

    session = await _ensure_session()
    dev = session.device_id
    lines = [
        "wifit3 session ready (raw USB; no monitor interface is created).",
        f"Device: {dev.description}",
        f"USB ID: {dev.vid:04x}:{dev.pid:04x}  bus {dev.bus} address {dev.address}",
        f"Chipset: {dev.chipset}",
        f"Product: {dev.product_names or '(chipset only)'}",
        f"Interface label: {session.name}",
        f"Detached kernel drivers: {_unbound_text(session.unbound)}",
    ]
    return {"isError": False, "text": "\n".join(lines)}


async def handle_stop_monitor(args: dict) -> dict:
    iface = args["interface"]
    if err := validate_interface(iface):
        return {"isError": True, "text": err}
    text = await _stop_session()
    return {"isError": False, "text": text}


async def handle_scan_wifi(args: dict) -> dict:
    iface = args["interface"]
    if err := validate_interface(iface):
        return {"isError": True, "text": err}
    timeout = _clamp_timeout(args, DEFAULT_SCAN_TIMEOUT, 5, 120)

    session = await _ensure_session()
    await _hop_scan(session, timeout)
    aps = session.array.get_access_points()
    return {
        "isError": False,
        "text": f"wifit3 scan ran for {timeout}s.\n\n{_scan_text(aps)}",
    }


async def handle_capture_handshake(args: dict) -> dict:
    iface = args["interface"]
    bssid = args["bssid"]
    channel = int(args["channel"])
    output_file = args["output_file"]

    if err := validate_interface(iface):
        return {"isError": True, "text": err}
    if err := validate_bssid(bssid):
        return {"isError": True, "text": err}
    if channel not in channel_plan():
        return {"isError": True, "text": f"Invalid channel: {channel}. Valid: {channel_help()}."}
    timeout = _clamp_timeout(args, 60, 10, 300)

    from wifit3.crack.handshake import crackable_captures
    from wifit3.persist.pcap import write_pcap

    session = await _ensure_session()
    if err := _reject_unsupported_channel(channel, session.array.supported_channels):
        return err
    bssid = bssid.lower()
    async with session.array.lease(channel=channel) as leased:
        await asyncio.sleep(timeout)

    ap = session.array.access_points.get(bssid)
    if ap is None:
        return {
            "isError": True,
            "text": (
                f"AP {bssid} was not seen after {timeout}s on channel {channel}; "
                "no capture was written."
            ),
        }

    records: list[tuple[bytes, float]] = []
    seen: set[bytes] = set()
    clients: set[str] = set()
    for client, hs in ap.handshakes.items():
        clients.add(client)
        for message in hs.messages:
            if message.raw and message.raw not in seen:
                seen.add(message.raw)
                records.append((message.raw, message.timestamp))

    crackable = crackable_captures(ap)
    path = Path(output_file)
    if path.suffix == "":
        path = path.with_suffix(".pcap")

    if not records:
        return {
            "isError": False,
            "text": (
                f"Captured for {timeout}s on channel {channel} (BSSID: {bssid}, "
                f"SSID: {_safe_ssid(ap)}).\nNo EAPOL handshake frames were captured; "
                "no pcap was written."
            ),
        }

    written = write_pcap(path, records)
    pair_count = len(crackable)
    client_list = ", ".join(sorted(clients)) if clients else "none"
    return {
        "isError": False,
        "text": (
            f"Captured for {timeout}s on channel {channel} (BSSID: {bssid}, "
            f"SSID: {_safe_ssid(ap)}).\n"
            f"Wrote {written} EAPOL frame(s) to {path}.\n"
            f"Crackable pairs: {pair_count}\n"
            f"Clients with handshake data ({len(clients)}): {client_list}"
        ),
    }


async def handle_deauth(args: dict) -> dict:
    iface = args["interface"]
    bssid = args["bssid"]
    count = clamp(int(args.get("count", 10) or 10), 1, 100)

    if err := validate_interface(iface):
        return {"isError": True, "text": err}
    if err := validate_bssid(bssid):
        return {"isError": True, "text": err}
    client = args.get("client")
    if client:
        if err := validate_bssid(client):
            return {"isError": True, "text": f"Invalid client MAC: {err}"}

    from wifit3.campaigns.deauth import deauth_broadcast, deauth_client

    session = await _ensure_session()
    ap = await _find_ap_by_bssid(session, bssid)
    if ap is None:
        return {
            "isError": True,
            "text": f"AP {bssid} was not found in scan results after an 8s scan.",
        }

    async with session.array.lease(channel=ap.channel) as leased:
        if client:
            result = await deauth_client(
                leased, ap.bssid, client.lower(), rounds=count
            )
            text = (
                f"Client deauth to {client.lower()} via {ap.bssid} on channel {ap.channel}.\n"
                f"Frames sent: {result.total_sent}  |  ACKed: {result.total_acked}\n"
                f"Client side: {result.client_acks}/{result.client_sent} ACKs  |  "
                f"AP side: {result.ap_acks}/{result.ap_sent} ACKs  |  "
                f"measured={result.measured}"
            )
        else:
            sent = await deauth_broadcast(leased, ap.bssid, count=count)
            text = (
                f"Broadcast deauth via {ap.bssid} on channel {ap.channel}.\n"
                f"Frames sent: {sent} (broadcast frames are not ACKed)."
            )
    return {"isError": False, "text": text}


async def handle_create_evil_twin(args: dict) -> dict:
    iface = args["interface"]
    essid = args["essid"]
    channel = int(args["channel"])
    bssid = args.get("bssid")
    timeout = _clamp_timeout(args, 60, 10, 300)

    if err := validate_interface(iface):
        return {"isError": True, "text": err}
    if channel not in channel_plan():
        return {"isError": True, "text": f"Invalid channel: {channel}. Valid: {channel_help()}."}
    if bssid:
        if err := validate_bssid(bssid):
            return {"isError": True, "text": err}

    from wifit3.campaigns.eviltwin import EvilTwinCampaign, EvilTwinInput

    session = await _ensure_session()
    if err := _reject_unsupported_channel(channel, session.array.supported_channels):
        return err
    if bssid:
        target = await _find_ap_by_bssid(session, bssid)
        if target is None:
            return {
                "isError": True,
                "text": (
                    f"AP {bssid} was not found in scan results. wifit3 clones a seen AP; "
                    "it cannot fabricate an ESSID."
                ),
            }
    else:
        candidates = await _find_aps_by_ssid(session, essid)
        if not candidates:
            return {
                "isError": True,
                "text": (
                    f"No seen AP with SSID {essid!r}. wifit3 clones a seen AP; "
                    "scan first or pass a seen BSSID."
                ),
            }
        target = candidates[0]

    if not getattr(target, "ssid", None):
        return {
            "isError": True,
            "text": (
                f"AP {target.bssid} has no known SSID (hidden); wifit3 cannot clone it."
            ),
        }
    if not getattr(target, "last_beacon_frame", None):
        return {
            "isError": True,
            "text": (
                f"AP {target.bssid} has no captured beacon yet; wifit3 needs one to clone it."
            ),
        }

    twin_bssid = (bssid or target.bssid).lower()
    try:
        evil_input = EvilTwinInput(
            twin_iface=session.iface,
            punt_iface=session.iface,
            twin_channel=channel,
            twin_bssid=twin_bssid,
            ssid_bytes=essid.encode("utf-8"),
            punt_modes=(),
            csa_channel=None,
            punt_period_sec=None,
            punt_once=False,
        )
        campaign = EvilTwinCampaign(session.array, target, evil_input)
    except Exception as exc:
        return {"isError": True, "text": f"Could not start evil twin: {exc}"}

    if not campaign.run():
        return {
            "isError": True,
            "text": "Another wifit3 campaign is already active; stop it first.",
        }

    deadline = time.monotonic() + timeout
    try:
        while time.monotonic() < deadline and not campaign.done:
            await asyncio.sleep(0.5)
    finally:
        await campaign.stop()

    fakeap = getattr(campaign, "fakeap", None)
    stats = getattr(fakeap, "stats", None) if fakeap is not None else None
    stat_parts = []
    if stats is not None:
        for label in ("auth", "assoc", "m2", "probes_direct", "probes_wildcard"):
            stat_parts.append(f"{label}={getattr(stats, label, 0)}")
    else:
        stat_parts.append("fake-AP stats unavailable (twin did not start)")

    captured = bool(getattr(campaign, "captured", False))
    text = (
        f"Evil twin ran for {timeout}s.\n"
        f"Twin BSSID: {campaign.twin_bssid}  |  Twin channel: {campaign.twin_channel}\n"
        f"Cloned AP: {target.bssid} ({_safe_ssid(target)}), channel {target.channel}\n"
        f"Punt modes: none (host only)\n"
        f"Fake-AP stats: {', '.join(stat_parts)}\n"
        f"Crackable M2 captured: {'yes' if captured else 'no'}"
    )
    return {"isError": False, "text": text}


async def handle_fake_auth(args: dict) -> dict:
    iface = args["interface"]
    bssid = args["bssid"]
    source_mac = args["source_mac"]
    reassoc_delay = int(args.get("reassoc_delay", 0) or 0)

    if err := validate_interface(iface):
        return {"isError": True, "text": err}
    if err := validate_bssid(bssid):
        return {"isError": True, "text": err}
    if err := validate_bssid(source_mac):
        return {"isError": True, "text": f"Invalid source MAC: {err}"}

    from wifit3.campaigns.wep.fake_auth import WepFakeAuth
    from wifit3.dot11 import str_to_mac

    session = await _ensure_session()
    ap = await _find_ap_by_bssid(session, bssid)
    if ap is None:
        return {"isError": True, "text": f"AP {bssid} was not found in scan results."}
    if (ap.encryption or "").upper() != "WEP":
        return {
            "isError": True,
            "text": f"AP {ap.bssid} is not a WEP AP (encryption={ap.encryption!r}).",
        }
    if getattr(ap, "is_hidden", False):
        return {"isError": True, "text": f"AP {ap.bssid} has a hidden SSID; cannot associate."}

    fake_auth = None
    async with session.array.lease(channel=ap.channel) as leased:
        fake_auth = WepFakeAuth(leased, ap, source_mac=str_to_mac(source_mac.lower()))
        fake_auth.start()
        try:
            associated = await fake_auth.ensure_associated()
        finally:
            stats = fake_auth.stop()

    text = (
        f"Fake authentication against {ap.bssid} on channel {ap.channel}.\n"
        f"Associated: {'yes' if associated else 'no'}\n"
        f"State: {fake_auth.state}  |  Fail reason: {fake_auth.fail_reason or 'none'}\n"
        f"Associations: {stats.associations}  |  Reactive re-auths: {stats.reactive_reauths}\n"
        f"Source MAC: {source_mac.lower()}  |  reassoc_delay={reassoc_delay}s "
        "(wifit3 uses its own retry/backoff timing)"
    )
    return {"isError": False, "text": text}


def _wep_stats_text(campaign, ap) -> str:
    ivs = getattr(getattr(ap, "wep", None), "unique_ivs", 0)
    replay = getattr(campaign, "replay", None)
    injected = getattr(getattr(replay, "stats", None), "injected", 0)
    cycles = getattr(getattr(replay, "stats", None), "cycles", 0)
    state = getattr(replay, "state", "idle") if replay is not None else "idle"
    key = getattr(campaign, "recovered_key", None) or getattr(ap, "wep_key", None)
    return (
        f"IVs seen: {ivs}  |  ARP frames injected: {injected}  |  replay cycles: {cycles}\n"
        f"Replay state: {state}\n"
        f"Recovered key: {_key_text(key)}"
    )


async def _run_wep_campaign(session: Session, ap, timeout: float) -> dict:
    from wifit3.campaigns.wep import WepCampaign

    campaign = WepCampaign(session.array, ap)
    if not campaign.run():
        return {
            "isError": True,
            "text": "Another wifit3 campaign is already active; stop it first.",
        }

    deadline = time.monotonic() + timeout
    try:
        while (
            time.monotonic() < deadline
            and not campaign.done
            and getattr(campaign, "recovered_key", None) is None
        ):
            await asyncio.sleep(0.5)
    finally:
        await campaign.stop()

    return {
        "isError": False,
        "text": (
            f"WEP campaign ran for {timeout}s against {ap.bssid} "
            f"({_safe_ssid(ap)}) on channel {ap.channel}.\n"
            + _wep_stats_text(campaign, ap)
        ),
    }


async def handle_arp_replay(args: dict) -> dict:
    iface = args["interface"]
    bssid = args["bssid"]
    timeout = _clamp_timeout(args, 60, 10, 300)

    if err := validate_interface(iface):
        return {"isError": True, "text": err}
    if err := validate_bssid(bssid):
        return {"isError": True, "text": err}
    source_mac = args.get("source_mac")
    if source_mac:
        if err := validate_bssid(source_mac):
            return {"isError": True, "text": f"Invalid source MAC: {err}"}

    session = await _ensure_session()
    ap = await _find_ap_by_bssid(session, bssid)
    if ap is None:
        return {"isError": True, "text": f"AP {bssid} was not found in scan results."}
    if (ap.encryption or "").upper() != "WEP":
        return {
            "isError": True,
            "text": f"AP {ap.bssid} is not a WEP AP (encryption={ap.encryption!r}).",
        }

    result = await _run_wep_campaign(session, ap, timeout)
    if source_mac and not result["isError"]:
        result["text"] += (
            f"\nSource MAC hint: {source_mac.lower()} "
            "(WepCampaign selects and manages its own fake STA MAC)."
        )
    return result


async def handle_auto_crack_wep(args: dict) -> dict:
    iface = args["interface"]
    timeout = _clamp_timeout(args, 120, 30, 600)
    if err := validate_interface(iface):
        return {"isError": True, "text": err}
    bssid = args.get("bssid")
    if bssid:
        if err := validate_bssid(bssid):
            return {"isError": True, "text": err}

    session = await _ensure_session()
    if bssid:
        ap = await _find_ap_by_bssid(session, bssid)
        if ap is None:
            return {"isError": True, "text": f"AP {bssid} was not found in scan results."}
        if (ap.encryption or "").upper() != "WEP":
            return {
                "isError": True,
                "text": f"AP {ap.bssid} is not a WEP AP (encryption={ap.encryption!r}).",
            }
    else:
        await _hop_scan(session, min(12.0, max(5.0, timeout / 4.0)))
        wep_aps = [
            ap for ap in session.array.get_access_points()
            if (ap.encryption or "").upper() == "WEP"
        ]
        if not wep_aps:
            return {
                "isError": False,
                "text": "No WEP access point found during the scan; nothing to crack.",
            }
        ap = sorted(wep_aps, key=lambda a: a.bssid)[0]

    result = await _run_wep_campaign(session, ap, timeout)
    if not result["isError"]:
        result["text"] = (
            f"Auto WEP target: {ap.bssid} ({_safe_ssid(ap)}) on channel {ap.channel}.\n"
            + result["text"]
        )
    return result


# ---------------------------------------------------------------------------
# Cracking (pure helpers, run off the event loop)
# ---------------------------------------------------------------------------
def _load_hashes(capture_file: str) -> tuple[list, str]:
    from wifit3.crack.handshake import crackable_pairs, hc22000_line
    from wifit3.crack.hc22000_format import parse_hc22000, read_hc22000
    from wifit3.persist.pcap import pcap_frames, read_access_points

    suffix = Path(capture_file).suffix.lower()
    if suffix in (".hc22000", ".22000"):
        entries = read_hc22000(capture_file)
        if not entries:
            raise ToolError(f"No valid WPA*01..04 hashline found in '{capture_file}'.")
        return [line for _raw, line in entries], f"{len(entries)} hc22000 line(s)"

    if suffix in (".pcap", ".cap"):
        try:
            data = Path(capture_file).read_bytes()
        except OSError as exc:
            raise ToolError(f"Could not read '{capture_file}': {exc}") from exc
        aps = read_access_points(Path(capture_file).stem, pcap_frames(data))
        lines = []
        for ap in aps:
            if not ap.ssid_bytes:
                continue
            for hs in ap.handshakes.values():
                for pair in crackable_pairs(hs):
                    try:
                        parsed = parse_hc22000(hc22000_line(ap.ssid_bytes, hs, pair))
                    except Exception:
                        parsed = None
                    if parsed is not None:
                        lines.append(parsed)
        if not lines:
            raise ToolError(
                f"No crackable WPA handshake found in '{capture_file}'."
            )
        return lines, f"{len(lines)} handshake line(s) from {Path(capture_file).name}"

    raise ToolError(
        f"Unsupported capture format '{suffix or '(none)'}'. "
        "Use .hc22000/.22000 or .pcap/.cap."
    )


def _crack_words(lines: list, wordlist: str, budget: float) -> dict:
    from wifit3.crack.wpa_psk import psk_matches

    start = time.monotonic()
    deadline = start + budget
    attempts = 0
    exhausted = False
    found: str | None = None

    with open(wordlist, "r", encoding="utf-8", errors="replace") as handle:
        for raw in handle:
            candidate = raw.rstrip("\r\n")
            if not candidate:
                continue
            if time.monotonic() >= deadline:
                break
            attempts += 1
            if any(psk_matches(candidate, line) for line in lines):
                found = candidate
                break
        else:
            exhausted = True

    elapsed = max(time.monotonic() - start, 1e-9)
    return {
        "found": found,
        "attempts": attempts,
        "elapsed": elapsed,
        "rate": attempts / elapsed,
        "exhausted": exhausted,
        "budget": budget,
    }


async def handle_crack_wifi(args: dict) -> dict:
    capture_file = args["capture_file"]
    wordlist = args["wordlist"]

    if err := validate_file_exists(capture_file):
        return {"isError": True, "text": err}
    if err := validate_file_exists(wordlist):
        return {"isError": True, "text": err}

    try:
        budget = float(os.environ.get("WIFIT3_CRACK_BUDGET_SEC", DEFAULT_CRACK_BUDGET))
    except ValueError:
        budget = DEFAULT_CRACK_BUDGET
    if budget <= 0:
        return {"isError": True, "text": "WIFIT3_CRACK_BUDGET_SEC must be positive."}

    lines, source = await asyncio.to_thread(_load_hashes, capture_file)
    result = await asyncio.to_thread(_crack_words, lines, wordlist, budget)

    stats = (
        f"Source: {source}\n"
        f"Attempts: {result['attempts']}  |  "
        f"Rate: {result['rate']:.1f} candidates/s  |  "
        f"Elapsed: {result['elapsed']:.1f}s  |  Budget: {budget:.0f}s"
    )
    if result["found"] is not None:
        return {
            "isError": False,
            "text": f"PSK found: {result['found']}\n{stats}",
        }
    reason = (
        "Wordlist exhausted without a match."
        if result["exhausted"]
        else "PSK not found within budget."
    )
    return {"isError": False, "text": f"{reason}\n{stats}"}


async def handle_decrypt_capture(args: dict) -> dict:
    capture_file = args["capture_file"]
    if err := validate_file_exists(capture_file):
        return {"isError": True, "text": err}
    return {
        "isError": True,
        "text": (
            "wifit3 has no decryption module; decrypt externally with airdecap-ng "
            "(or tshark) using the recovered key."
        ),
    }


async def handle_clean_capture(args: dict) -> dict:
    input_file = args["input_file"]
    if err := validate_file_exists(input_file):
        return {"isError": True, "text": err}
    return {
        "isError": True,
        "text": (
            "wifit3 has no pcap cleaner (it only exports hc22000); "
            "clean externally with wpaclean or hcxpcapngtool."
        ),
    }


def _list_interfaces_sync() -> str:
    from wifit3.device import manager

    try:
        devices = manager.devices()
    except Exception as exc:
        raise ToolError(f"Could not enumerate USB devices: {exc}") from exc

    if not devices:
        try:
            supported = len(manager.supported_ids())
        except Exception:
            supported = 0
        return (
            "No supported wifit3 USB devices found.\n"
            f"Supported VID:PID catalog entries: {supported}."
        )

    rows = []
    for dev in devices:
        rows.append([
            f"{dev.vid:04x}:{dev.pid:04x}",
            f"{dev.bus}.{dev.address}" if dev.bus is not None else "?",
            dev.chipset,
            dev.product_names or "-",
            _kernel_drivers_for(dev),
        ])
    table = _table(
        ["VID:PID", "BUS.ADDR", "CHIPSET", "PRODUCT", "KERNEL DRIVER"],
        rows,
    )
    return f"wifit3 USB devices ({len(devices)}):\n\n{table}"


async def handle_list_interfaces(args: dict) -> dict:
    return {"isError": False, "text": await asyncio.to_thread(_list_interfaces_sync)}


# ---------------------------------------------------------------------------
# Tool dispatch
# ---------------------------------------------------------------------------
TOOL_HANDLERS = {
    "start_monitor": handle_start_monitor,
    "stop_monitor": handle_stop_monitor,
    "scan_wifi": handle_scan_wifi,
    "capture_handshake": handle_capture_handshake,
    "deauth": handle_deauth,
    "crack_wifi": handle_crack_wifi,
    "list_interfaces": handle_list_interfaces,
    "fake_auth": handle_fake_auth,
    "arp_replay": handle_arp_replay,
    "decrypt_capture": handle_decrypt_capture,
    "create_evil_twin": handle_create_evil_twin,
    "auto_crack_wep": handle_auto_crack_wep,
    "clean_capture": handle_clean_capture,
}


def _call_tool(handler, args: dict) -> dict:
    """Submit an async handler to the daemon loop; turn tool errors into MCP content."""
    try:
        return _run(handler(args), timeout=_tool_timeout(args))
    except KeyError:
        raise
    except ToolError as exc:
        return {"isError": True, "text": str(exc)}
    except Exception as exc:
        log.exception("Tool execution error")
        return {"isError": True, "text": f"Tool failed: {exc}"}


# ---------------------------------------------------------------------------
# JSON-RPC 2.0 helpers
# ---------------------------------------------------------------------------
def make_response(req_id, result: dict) -> dict:
    return {"jsonrpc": "2.0", "id": req_id, "result": result}


def make_error(req_id, code: int, message: str, data=None) -> dict:
    err = {"code": code, "message": message}
    if data is not None:
        err["data"] = data
    return {"jsonrpc": "2.0", "id": req_id, "error": err}


PARSE_ERROR = -32700
INVALID_REQUEST = -32600
METHOD_NOT_FOUND = -32601
INVALID_PARAMS = -32602
INTERNAL_ERROR = -32603


# ---------------------------------------------------------------------------
# MCP request handler
# ---------------------------------------------------------------------------
def handle_request(req: dict) -> dict | None:
    req_id = req.get("id")
    method = req.get("method")
    params = req.get("params") or {}
    is_notification = "id" not in req

    log.debug("<- method=%s id=%s", method, req_id)

    # MCP notifications never get a response, even when the method is unknown.
    if is_notification or str(method).startswith("notifications/"):
        return None

    if method == "initialize":
        requested = params.get("protocolVersion")
        version = requested if requested in SUPPORTED_PROTOCOLS else PROTOCOL_VERSION
        return make_response(req_id, {
            "protocolVersion": version,
            "capabilities": {
                "tools": {"listChanged": False},
            },
            "serverInfo": {
                "name": SERVER_NAME,
                "version": SERVER_VERSION,
            },
            "instructions": (
                "wifit3 USB Wi-Fi auditing tools. start_monitor opens the card, "
                "stop_monitor closes it and rebinds the kernel driver; other hardware "
                "tools open a session implicitly. Requires root. Authorized testing only."
            ),
        })

    if method == "ping":
        return make_response(req_id, {})

    if method == "logging/setLevel":
        return make_response(req_id, {})

    if method == "tools/list":
        return make_response(req_id, {"tools": TOOLS})

    if method == "tools/call":
        tool_name = params.get("name")
        tool_args = params.get("arguments", {})
        if not isinstance(tool_name, str) or not tool_name:
            return make_error(req_id, INVALID_PARAMS, "tools/call requires a string 'name'.")
        if tool_args is None:
            tool_args = {}
        if not isinstance(tool_args, dict):
            return make_error(req_id, INVALID_PARAMS, "'arguments' must be an object.")

        handler = TOOL_HANDLERS.get(tool_name)
        if not handler:
            return make_error(
                req_id,
                INVALID_PARAMS,
                f"Unknown tool: '{tool_name}'",
            )

        try:
            result = _call_tool(handler, tool_args)
            return make_response(req_id, {
                "content": [
                    {"type": "text", "text": result["text"]}
                ],
                "isError": result.get("isError", False),
            })
        except KeyError as exc:
            return make_error(
                req_id,
                INVALID_PARAMS,
                f"Missing required parameter: {exc}",
            )
        except Exception as exc:
            log.exception("Tool dispatch error")
            return make_error(req_id, INTERNAL_ERROR, str(exc))

    return make_error(req_id, METHOD_NOT_FOUND, f"Unknown method: '{method}'")


# ---------------------------------------------------------------------------
# Main stdio loop
# ---------------------------------------------------------------------------
def main() -> None:
    log.info("wifit3 MCP server started (protocol %s)", PROTOCOL_VERSION)

    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue

        try:
            req = json.loads(line)
        except json.JSONDecodeError as exc:
            err = make_error(None, PARSE_ERROR, f"Invalid JSON: {exc}")
            sys.stdout.write(json.dumps(err) + "\n")
            sys.stdout.flush()
            continue

        if not isinstance(req, dict) or "method" not in req:
            err = make_error(
                req.get("id") if isinstance(req, dict) else None,
                INVALID_REQUEST,
                "Invalid request: missing 'method' field.",
            )
            sys.stdout.write(json.dumps(err) + "\n")
            sys.stdout.flush()
            continue

        response = handle_request(req)

        if response is not None:
            sys.stdout.write(json.dumps(response) + "\n")
            sys.stdout.flush()

    log.info("Server shutting down.")


if __name__ == "__main__":
    main()
