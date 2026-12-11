#!/usr/bin/env python3
"""Command-line front-end for the wifit3 MCP server.

Two ways to call a tool:

  wifit3-mcp scan_wifi wlan0 10              # tool name + positional args
  wifit3-mcp deauth --bssid AA:BB:CC:DD:EE:FF --count 5
  wifit3-mcp "scan for wifi for 10 seconds"   # simple natural language

Every invocation spawns the stdio server, runs one tool, then shuts it down
(a hardware tool is followed by stop_monitor so the kernel driver is rebound).
That makes each call one-shot: state does not persist between invocations.
"""

from __future__ import annotations

import json
import os
import random
import re
import select
import shlex
import subprocess
import sys
import time

SERVER = os.environ.get("WIFIT3_MCP_SERVER", "/opt/wifit3-mcp/wifit3_mcp.py")
PYTHON = os.environ.get("WIFIT3_MCP_PYTHON", sys.executable)

MAC_RE = re.compile(r"\b(?:[0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}\b")
PATH_RE = re.compile(r"/\S+\.(?:pcap|cap|pcapng|22000|hc22000|txt)\b")
SECONDS_RE = re.compile(r"\b(\d+)\s*(?:s|secs?|seconds?)\b", re.I)
CHANNEL_RE = re.compile(r"\b(?:channel|ch)\.?\s*(\d{1,3})\b", re.I)
COUNT_RE = re.compile(r"\b(\d+)\s*(?:times|packets|frames|deauths?)\b", re.I)

# field -> (kind, required, flags)
SPECS = {
    "start_monitor": {"interface": ("str", True, ["--interface", "-i"])},
    "stop_monitor": {"interface": ("str", True, ["--interface", "-i"])},
    "scan_wifi": {
        "interface": ("str", True, ["--interface", "-i"]),
        "timeout": ("int", False, ["--timeout", "-t"]),
    },
    "capture_handshake": {
        "interface": ("str", True, ["--interface", "-i"]),
        "bssid": ("str", True, ["--bssid", "-b"]),
        "channel": ("int", True, ["--channel", "-c"]),
        "output_file": ("str", True, ["--output", "-o"]),
        "timeout": ("int", False, ["--timeout", "-t"]),
    },
    "deauth": {
        "interface": ("str", True, ["--interface", "-i"]),
        "bssid": ("str", True, ["--bssid", "-b"]),
        "count": ("int", False, ["--count", "-n"]),
        "client": ("str", False, ["--client"]),
    },
    "crack_wifi": {
        "capture_file": ("str", True, ["--capture", "--file", "-f"]),
        "wordlist": ("str", True, ["--wordlist", "-w"]),
    },
    "list_interfaces": {},
    "fake_auth": {
        "interface": ("str", True, ["--interface", "-i"]),
        "bssid": ("str", True, ["--bssid", "-b"]),
        "source_mac": ("str", True, ["--source-mac", "--source"]),
        "reassoc_delay": ("int", False, ["--reassoc-delay"]),
    },
    "arp_replay": {
        "interface": ("str", True, ["--interface", "-i"]),
        "bssid": ("str", True, ["--bssid", "-b"]),
        "source_mac": ("str", False, ["--source-mac", "--source"]),
        "timeout": ("int", False, ["--timeout", "-t"]),
    },
    "decrypt_capture": {
        "capture_file": ("str", True, ["--capture", "--file", "-f"]),
        "key": ("str", True, ["--key", "-k"]),
        "essid": ("str", False, ["--essid", "--ssid", "-e"]),
        "is_wep": ("bool", False, ["--is-wep"]),
    },
    "create_evil_twin": {
        "interface": ("str", True, ["--interface", "-i"]),
        "essid": ("str", True, ["--essid", "--ssid", "-e"]),
        "channel": ("int", True, ["--channel", "-c"]),
        "bssid": ("str", False, ["--bssid", "-b"]),
        "timeout": ("int", False, ["--timeout", "-t"]),
    },
    "auto_crack_wep": {
        "interface": ("str", True, ["--interface", "-i"]),
        "bssid": ("str", False, ["--bssid", "-b"]),
        "timeout": ("int", False, ["--timeout", "-t"]),
    },
    "clean_capture": {
        "input_file": ("str", True, ["--input", "-f"]),
        "output_file": ("str", True, ["--output", "-o"]),
    },
}

# Hardware tools auto-open a session; the CLI closes it again afterwards.
NO_SESSION = {"list_interfaces", "crack_wifi", "decrypt_capture", "clean_capture"}

HELP = """\
wifit3-mcp - one-shot command line for the wifit3 MCP server

  wifit3-mcp <tool> [--flag value ...] [positional ...]
  wifit3-mcp "<plain english request>"
  wifit3-mcp chain "cmd1" "cmd2" ...   run several steps in one session
  wifit3-mcp chain --file steps.txt    one command per line (# comments ok)
  wifit3-mcp session                   interactive multi-step shell (stdin)
  wifit3-mcp tools            list the 13 tools
  wifit3-mcp help

Tools:
  list_interfaces                      start_monitor <iface>
  stop_monitor <iface>                 scan_wifi <iface> [seconds]
  capture_handshake <iface> <bssid> <channel> <out> [seconds]
  deauth <iface> <bssid> [count] [--client MAC]
  crack_wifi <capture> <wordlist>      fake_auth <iface> <bssid> <source_mac>
  arp_replay <iface> <bssid> [seconds] auto_crack_wep <iface> [--bssid MAC]
  create_evil_twin <iface> <essid> <channel> [seconds]
  decrypt_capture <capture> <key> [--essid NAME] [--is-wep]
  clean_capture <input> <output>

Examples:
  wifit3-mcp list
  wifit3-mcp "scan for wifi for 10 seconds"
  wifit3-mcp deauth --bssid AA:BB:CC:DD:EE:FF --count 5
  wifit3-mcp "capture handshake AA:BB:CC:DD:EE:FF channel 6 for 60 seconds"
  wifit3-mcp crack /root/captures/cap.pcap /root/wordlist.txt
  wifit3-mcp "crack /root/captures/cap.22000 with /root/wordlist.txt"
  wifit3-mcp "evil twin for 'ExampleNet' on channel 6 for 30 seconds"

Each call is one shot: the card is opened, the tool runs, the session closes and
the kernel driver is rebound. wifit3 needs root for USB + sysfs.
"""

MISSING = object()


def _coerce(kind: str, raw):
    if raw is MISSING:
        return MISSING
    if kind == "int":
        try:
            return int(raw)
        except (TypeError, ValueError):
            raise SystemExit(f"expected an integer, got {raw!r}")
    if kind == "bool":
        if isinstance(raw, bool):
            return raw
        return str(raw).strip().lower() in {"1", "yes", "true", "on"}
    return str(raw)


def parse_direct(tool: str, argv: list[str]) -> dict:
    spec = SPECS[tool]
    flags = {}
    for field, (_kind, _req, names) in spec.items():
        for name in names:
            flags[name] = field
    values = {}
    positionals = []
    i = 0
    while i < len(argv):
        tok = argv[i]
        if tok.startswith("--") or (tok.startswith("-") and len(tok) == 2):
            field = flags.get(tok) or flags.get("--" + tok.lstrip("-"))
            if field is None:
                raise SystemExit(f"unknown flag {tok!r} for {tool}")
            kind = spec[field][0]
            if kind == "bool":
                values[field] = True
                i += 1
                continue
            if i + 1 >= len(argv):
                raise SystemExit(f"{tok} needs a value")
            values[field] = _coerce(kind, argv[i + 1])
            i += 2
            continue
        positionals.append(tok)
        i += 1

    order = [f for f in spec]
    for value, field in zip(positionals, [f for f in order if f not in values]):
        values[field] = _coerce(spec[field][0], value)

    # The server addresses cards by USB device, not by kernel interface name;
    # the field exists only for aircrack-mcp schema compatibility.
    if "interface" in spec and "interface" not in values:
        values["interface"] = "wlan0"

    missing = [f for f, (_k, req, _n) in spec.items() if req and f not in values]
    if missing:
        raise SystemExit(
            f"{tool}: missing {', '.join(missing)}\n\nwifit3-mcp help"
        )
    return values


def _macs(text: str) -> list[str]:
    return [m.lower() for m in MAC_RE.findall(text)]


def _paths(text: str) -> list[str]:
    return PATH_RE.findall(text)


def _seconds(text: str):
    m = SECONDS_RE.search(text)
    return int(m.group(1)) if m else None


def _channel(text: str):
    m = CHANNEL_RE.search(text)
    return int(m.group(1)) if m else None


def _quoted(text: str):
    m = re.search(r'"([^"]+)"|\'([^\']+)\'', text)
    if not m:
        return None
    return m.group(1) or m.group(2)


def _random_local_mac() -> str:
    return "02:%02x:%02x:%02x:%02x:%02x" % tuple(random.randrange(256) for _ in range(5))


def parse_natural(text: str) -> tuple[str, dict]:
    low = text.lower()
    macs = _macs(text)
    paths = _paths(text)

    def tool_for() -> str:
        if re.search(r"\b(list|show|enumerate)\b.*\b(interface|card|adapter|device)", low) or low.strip() in {"list", "ls"}:
            return "list_interfaces"
        if "stop" in low and ("monitor" in low or "session" in low):
            return "stop_monitor"
        if "start" in low and "monitor" in low:
            return "start_monitor"
        if "auto" in low and "wep" in low:
            return "auto_crack_wep"
        if ("evil" in low and "twin" in low) or "fake ap" in low:
            return "create_evil_twin"
        if "fake auth" in low or "fake authentication" in low:
            return "fake_auth"
        if "arp" in low and "replay" in low:
            return "arp_replay"
        if "deauth" in low or "de-auth" in low or "disconnect" in low:
            return "deauth"
        if "capture" in low or "handshake" in low:
            return "capture_handshake"
        if "decrypt" in low:
            return "decrypt_capture"
        if "clean" in low:
            return "clean_capture"
        if "crack" in low and "wep" in low:
            return "auto_crack_wep"
        if "crack" in low:
            return "crack_wifi"
        if "scan" in low or "survey" in low or "look for" in low:
            return "scan_wifi"
        raise SystemExit(
            "could not tell which tool you meant.\n\nwifit3-mcp help"
        )

    tool = tool_for()
    args: dict = {}

    def client_mac():
        m = re.search(r"client\s+(" + MAC_RE.pattern + r")", text, re.I)
        return m.group(1).lower() if m else None

    def source_mac():
        m = re.search(r"source(?:\s+mac)?\s+(" + MAC_RE.pattern + r")", text, re.I)
        return m.group(1).lower() if m else None

    if tool == "list_interfaces":
        return tool, {}

    if tool in {"start_monitor", "stop_monitor", "scan_wifi", "auto_crack_wep", "arp_replay",
                "fake_auth", "deauth", "capture_handshake", "create_evil_twin"}:
        args["interface"] = "wlan0"

    if tool in {"scan_wifi", "arp_replay", "capture_handshake", "create_evil_twin", "auto_crack_wep"}:
        secs = _seconds(text)
        if secs is not None:
            args["timeout"] = secs

    if tool in {"deauth", "capture_handshake", "fake_auth", "arp_replay"}:
        if not macs:
            raise SystemExit(f"{tool}: no BSSID found in the request")
        args["bssid"] = macs[0]
    elif tool in {"create_evil_twin", "auto_crack_wep"} and macs:
        args["bssid"] = macs[0]

    if tool == "deauth":
        count = COUNT_RE.search(text)
        if count:
            args["count"] = int(count.group(1))
        cm = client_mac()
        if cm:
            args["client"] = cm

    if tool == "capture_handshake":
        ch = _channel(text)
        if ch is None:
            raise SystemExit("capture_handshake: say which channel, e.g. 'channel 6'")
        args["channel"] = ch
        out = next((p for p in paths if p.endswith((".pcap", ".cap", ".pcapng"))), None)
        if out is None:
            out = f"/tmp/wifit3-{args['bssid'].replace(':', '')}.pcap"
        args["output_file"] = out

    if tool == "create_evil_twin":
        ch = _channel(text)
        if ch is None:
            raise SystemExit("create_evil_twin: say which channel, e.g. 'channel 6'")
        args["channel"] = ch
        essid = _quoted(text)
        if essid is None:
            m = re.search(r"(?:ssid|essid|named)\s+([^\s,]+)", text, re.I)
            essid = m.group(1) if m else None
        if essid is None:
            raise SystemExit("create_evil_twin: name the SSID, e.g. 'for \"ExampleNet\"'")
        args["essid"] = essid

    if tool == "fake_auth":
        src = source_mac()
        if src is None:
            src = _random_local_mac()
            print(f"wifit3-mcp: no source MAC given, using {src}", file=sys.stderr)
        args["source_mac"] = src

    if tool == "crack_wifi":
        captures = [p for p in paths if p.endswith((".pcap", ".cap", ".pcapng", ".22000", ".hc22000"))]
        wordlists = [p for p in paths if p.endswith(".txt")]
        if not captures:
            raise SystemExit("crack_wifi: no capture path found (use /path/file.pcap or .22000)")
        if not wordlists:
            m = re.search(r"(?:with|using)\s+(/\S+)", text)
            if m:
                wordlists = [m.group(1)]
        if not wordlists:
            raise SystemExit("crack_wifi: no wordlist path found (add /path/wordlist.txt or 'with ...')")
        args["capture_file"] = captures[0]
        args["wordlist"] = wordlists[0]

    if tool == "decrypt_capture":
        if not paths:
            raise SystemExit("decrypt_capture: no capture path found")
        args["capture_file"] = paths[0]
        m = re.search(r"(?:key|passphrase)\s+(\S+)", text, re.I)
        if not m:
            raise SystemExit("decrypt_capture: say the key, e.g. 'key hunter2'")
        args["key"] = m.group(1)
        essid = _quoted(text)
        if essid:
            args["essid"] = essid
        if "wep" in low:
            args["is_wep"] = True

    if tool == "clean_capture":
        if len(paths) < 2:
            raise SystemExit("clean_capture: give an input and an output path")
        args["input_file"] = paths[0]
        args["output_file"] = paths[1]

    missing = [f for f, (_k, req, _n) in SPECS[tool].items() if req and f not in args]
    if missing:
        raise SystemExit(f"{tool}: missing {', '.join(missing)}")
    return tool, args


def _read_response(proc: subprocess.Popen, want_id: int, timeout: float | None) -> dict:
    deadline = None if timeout is None else time.monotonic() + timeout
    while True:
        if proc.poll() is not None:
            raise SystemExit(f"wifit3-mcp: server exited (code {proc.returncode})")
        wait = 1.0 if deadline is None else min(1.0, max(0.0, deadline - time.monotonic()))
        ready, _, _ = select.select([proc.stdout], [], [], wait)
        if not ready:
            if deadline is not None and time.monotonic() >= deadline:
                proc.kill()
                raise SystemExit("wifit3-mcp: timed out waiting for the server")
            continue
        line = proc.stdout.readline()
        if not line:
            raise SystemExit("wifit3-mcp: server closed stdout")
        try:
            msg = json.loads(line)
        except json.JSONDecodeError:
            continue
        if msg.get("id") == want_id:
            return msg


class McpSession:
    """One server process, many tool calls. Session state (USB claim, channel) persists."""

    def __init__(self, verbose: bool = False):
        self.verbose = verbose
        self._id = 0
        self.proc = subprocess.Popen(
            [PYTHON, SERVER],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=sys.stderr if verbose else subprocess.DEVNULL,
            text=True,
            bufsize=1,
        )

    def _send(self, method: str, params: dict | None = None) -> int:
        self._id += 1
        msg = {"jsonrpc": "2.0", "id": self._id, "method": method}
        if params is not None:
            msg["params"] = params
        self.proc.stdin.write(json.dumps(msg) + "\n")
        self.proc.stdin.flush()
        return self._id

    def initialize(self) -> None:
        rid = self._send("initialize", {
            "protocolVersion": "2025-03-26",
            "capabilities": {},
            "clientInfo": {"name": "wifit3-cli", "version": "1.1"},
        })
        self._send("notifications/initialized")
        _read_response(self.proc, rid, 30)

    def call(self, tool: str, args: dict, timeout: float | None = None) -> tuple[str, bool]:
        rid = self._send("tools/call", {"name": tool, "arguments": args})
        msg = _read_response(self.proc, rid, timeout)
        if "error" in msg:
            return f"error: {msg['error'].get('message', msg['error'])}", True
        result = msg.get("result", {})
        text = "\n".join(
            block.get("text", "")
            for block in result.get("content", [])
            if block.get("type") == "text"
        )
        return text, bool(result.get("isError"))

    def stop_session(self) -> None:
        try:
            self.call("stop_monitor", {"interface": "wlan0"}, 30)
            if self.verbose:
                print("wifit3-mcp: session closed, kernel driver rebound", file=sys.stderr)
        except SystemExit:
            pass

    def close(self) -> None:
        try:
            self.proc.stdin.close()
        except OSError:
            pass
        try:
            self.proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            self.proc.kill()

    def __enter__(self) -> "McpSession":
        self.initialize()
        return self

    def __exit__(self, *_exc) -> None:
        self.close()


def parse_command(text: str) -> tuple[str, dict]:
    """Tool-name syntax or a plain-English sentence."""
    parts = shlex.split(text)
    if not parts:
        raise SystemExit("empty command")
    if parts[0] in SPECS:
        return parts[0], parse_direct(parts[0], parts[1:])
    return parse_natural(text)


def _needs_session(tool: str) -> bool:
    return tool not in NO_SESSION and tool != "stop_monitor"


def call_tool(tool: str, args: dict, verbose: bool) -> int:
    with McpSession(verbose) as session:
        text, is_error = session.call(tool, args)
        if text:
            print(text)
        if _needs_session(tool):
            session.stop_session()
        return 1 if is_error else 0


def run_chain(commands: list[str], verbose: bool, keep_going: bool) -> int:
    """Run several commands against one server process, then close the session."""
    rc = 0
    with McpSession(verbose) as session:
        for command in commands:
            command = command.strip()
            if not command:
                continue
            tool, args = parse_command(command)
            if verbose:
                print(f"wifit3-mcp: {tool} {json.dumps(args)}", file=sys.stderr)
            try:
                text, is_error = session.call(tool, args)
            except SystemExit as exc:
                print(str(exc), file=sys.stderr)
                rc = 1
                if not keep_going:
                    break
                continue
            if text:
                print(text)
                if len(commands) > 1:
                    print()
            if is_error:
                rc = 1
                if not keep_going:
                    break
        session.stop_session()
    return rc


def run_session(verbose: bool) -> int:
    """Interactive (or piped) multi-step shell sharing one server process."""
    rc = 0
    interactive = sys.stdin.isatty()
    with McpSession(verbose) as session:
        while True:
            try:
                line = input("wifit3> ") if interactive else sys.stdin.readline()
            except (EOFError, KeyboardInterrupt):
                print()
                break
            if line is None or line == "":
                break
            line = line.strip()
            if not line:
                continue
            if line in {"quit", "exit", "q"}:
                break
            if line in {"help", "?"}:
                print(HELP)
                continue
            if line == "tools":
                print("  " + "\n  ".join(sorted(SPECS)))
                continue
            try:
                tool, args = parse_command(line)
            except SystemExit as exc:
                print(str(exc), file=sys.stderr)
                continue
            if verbose:
                print(f"wifit3-mcp: {tool} {json.dumps(args)}", file=sys.stderr)
            try:
                text, is_error = session.call(tool, args)
            except SystemExit as exc:
                print(str(exc), file=sys.stderr)
                rc = 1
                break
            if text:
                print(text)
            if is_error:
                rc = 1
        session.stop_session()
    return rc


def list_tools() -> int:
    proc = subprocess.Popen(
        [PYTHON, SERVER], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL, text=True, bufsize=1,
    )
    try:
        proc.stdin.write(json.dumps({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}}) + "\n")
        proc.stdin.flush()
        _read_response(proc, 1, 30)
        proc.stdin.write(json.dumps({"jsonrpc": "2.0", "id": 2, "method": "tools/list"}) + "\n")
        proc.stdin.flush()
        msg = _read_response(proc, 2, 30)
        for tool in msg.get("result", {}).get("tools", []):
            summary = tool.get("description", "").split(". ")[0].rstrip(".")
            print(f"{tool['name']:20s} {summary}.")
        return 0
    finally:
        try:
            proc.stdin.close()
        except OSError:
            pass
        proc.wait(timeout=5)


def main(argv: list[str]) -> int:
    if not argv or argv[0] in {"help", "-h", "--help"}:
        print(HELP)
        return 0

    verbose = "-v" in argv
    dry_run = "--dry-run" in argv
    keep_going = "--keep-going" in argv
    argv = [a for a in argv if a not in {"-v", "--dry-run", "--keep-going"}]

    if not argv:
        print(HELP)
        return 0

    if argv[0] in {"tools", "--tools", "list-tools"}:
        return list_tools()

    if argv[0] in {"chain", "batch"}:
        rest = argv[1:]
        commands: list[str] = []
        if "--file" in rest:
            idx = rest.index("--file")
            if idx + 1 >= len(rest):
                raise SystemExit("--file needs a path")
            script = rest[idx + 1]
            del rest[idx:idx + 2]
            with open(script, "r", encoding="utf-8") as handle:
                commands = [
                    line.strip() for line in handle
                    if line.strip() and not line.lstrip().startswith("#")
                ]
        commands.extend(rest)
        if not commands:
            raise SystemExit("chain needs at least one command (or --file script)")
        if dry_run:
            for command in commands:
                tool, args = parse_command(command)
                print(json.dumps({"tool": tool, "arguments": args}))
            return 0
        return run_chain(commands, verbose, keep_going)

    if argv[0] in {"session", "repl", "shell"}:
        if dry_run:
            print(json.dumps({"mode": "session", "reads": "stdin"}))
            return 0
        return run_session(verbose)

    if argv[0] in SPECS:
        tool = argv[0]
        args = parse_direct(tool, argv[1:])
    else:
        tool, args = parse_natural(" ".join(argv))

    if dry_run:
        print(json.dumps({"tool": tool, "arguments": args}))
        return 0
    if verbose:
        print(f"wifit3-mcp: {tool} {json.dumps(args)}", file=sys.stderr)
    return call_tool(tool, args, verbose)


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
