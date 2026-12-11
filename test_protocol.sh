#!/usr/bin/env bash
# Protocol-only test: no USB open, no sysfs unbind, no frame TX.
set -euo pipefail

PY="${PYTHON:-/opt/wifit3/.venv/bin/python}"
SERVER="${WIFIT3_MCP_SERVER:-/opt/wifit3-mcp/wifit3_mcp.py}"

if [[ ! -x "$PY" ]]; then
  echo "Python not found: $PY" >&2
  exit 1
fi
if [[ ! -f "$SERVER" ]]; then
  echo "Server not found: $SERVER" >&2
  exit 1
fi

RESPONSES="$({
  printf '%s\n' '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"protocol-test","version":"1.0"}}}'
  printf '%s\n' '{"jsonrpc":"2.0","method":"notifications/initialized"}'
  printf '%s\n' '{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":99}}'
  printf '%s\n' '{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}'
  printf '%s\n' '{"jsonrpc":"2.0","id":3,"method":"ping","params":{}}'
  printf '%s\n' '{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"__unknown_tool__","arguments":{}}}'
  printf '%s\n' '{"jsonrpc":"2.0","id":5,"method":"logging/setLevel","params":{"level":"warning"}}'
} | "$PY" "$SERVER" 2>/dev/null)"

printf '%s\n' "$RESPONSES"

RESPONSES="$RESPONSES" "$PY" - <<'PY'
import json
import os
import sys

lines = [line for line in os.environ["RESPONSES"].splitlines() if line.strip()]
if len(lines) != 5:
    print(f"FAIL: expected 5 responses (notifications are silent), got {len(lines)}", file=sys.stderr)
    sys.exit(1)

responses = {}
for line in lines:
    try:
        msg = json.loads(line)
    except json.JSONDecodeError as exc:
        print(f"FAIL: invalid JSON response: {exc}: {line!r}", file=sys.stderr)
        sys.exit(1)
    responses[msg.get("id")] = msg

expected_tools = {
    "start_monitor", "stop_monitor", "scan_wifi", "capture_handshake",
    "deauth", "crack_wifi", "list_interfaces", "fake_auth", "arp_replay",
    "decrypt_capture", "create_evil_twin", "auto_crack_wep", "clean_capture",
}

init = responses.get(1)
if not init or "result" not in init:
    print("FAIL: missing initialize response", file=sys.stderr)
    sys.exit(1)
if init["result"].get("protocolVersion") != "2025-03-26":
    print(f"FAIL: version not negotiated, got {init['result'].get('protocolVersion')!r}", file=sys.stderr)
    sys.exit(1)
if init["result"].get("capabilities", {}).get("tools") is None:
    print("FAIL: initialize did not advertise the tools capability", file=sys.stderr)
    sys.exit(1)

listed = responses.get(2)
if not listed or "result" not in listed:
    print("FAIL: missing tools/list response", file=sys.stderr)
    sys.exit(1)
tools = listed["result"].get("tools", [])
names = {tool.get("name") for tool in tools}
if len(tools) != 13:
    print(f"FAIL: expected 13 tools, got {len(tools)}", file=sys.stderr)
    sys.exit(1)
if names != expected_tools:
    print(f"FAIL: tool names differ: missing={expected_tools - names} extra={names - expected_tools}", file=sys.stderr)
    sys.exit(1)
for tool in tools:
    schema = tool.get("inputSchema")
    if not isinstance(schema, dict) or schema.get("type") != "object":
        print(f"FAIL: bad inputSchema for {tool.get('name')}", file=sys.stderr)
        sys.exit(1)

ping = responses.get(3)
if not ping or ping.get("result") != {}:
    print("FAIL: ping response is not {}", file=sys.stderr)
    sys.exit(1)

unknown = responses.get(4)
if not unknown or "error" not in unknown:
    print("FAIL: unknown tool did not return a JSON-RPC error", file=sys.stderr)
    sys.exit(1)
if unknown["error"].get("code") != -32602:
    print(f"FAIL: unknown tool code={unknown['error'].get('code')!r}", file=sys.stderr)
    sys.exit(1)

setlevel = responses.get(5)
if not setlevel or setlevel.get("result") != {}:
    print("FAIL: logging/setLevel was not answered with {}", file=sys.stderr)
    sys.exit(1)

print("PASS: initialize negotiates 2025-03-26 and advertises tools")
print("PASS: notifications (initialized, cancelled) produce no response")
print("PASS: tools/list has 13 tools with object input schemas")
print("PASS: ping")
print("PASS: unknown tool -> JSON-RPC error -32602")
print("PASS: logging/setLevel -> {}")
PY
