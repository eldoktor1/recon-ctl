"""Minimal stdio MCP server: the engine worker's ONLY tool (docs/design_v4_engine.md, item 6).

The worker runs `claude -p --tools ""` (no host shell, no file access) with this as its sole
MCP server. `run` executes one command inside the task's --network none container; every call
is streamed to the task's reasoning stream and counted against V4_MAX_CALLS.

    python3 -m engine.v4.mcp_sandbox        (env: V4_TASK, V4_INTENT, V4_MAX_CALLS)
"""
from __future__ import annotations

import json
import os
import sys

from . import sandbox, store

TASK = os.environ.get("V4_TASK", "")
INTENT = os.environ.get("V4_INTENT", "")
MAX_CALLS = int(os.environ.get("V4_MAX_CALLS", "40"))
MANUAL = os.environ.get("V4_PROFILE") == "manual"
FULL_DESC = ("Run one bash command inside this task's sandbox (Debian, tools on PATH: curl httpx nuclei "
             "katana ffuf jsluice dalfox sourcemapper gau tlsx fingerprintx interactsh-client jq python3; "
             "wordlists in /seclists; nuclei templates in ~/nuclei-templates). Working dir /work persists "
             "for the task. Network goes ONLY through the engine proxy ($PROXY): this program's in-scope hosts "
             "are allowed, tagged and rate-limited; anything else fails. Go tools need the proxy passed explicitly "
             "(httpx -http-proxy \"$PROXY\", nuclei/katana -proxy \"$PROXY\", ffuf -x \"$PROXY\", "
             "dalfox --proxy \"$PROXY\"). Output is capped at ~24k chars.")
MANUAL_DESC = ("Run one bash command inside this task's sandbox (Debian; curl jq python3 jsluice unfurl qsreplace "
               "sourcemapper on PATH). This program's rules ban automated scanners, so scanners and fuzzers are "
               "not installed: send hand-crafted requests, one idea at a time. The proxy paces this program to "
               "about one request a second and stops the task at its request budget (429). Working dir /work "
               "persists for the task. Network goes ONLY through the engine proxy ($PROXY), to this program's "
               "in-scope hosts. Output is capped at ~24k chars.")
TOOL = {
    "name": "run",
    "description": MANUAL_DESC if MANUAL else FULL_DESC,
    "inputSchema": {"type": "object", "properties": {
        "cmd": {"type": "string", "description": "bash command"},
        "timeout": {"type": "integer", "description": "seconds, default 300, max 900"},
        "why": {"type": "string", "description": "one line: what this command is meant to show"}},
        "required": ["cmd"]},
}
calls = 0


def reply(mid, result=None, error=None):
    msg = {"jsonrpc": "2.0", "id": mid}
    if error:
        msg["error"] = error
    else:
        msg["result"] = result
    sys.stdout.write(json.dumps(msg) + "\n")
    sys.stdout.flush()


def handle(req: dict) -> None:
    global calls
    method, mid = req.get("method"), req.get("id")
    if method == "initialize":
        reply(mid, {"protocolVersion": req.get("params", {}).get("protocolVersion", "2025-06-18"),
                    "capabilities": {"tools": {}}, "serverInfo": {"name": "sandbox", "version": "1"}})
    elif method == "tools/list":
        reply(mid, {"tools": [TOOL]})
    elif method == "tools/call":
        p = req.get("params") or {}
        args = p.get("arguments") or {}
        if p.get("name") != "run":
            return reply(mid, {"content": [{"type": "text", "text": "unknown tool"}], "isError": True})
        calls += 1
        if calls > MAX_CALLS:
            return reply(mid, {"content": [{"type": "text", "text": f"call budget ({MAX_CALLS}) spent: stop and write your result now."}], "isError": True})
        cmd = str(args.get("cmd") or "")
        store.stream(TASK, "tool", intent=INTENT, cmd=cmd[:2000], why=str(args.get("why") or "")[:300], n=calls)
        rc, out = sandbox.run(TASK, cmd, int(args.get("timeout") or 300), intent=INTENT)
        store.stream(TASK, "result", intent=INTENT, rc=rc, out=out[:1500], n=calls)
        reply(mid, {"content": [{"type": "text", "text": out}], "isError": False})
    elif mid is not None:
        reply(mid, error={"code": -32601, "message": f"method not found: {method}"})


def main() -> None:
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        try:
            handle(json.loads(line))
        except Exception as e:  # noqa: BLE001  never kill the session over one bad call
            sys.stderr.write(f"mcp_sandbox: {e}\n")


if __name__ == "__main__":
    main()
