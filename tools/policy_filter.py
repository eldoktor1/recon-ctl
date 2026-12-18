#!/usr/bin/env python3
"""Keep only the hosts whose program's rules allow a kind of automated traffic that cannot go
through the egress policy proxy.

    policy_filter.py portscan < hosts.txt > allowed.txt
    policy_filter.py focus    < hosts.txt > allowed.txt   (in scope, paying, in focus)

WHY (2026-12-02): port scanning (naabu SYN packets) and protocol probes on open ports are raw
TCP, so the proxy cannot tag or pace them, and many programs forbid port scanning outright
(Infomaniak: "no port scanning"). These lanes were switched off when the pipeline went active.
With this filter they run, but only on hosts whose program allows automation (policy mode
"full") and whose rules do not ban port scans.

Closed by default: a host out of scope, a program with no policy, a policy built before the
port-scan check existed (no `portscan_ban` field), or a failed scope lookup is dropped.
A one-line summary goes to stderr.
"""
from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import focus  # noqa: E402  (tools/focus.py)

BASE = Path(os.environ.get("BASE_DIR", os.path.expanduser("~/recon")))
REPO = Path(__file__).resolve().parent.parent
POLICY = BASE / "state" / "program_policy.json"
SCOPE = REPO / "scripts" / "recon_scope_check.sh"


def allowed(kind: str, pol: dict | None) -> bool:
    if kind == "focus":
        return True  # in scope + paying + in focus is checked by the caller
    if not pol:
        return False
    if kind == "portscan":
        return pol.get("mode") == "full" and pol.get("portscan_ban") is False
    return False


def main(argv: list[str]) -> int:
    kind = argv[0] if argv else ""
    if kind not in ("portscan", "focus"):
        print(__doc__, file=sys.stderr)
        return 2
    hosts = [h.strip().lower() for h in sys.stdin if h.strip()]
    if not hosts:
        return 0
    try:
        policy = json.loads(POLICY.read_text()).get("programs", {})
        r = subprocess.run(["bash", str(SCOPE), "--batch"], input="\n".join(hosts) + "\n",
                           capture_output=True, text=True, timeout=300)
        rows = [json.loads(line) for line in r.stdout.splitlines() if line.strip()]
    except (OSError, ValueError, subprocess.TimeoutExpired) as e:
        print(f"[policy_filter] {kind}: lookup failed, passing nothing ({e})", file=sys.stderr)
        return 0
    kept = 0
    for row in rows:
        if not (row.get("in_scope") and not row.get("out_of_scope") and row.get("pays")):
            continue
        key = f"{row.get('platform')}:{row.get('program')}"
        if focus.allows(key) and allowed(kind, policy.get(key)):
            print(row["host"])
            kept += 1
    print(f"[policy_filter] {kind}: {kept}/{len(hosts)} host(s) allowed by their program's rules", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
