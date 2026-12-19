"""Always-on picks (v4 phase 5): queue engine tasks on FRESH surface, unattended.

    python3 -m engine.v4.picker pick [--dry-run]    # daemon: called by `loop tick` when idle
    python3 -m engine.v4.picker list                # what it picked and skipped lately

Operator decisions (2026-11-20 / 12-02): always-on mode works fresh surface only, fully active on
in-scope paying targets; on-demand tasks come first. The feed is state/true_fresh.jsonl (CT-first
hosts, renewals filtered): a host that appeared today is the one nobody has reported yet.

A host is picked only when ALL hold, against live data:
- first seen within V4_FRESH_HOURS (72); not already tasked in the last 30 days;
- in scope AND paying (recon_scope_check.sh, per asset); not explicitly out of scope;
- its program is inside the focus (tools/focus.py) when focus mode is on;
- the program's rules allow automated tools (program_policy mode full, no scanner ban). Programs
  that ban them only ever get operator-started manual tasks;
- not benched (state/ignored.jsonl, unexpired); not a shared-tenant console (uuid label: someone
  else's instance); not corp/intranet infrastructure; it resolves to a public address.
One host per parent domain per run (a burst of pr-NNN previews is one surface, not ten).
Starts only once a live on-demand task has run to an end (the engine's first live run is watched).
Budget: V4_ALWAYS_ON_DAY tasks a day (3), one at a time, each at most V4_ALWAYS_ON_ROUNDS rounds
and V4_ALWAYS_ON_WORKERS workers; the engine's daily worker cap still applies on top. Kill
switch: state/kill/v4_always_on. Every pick and every skip is written to v4/always_on.jsonl.
"""
from __future__ import annotations

import argparse
import ipaddress
import json
import os
import re
import socket
import subprocess
import sys
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

from . import store

REPO = Path(__file__).resolve().parents[2]
STATE = store.BASE / "state"
FEED = STATE / "true_fresh.jsonl"
IGNORED = STATE / "ignored.jsonl"
KILL = STATE / "kill" / "v4_always_on"
LOG = store.V4 / "always_on.jsonl"
SEEN = store.V4 / "always_on_seen.json"   # host -> when it was last judged (re-judged after a day)

FRESH_H = int(os.environ.get("V4_FRESH_HOURS", "72"))
PER_DAY = int(os.environ.get("V4_ALWAYS_ON_DAY", "3"))
ROUNDS = int(os.environ.get("V4_ALWAYS_ON_ROUNDS", "4"))
WORKERS = int(os.environ.get("V4_ALWAYS_ON_WORKERS", "8"))
RETASK_DAYS = 30
GOAL = ("Fresh surface: this host first appeared in certificate transparency in the last few days. "
        "Find what it is, what it exposes before anyone else looks, and prove one impactful, reportable "
        "vulnerability with a benign PoC. Cut it quickly if it is a parked page, a CDN default or a login wall "
        "with nothing behind it.")

UUID_LABEL = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$|^[0-9a-f]{24,}$")
CORP = re.compile(r"(^|\.)(corp|intranet|internal|int)\.", re.I)

sys.path.insert(0, str(REPO / "tools"))
try:
    import focus  # noqa: E402
except ImportError:  # focus mode cannot be read: closed, like the proxy
    focus = None


def utc() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def note(rec: dict) -> None:
    rec.setdefault("at", utc())
    LOG.parent.mkdir(parents=True, exist_ok=True)
    with open(LOG, "a", encoding="utf-8") as f:
        f.write(json.dumps(rec) + "\n")


def fresh_hosts() -> list[dict]:
    cut = (datetime.now(timezone.utc) - timedelta(hours=FRESH_H)).strftime("%Y-%m-%dT%H:%M:%SZ")
    out = {}
    try:
        for line in open(FEED, encoding="utf-8"):
            try:
                r = json.loads(line)
            except ValueError:
                continue
            h = (r.get("host") or "").strip().lower().rstrip(".")
            if h and r.get("external_first_seen", "") >= cut:
                out[h] = r["external_first_seen"]
    except OSError:
        return []
    return [{"host": h, "first_seen": t} for h, t in sorted(out.items(), key=lambda kv: kv[1], reverse=True)]


def benched() -> set[str]:
    now = utc()
    out = set()
    try:
        for line in open(IGNORED, encoding="utf-8"):
            try:
                r = json.loads(line)
            except ValueError:
                continue
            if r.get("host") and (r.get("expires_at") or "9999") > now:
                out.add(r["host"].lower())
    except OSError:
        pass
    return out


def seen_load() -> dict[str, float]:
    try:
        d = json.loads(SEEN.read_text())
    except (OSError, ValueError):
        return {}
    day = time.time() - 86400
    return {h: t for h, t in d.items() if t >= day}


def seen_save(d: dict[str, float]) -> None:
    SEEN.parent.mkdir(parents=True, exist_ok=True)
    tmp = SEEN.with_suffix(".tmp")
    tmp.write_text(json.dumps(d))
    tmp.replace(SEEN)


def tasked() -> set[str]:
    since = time.time() - RETASK_DAYS * 86400
    with store.connect() as c:
        return {r[0] for r in c.execute("SELECT target FROM tasks WHERE created_at>=?", (since,))}


def picks_today() -> int:
    start = datetime.now(timezone.utc).replace(hour=0, minute=0, second=0).timestamp()
    with store.connect() as c:
        return c.execute("SELECT COUNT(*) FROM tasks WHERE mode='always-on' AND created_at>=?", (start,)).fetchone()[0]


def proven() -> bool:
    """Design order: always-on starts only after a live on-demand task (operator-started, on a real
    program) has run to an end. The first live run of the engine is one the operator is watching."""
    with store.connect() as c:
        return bool(c.execute("SELECT 1 FROM tasks WHERE mode='on-demand' AND program NOT LIKE 'lab%' "
                              "AND status IN ('done','cut','needs-you') LIMIT 1").fetchone())


def busy() -> str | None:
    """On-demand first: never queue an always-on task while anything waits or runs."""
    with store.connect() as c:
        n = c.execute("SELECT COUNT(*) FROM tasks WHERE status IN ('queued','running','stopping')").fetchone()[0]
    return f"{n} task(s) queued or running" if n else None


def scope_batch(hosts: list[str]) -> dict[str, dict]:
    if not hosts:
        return {}
    r = subprocess.run(["bash", str(REPO / "scripts" / "recon_scope_check.sh"), "--batch"],
                       input="\n".join(hosts) + "\n", capture_output=True, text=True, timeout=300)
    out = {}
    for line in r.stdout.splitlines():
        try:
            d = json.loads(line)
        except ValueError:
            continue
        if d.get("host"):
            out[d["host"].lower()] = d
    return out


def policy(key: str) -> dict | None:
    try:
        progs = json.loads((STATE / "program_policy.json").read_text()).get("programs", {})
    except (OSError, ValueError):
        return None
    return next((p for pk, p in progs.items() if pk.lower() == key.lower()), None)


def public_address(host: str) -> bool:
    try:
        addrs = {a[4][0] for a in socket.getaddrinfo(host, 443, proto=socket.IPPROTO_TCP)}
    except (socket.gaierror, UnicodeError, OSError):
        return False
    return bool(addrs) and all(ipaddress.ip_address(a.split("%")[0]).is_global for a in addrs)


def why_not(h: str, s: dict, bench: set[str], done: set[str]) -> str | None:
    first = h.split(".")[0]
    if h in done:
        return "already tasked in the last 30 days"
    if h in bench:
        return "benched (ignored.jsonl)"
    if UUID_LABEL.match(first):
        return "shared-tenant console (uuid label): another customer's instance"
    if CORP.search(h):
        return "corp/intranet infrastructure"
    if not s:
        return "scope lookup failed"
    if not s.get("in_scope") or s.get("out_of_scope"):
        return "not in scope"
    if not s.get("pays"):
        return "does not pay for this asset"
    key = f"{s.get('platform')}:{s.get('program')}".lower()
    if focus is None or (focus.enabled() and not focus.allows(key)):
        return f"{key} is outside the focus"
    pol = policy(key)
    if not (pol and pol.get("mode") == "full" and pol.get("scanner_ban") is False):
        return f"{key} rules ban automated tools (operator-started manual tasks only)"
    return None


def pick(dry: bool = False) -> list[str]:
    if KILL.exists():
        return []
    if not dry and not proven():
        return []
    if (STATE / "vpn_down").exists():
        return []
    if busy():
        return []
    if picks_today() >= PER_DAY:
        return []
    cands = fresh_hosts()
    if not cands:
        return []
    bench, done, seen = benched(), tasked(), seen_load()
    cands = [c for c in cands if c["host"] not in seen]   # judged in the last day: wait
    # cheap filters first, scope lookups only for what is left (bounded)
    pre = [c for c in cands if c["host"] not in done and c["host"] not in bench
           and not UUID_LABEL.match(c["host"].split(".")[0]) and not CORP.search(c["host"])][:200]
    scopes = scope_batch([c["host"] for c in pre])
    seen_parent: set[str] = set()
    made: list[str] = []
    for c in cands:
        h = c["host"]
        s = scopes.get(h, {})
        reason = why_not(h, s, bench, done)
        parent = ".".join(h.split(".")[1:])
        if not reason and parent in seen_parent:
            reason = "sibling of a host picked this run (one per parent domain)"
        if not reason and not public_address(h):
            reason = "does not resolve to a public address"
        if reason:
            if reason != "scope lookup failed":
                seen[h] = time.time()
                if not reason.startswith("already tasked"):
                    note({"host": h, "skip": reason, "first_seen": c["first_seen"]})
            continue
        seen_parent.add(parent)
        seen[h] = time.time()
        if dry:
            made.append(h)
            note({"host": h, "would_pick": s.get("program"), "first_seen": c["first_seen"]})
        else:
            tid = store.new_task(s["program"], h, GOAL, mode="always-on")
            store.update_task(tid, max_rounds=ROUNDS, max_workers=WORKERS)
            made.append(tid)
            note({"host": h, "picked": tid, "program": f"{s.get('platform')}:{s.get('program')}",
                  "first_seen": c["first_seen"]})
        break  # one at a time: the next pick waits until this task is done
    if not dry:
        seen_save(seen)
    return made


def recent(n: int = 40) -> list[dict]:
    try:
        lines = open(LOG, encoding="utf-8").read().splitlines()[-n:]
    except OSError:
        return []
    return [json.loads(x) for x in lines if x.strip()]


def main() -> int:
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("pick")
    p.add_argument("--dry-run", action="store_true")
    sub.add_parser("list")
    a = ap.parse_args()
    if a.cmd == "pick":
        print(json.dumps(pick(a.dry_run)))
    else:
        for r in recent():
            print(json.dumps(r))
    return 0


if __name__ == "__main__":
    sys.exit(main())
