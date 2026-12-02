#!/usr/bin/env python3
"""The one Discord channel: a finding judged REAL, posted once. Nothing else posts.

Operator 2026-12-02: a new Discord server with one channel and one webhook, for "absolutely what
I need to see, a confirmed finding or vuln". Every other Discord path (raw lane hits, #ops machine
state, digests) is silenced at the choke point in scripts/recon_net.sh (discord_hook), so this
module is the only thing that posts.

Gate: ai_verdict = 'real' (the consensus verdict the reporter already hard-gates on) and the
finding is still live (state confirmed or reported). A lane hit, a lead, a needs-human or an FP
never posts.

Webhook  ~/recon/state/discord/findings   one line, chmod 600
Ledger   ~/recon/state/discord/findings_sent.jsonl   one row per finding posted, so each posts once.
         On first use every finding that is ALREADY real is written as a silent baseline row, so
         the channel starts empty instead of replaying June.

CLI
  notify_finding.py <id>     post one finding if it passes the gate
  notify_finding.py --sweep  post every real finding not yet posted (backstop for a missed hook)
  notify_finding.py --test   post a one-line test message
Exit 0 when nothing failed, 1 when a post failed or the webhook is missing.
"""
from __future__ import annotations

import json
import os
import sqlite3
import sys
import time
import urllib.error
import urllib.request
from contextlib import closing
from datetime import datetime, timezone
from pathlib import Path

BASE = Path(os.environ.get("RECON_BASE", os.path.expanduser("~/recon")))
DB = Path(os.environ.get("V3_DB", str(BASE / "v3" / "findings.db")))
DISCORD_DIR = Path(os.environ.get("RECON_DISCORD_DIR", str(BASE / "state" / "discord")))
HOOK_FILE = DISCORD_DIR / "findings"
LEDGER = DISCORD_DIR / "findings_sent.jsonl"
UI_URL = os.environ.get("RECON_UI_URL", "http://127.0.0.1:8787")
LIVE_STATES = ("confirmed", "reported")
# Discord sits behind Cloudflare, which 403s Python's default urllib User-Agent.
UA = "recon-ctl-notifier/1.0"


def _now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _hook() -> str | None:
    try:
        h = HOOK_FILE.read_text().strip()
    except OSError:
        return None
    return h or None


def _sent() -> set[int]:
    out: set[int] = set()
    try:
        for line in LEDGER.read_text().splitlines():
            try:
                out.add(int(json.loads(line)["id"]))
            except (ValueError, KeyError, TypeError):
                continue
    except OSError:
        pass
    return out


def _mark(fid: int, baseline: bool = False) -> None:
    LEDGER.parent.mkdir(parents=True, exist_ok=True)
    with LEDGER.open("a") as f:
        f.write(json.dumps({"id": fid, "at": _now(), "baseline": baseline}) + "\n")


def _conn() -> sqlite3.Connection:
    c = sqlite3.connect(f"file:{DB}?mode=ro", uri=True, timeout=10)
    c.row_factory = sqlite3.Row
    return c


def _ensure_baseline(c: sqlite3.Connection, exclude: int | None = None) -> None:
    """First use only: record every already-real finding as seen, except `exclude` (the one
    whose fresh verdict triggered this call, which must still post)."""
    if LEDGER.exists():
        return
    rows = c.execute("SELECT id FROM findings WHERE ai_verdict='real'").fetchall()
    LEDGER.parent.mkdir(parents=True, exist_ok=True)
    LEDGER.touch()
    for r in rows:
        if int(r["id"]) != exclude:
            _mark(int(r["id"]), baseline=True)


def _severity(score: int) -> str:
    return ("CRITICAL" if score >= 18 else "HIGH" if score >= 14
            else "MEDIUM" if score >= 10 else "LOW")


def _impact(r: sqlite3.Row) -> str:
    for raw in (r["ai_report"], r["evidence"]):
        try:
            d = json.loads(raw) if raw else {}
        except ValueError:
            d = {}
        if isinstance(d, dict):
            for k in ("title", "impact"):
                if isinstance(d.get(k), str) and d[k].strip():
                    return d[k].strip()
    return (r["ai_reason"] or "").strip() or "no impact line recorded"


def _message(r: sqlite3.Row) -> str:
    score = int(r["score"] or 0)
    cls = r["vuln_class"] or r["signal_class"] or "finding"
    conf = f"{round((r['ai_confidence'] or 0) * 100)}%" if r["ai_confidence"] is not None else "n/a"
    lines = [
        f"**[{_severity(score)}] {cls} on {r['host']}**",
        _impact(r)[:600],
        f"URL: {r['url'] or r['host']}",
        f"Program: {r['program'] or 'unknown'} | score {score} | Claude confidence {conf}",
        f"Finding #{r['id']} | {UI_URL}/leads",
    ]
    return "\n".join(lines)[:1900]


def _post(hook: str, content: str) -> bool:
    body = json.dumps({"content": content, "allowed_mentions": {"parse": []}}).encode()
    for attempt in range(5):
        req = urllib.request.Request(hook, data=body, method="POST", headers={
            "Content-Type": "application/json", "User-Agent": UA})
        try:
            with urllib.request.urlopen(req, timeout=20) as resp:
                if 200 <= resp.status < 300:
                    return True
        except urllib.error.HTTPError as e:
            if e.code == 429:
                try:
                    wait = float(json.loads(e.read() or b"{}").get("retry_after", 2))
                except ValueError:
                    wait = 2.0
                time.sleep(min(max(wait, 1.0), 60.0))
                continue
            if 400 <= e.code < 500:
                print(f"[notify] Discord rejected the post: HTTP {e.code}", file=sys.stderr)
                return False
        except (urllib.error.URLError, TimeoutError, OSError):
            pass
        time.sleep(2 * (attempt + 1))
    print("[notify] Discord post failed after 5 attempts", file=sys.stderr)
    return False


def notify_id(fid: int) -> bool:
    """Post finding `fid` if it is real, live and not posted yet. True = nothing failed."""
    hook = _hook()
    with closing(_conn()) as c:
        _ensure_baseline(c, exclude=fid)
        if fid in _sent():
            return True
        r = c.execute("SELECT * FROM findings WHERE id=?", (fid,)).fetchone()
    if r is None or r["ai_verdict"] != "real" or r["state"] not in LIVE_STATES:
        return True
    if not hook:
        print(f"[notify] finding #{fid} is real but {HOOK_FILE} is missing", file=sys.stderr)
        return False
    if _post(hook, _message(r)):
        _mark(fid)
        return True
    return False


def sweep() -> bool:
    with closing(_conn()) as c:
        _ensure_baseline(c)
        ids = [int(r["id"]) for r in c.execute(
            "SELECT id FROM findings WHERE ai_verdict='real' AND state IN (?,?) ORDER BY id",
            LIVE_STATES)]
    done = _sent()
    ok = True
    for fid in ids:
        if fid not in done:
            ok = notify_id(fid) and ok
    return ok


def main(argv: list[str]) -> int:
    if not argv:
        print(__doc__)
        return 1
    if argv[0] == "--test":
        hook = _hook()
        if not hook:
            print(f"[notify] {HOOK_FILE} is missing", file=sys.stderr)
            return 1
        return 0 if _post(hook, "recon-ctl is connected. This channel only gets findings judged real.") else 1
    if argv[0] == "--sweep":
        return 0 if sweep() else 1
    return 0 if notify_id(int(argv[0])) else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
