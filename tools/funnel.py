#!/usr/bin/env python3
"""funnel.py: per-lane funnel (minted -> real -> reported -> accepted -> paid), validator coverage,
and the cadence it earns. v4 build items 5 + 8 (docs/design_v4_engine.md, 2026-12-18).

WHY: 333 findings minted, 3 ever real (June), 0 real in 188 days. Lanes kept their full budget
whatever they produced. This measures each lane by what it delivered and sets its cadence from
that: a lane with a real track record of nothing runs 4x less often; anything that produced a real
verdict in 180 days, or has too few mints to judge, keeps its normal pace.

    python3 tools/funnel.py                 # print the table
    python3 tools/funnel.py --write         # + state/lane_funnel.json and briefings/funnel_<date>.md
    python3 tools/funnel.py --apply         # + state/lane_cadence (read live by supervise_loop)

The daemon runs it weekly with --write --apply (lane "funnel").
"""
from __future__ import annotations

import argparse
import json
import os
import sqlite3
import sys
import time
from datetime import datetime, timedelta, timezone

BASE = os.environ.get("BASE_DIR", os.path.expanduser("~/recon"))
STATE = os.path.join(BASE, "state")
DB = os.environ.get("V3_DB", os.path.join(BASE, "v3", "findings.db"))

# signal class -> (daemon lanes that mint it, the deterministic check that confirms it).
# "pattern" = no primitive confirms it; only the Claude verify panel stands between the match
# and a report. Those are the classes the 2026 audit found to be pure FP.
LANES = {
    "portscan":             (["portscan"], "pattern (port open); portproto now speaks the protocol"),
    "portproto":            (["portproto"], "protocol handshake proves unauth access"),
    "unauth-data-exposure": (["active-checks"], "pattern"),
    "ai-hunter":            (["ai-hunter"], "safe-probe evidence rule (probed/blocked)"),
    "takeover":             (["takeover"], "NXDOMAIN + unclaimed-provider fingerprint"),
    "takeover-dangling-ns": (["dangling"], "pattern (dangling NS)"),
    "data-leak":            (["leakchain", "ghleaks", "jsintel"], "trufflehog --only-verified (live secret)"),
    "nosqli":               (["param-confirm"], "operator differential"),
    "sqli":                 (["param-confirm"], "error/boolean differential, then sqlmap"),
    "xss":                  (["xss-confirm", "domxss-confirm"], "payload executes in headless browser"),
    "ssti":                 (["param-confirm"], "arithmetic evaluates"),
    "open-redirect":        (["param-confirm"], "Location header to our canary"),
    "ssrf":                 (["ssrf-oob"], "out-of-band callback"),
    "blind-xss":            (["blindxss-correlate"], "out-of-band callback"),
    "exposure":             (["buckets"], "object triage / write check"),
    "bucket-exposure":      (["buckets"], "public-write check"),
    "exposed-actuator":     (["actchain"], "recovered secrets from /env or heapdump"),
    "auth-bypass":          (["bypass"], "bypass response differs from the 403 baseline"),
    "authdiff":             (["bypass"], "unauth == authed differential"),
    "authz-swap":           ([], "A/B swap: B got A's object (ui/backend/swap.py)"),
    "info-disclosure":      (["ai-hunter"], "pattern"),
    "graphql":              (["graphql", "gqlchain"], "executed read-only query returned data"),
    "cognito-unauth":       (["cognito"], "AWS credentials actually issued"),
    "firebase":             (["firebase"], "anonymous read returned the database"),
    "n-day":                (["nday", "ndayrace", "cve-research"], "template re-fired by verify_findings"),
}
LOW_FACTOR = 4          # cadence multiplier for a lane whose record is all noise
MIN_MINTS = 10          # fewer mints than this is not enough to judge a lane


def _iso(days: int) -> str:
    return (datetime.now(timezone.utc) - timedelta(days=days)).strftime("%Y-%m-%dT%H:%M:%SZ")


def measure() -> list[dict]:
    if not os.path.exists(DB):
        return []
    c = sqlite3.connect(f"file:{DB}?mode=ro", uri=True)
    c.row_factory = sqlite3.Row
    rows = c.execute("SELECT signal_class, created_at, ai_verdict, state, resolution, bounty FROM findings").fetchall()
    c.close()
    cut30, cut180 = _iso(30), _iso(180)
    out: dict[str, dict] = {}
    for r in rows:
        cls = (r["signal_class"] or "(none)").split(":", 1)[0]
        d = out.setdefault(cls, {"class": cls, "minted": 0, "minted_30d": 0, "minted_180d": 0, "real": 0,
                                 "real_180d": 0, "fp": 0, "needs_human": 0, "pending": 0, "reported": 0,
                                 "accepted": 0, "dup_na": 0, "paid": 0, "bounty": 0.0, "last_mint": ""})
        d["minted"] += 1
        d["minted_30d"] += r["created_at"] >= cut30
        d["minted_180d"] += r["created_at"] >= cut180
        v = r["ai_verdict"]
        d["real"] += v == "real"
        d["real_180d"] += v == "real" and r["created_at"] >= cut180
        d["fp"] += v == "fp"
        d["needs_human"] += v == "needs-human"
        d["pending"] += v is None and r["state"] == "confirmed"
        d["reported"] += r["state"] == "reported" or bool(r["resolution"])
        d["accepted"] += r["resolution"] == "accepted"
        d["dup_na"] += r["resolution"] in ("dup", "na", "info")
        d["paid"] += (r["bounty"] or 0) > 0
        d["bounty"] += float(r["bounty"] or 0)
        d["last_mint"] = max(d["last_mint"], r["created_at"] or "")
    for cls, d in out.items():
        lanes, validator = LANES.get(cls, ([], "unknown"))
        d["lanes"], d["validator"] = lanes, validator
        d["validated"] = not validator.startswith(("pattern", "unknown"))
        d["precision"] = round(d["real"] / (d["real"] + d["fp"]), 2) if d["real"] + d["fp"] else None
        if d["minted"] >= MIN_MINTS and d["real_180d"] == 0:
            d["cadence"], d["why"] = LOW_FACTOR, f"{d['minted']} mints, 0 real in 180 days"
        else:
            d["cadence"] = 1
            d["why"] = "real verdict in 180 days" if d["real_180d"] else f"under {MIN_MINTS} mints, not enough to judge"
    return sorted(out.values(), key=lambda d: (-d["minted"], d["class"]))


# Lanes whose main output is input for other lanes, not findings: their mint record says little
# about their value, so they are never slowed by it.
FEEDERS = {"jsintel": "feeds the endpoint map the authz, swap and params lanes work from"}


def cadence(rows: list[dict]) -> dict[str, int]:
    """Per daemon lane: slowed when one of its classes earned it, unless any of its classes had
    a real verdict in 180 days (a too-small sample protects nothing) or it is a feeder."""
    slow: dict[str, int] = {}
    keep: set[str] = set(FEEDERS)
    for d in rows:
        for name in d["lanes"]:
            if d["real_180d"]:
                keep.add(name)
            elif d["cadence"] > 1:
                slow[name] = max(slow.get(name, 1), d["cadence"])
    return {k: v for k, v in sorted(slow.items()) if k not in keep}


def report_md(rows: list[dict], slow: dict[str, int]) -> str:
    now = datetime.now(timezone.utc).strftime("%Y-%m-%d")
    total = {k: sum(d[k] for d in rows) for k in ("minted", "real", "real_180d", "reported", "accepted", "paid")}
    lines = [f"# Lane funnel, {now}", "",
             f"{total['minted']} minted, {total['real']} judged real ({total['real_180d']} in 180 days), "
             f"{total['reported']} reported, {total['accepted']} accepted, {total['paid']} paid.", "",
             "| class | lanes | minted (30d/180d/all) | real (180d/all) | fp | precision | reported | accepted | paid | validator | cadence |",
             "|---|---|---|---|---|---|---|---|---|---|---|"]
    for d in rows:
        lines.append(f"| {d['class']} | {', '.join(d['lanes']) or '-'} | {d['minted_30d']}/{d['minted_180d']}/{d['minted']} | "
                     f"{d['real_180d']}/{d['real']} | {d['fp']} | {d['precision'] if d['precision'] is not None else '-'} | "
                     f"{d['reported']} | {d['accepted']} | {d['paid']} | {d['validator']} | "
                     f"{'x' + str(d['cadence']) + ' (' + d['why'] + ')' if d['cadence'] > 1 else 'normal'} |")
    unval = [d["class"] for d in rows if not d["validated"]]
    lines += ["", f"Slowed lanes (x{LOW_FACTOR}): {', '.join(slow) or 'none'}.",
              f"Classes with no deterministic validator (Claude verify is the only gate): {', '.join(unval) or 'none'}."]
    return "\n".join(lines) + "\n"


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--write", action="store_true")
    ap.add_argument("--apply", action="store_true")
    a = ap.parse_args()
    rows = measure()
    slow = cadence(rows)
    md = report_md(rows, slow)
    if not (a.write or a.apply):
        sys.stdout.write(md)
    if a.write:
        os.makedirs(os.path.join(BASE, "briefings"), exist_ok=True)
        with open(os.path.join(STATE, "lane_funnel.json"), "w") as f:
            json.dump({"generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                       "classes": rows, "slowed": slow}, f, indent=1)
        with open(os.path.join(BASE, "briefings", f"funnel_{time.strftime('%Y-%m-%d')}.md"), "w") as f:
            f.write(md)
    if a.apply:
        tmp = os.path.join(STATE, "lane_cadence.tmp")
        with open(tmp, "w") as f:
            f.write("# written by tools/funnel.py --apply; lane multiplier (x sleep). Edit freely; next run rewrites.\n")
            for k, v in slow.items():
                f.write(f"{k} {v}\n")
        os.replace(tmp, os.path.join(STATE, "lane_cadence"))
        print(f"cadence: {', '.join(f'{k} x{v}' for k, v in slow.items()) or 'all normal'}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
