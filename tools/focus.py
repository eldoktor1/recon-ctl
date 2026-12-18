"""Focus: the programs the pipeline is allowed to send traffic to.

Operator 2026-12-16: "just run it on the focused target". The focus is the ranked target set
(recon_target_select.py -> state/target_programs.json, ~60 low-saturation programs). When
state/focus_mode exists, the egress policy proxy refuses every in-scope host of any other
program before a connection opens, and tools/policy_filter.py drops them from raw-TCP lanes.
Delete state/focus_mode to send traffic to every in-scope paying program again.

Keys are "<platform>:<handle>", the form recon_scope_check.sh and program_policy.json use. The
target set lists programs by name, so names are matched against scope/programs.json.
Closed when focus is on but the set is empty or unreadable: nothing in scope is allowed.
"""
from __future__ import annotations

import json
import os
from pathlib import Path

BASE = Path(os.environ.get("RECON_BASE", os.environ.get("BASE_DIR", os.path.expanduser("~/recon"))))
MODE = BASE / "state" / "focus_mode"
TARGETS = BASE / "state" / "target_programs.json"
PROGRAMS = BASE / "scope" / "programs.json"

_cache: dict = {"mtime": None, "keys": frozenset(), "unmatched": 0}


def enabled() -> bool:
    return MODE.exists()


def keys() -> frozenset[str]:
    """The focused program keys, re-read when the target set changes."""
    try:
        m = (TARGETS.stat().st_mtime, PROGRAMS.stat().st_mtime)
    except OSError:
        return frozenset()
    if _cache["mtime"] == m:
        return _cache["keys"]
    try:
        targets = json.loads(TARGETS.read_text()).get("programs", [])
        progs = json.loads(PROGRAMS.read_text())
    except (OSError, ValueError):
        return frozenset()
    by_name = {((p.get("platform") or "").lower(), (p.get("name") or "").strip().lower()): p.get("handle")
               for p in progs if p.get("handle")}
    out, unmatched = set(), 0
    for t in targets:
        h = by_name.get(((t.get("platform") or "").lower(), (t.get("name") or "").strip().lower()))
        if h:
            # lower-cased: Bugcrowd handles are display names ("Origin Energy")
            out.add(f"{(t.get('platform') or '').lower()}:{h}".lower())
        else:
            unmatched += 1
    _cache.update(mtime=m, keys=frozenset(out), unmatched=unmatched)
    return _cache["keys"]


def allows(key: str) -> bool:
    """True when focus is off, or the program key is in the focused set."""
    if not enabled():
        return True
    return key.lower() in keys()


if __name__ == "__main__":
    k = keys()
    print(json.dumps({"enabled": enabled(), "programs": len(k), "unmatched_names": _cache["unmatched"],
                      "sample": sorted(k)[:8]}, indent=1))
