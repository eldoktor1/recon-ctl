"""How late do we start? One row per advisory or CVE, written the first time a safe check fires
at our hosts: hours from the vendor's publication, and from when we first saw it, to that check.

WHY (Researcher handoff 2026-12-18, item 3; Fastly 2026 threat report): attackers probe within
hours of technical details and sometimes before the vendor advisory, while CVE records lag
advisories by up to a week. A race keyed on CVE records starts last. This log is how we know
whether advisory-first actually moved our start, per path (researched check vs nuclei template).

  record(id, path, hosts, cves=None)   first check fired (idempotent per id)
  stats(days)                          medians and the slowest rows, per path
"""
from __future__ import annotations

import json
import os
import statistics
from datetime import datetime, timedelta, timezone
from pathlib import Path

BASE = Path(os.environ.get("BASE_DIR", os.path.expanduser("~/recon")))
LOG = BASE / "state" / "nday_race_timing.jsonl"
STORE = BASE / "vuln" / "advisories.jsonl"
FEED = BASE / "vuln" / "vuln_feed.jsonl"


def _dt(s: str | None) -> datetime | None:
    if not s:
        return None
    try:
        d = datetime.fromisoformat(str(s).replace("Z", "+00:00"))
    except ValueError:
        return None
    return d if d.tzinfo else d.replace(tzinfo=timezone.utc)


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _rows() -> list[dict]:
    out = []
    try:
        for line in LOG.read_text().splitlines():
            try:
                out.append(json.loads(line))
            except ValueError:
                pass
    except OSError:
        pass
    return out


def lookup(key: str, cves: list[str] | None = None) -> dict:
    """Earliest publication and first-seen we know for this id or its CVEs: the advisory store
    first (it carries first_seen), then the CVE feed (publication date only)."""
    ids = {key.upper(), *[c.upper() for c in (cves or [])]}
    pub, seen = None, None
    try:
        for line in STORE.read_text().splitlines():
            if not any(i in line.upper() for i in ids):
                continue
            a = json.loads(line)
            if a.get("id", "").upper() in ids or ids & {c.upper() for c in a.get("cves") or []}:
                for cur, val in (("pub", _dt(a.get("published"))), ("seen", _dt(a.get("first_seen")))):
                    if val and cur == "pub" and (pub is None or val < pub):
                        pub = val
                    if val and cur == "seen" and (seen is None or val < seen):
                        seen = val
    except (OSError, ValueError):
        pass
    if pub is None:
        try:
            with FEED.open() as fh:
                for line in fh:
                    if not any(i in line for i in ids):
                        continue
                    v = json.loads(line)
                    if (v.get("id") or "").upper() in ids:
                        d = _dt(v.get("published"))
                        if d and (pub is None or d < pub):
                            pub = d
        except (OSError, ValueError):
            pass
    return {"published": pub, "first_seen": seen}


def record(key: str, path: str, hosts: int, cves: list[str] | None = None) -> dict | None:
    key = key.upper()
    if any(r.get("id") == key for r in _rows()):
        return None
    lk = lookup(key, cves)
    now = _now()
    row = {"id": key, "cves": sorted({c.upper() for c in cves or []} - {key}), "path": path, "hosts": hosts,
           "published": lk["published"].isoformat() if lk["published"] else None,
           "first_seen": lk["first_seen"].isoformat() if lk["first_seen"] else None,
           "first_check": now.isoformat(),
           "hours_published_to_check": round((now - lk["published"]).total_seconds() / 3600, 1) if lk["published"] else None,
           "hours_seen_to_check": round((now - lk["first_seen"]).total_seconds() / 3600, 1) if lk["first_seen"] else None}
    LOG.parent.mkdir(parents=True, exist_ok=True)
    with LOG.open("a") as f:
        f.write(json.dumps(row) + "\n")
    return row


def stats(days: int = 30) -> dict:
    cut = _now() - timedelta(days=days)
    rows = [r for r in _rows() if (_dt(r.get("first_check")) or cut) >= cut]
    out: dict = {"days": days, "checks": len(rows), "by_path": {}}
    for path in sorted({r.get("path") for r in rows}):
        rs = [r for r in rows if r.get("path") == path]
        pub = [r["hours_published_to_check"] for r in rs if r.get("hours_published_to_check") is not None]
        seen = [r["hours_seen_to_check"] for r in rs if r.get("hours_seen_to_check") is not None]
        out["by_path"][path] = {
            "checks": len(rs),
            "median_hours_published_to_check": round(statistics.median(pub), 1) if pub else None,
            "median_hours_seen_to_check": round(statistics.median(seen), 1) if seen else None,
            "slowest": sorted(rs, key=lambda r: -(r.get("hours_published_to_check") or 0))[:5],
        }
    return out


if __name__ == "__main__":
    import sys
    print(json.dumps(stats(int(sys.argv[1]) if len(sys.argv) > 1 else 30), indent=1))
