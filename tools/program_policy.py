#!/usr/bin/env python3
"""Per-program rules for target traffic: the identification each program requires, and how hard
automation may hit it. Enforced on every request by tools/egress_policy_proxy.py.

WHY (operator 2026-12-02, pipeline going fully active again): 12 of the 14 YesWeHack programs in
the target set ban "automated scanners or tools that generate large amounts of traffic", 7 require
their own User-Agent tag, and no scanner of ours sent one. A program that sees untagged automated
traffic blocks the exit IP or the account, and then nothing runs at all. So every program stays
in play, with its tag on every request, paced to what its rules allow.

Output ~/recon/state/program_policy.json
  {"generated_at": ..., "programs": {"<platform>:<handle>": {
      "platform", "handle", "name",
      "ua_append": str,        appended to the tool's own User-Agent (convention: append, not replace)
      "headers": {name: value} added to every request
      "mode": "full" | "low",  low = the program bans scanners/high traffic, or its rules are unread
      "rps": float,            per-host request rate the proxy allows
      "scanner_ban": bool, "ua_required": bool, "source": "ywh-api" | "h1-api" | "default",
      "review": [str]          requirement lines a human should confirm (odd header formats)
  }}}

Sources: YesWeHack public program API (rules text + the program's `user_agent` field); HackerOne
hacker API (policy text; token in ~/.recon_h1_api as "user:token"). Bugcrowd and Intigriti publish
no machine-readable policy in our feed, so they get the cautious default (low mode, a generic tag)
until their rules are read. Only PAYING programs are fetched: nothing else gets traffic.

Usage: program_policy.py [--only ywh|h1] [--max N]
"""
from __future__ import annotations

import json
import os
import re
import sys
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

BASE = Path(os.environ.get("RECON_BASE", os.path.expanduser("~/recon")))
PROGRAMS = BASE / "scope" / "programs.json"
OUT = BASE / "state" / "program_policy.json"
H1_TOKEN = Path(os.path.expanduser("~/.recon_h1_api"))
NICK = {"yeswehack": "eldoktor1", "hackerone": "eldoktor_", "bugcrowd": "eldoktor1", "intigriti": "eldoktor1"}
FETCH_UA = "recon-ctl-policy/1.0"
RPS = {"full": 8.0, "low": 1.0}

SCANNER_BAN = re.compile(
    r"(?i)(?:do not|don't|never|must not|not allowed to|refrain from|avoid)\s+(?:the\s+)?(?:use|using|run|running)"
    r"\s+(?:of\s+)?(?:any\s+)?(?:automated|automatic|security|vulnerability)\s+(?:scanners?|scanning|tools?)"
    r"|automated\s+(?:scanning|scanners?|tools?)\s+(?:is|are)\s+(?:strictly\s+)?(?:not allowed|prohibited|forbidden|not permitted)"
    r"|\bno\s+automated\s+(?:scanning|scanners?|tools?)")
UA_NEAR = re.compile(r"(?i)user[- ]?agent")
UA_MUST = re.compile(r"(?i)(?:must|mandatory|required|requirement|please use|make sure|append|include|set)")
HEADER_LINE = re.compile(r"(?i)\b(X-[A-Za-z0-9-]{3,40})\s*:\s*([^\s<>\"'`]{0,40}(?:<[^>]{1,40}>|\[[^\]]{1,40}\]|\{[^}]{1,40}\})?)")


def _now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _get(url: str, auth: str | None = None) -> dict | None:
    headers = {"User-Agent": FETCH_UA, "Accept": "application/json"}
    if auth:
        import base64
        headers["Authorization"] = "Basic " + base64.b64encode(auth.encode()).decode()
    for attempt in range(3):
        try:
            with urllib.request.urlopen(urllib.request.Request(url, headers=headers), timeout=25) as r:
                return json.loads(r.read() or b"{}")
        except urllib.error.HTTPError as e:
            if e.code == 429:
                time.sleep(10 * (attempt + 1))
                continue
            return None
        except (urllib.error.URLError, TimeoutError, ValueError, OSError):
            time.sleep(2)
    return None


_PH_WORDS = r"(?:user|name|nick|hunter|handle|pseudo|login|alias|researcher|h1)"
PLACEHOLDER = re.compile(rf"(?i)<[^>]*{_PH_WORDS}[^>]*>|\[[^\]]*{_PH_WORDS}[^\]]*\]?|\{{[^}}]*{_PH_WORDS}[^}}]*\}}"
                         r"|\bHunterName\b|\byour[-_ ]?(?:user)?name\b")
# Headers a policy asks for that identify the researcher. A header naming a test account or a
# report reference is NOT auto-filled: it is listed for review instead.
ID_HEADER = re.compile(r"(?i)^x-(?:hackerone(?:-research(?:er)?)?|bug-?bounty(?:-research(?:er)?)?|intigriti(?:-username)?|"
                       r"bugcrowd(?:-ninja)?|ywh(?:-hunter)?|researcher|security-research(?:er)?)$")


def _id_headers(review: list[str], platform: str) -> dict[str, str]:
    out: dict[str, str] = {}
    for line in review:
        name, _, value = line.partition(":")
        name, value = name.strip(), value.strip()
        if ID_HEADER.match(name) and (not value or PLACEHOLDER.search(value) or value.startswith(("[", "<", "{"))):
            out[name] = NICK.get(platform, "eldoktor1")
    return out


def _fill(tag: str, platform: str) -> str:
    """Programs write the tag with a placeholder (`Infomaniak-YWH-Bugbounty/<YWH-username>`,
    `bug-bounty-HunterName`); put the operator's nick in its place."""
    return PLACEHOLDER.sub(NICK.get(platform, "eldoktor1"), tag).strip()


def _ua_required(text: str) -> bool:
    for m in UA_NEAR.finditer(text):
        window = text[max(0, m.start() - 160): m.end() + 160]
        if UA_MUST.search(window):
            return True
    return False


def _review_lines(text: str) -> list[str]:
    out = []
    for m in HEADER_LINE.finditer(text):
        name = m.group(1)
        if name.lower() in ("x-forwarded-for", "x-frame-options", "x-xss-protection", "x-content-type-options"):
            continue
        out.append(f"{name}: {m.group(2)}".strip())
    return sorted(set(out))[:6]


def _default(platform: str, handle: str, name: str) -> dict:
    nick = NICK.get(platform, "eldoktor1")
    tag = {"hackerone": f"HackerOne-{nick}", "bugcrowd": f"bugcrowd-{nick}",
           "intigriti": f"intigriti-{nick}", "yeswehack": f"bug-bounty-{nick}"}.get(platform, f"bug-bounty-{nick}")
    headers = {"hackerone": {"X-HackerOne-Research": nick},
               "intigriti": {"X-Intigriti-Username": nick}}.get(platform, {})
    return {"platform": platform, "handle": handle, "name": name, "ua_append": tag, "headers": headers,
            "mode": "low", "rps": RPS["low"], "scanner_ban": None, "ua_required": None,
            "source": "default", "review": [], "checked_at": _now()}


def ywh(p: dict) -> dict:
    pol = _default("yeswehack", p["handle"], p.get("name") or p["handle"])
    j = _get(f"https://api.yeswehack.com/programs/{p['handle']}")
    if not j:
        return pol
    text = re.sub(r"\s+", " ", " ".join(str(j.get(k) or "") for k in ("rules", "account_access")))
    field = (j.get("user_agent") or "").strip()
    ban = bool(SCANNER_BAN.search(text))
    pol.update(source="ywh-api", scanner_ban=ban, ua_required=bool(field) or _ua_required(text),
               mode="low" if ban else "full", review=_review_lines(text))
    if field:
        pol["ua_append"] = _fill(field, "yeswehack")
    pol["headers"].update(_id_headers(pol["review"], "yeswehack"))
    pol["rps"] = RPS[pol["mode"]]
    return pol


def h1(p: dict, auth: str) -> dict:
    pol = _default("hackerone", p["handle"], p.get("name") or p["handle"])
    j = _get(f"https://api.hackerone.com/v1/hackers/programs/{p['handle']}", auth=auth)
    attrs = ((j or {}).get("attributes") or {}) if j else {}
    text = re.sub(r"\s+", " ", str(attrs.get("policy") or ""))
    if not text:
        return pol
    ban = bool(SCANNER_BAN.search(text))
    pol.update(source="h1-api", scanner_ban=ban, ua_required=_ua_required(text),
               mode="low" if ban else "full", review=_review_lines(text))
    pol["headers"].update(_id_headers(pol["review"], "hackerone"))
    pol["rps"] = RPS[pol["mode"]]
    return pol


def main(argv: list[str]) -> int:
    only = argv[argv.index("--only") + 1] if "--only" in argv else None
    cap = int(argv[argv.index("--max") + 1]) if "--max" in argv else 10**9
    progs = [p for p in json.load(open(PROGRAMS)) if p.get("pays")]
    prev = {}
    if OUT.exists():
        try:
            prev = json.load(open(OUT)).get("programs", {})
        except ValueError:
            prev = {}
    auth = H1_TOKEN.read_text().strip() if H1_TOKEN.exists() else None
    out = dict(prev)
    done = 0
    for p in progs:
        plat, handle = p.get("platform"), p.get("handle")
        if not plat or not handle:
            continue
        key = f"{plat}:{handle}"
        if plat == "yeswehack" and only in (None, "ywh") and done < cap:
            out[key] = ywh(p); done += 1; time.sleep(0.4)
        elif plat == "hackerone" and only in (None, "h1") and auth and done < cap:
            out[key] = h1(p, auth); done += 1; time.sleep(0.4)
        elif key not in out:
            out[key] = _default(plat, handle, p.get("name") or handle)
    OUT.parent.mkdir(parents=True, exist_ok=True)
    tmp = OUT.with_suffix(".tmp")
    tmp.write_text(json.dumps({"generated_at": _now(), "programs": out}, indent=1))
    tmp.replace(OUT)
    modes: dict[str, int] = {}
    for v in out.values():
        k = f"{v['platform']}/{v['mode']}/{v['source']}"
        modes[k] = modes.get(k, 0) + 1
    print(json.dumps({"programs": len(out), "fetched_now": done, "by_platform_mode_source": modes}, indent=1))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
