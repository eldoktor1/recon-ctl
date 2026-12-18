"""A/B swap co-pilot: the server half (v4 build items 2 + 3, 2026-12-18).

The operator browses a program in the debug Brave: account A in the normal window, account B in
a private window. tools/swap_agent.mjs (Windows, CDP) ships every in-scope request/response here.
This module turns that traffic into an object map, ranks authorization-test candidates, queues
one-click replays of A's request in B's browser context, and judges the result.

WHY: 0 real findings in 188 days from unauthenticated breadth; the only reports that never came
back duplicate were cross-account tests with two owned accounts (SEEK). The hackbot with 77
accepted bugs in 5 months credits staying logged in through a real browser. This is that loop,
interactive first (docs/research/pipeline-improvements_2026-12-18.md, P1/P2).

Hard lines, enforced here and not in the UI:
- A replay is built server-side from a captured flow of account A, verbatim. The client sends a
  flow id, never a URL, so an id that did not appear in A's own traffic cannot be requested.
- GET and HEAD only.
- A flow is kept only if the authoritative scope check says in scope AND pays AND belongs to
  this workspace's program.
- Session values never reach this process. The agent redacts auth headers before shipping and
  attaches B's session inside the browser. Passwords (account vault, operator-entered) are
  served to the agent only, for re-login when a session expires; CAPTCHA and 2FA stop it.
"""
from __future__ import annotations

import difflib
import hashlib
import json
import re
import subprocess
import threading
import time
import uuid
from pathlib import Path
from typing import Any
from urllib.parse import parse_qsl, urlsplit

from . import config, workspace

ROOT = config.BASE_DIR / "v4" / "swap"
MAX_FLOWS = 6000
BODY_CAP = 262144
AGENT_STALE_S = 20
CHECK_EVERY_S = 600

_lock = threading.RLock()
_flows: dict[str, list[dict]] = {}          # workspace key -> flows (oldest first)
_jobs: dict[str, dict] = {}                 # job id -> job
_scope_cache: dict[str, dict] = {}          # host -> scope verdict
_agent: dict[str, Any] = {"seen": 0.0}      # last heartbeat from the agent
_last_check: dict[str, float] = {}          # "<key>:<role>" -> last session check

STATIC = re.compile(r"\.(?:js|mjs|css|map|png|jpe?g|gif|svg|ico|webp|avif|woff2?|ttf|eot|otf|mp4|webm|mp3|pdf|zip)$", re.I)
UUID = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$", re.I)
DATE = re.compile(r"^\d{4}-\d{2}-\d{2}")
ID_PARAM = re.compile(r"(?:^|[_-])(?:id|ids|uuid|guid|key)$|[a-z]Id$|^(?:user|account|org|organi[sz]ation|tenant|team|"
                      r"project|customer|company|group|device|member|owner|invoice|order|file|doc|document|report|"
                      r"contract|license|subscription|workspace|profile|address|payment)", re.I)
SENSITIVE = re.compile(r"account|user|member|profile|billing|invoice|payment|card|order|subscription|license|"
                       r"contract|org|tenant|team|company|customer|admin|role|permission|device|session|"
                       r"address|document|file|export|report|message|contact|key|secret|token|group|policy", re.I)
VOLATILE = re.compile(r"time|date|nonce|csrf|xsrf|token|request_?id|trace|expires?|_at$|^ts$|etag|signature", re.I)


# ----------------------------------------------------------------------------------- storage
def _dir(key: str) -> Path:
    d = ROOT / workspace._slug(key)
    d.mkdir(parents=True, exist_ok=True)
    return d


def _state(key: str) -> dict:
    p = _dir(key) / "state.json"
    try:
        return json.loads(p.read_text())
    except (OSError, ValueError):
        return {"capture": False, "roles": {}}


def _save_state(key: str, st: dict) -> None:
    p = _dir(key) / "state.json"
    tmp = p.with_suffix(".tmp")
    tmp.write_text(json.dumps(st, indent=1))
    tmp.replace(p)


def _load_flows(key: str) -> list[dict]:
    with _lock:
        if key not in _flows:
            rows: list[dict] = []
            p = _dir(key) / "flows.jsonl"
            if p.exists():
                for line in p.read_text(encoding="utf-8", errors="replace").splitlines()[-MAX_FLOWS:]:
                    try:
                        rows.append(json.loads(line))
                    except ValueError:
                        pass
            _flows[key] = rows
        return _flows[key]


def _swaps(key: str, limit: int = 200) -> list[dict]:
    p = _dir(key) / "swaps.jsonl"
    if not p.exists():
        return []
    out = []
    for line in p.read_text(encoding="utf-8", errors="replace").splitlines()[-limit:]:
        try:
            out.append(json.loads(line))
        except ValueError:
            pass
    return out


def active_key() -> str | None:
    """The workspace whose capture is on (one at a time: one debug browser, one program)."""
    p = ROOT / "active.json"
    try:
        return json.loads(p.read_text()).get("key") or None
    except (OSError, ValueError):
        return None


# ----------------------------------------------------------------------------------- scope
def program_keys(key: str) -> set[str]:
    ws = workspace.load(key) or {"key": key}
    return {v.lower() for v in workspace.program_ids(ws)}


def scope_patterns(key: str) -> list[str]:
    """In-scope host patterns of this workspace's program, for the agent's first-pass filter.
    The authoritative per-host check (pays included) still runs on every host it ships."""
    keys = program_keys(key)
    out = []
    p = config.BASE_DIR / "scope" / "inscope_patterns.tsv"
    try:
        for line in p.read_text(encoding="utf-8", errors="replace").splitlines():
            f = line.split("\t")
            if len(f) >= 4 and f[1].lower() in keys and f[3] == "true":
                out.append(f[0].lower())
    except OSError:
        pass
    return sorted(set(out))


def _scope(hosts: list[str]) -> dict[str, dict]:
    todo = [h for h in hosts if h not in _scope_cache]
    if todo:
        try:
            r = subprocess.run(["bash", str(config.REPO_DIR / "scripts" / "recon_scope_check.sh"), "--batch"],
                               input="\n".join(todo) + "\n", capture_output=True, text=True, timeout=120)
            for line in r.stdout.splitlines():
                try:
                    v = json.loads(line)
                    _scope_cache[v["host"].lower()] = v
                except (ValueError, KeyError):
                    pass
        except (OSError, subprocess.TimeoutExpired):
            pass
    return {h: _scope_cache.get(h, {}) for h in hosts}


# ----------------------------------------------------------------------------------- object map
def _id_kind(v: str) -> str | None:
    if not v or len(v) > 200 or DATE.match(v):
        return None
    if UUID.match(v):
        return "uuid"
    if v.isdigit() and len(v) >= 2:
        return "numeric"
    if re.fullmatch(r"[0-9a-f]{16,}", v, re.I):
        return "hex"
    if len(v) >= 8 and re.fullmatch(r"[A-Za-z0-9_-]+", v) and re.search(r"\d", v) and re.search(r"[A-Za-z]", v):
        return "opaque"
    return None


def object_refs(url: str) -> tuple[str, list[dict]]:
    """(template, ids): path segments and query values that look like object references."""
    u = urlsplit(url)
    segs, ids = [], []
    for s in u.path.split("/"):
        k = _id_kind(s)
        if k:
            ids.append({"where": "path", "name": segs[-1] if segs else "", "value": s, "kind": k})
            segs.append("{%s}" % k)
        else:
            segs.append(s)
    for name, val in parse_qsl(u.query, keep_blank_values=True):
        k = _id_kind(val)
        if k or (ID_PARAM.search(name) and val):
            ids.append({"where": "query", "name": name, "value": val, "kind": k or "param"})
    return "/".join(segs) or "/", ids


def _group(f: dict) -> str:
    u = urlsplit(f["url"])
    tmpl, _ = object_refs(f["url"])
    qk = ",".join(sorted({k for k, _ in parse_qsl(u.query, keep_blank_values=True)}))
    return f'{f["method"]} {u.hostname}{tmpl}?{qk}'


def _role(st: dict, ctx: str) -> str:
    return (st.get("roles") or {}).get(ctx, "")


def _ctx_of(st: dict, role: str) -> str | None:
    for c, r in (st.get("roles") or {}).items():
        if r == role:
            return c
    return None


def candidates(key: str) -> list[dict]:
    st = _state(key)
    flows = _load_flows(key)
    a_latest: dict[str, dict] = {}
    b_by_group: dict[str, dict] = {}
    b_ids: set[str] = set()
    for f in flows:
        role = _role(st, f.get("ctx", ""))
        if role == "B":
            b_by_group[_group(f)] = f
            b_ids.update(i["value"] for i in object_refs(f["url"])[1])
        elif role == "A" and f["method"] in ("GET", "HEAD") and 200 <= int(f.get("status") or 0) < 300:
            if STATIC.search(urlsplit(f["url"]).path):
                continue
            if object_refs(f["url"])[1]:
                a_latest[_group(f)] = f
    swapped = {}
    for s in _swaps(key, 500):
        swapped[s.get("group")] = s
    now = time.time()
    out = []
    for g, f in a_latest.items():
        tmpl, ids = object_refs(f["url"])
        ct = (f.get("resp_ct") or "").lower()
        score = 0
        score += 3 if any(i["kind"] in ("uuid", "numeric", "hex") and i["where"] == "path" for i in ids) else 1
        score += 2 if SENSITIVE.search(tmpl) else 0
        score += 1 if "json" in ct or "xml" in ct else (-1 if "html" in ct else 0)
        shared = [i["value"] for i in ids if i["value"] in b_ids]
        score -= 3 if shared and len(shared) == len(ids) else 0
        base = b_by_group.get(g)
        score += 2 if base else 0
        sw = swapped.get(g)
        out.append({
            "cid": hashlib.sha1(g.encode()).hexdigest()[:12], "group": g, "flow": f["id"],
            "method": f["method"], "url": f["url"], "host": urlsplit(f["url"]).hostname, "template": tmpl,
            "ids": ids, "status": f.get("status"), "ct": ct, "size": len(f.get("resp_body") or ""),
            "ts": f.get("ts"), "new": now - float(f.get("ts") or 0) < 120, "score": score,
            "b_baseline": bool(base), "shared_ids": shared,
            "last_swap": ({"verdict": sw.get("verdict"), "job": sw.get("job"), "ts": sw.get("ts")} if sw else None),
            "sibling_of": None,
        })
    # Repeater-Strike style: once a swap returned A's data, every candidate sharing an id name
    # or value with it is a sibling worth the same test.
    hits = [s for s in _swaps(key, 500) if s.get("verdict") == "B-got-A-data"]
    for c in out:
        for s in hits:
            if s.get("group") == c["group"]:
                continue
            names = {i["name"] for i in s.get("ids", []) if i.get("name")}
            vals = {i["value"] for i in s.get("ids", [])}
            if any(i["value"] in vals or (i["name"] and i["name"] in names) for i in c["ids"]):
                c["sibling_of"] = s.get("job")
                c["score"] += 4
                break
    out.sort(key=lambda c: (-c["score"], -(float(c["ts"] or 0))))
    return out


# ----------------------------------------------------------------------------------- verdict
def _norm(body: str, ct: str) -> str:
    if "json" in (ct or "") or body[:1] in "{[":
        try:
            def strip(o):
                if isinstance(o, dict):
                    return {k: strip(v) for k, v in sorted(o.items()) if not VOLATILE.search(k)}
                if isinstance(o, list):
                    return [strip(x) for x in o]
                return o
            return json.dumps(strip(json.loads(body)), sort_keys=True)
        except ValueError:
            pass
    return re.sub(r"\s+", " ", body or "").strip()


def _ratio(a: str, b: str) -> float:
    a, b = a[:20000], b[:20000]
    if a == b:
        return 1.0
    return difflib.SequenceMatcher(None, a, b, autojunk=False).ratio()


def judge(a: dict, b: dict, base: dict | None, markers: list[str]) -> tuple[str, list[str]]:
    """Verdict for A's request replayed with B's session.
    blocked / same-as-B-own / same-for-everyone / B-got-A-data / differs."""
    why: list[str] = []
    st = int(b.get("status") or 0)
    if b.get("error"):
        return "error", [b["error"]]
    if st in (0, 401, 403, 404, 405) or 300 <= st < 400:
        return "blocked", [f"B got status {st or 'redirect'}"]
    if st >= 400:
        return "blocked", [f"B got status {st}"]
    ct = a.get("resp_ct") or ""
    na, nb = _norm(a.get("resp_body") or "", ct), _norm(b.get("body") or "", b.get("ct") or ct)
    if len(nb) < 3:
        return "blocked", ["empty body for B"]
    r_ab = _ratio(na, nb)
    found = [m for m in markers if m and m.lower() in (b.get("body") or "").lower()]
    if base:
        r_bb = _ratio(_norm(base.get("resp_body") or "", base.get("resp_ct") or ct), nb)
        if r_ab >= 0.97 and r_bb >= 0.97:
            return "same-for-everyone", [f"A's and B's own responses match this one ({r_ab:.2f}/{r_bb:.2f}): public or shared object"]
        if r_bb > r_ab and r_bb >= 0.9:
            return "same-as-B-own", [f"matches B's own response ({r_bb:.2f}), not A's ({r_ab:.2f}): the server used B's session"]
    if found:
        why.append("A's identity in B's response: " + ", ".join(found))
    if r_ab >= 0.9 or found:
        why.append(f"B's response matches A's ({r_ab:.2f})")
        if not base:
            why.append("no B baseline yet: confirm this object is not public")
        return "B-got-A-data", why
    return "differs", [f"2xx, matches A's response {r_ab:.2f}: look at the diff"]


# ----------------------------------------------------------------------------------- accounts
def accounts(key: str, with_secrets: bool = False) -> list[dict]:
    out = []
    for a in workspace.get_accounts(key):
        row = {k: a.get(k, "") for k in ("label", "email", "username", "url", "notes")}
        row["role"] = (a.get("label") or "").strip()[:1].upper()
        row["has_password"] = bool(a.get("password"))
        if with_secrets:
            row["password"] = a.get("password", "")
        out.append(row)
    return out


def save_accounts(key: str, rows: list[dict]) -> list[dict]:
    """Merge operator-entered accounts into the vault. An empty password keeps the stored one,
    so the form never has to read a password back."""
    old = {(a.get("label") or "").strip().upper()[:1]: a for a in workspace.get_accounts(key)}
    merged = []
    for r in rows[:2]:
        role = (r.get("label") or r.get("role") or "").strip().upper()[:1]
        if role not in ("A", "B"):
            continue
        prev = old.pop(role, {})
        merged.append({
            "label": role, "email": r.get("email", prev.get("email", "")),
            "username": r.get("username", prev.get("username", "")),
            "password": r.get("password") or prev.get("password", ""),
            "url": r.get("url", prev.get("url", "")), "notes": r.get("notes", prev.get("notes", "")),
        })
    merged.extend(old.values())
    workspace.set_accounts(key, merged)
    return accounts(key)


def _markers(key: str, role: str) -> list[str]:
    for a in accounts(key):
        if a["role"] == role:
            return [m for m in (a.get("email"), a.get("username")) if m and len(m) >= 4]
    return []


# ----------------------------------------------------------------------------------- operator API
def set_capture(key: str, on: bool) -> dict:
    st = _state(key)
    st["capture"] = bool(on)
    _save_state(key, st)
    ROOT.mkdir(parents=True, exist_ok=True)
    if on:
        (ROOT / "active.json").write_text(json.dumps({"key": key, "since": time.time()}))
    elif active_key() == key:
        (ROOT / "active.json").unlink(missing_ok=True)
    return st


def set_role(key: str, ctx: str, role: str) -> dict:
    st = _state(key)
    roles = {c: r for c, r in (st.get("roles") or {}).items() if r != role and c != ctx}
    if role in ("A", "B"):
        roles[ctx] = role
    st["roles"] = roles
    st["roles_by"] = "operator"
    _save_state(key, st)
    return st


def _agent_live() -> bool:
    return time.time() - float(_agent.get("seen") or 0) < AGENT_STALE_S


def _queue(job: dict) -> dict:
    job.update({"id": uuid.uuid4().hex[:12], "created": time.time(), "state": "queued"})
    with _lock:
        _jobs[job["id"]] = job
    return job


def automation_policy(key: str) -> tuple[bool, str]:
    """Auto-swap (unattended) only where the program's own rules allow automated tools: mode
    'full' and an explicit scanner_ban False in state/program_policy.json. Unread rules = no."""
    try:
        progs = json.loads((config.STATE_DIR / "program_policy.json").read_text()).get("programs", {})
    except (OSError, ValueError):
        return False, "program policy unreadable"
    keys = program_keys(key)
    for pk, p in progs.items():
        if (p.get("handle") or "").lower() in keys or pk.split(":", 1)[-1].lower() in keys:
            if p.get("mode") == "full" and p.get("scanner_ban") is False:
                return True, f"rules allow automation ({p.get('rps')} req/s)"
            return False, "this program's rules ban automated tools: swaps stay one click each"
    return False, "no rules read for this program yet"


def set_autoswap(key: str, on: bool) -> dict:
    ok, why = automation_policy(key)
    if on and not ok:
        raise ValueError(why)
    st = _state(key)
    st["autoswap"] = bool(on)
    _save_state(key, st)
    return st


def queue_swap(key: str, flow_id: str, auto: bool = False) -> dict:
    st = _state(key)
    flow = next((f for f in reversed(_load_flows(key)) if f["id"] == flow_id), None)
    if not flow:
        raise ValueError("unknown flow")
    if _role(st, flow.get("ctx", "")) != "A":
        raise ValueError("only account A's own requests are replayed")
    if flow["method"] not in ("GET", "HEAD"):
        raise ValueError("GET and HEAD only")
    b_ctx = _ctx_of(st, "B")
    if not b_ctx:
        raise ValueError("no browser context is marked as account B yet")
    if not _agent_live():
        raise ValueError("swap agent is not connected")
    if _agent.get("mullvad") is False:
        raise ValueError("agent reports the browser is not on the Mullvad exit")
    return _queue({"type": "swap", "key": key, "ctx": b_ctx, "flow": flow["id"], "group": _group(flow),
                   "method": flow["method"], "url": flow["url"], "headers": flow.get("req_headers") or {},
                   "origin": flow.get("origin") or "", "auto": auto})


def queue_login(key: str, role: str, reason: str = "operator") -> dict:
    st = _state(key)
    ctx = _ctx_of(st, role)
    acct = next((a for a in accounts(key) if a["role"] == role), None)
    if not acct or not acct["has_password"] or not acct.get("url"):
        raise ValueError(f"account {role} needs a login URL and a password in the vault")
    for j in _jobs.values():
        if j["type"] == "login" and j["key"] == key and j.get("role") == role and j["state"] != "done":
            return j
    return _queue({"type": "login", "key": key, "role": role, "ctx": ctx or "", "url": acct["url"],
                   "reason": reason})


def job(jid: str) -> dict | None:
    return _jobs.get(jid)


def swap_detail(key: str, jid: str) -> dict | None:
    for s in reversed(_swaps(key, 2000)):
        if s.get("job") == jid:
            a = next((f for f in reversed(_load_flows(key)) if f["id"] == s.get("flow")), None)
            return {**s, "a": a}
    j = _jobs.get(jid)
    return {"job": jid, "state": j["state"]} if j else None


def summary(key: str) -> dict:
    st = _state(key)
    flows = _load_flows(key)
    ctxs: dict[str, dict] = {}
    for c in (_agent.get("contexts") or []):
        ctxs[c["id"]] = {"id": c["id"], "tabs": c.get("tabs", []), "private": c.get("private")}
    for f in flows[-2000:]:
        ctxs.setdefault(f.get("ctx", ""), {"id": f.get("ctx", ""), "tabs": [], "private": None})
    for c in ctxs.values():
        c["role"] = _role(st, c["id"])
        c["flows"] = sum(1 for f in flows if f.get("ctx") == c["id"])
    sess = (_agent.get("sessions") or {})
    pending = [j for j in _jobs.values() if j["key"] == key and j["state"] != "done"]
    auto_ok, auto_why = automation_policy(key)
    return {
        "key": key, "capture": st.get("capture", False), "active": active_key() == key,
        "autoswap": bool(st.get("autoswap")) and auto_ok, "auto_allowed": auto_ok, "auto_why": auto_why,
        "patterns": scope_patterns(key),
        "agent": {"live": _agent_live(), "seen": _agent.get("seen"), "mullvad": _agent.get("mullvad"),
                  "cdp": _agent.get("cdp"), "version": _agent.get("version"),
                  "login": (_agent.get("login") or {}).get(key, {})},
        "contexts": [c for c in ctxs.values() if c["id"]],
        "roles_by": st.get("roles_by"),
        "accounts": accounts(key), "flows": len(flows),
        "sessions": {r: sess.get(_ctx_of(st, r) or "-", []) for r in ("A", "B")},
        "candidates": candidates(key)[:150],
        "swaps": list(reversed(_swaps(key, 60))),
        "pending": [{"id": j["id"], "type": j["type"], "state": j["state"], "url": j.get("url")} for j in pending],
    }


# ----------------------------------------------------------------------------------- agent API
def agent_config() -> dict:
    key = active_key()
    if not key or not _state(key).get("capture"):
        return {"capture": False}
    return {"capture": True, "key": key, "patterns": scope_patterns(key), "body_cap": BODY_CAP}


def agent_poll(hb: dict) -> list[dict]:
    """Heartbeat in, jobs out. Also where unattended session upkeep is scheduled: every 10 min
    each role replays its own latest 2xx GET in its own context; an expired session queues a
    re-login when the vault has a password, otherwise the panel says it needs the operator."""
    _agent.update({"seen": time.time(), "mullvad": hb.get("mullvad"), "cdp": hb.get("cdp"),
                   "version": hb.get("version"), "contexts": hb.get("contexts") or [],
                   "sessions": hb.get("sessions") or {}})
    key = active_key()
    if key and _state(key).get("capture") and hb.get("cdp"):
        _schedule_checks(key)
        _schedule_auto(key)
    with _lock:
        out = [j for j in _jobs.values() if j["state"] == "queued"]
        for j in out:
            j["state"] = "sent"
            j["sent"] = time.time()
        for j in list(_jobs.values()):
            if j["state"] == "done" and time.time() - j.get("done", 0) > 3600:
                _jobs.pop(j["id"], None)
            elif j["state"] == "sent" and time.time() - j.get("sent", 0) > 180:
                j.update(state="done", done=time.time(), error="agent never answered")
    sent = []
    for j in out:
        j = dict(j)  # the password rides only on the copy handed to the agent, never the stored job
        if j["type"] == "login":
            j["cred"] = next((a for a in accounts(j["key"], with_secrets=True) if a["role"] == j["role"]), {})
        sent.append(j)
    return sent


def _schedule_checks(key: str) -> None:
    st = _state(key)
    flows = _load_flows(key)
    for role in ("A", "B"):
        ctx = _ctx_of(st, role)
        tag = f"{key}:{role}"
        if not ctx or time.time() - _last_check.get(tag, 0) < CHECK_EVERY_S:
            continue
        own = next((f for f in reversed(flows) if f.get("ctx") == ctx and f["method"] == "GET"
                    and 200 <= int(f.get("status") or 0) < 300 and "json" in (f.get("resp_ct") or "")), None)
        if not own:
            continue
        _last_check[tag] = time.time()
        _queue({"type": "check", "key": key, "role": role, "ctx": ctx, "flow": own["id"],
                "method": "GET", "url": own["url"], "headers": own.get("req_headers") or {},
                "origin": own.get("origin") or ""})


AUTO_PER_HOUR = 120
AUTO_RESWAP_S = 86400
_auto_times: list[float] = []
_auto_last = {"t": 0.0}


def _schedule_auto(key: str) -> None:
    """Unattended swaps (operator 2026-12-18: "a continuous system that I don't have to babysit";
    the CLAUDE.md swap-lane exception). Only with auto-swap switched on for this program, only
    while its rules allow automation, one swap in flight at a time, at most AUTO_PER_HOUR, each
    candidate re-swapped at most daily. Same server-side job as a click: A's flow, GET/HEAD, B's
    context, through Burp."""
    now = time.time()
    if now - _auto_last["t"] < 5:
        return
    _auto_last["t"] = now
    st = _state(key)
    if not st.get("autoswap") or not _ctx_of(st, "B") or _agent.get("mullvad") is False:
        return
    if not automation_policy(key)[0]:
        return  # the rules changed since it was switched on
    _auto_times[:] = [t for t in _auto_times if now - t < 3600]
    if len(_auto_times) >= AUTO_PER_HOUR:
        return
    if any(j["key"] == key and j["type"] == "swap" and j["state"] != "done" for j in _jobs.values()):
        return
    for c in candidates(key):
        if c["score"] < 3 or (c["shared_ids"] and len(c["shared_ids"]) == len(c["ids"])):
            continue
        ls = c["last_swap"]
        if ls and now - float(ls.get("ts") or 0) < AUTO_RESWAP_S:
            continue
        try:
            queue_swap(key, c["flow"], auto=True)
        except ValueError:
            return
        _auto_times.append(now)
        return


def _mint(key: str, rec: dict, a: dict, b: dict, base: dict | None) -> int | None:
    """A swap that returned A's data is a CONFIRMED primitive (the two responses are the proof),
    so it goes straight into findings.db. From there the existing VERIFY panel judges it, Claude
    authors the report, and a `real` verdict reaches the findings channel. One finding per
    endpoint: the signal carries the candidate id, because findings dedupe on host+signal+class."""
    ledger = _dir(key) / "minted.json"
    try:
        done = json.loads(ledger.read_text())
    except (OSError, ValueError):
        done = {}
    if rec["group"] in done:
        return done[rec["group"]]
    host = (urlsplit(rec["url"]).hostname or "").lower()
    program = (_scope_cache.get(host) or {}).get("program") or key
    evidence = {
        "test": "A/B swap: account A's own request replayed with account B's session (GET)",
        "url": rec["url"], "method": rec["method"], "object_refs": rec["ids"], "why": rec["why"],
        "account_a": {"status": a.get("status"), "len": len(a.get("resp_body") or ""),
                      "body_head": (a.get("resp_body") or "")[:1500]},
        "account_b_replay": {"status": b.get("status"), "len": len(b.get("body") or ""),
                             "body_head": (b.get("body") or "")[:1500]},
        "account_b_own_baseline": ({"len": len(base.get("resp_body") or ""),
                                    "body_head": (base.get("resp_body") or "")[:800]} if base else None),
        "session_headers_used": sorted(k for k, v in (a.get("req_headers") or {}).items() if v == "<redacted>"),
        "accounts": "both owned by the researcher; the id was taken from A's own traffic, never guessed",
        "unattended": bool(rec.get("auto")), "swap_job": rec["job"],
        "at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
    }
    try:
        import sys
        if str(config.REPO_DIR) not in sys.path:
            sys.path.insert(0, str(config.REPO_DIR))
        from engine import state as fstate
        conn = fstate.connect()
        fstate.init_db(conn)
        cid = hashlib.sha1(rec["group"].encode()).hexdigest()[:12]
        strong = any("identity" in w for w in rec["why"])
        fid = fstate.record_confirmed(conn, host, url=rec["url"], program=program,
                                      signal_class=f"authz-swap:{cid}", vuln_class="idor",
                                      score=15, evidence=evidence, confidence=0.9 if strong else 0.8)
        conn.close()
    except Exception:  # noqa: BLE001  the swap log still holds the evidence
        return None
    done[rec["group"]] = fid
    ledger.write_text(json.dumps(done, indent=1))
    return fid


def ingest(key: str, flows: list[dict]) -> dict:
    """Keep only flows on hosts the authoritative check puts in scope, paying, and in this
    workspace's program. Body capped; auth header values were redacted by the agent and are
    redacted again here in case an older agent build did not."""
    if not flows:
        return {"kept": 0, "dropped": 0}
    keys = program_keys(key)
    hosts = sorted({(urlsplit(f.get("url", "")).hostname or "").lower() for f in flows} - {""})
    verdicts = _scope(hosts)
    st = _state(key)
    marks_a, marks_b = _markers(key, "A"), _markers(key, "B")
    kept, dropped = [], 0
    for f in flows:
        host = (urlsplit(f.get("url", "")).hostname or "").lower()
        v = verdicts.get(host) or {}
        if not (v.get("in_scope") and v.get("pays") and (v.get("program") or "").lower() in keys):
            dropped += 1
            continue
        rec = {
            "id": str(f.get("id") or uuid.uuid4().hex[:12])[:40], "ts": float(f.get("ts") or time.time()),
            "ctx": str(f.get("ctx") or "")[:64], "method": str(f.get("method") or "GET").upper()[:10],
            "url": str(f.get("url") or "")[:4000], "origin": str(f.get("origin") or "")[:300],
            "req_headers": {k: ("<redacted>" if _secret_header(k) else str(v)[:500])
                            for k, v in (f.get("req_headers") or {}).items()},
            "status": int(f.get("status") or 0), "resp_ct": str(f.get("resp_ct") or "")[:120],
            "resp_body": str(f.get("resp_body") or "")[:BODY_CAP], "type": str(f.get("type") or "")[:20],
        }
        kept.append(rec)
        # Learn which context is which account from whose identity the responses carry. Only
        # fills a role nobody holds yet, on a context with no role: never re-labels. (A swap
        # that leaks A's data into B's context once flipped B to "A" and stopped the lane.)
        if st.get("roles_by") != "operator" and rec["ctx"] and not _role(st, rec["ctx"]):
            body = rec["resp_body"].lower()
            hit_a = any(m.lower() in body for m in marks_a)
            hit_b = any(m.lower() in body for m in marks_b)
            if hit_a != hit_b:
                role = "A" if hit_a else "B"
                if not _ctx_of(st, role):
                    st.setdefault("roles", {})[rec["ctx"]] = role
                    st["roles_by"] = "identity"
                    _save_state(key, st)
    if kept:
        with _lock:
            rows = _load_flows(key)
            rows.extend(kept)
            del rows[:-MAX_FLOWS]
            with (_dir(key) / "flows.jsonl").open("a", encoding="utf-8") as fh:
                for r in kept:
                    fh.write(json.dumps(r, ensure_ascii=False) + "\n")
    return {"kept": len(kept), "dropped": dropped}


def _secret_header(name: str) -> bool:
    n = name.lower()
    return n in ("cookie", "authorization", "proxy-authorization") or bool(
        re.search(r"token|auth|session|csrf|xsrf|api-?key|secret|signature", n))


def agent_result(res: dict) -> dict:
    j = _jobs.get(str(res.get("id") or ""))
    if not j:
        return {"ok": False}
    j.update(state="done", done=time.time())
    key = j["key"]
    if j["type"] == "login":
        lg = _agent.setdefault("login", {}).setdefault(key, {})
        lg[j["role"]] = {"status": res.get("status"), "detail": str(res.get("detail") or "")[:300],
                         "ts": time.time()}
        j["result"] = lg[j["role"]]
        if res.get("ctx") and res.get("status") == "logged-in":
            st = _state(key)
            if not _ctx_of(st, j["role"]):
                set_role(key, res["ctx"], j["role"])
        return {"ok": True}
    b = {"status": res.get("status"), "ct": res.get("ct") or "", "body": str(res.get("body") or "")[:BODY_CAP],
         "error": res.get("error"), "redirected": res.get("redirected")}
    if j["type"] == "check":
        st = int(b["status"] or 0)
        expired = bool(b["error"]) is False and (st in (0, 401, 403) or 300 <= st < 400)
        lg = _agent.setdefault("login", {}).setdefault(key, {})
        lg.setdefault(j["role"], {})["session"] = "expired" if expired else ("ok" if 200 <= st < 300 else f"status {st}")
        if expired:
            try:
                queue_login(key, j["role"], reason="session expired")
            except ValueError as e:
                lg[j["role"]]["detail"] = f"session expired; {e}"
        return {"ok": True}
    flows = _load_flows(key)
    a = next((f for f in reversed(flows) if f["id"] == j["flow"]), {})
    st = _state(key)
    b_ctx = _ctx_of(st, "B")
    base = next((f for f in reversed(flows) if f.get("ctx") == b_ctx and _group(f) == j["group"]), None)
    # Identity markers are A's email/username only: an object id echoed back (often in a 200
    # error body) proves nothing.
    verdict, why = judge(a, b, base, _markers(key, "A"))
    rec = {"job": j["id"], "ts": time.time(), "group": j["group"], "flow": j["flow"], "url": j["url"],
           "method": j["method"], "ids": object_refs(j["url"])[1], "verdict": verdict, "why": why,
           "a": None, "a_status": a.get("status"), "a_size": len(a.get("resp_body") or ""),
           "b_status": b["status"], "b_ct": b["ct"], "b_size": len(b["body"]), "b_body": b["body"],
           "b_error": b["error"], "baseline": base.get("id") if base else None, "auto": bool(j.get("auto"))}
    rec.pop("a")
    if verdict == "B-got-A-data":
        rec["finding"] = _mint(key, rec, a, b, base)
    with (_dir(key) / "swaps.jsonl").open("a", encoding="utf-8") as fh:
        fh.write(json.dumps(rec, ensure_ascii=False) + "\n")
    j["verdict"] = verdict
    return {"ok": True, "verdict": verdict}
