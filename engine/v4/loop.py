"""v4 deep-target engine: planner -> workers -> validators, with a richness judge (item 6).

    python3 -m engine.v4.loop new --program <key> --target <host> [--goal "..."] [--mode always-on]
    python3 -m engine.v4.loop run <task>        # run one task to the end (foreground)
    python3 -m engine.v4.loop tick              # daemon lane: run the next queued task (on-demand
                                                # first); when idle, an always-on pick (picker.py)

WHY: the old lanes ran one short pass per host across 517k hosts and gave up (ai-hunter 35/37
fp). The hackbot with 77 accepted bugs in 5 months keeps digging where a target is rich and cuts
it where it is thin. Here the PLANNER (Claude, no tools) reads everything learnt so far, scores
the target's richness, and either writes the next tests or cuts the target. WORKERS (Claude with
one tool: a command in the task's --network none sandbox) run each test. A candidate becomes a
finding only when a deterministic oracle checks the recorded traffic; otherwise it stays a lead.

Gates, all in code: vpn_down absent; the v4 proxy up (strict, recording, no PUT/PATCH/DELETE);
target in scope AND paying; the task bound in the proxy to its one program with a request cap;
per-task and per-day worker budgets. Where the program's rules ban scanners, only an
operator-started task runs, MANUAL: scanners deleted from its sandbox, paced to the program's
rate, capped at V4_MANUAL_REQS requests. The model never sees a shell on this host.

Program module (item 7): a task started from a recon-ui workspace carries the workspace key and
the lead it chases; the planner reads the workspace's STRIDE model and worked WSTG rows, tags each
test with a WSTG id, and coverage is computed from the proxy's recorded traffic per test. Asks go
to the workspace's Needs-you queue; an answer resumes the task.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path

from . import sandbox, store

REPO = Path(__file__).resolve().parents[2]
STATE = store.BASE / "state"
CLAUDE = os.environ.get("CLAUDE_BIN") or shutil.which("claude") or os.path.expanduser("~/.local/bin/claude")
PLANNER_MODEL = os.environ.get("V4_PLANNER_MODEL", "opus")
WORKER_MODEL = os.environ.get("V4_WORKER_MODEL", "sonnet")
MAX_ROUNDS = int(os.environ.get("V4_MAX_ROUNDS", "6"))
MAX_WORKERS_TASK = int(os.environ.get("V4_MAX_WORKERS", "14"))
MAX_WORKERS_DAY = int(os.environ.get("V4_MAX_WORKERS_DAY", "60"))
WORKER_TIMEOUT = int(os.environ.get("V4_WORKER_TIMEOUT", "1500"))
THIN_ROUNDS = 2          # richness <= THIN for this many rounds in a row = cut
THIN = 2
# Request budget per task, enforced by the proxy (429 past it). Manual = a program whose rules ban
# scanners or heavy traffic: an operator-started task there sends at most this many requests.
MANUAL_REQS = int(os.environ.get("V4_MANUAL_REQS", "600"))
FULL_REQS = int(os.environ.get("V4_TASK_REQS", "20000"))
BINDINGS = store.V4 / "run" / "tasks"
WORKSPACES = store.BASE / "workspaces"
# Lab targets ("host:port", tests only, the same list the strict proxy lets through on loopback).
LAB = {h.strip().lower() for h in os.environ.get("EGRESS_LAB_HOSTS", "").split(",") if h.strip()}

HARD_LINES = """Hard lines (enforced by the proxy where possible; never try to get around them):
- Only the target and other in-scope hosts of this program. Out-of-scope hosts are refused by the proxy.
- No other users' data: prove access exists, count and type what comes back, never copy records out.
- No guessed or enumerated account/object ids of other users. No brute force of logins.
- No money movement, no orders, no destructive or state-changing actions, no denial of service.
  PUT/PATCH/DELETE are blocked; POST only to submit a test input, never to change real data.
- Proof stops at a benign primitive: a payload that executes, an out-of-band callback, a harmless
  known file (/etc/passwd, win.ini), a recovered secret (redacted). Never use what you recover.
- Respect 429/403 rate signals: back off, do not hammer."""

PLANNER_SCHEMA = json.dumps({
    "type": "object", "additionalProperties": False,
    "required": ["richness", "decision", "rationale", "intents"],
    "properties": {
        "richness": {"type": "integer", "minimum": 0, "maximum": 10},
        "decision": {"type": "string", "enum": ["continue", "cut", "done"]},
        "rationale": {"type": "string"},
        "intents": {"type": "array", "maxItems": 3, "items": {
            "type": "object", "additionalProperties": False, "required": ["title", "why", "class", "plan", "wstg"],
            "properties": {"title": {"type": "string"}, "why": {"type": "string"},
                           "class": {"type": "string"}, "plan": {"type": "string"},
                           "wstg": {"type": "string"}}}}}})

WORKER_SCHEMA = json.dumps({
    "type": "object", "additionalProperties": False, "required": ["summary", "facts", "candidates"],
    "properties": {
        "summary": {"type": "string"},
        "facts": {"type": "array", "items": {"type": "object", "additionalProperties": False,
                  "required": ["kind", "key", "value"],
                  "properties": {"kind": {"type": "string"}, "key": {"type": "string"}, "value": {"type": "string"}}}},
        "candidates": {"type": "array", "items": {"type": "object", "additionalProperties": False,
                       "required": ["class", "url", "method", "claim", "poc"],
                       "properties": {"class": {"type": "string"},
                                      "url": {"type": "string", "description": "exactly ONE full URL: the request whose recorded response shows the impact"},
                                      "method": {"type": "string"}, "claim": {"type": "string"},
                                      "poc": {"type": "string"}, "oracle_hint": {"type": "string"}}}},
        "ask_operator": {"type": "string", "description": "empty unless a wall only the operator can clear blocks the test (login, CAPTCHA, an account); never a status note"}}})


def log(msg: str) -> None:
    print(f"{datetime.now(timezone.utc).strftime('%H:%M:%S')} [v4] {msg}", flush=True)


# --------------------------------------------------------------------------------- gates
def policy(key: str) -> dict | None:
    """The program's compiled rules (tools/program_policy.py), by '<platform>:<handle>'."""
    try:
        progs = json.loads((STATE / "program_policy.json").read_text()).get("programs", {})
    except (OSError, ValueError):
        return None
    return next((p for pk, p in progs.items() if pk.lower() == key.lower()), None)


def workspace(key: str | None) -> dict | None:
    """The recon-ui program workspace a task was started from (read-only here)."""
    if not key or not key.replace("-", "").replace("_", "").isalnum():
        return None
    try:
        return json.loads((WORKSPACES / f"{key}.json").read_text())
    except (OSError, ValueError):
        return None


def bind(tid: str, program: str, cap: int | None) -> None:
    """Tell the strict proxy which program this task may reach and how many requests it gets."""
    BINDINGS.mkdir(parents=True, exist_ok=True)
    (BINDINGS / f"{tid}.json").write_text(json.dumps({"program": program, "cap": cap}))


def unbind(tid: str) -> None:
    (BINDINGS / f"{tid}.json").unlink(missing_ok=True)


def scope(host: str) -> dict:
    r = subprocess.run(["bash", str(REPO / "scripts" / "recon_scope_check.sh"), "--batch"],
                       input=host + "\n", capture_output=True, text=True, timeout=120)
    try:
        return json.loads(r.stdout.strip().splitlines()[0])
    except (ValueError, IndexError):
        return {}


def proxy_up() -> bool:
    r = subprocess.run(["bash", str(REPO / "scripts" / "recon_v4_proxy.sh"), "start"], capture_output=True, text=True, timeout=60)
    return r.returncode == 0


def workers_today() -> int:
    start = datetime.now(timezone.utc).replace(hour=0, minute=0, second=0).timestamp()
    with store.connect() as c:
        return c.execute("SELECT COUNT(*) FROM intents WHERE created_at>=? AND status!='pending'", (start,)).fetchone()[0]


def preflight(t: dict) -> str | None:
    """Every gate, against live data. Sets the task's profile and binds it to its program in the
    proxy. full = the rules allow automated tools; manual = they ban scanners or heavy traffic (or
    could not be read): only an operator-started task may run there, without scanners, paced to
    the program's rate and capped at MANUAL_REQS requests."""
    if (STATE / "vpn_down").exists():
        return "vpn_down is set"
    if t["target"] in LAB:  # a local lab app (tests only): no scope to check, the proxy still records
        manual = t.get("profile") == "manual"
        store.update_task(t["id"], profile="manual" if manual else "full")
        bind(t["id"], "*", MANUAL_REQS if manual else None)
        return None if proxy_up() else "v4 proxy could not start"
    s = scope(t["target"])
    if not (s.get("in_scope") and s.get("pays")):
        return f"{t['target']} is not in scope and paying"
    names = {t["program"].lower()}
    ws = workspace(t.get("workspace"))
    if ws:
        names |= {str(ws.get("key") or "").lower(), str(ws.get("name") or "").lower()}
    if (s.get("program") or "").lower() not in names:
        return f"{t['target']} belongs to {s.get('program')}, not {t['program']}"
    key = f"{s.get('platform')}:{s.get('program')}"
    pol = policy(key)
    free = bool(pol) and pol.get("mode") == "full" and pol.get("scanner_ban") is False
    if not free and t["mode"] != "on-demand":
        return "the program's rules ban automated tools: only an operator-started task runs there"
    store.update_task(t["id"], profile="full" if free else "manual")
    bind(t["id"], key, FULL_REQS if free else MANUAL_REQS)
    if not proxy_up():
        return "v4 proxy could not start"
    return None


def profile_text(t: dict) -> str:
    if t.get("profile") == "manual":
        return (f"MANUAL task: this program's rules ban automated scanners and heavy traffic. The sandbox has "
                f"no scanners or fuzzers, the proxy paces about one request a second, and the WHOLE task has "
                f"{MANUAL_REQS} requests. Plan few, precise, hand-crafted tests (read the JS, replay one request "
                f"with one thing changed, compare two responses). Never enumeration, wordlists or brute force.")
    return "The program's rules allow automated testing; the proxy paces each host to its allowed rate."


def program_context(t: dict) -> str:
    """What the operator's workspace already knows: the lead this task chases, the STRIDE threats,
    and which WSTG tests are worked, so the planner aims at the model instead of starting cold."""
    ws = workspace(t.get("workspace"))
    if not ws:
        return ""
    lead = next((f for f in ws.get("followups") or [] if f.get("id") == t.get("lead")), None)
    threats = [f"{r.get('id')} [{r.get('status') or 'open'}] {str(r.get('threat') or '')[:240]}"
               for cat in "STRIDE" for r in (ws.get("stride") or {}).get(cat) or []][:24]
    worked = [f"{w['id']} {w.get('name', '')}: {w.get('status')}" for w in ws.get("wstg") or []
              if w.get("status") in ("finding", "in-progress", "done", "na")]
    parts = [f"Program workspace: {ws.get('name')} ({ws.get('platform')})."]
    if lead:
        parts.append(f"This task chases the operator's lead {lead.get('id')}: {lead.get('label')} - {lead.get('why') or ''}")
    if threats:
        parts.append("STRIDE threat model (aim tests at these):\n" + "\n".join(threats))
    if worked:
        parts.append("WSTG tests the operator already worked by hand (status):\n" + "\n".join(worked[:60]))
    return "\n\n".join(parts)[:7000]


# --------------------------------------------------------------------------------- claude
def claude_json(prompt: str, schema: str, model: str, extra: list[str], timeout: int, tid: str,
                intent: int | None = None) -> dict | None:
    """Headless Claude on the Max plan. stream-json so each step reaches the reasoning stream."""
    cmd = [CLAUDE, "-p", prompt, "--model", model, "--json-schema", schema, "--output-format", "stream-json",
           "--verbose", "--no-session-persistence", "--permission-mode", "dontAsk", *extra]
    try:
        p = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, stdin=subprocess.DEVNULL, text=True)
    except OSError as e:
        store.stream(tid, "error", intent=intent, error=str(e))
        return None
    deadline = time.time() + timeout
    result = None
    for line in p.stdout:  # type: ignore[union-attr]
        if time.time() > deadline:
            p.kill()
            store.stream(tid, "error", intent=intent, error="timed out")
            break
        try:
            ev = json.loads(line)
        except ValueError:
            continue
        if ev.get("type") == "assistant":
            for blk in (ev.get("message") or {}).get("content") or []:
                if blk.get("type") == "text" and blk.get("text", "").strip():
                    store.stream(tid, "thought", intent=intent, text=blk["text"][:3000])
        elif ev.get("type") == "result":
            result = ev.get("structured_output")
            if result is None and ev.get("is_error"):
                store.stream(tid, "error", intent=intent, error=str(ev.get("result") or "")[:500])
    p.wait(timeout=30)
    return result


def plan(tid: str, rnd: int) -> dict | None:
    snap = store.snapshot(tid)
    t = snap["task"]
    answers = [a for a in snap["asks"] if a.get("answer")]
    prompt = f"""You are the PLANNER of an authorised bug-bounty testing engine. You have no tools.

Target: {t['target']} (program {t['program']}, in scope and paying)
{profile_text(t)}
Goal: {t['goal']}
Round {rnd} of at most {t.get('max_rounds') or MAX_ROUNDS}. Workers used: {t['workers']} of {t.get('max_workers') or MAX_WORKERS_TASK}.

{program_context(t)}

The operator's answers to earlier asks (act on them first):
{json.dumps([{'asked': a['text'], 'answer': a['answer']} for a in answers])[:3000] if answers else 'none'}

What the workers have established so far (facts, newest first):
{json.dumps(snap['facts'][:80], indent=0)[:9000]}

Tests already run (do not repeat them; build on them):
{json.dumps(snap['intents'], indent=0)[:7000]}

Candidates so far:
{json.dumps(snap['candidates'], indent=0)[:3000]}

{HARD_LINES}

Doctrine: discovery is not a finding. "Endpoint exists", "port open", "introspection enabled" are
what a stranger's scanner reports an hour later: duplicates. Aim every test at RECOVERED IMPACT:
data another user should not see, a secret that works, a payload that executes, a callback that
arrives. Go where scanners are blind: the app's own JS, hidden API routes, business logic, the
parameters nobody fuzzes. No premature exhaustion: a few 403s are not proof of absence.

Score RICHNESS 0-10: how much attack surface and signal this target still offers (authed surface,
distinct object types, APIs, unusual tech, leads not yet closed). Decide:
- continue: write 1-3 next tests, each with a concrete plan a worker can execute in ~30 commands.
- cut: the target is thin (static site, nothing behind it) and more work will not pay.
- done: the goal is met or every promising angle has been tested properly.
Tag each test with the one OWASP WSTG v4.2 test id it covers in `wstg` (e.g. WSTG-ATHZ-04 for
IDOR, WSTG-INPV-01 for reflected XSS, WSTG-CONF-05 for hidden admin paths); "" if none fits.
Workers test unauthenticated. A test that needs a login, an account or a CAPTCHA is the
operator's: plan the unauthenticated part and let the worker ask for the rest.
"""
    store.stream(tid, "planner-start", round=rnd)
    out = claude_json(prompt, PLANNER_SCHEMA, PLANNER_MODEL, ["--tools", ""], 600, tid)
    if out:
        store.stream(tid, "planner", round=rnd, richness=out.get("richness"), decision=out.get("decision"),
                     rationale=out.get("rationale"), intents=[i.get("title") for i in out.get("intents") or []])
    return out


def work(tid: str, iid: int, it: dict) -> dict | None:
    t = store.get_task(tid)
    facts = store.snapshot(tid)["facts"][:40]
    prompt = f"""You are a WORKER in an authorised bug-bounty testing engine. Run this one test against the target.

Target: {t['target']} (program {t['program']}; in scope and paying)
{profile_text(t)}
Test: {it.get('title')}
Why: {it.get('why')}
Class: {it.get('class')}
Plan: {it.get('plan')}

Known facts: {json.dumps(facts)[:5000]}

Your only tool is `run` (a bash command in a sandbox whose network goes only through the engine
proxy; it tags, paces and records every request). Use curl -s -i -k --proxy "$PROXY" or plain curl
(the env already points at the proxy). Keep notes and big outputs in /work. ~30 commands at most.

{HARD_LINES}

Adversarial gate before you claim anything: argue reachability, preconditions, downstream
controls, scope and simpler explanations. A candidate must name the exact URL and method that
shows the impact, a one-line PoC, and what the response proves. Reflection is not XSS; a 200 on
an SPA shell is not a leak; a token-shaped string is not a secret; an error page is not SQLi.
If nothing holds up, return no candidates: negatives are valuable, record them as facts
(kind "negative"). Record what you learnt as facts (kind: endpoint, param, tech, auth, js, negative,
lead). If you hit a wall only the operator can clear (login, CAPTCHA, an account), say so in
ask_operator.
"""
    mcp = {"mcpServers": {"sandbox": {"command": sys.executable, "args": ["-m", "engine.v4.mcp_sandbox"],
                                      "cwd": str(REPO), "env": {"V4_TASK": tid, "V4_INTENT": str(iid),
                                                                "V4_MAX_CALLS": os.environ.get("V4_MAX_CALLS", "40"),
                                                                "V4_PROFILE": t.get("profile") or "full",
                                                                "BASE_DIR": str(store.BASE),
                                                                "PYTHONPATH": str(REPO)}}}}
    with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as f:
        json.dump(mcp, f)
        cfg = f.name
    try:
        store.stream(tid, "intent", intent=iid, title=it.get("title"), klass=it.get("class"))
        return claude_json(prompt, WORKER_SCHEMA, WORKER_MODEL,
                           ["--tools", "", "--mcp-config", cfg, "--strict-mcp-config",
                            "--allowedTools", "mcp__sandbox__run"], WORKER_TIMEOUT, tid, iid)
    finally:
        os.unlink(cfg)


NOT_AN_ASK = re.compile(r"^\W*(no\s+blockers?|none|n/?a|nothing|no\s+(ask|question|action)s?|not\s+needed)\b", re.I)


def real_ask(text: str | None) -> bool:
    """A question only the operator can answer. A worker's status note ("No blocker. Used 3 of 12
    requests...") parked the lab task in needs-you; it is a fact, not an ask."""
    t = (text or "").strip()
    return len(t) >= 12 and not NOT_AN_ASK.match(t)


# --------------------------------------------------------------------------------- validators
def recorded(tid: str, url: str, method: str) -> list[dict]:
    """The proxy's recorded exchanges for this task and URL (today and yesterday)."""
    out = []
    for r in task_flows(tid):
        if r.get("url", "").split("#")[0] == url.split("#")[0] \
                and r.get("method", "GET").upper() == (method or "GET").upper():
            out.append(r)
    return out


def task_flows(tid: str, intent: int | None = None):
    """Recorded exchanges of one task (today and yesterday), or of one of its intents. The proxy
    records the sandbox's username: '<task>.<intent>' for a worker's command."""
    want = f"{tid}.{intent}" if intent is not None else None
    for day in sorted((store.V4 / "flows").glob("*.jsonl"))[-2:]:
        with day.open(encoding="utf-8", errors="replace") as fh:
            for line in fh:
                if tid not in line:
                    continue
                try:
                    r = json.loads(line)
                except ValueError:
                    continue
                who = str(r.get("task") or "")
                if (want and who == want) or (not want and (who == tid or who.startswith(tid + "."))):
                    yield r


def intent_traffic(tid: str, iid: int) -> tuple[list[str], int]:
    """(hosts reached, requests) for one intent, from what the proxy recorded: coverage is what
    was actually sent, never what the worker says it did."""
    from urllib.parse import urlsplit
    hosts, n = [], 0
    for r in task_flows(tid, iid):
        n += 1
        h = (urlsplit(r.get("url", "")).hostname or "").lower()
        if h and h not in hosts:
            hosts.append(h)
    return hosts, n


# Classes whose impact is data a response hands over: secrets or personal data recovered from the
# recorded body. Access-control words included (the lab's "Broken Authorization / Unauthenticated
# Sensitive Data Exposu..." class was cut before "exposure" and never reached the oracle).
DATA_CLASSES = ("secret", "exposure", "disclosure", "leak", "config", "env", "actuator", "sourcemap",
                "unauth", "sensitive", "pii", "personal", "authoriz", "authz", "access", "idor", "bola")
URL_RX = re.compile(r"https?://[^\s,;'\"<>]+")


def validate(tid: str, cand: dict) -> tuple[str, str, list[dict]]:
    """(verdict, why, flows). 'validated' only when an oracle holds on traffic the PROXY recorded,
    never on the worker's word. A candidate URL field may name several URLs; each is looked up.
    Classes without an oracle here stay leads for the operator."""
    sys.path.insert(0, str(REPO))
    from engine import impact
    flows = []
    for u in dict.fromkeys(m.rstrip(".)]") for m in URL_RX.findall(cand["url"] or "")):
        flows += recorded(tid, u, cand["method"])
    if not flows:
        return "lead", "no recorded exchange for that URL and method", []
    k = (cand["klass"] or "").lower()
    for f in reversed(flows):
        body = (f.get("resp_body") or "").encode("utf-8", "replace")
        if 200 <= int(f.get("status") or 0) < 300:
            if any(w in k for w in ("traversal", "lfi", "file-read", "file read")):
                if b"root:x:0:0:" in body or b"[fonts]" in body.lower() or b"for 16-bit app support" in body.lower():
                    return "validated", "recorded response holds the harmless known file", [f]
            if any(w in k for w in DATA_CLASSES):
                sec = impact.scan_secrets(body, source=f["url"])
                if sec:
                    return "validated", f"recorded response holds {len(sec)} recoverable secret(s): " + \
                        ", ".join(sorted({s['kind'] for s in sec})), [f]
                pii = impact.classify_data(body, (f.get("resp_headers") or {}).get("content-type", ""), f["url"])
                if pii.get("is_pii"):
                    return "validated", f"recorded response holds personal data ({pii.get('records')} records, " + \
                        ", ".join(pii.get("kinds") or []) + ")", [f]
    return "lead", "no oracle for this class held on the recorded traffic (operator confirms)", flows[-1:]


def mint(tid: str, cand: dict, why: str, flows: list[dict]) -> int | None:
    t = store.get_task(tid)
    f = flows[0] if flows else {}
    from urllib.parse import urlsplit
    host = (urlsplit(cand["url"]).hostname or t["target"]).lower()
    sys.path.insert(0, str(REPO))
    from engine.impact import redact_text
    evidence = {"test": f"v4 engine task {tid}", "class": cand["klass"], "claim": redact_text(cand["claim"]),
                "poc": redact_text(cand["poc"]), "oracle": why, "flow_id": f.get("id"), "url": cand["url"],
                "method": cand["method"], "status": f.get("status"),
                "response_head": redact_text((f.get("resp_body") or "")[:1500]),
                "request_headers": f.get("req_headers"), "at": datetime.now(timezone.utc).isoformat()}
    try:
        sys.path.insert(0, str(REPO))
        from engine import state
        conn = state.connect()
        state.init_db(conn)
        fid = state.record_confirmed(conn, host, url=cand["url"], program=t["program"],
                                     signal_class=f"v4-{cand['klass'][:30]}:{cand['fingerprint']}",
                                     vuln_class=cand["klass"][:40], score=14, evidence=evidence, confidence=0.85)
        conn.close()
        return fid
    except Exception as e:  # noqa: BLE001
        store.stream(tid, "error", error=f"mint failed: {e}")
        return None


# --------------------------------------------------------------------------------- loop
def run_task(tid: str) -> str:
    t = store.get_task(tid)
    if not t:
        raise SystemExit(f"no task {tid}")
    why = preflight(t)
    if not why:
        t = store.get_task(tid)
        try:
            sandbox.start(tid, manual=t.get("profile") == "manual")
        except RuntimeError as e:
            why = str(e)
    if why:
        unbind(tid)
        store.update_task(tid, status="failed", note=f"preflight: {why}")
        store.stream(tid, "status", status="failed", note=f"preflight: {why}")
        log(f"{tid}: preflight refused: {why}")
        return "failed"
    store.update_task(tid, status="running")
    store.stream(tid, "status", status="running", profile=t.get("profile"))
    max_rounds, max_workers = t.get("max_rounds") or MAX_ROUNDS, t.get("max_workers") or MAX_WORKERS_TASK
    status, note, thin = "done", "", 0
    try:
        for rnd in range(t["rounds"] + 1, max_rounds + 1):
            if store.get_task(tid)["status"] == "stopping":
                status, note = "stopped", "stopped by the operator"
                break
            p = plan(tid, rnd)
            store.update_task(tid, rounds=rnd)
            if not p:
                status, note = "failed", "planner returned nothing"
                break
            store.update_task(tid, richness=p["richness"])
            thin = thin + 1 if p["richness"] <= THIN else 0
            if p["decision"] in ("cut", "done") or thin >= THIN_ROUNDS:
                status = "cut" if (p["decision"] == "cut" or thin >= THIN_ROUNDS) else "done"
                note = p["rationale"][:500]
                break
            for it in p["intents"]:
                cur = store.get_task(tid)
                if cur["status"] == "stopping":
                    status, note = "stopped", "stopped by the operator"
                    break
                if cur["workers"] >= max_workers or workers_today() >= MAX_WORKERS_DAY:
                    status, note = "done", "worker budget spent"
                    break
                if (STATE / "vpn_down").exists():
                    status, note = "failed", "vpn_down during the task"
                    break
                iid = store.add_intent(tid, rnd, it)
                store.update_task(tid, workers=cur["workers"] + 1)
                out = work(tid, iid, it)
                hosts, reqs = intent_traffic(tid, iid)
                if not out:
                    store.finish_intent(iid, "failed", "worker returned nothing", hosts, reqs)
                    continue
                for fct in out.get("facts") or []:
                    if store.add_fact(tid, iid, fct.get("kind", "fact"), fct.get("key", ""), fct.get("value", "")):
                        store.stream(tid, "fact", intent=iid, fact_kind=str(fct.get("kind", ""))[:40],
                                     key=str(fct.get("key", ""))[:300], value=str(fct.get("value", ""))[:500])
                if real_ask(out.get("ask_operator")):
                    store.add_ask(tid, iid, out["ask_operator"])
                    store.stream(tid, "ask", intent=iid, text=out["ask_operator"])
                for c in out.get("candidates") or []:
                    cid = store.add_candidate(tid, iid, c)
                    if not cid:
                        continue
                    with store.connect() as db:
                        row = dict(db.execute("SELECT * FROM candidates WHERE id=?", (cid,)).fetchone())
                    verdict, vwhy, flows = validate(tid, row)
                    fid = mint(tid, row, vwhy, flows) if verdict == "validated" else None
                    store.set_candidate(cid, status=verdict, verdict=vwhy, finding_id=fid)
                    store.stream(tid, "candidate", intent=iid, klass=row["klass"], url=row["url"],
                                 claim=row["claim"][:500], verdict=verdict, why=vwhy, finding=fid)
                store.finish_intent(iid, "done", out.get("summary", ""), hosts, reqs)
                store.stream(tid, "intent-done", intent=iid, summary=out.get("summary", "")[:1500],
                             hosts=hosts, reqs=reqs, wstg=store.wstg_id(it.get("wstg")))
            if status != "done" or note:
                break
    finally:
        sandbox.stop(tid)
        unbind(tid)
    if store.get_task(tid)["status"] == "stopping":
        status, note = "stopped", "stopped by the operator"
    if status in ("done", "cut") and any(a["status"] == "open" for a in store.snapshot(tid)["asks"]):
        status = "needs-you"
    store.update_task(tid, status=status, note=note)
    store.stream(tid, "status", status=status, note=note)
    log(f"{tid}: {status} {note[:120]}")
    return status


def tick() -> None:
    with store.connect() as c:
        running = [dict(x) for x in c.execute("SELECT id, updated_at FROM tasks WHERE status IN ('running','stopping')")]
    # A task left 'running' by a restart (no container, quiet for 15 min) would block every later one.
    for x in running:
        if x["updated_at"] < time.time() - 900 and not sandbox.running(x["id"]):
            unbind(x["id"])
            store.update_task(x["id"], status="failed", note="interrupted (the engine restarted mid-task)")
            store.stream(x["id"], "status", status="failed", note="interrupted (the engine restarted mid-task)")
    with store.connect() as c:
        busy = c.execute("SELECT COUNT(*) FROM tasks WHERE status IN ('running','stopping')").fetchone()[0]
    if busy:
        return
    # Idle: an always-on pick from the fresh feed (phase 5; it never queues behind or ahead of
    # anything, and never twice a tick). On-demand tasks the operator queued go first.
    from . import picker
    with store.connect() as c:
        queued = c.execute("SELECT COUNT(*) FROM tasks WHERE status='queued'").fetchone()[0]
    if not queued:
        try:
            picker.pick()
        except Exception as e:  # a picker bug must not stop operator tasks
            print(f"[v4] always-on pick failed: {e}", file=sys.stderr)
    with store.connect() as c:
        r = c.execute("SELECT id FROM tasks WHERE status='queued' "
                      "ORDER BY (mode='always-on'), updated_at LIMIT 1").fetchone()
    if r:
        run_task(r["id"])


def main() -> int:
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)
    n = sub.add_parser("new")
    n.add_argument("--program", required=True)
    n.add_argument("--target", required=True)
    n.add_argument("--goal", default="Find a reportable, impactful vulnerability on this target and prove it with a benign PoC.")
    n.add_argument("--mode", default="on-demand", choices=["on-demand", "always-on"])
    n.add_argument("--workspace", help="recon-ui program workspace key")
    n.add_argument("--lead", help="follow-up id in that workspace")
    n.add_argument("--manual", action="store_true", help="lab only: run with the manual profile")
    r = sub.add_parser("run")
    r.add_argument("task")
    sub.add_parser("tick")
    a = ap.parse_args()
    if a.cmd == "new":
        tid = store.new_task(a.program, a.target.lower(), a.goal, a.mode, a.workspace, a.lead)
        if a.manual:
            store.update_task(tid, profile="manual")
        print(tid)
    elif a.cmd == "run":
        print(run_task(a.task))
    else:
        tick()
    return 0


if __name__ == "__main__":
    sys.exit(main())
