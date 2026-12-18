"""v4 deep-target engine: planner -> workers -> validators, with a richness judge (item 6).

    python3 -m engine.v4.loop new --program <key> --target <host> [--goal "..."] [--mode always-on]
    python3 -m engine.v4.loop run <task>        # run one task to the end (foreground)
    python3 -m engine.v4.loop tick              # daemon lane: run the oldest queued task, if any

WHY: the old lanes ran one short pass per host across 517k hosts and gave up (ai-hunter 35/37
fp). The hackbot with 77 accepted bugs in 5 months keeps digging where a target is rich and cuts
it where it is thin. Here the PLANNER (Claude, no tools) reads everything learnt so far, scores
the target's richness, and either writes the next tests or cuts the target. WORKERS (Claude with
one tool: a command in the task's --network none sandbox) run each test. A candidate becomes a
finding only when a deterministic oracle checks the recorded traffic; otherwise it stays a lead.

Gates, all in code: vpn_down absent; the v4 proxy up (strict, recording, no PUT/PATCH/DELETE);
target in scope AND paying; the program's rules allow automated tools; per-task and per-day
worker budgets. The model never sees a shell on this host.
"""
from __future__ import annotations

import argparse
import json
import os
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
            "type": "object", "additionalProperties": False, "required": ["title", "why", "class", "plan"],
            "properties": {"title": {"type": "string"}, "why": {"type": "string"},
                           "class": {"type": "string"}, "plan": {"type": "string"}}}}}})

WORKER_SCHEMA = json.dumps({
    "type": "object", "additionalProperties": False, "required": ["summary", "facts", "candidates"],
    "properties": {
        "summary": {"type": "string"},
        "facts": {"type": "array", "items": {"type": "object", "additionalProperties": False,
                  "required": ["kind", "key", "value"],
                  "properties": {"kind": {"type": "string"}, "key": {"type": "string"}, "value": {"type": "string"}}}},
        "candidates": {"type": "array", "items": {"type": "object", "additionalProperties": False,
                       "required": ["class", "url", "method", "claim", "poc"],
                       "properties": {"class": {"type": "string"}, "url": {"type": "string"},
                                      "method": {"type": "string"}, "claim": {"type": "string"},
                                      "poc": {"type": "string"}, "oracle_hint": {"type": "string"}}}},
        "ask_operator": {"type": "string"}}})


def log(msg: str) -> None:
    print(f"{datetime.now(timezone.utc).strftime('%H:%M:%S')} [v4] {msg}", flush=True)


# --------------------------------------------------------------------------------- gates
def automation_allowed(program: str) -> tuple[bool, str]:
    try:
        progs = json.loads((STATE / "program_policy.json").read_text()).get("programs", {})
    except (OSError, ValueError):
        return False, "program policy unreadable"
    for pk, p in progs.items():
        if program.lower() in ((p.get("handle") or "").lower(), pk.split(":", 1)[-1].lower()):
            if p.get("mode") == "full" and p.get("scanner_ban") is False:
                return True, f"rules allow automation ({p.get('rps')} req/s)"
            return False, "the program's rules ban automated tools"
    return False, "no rules read for this program"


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
    if (STATE / "vpn_down").exists():
        return "vpn_down is set"
    if t["target"] in LAB:  # a local lab app (tests only): no scope to check, the proxy still records
        return None if proxy_up() else "v4 proxy could not start"
    ok, why = automation_allowed(t["program"])
    if not ok:
        return why
    s = scope(t["target"])
    if not (s.get("in_scope") and s.get("pays")):
        return f"{t['target']} is not in scope and paying"
    if (s.get("program") or "").lower() != t["program"].lower():
        return f"{t['target']} belongs to {s.get('program')}, not {t['program']}"
    if not proxy_up():
        return "v4 proxy could not start"
    return None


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
    prompt = f"""You are the PLANNER of an authorised bug-bounty testing engine. You have no tools.

Target: {t['target']} (program {t['program']}, in scope and paying; the program's rules allow automated testing)
Goal: {t['goal']}
Round {rnd} of at most {MAX_ROUNDS}. Workers used: {t['workers']} of {MAX_WORKERS_TASK}.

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

Target: {t['target']} (program {t['program']}; in scope, paying, automated testing allowed)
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


# --------------------------------------------------------------------------------- validators
def recorded(tid: str, url: str, method: str) -> list[dict]:
    """The proxy's recorded exchanges for this task and URL (today and yesterday)."""
    out = []
    for day in sorted((store.V4 / "flows").glob("*.jsonl"))[-2:]:
        for line in day.read_text(encoding="utf-8", errors="replace").splitlines():
            try:
                r = json.loads(line)
            except ValueError:
                continue
            if r.get("task") == tid and r.get("url", "").split("#")[0] == url.split("#")[0] \
                    and r.get("method", "GET").upper() == (method or "GET").upper():
                out.append(r)
    return out


def validate(tid: str, cand: dict) -> tuple[str, str, list[dict]]:
    """(verdict, why, flows). 'validated' only when an oracle holds on traffic the PROXY recorded,
    never on the worker's word. Classes without an oracle here stay leads for the operator."""
    sys.path.insert(0, str(REPO))
    from engine import impact
    flows = recorded(tid, cand["url"], cand["method"])
    if not flows:
        return "lead", "no recorded exchange for that URL and method", []
    k = (cand["klass"] or "").lower()
    for f in reversed(flows):
        body = (f.get("resp_body") or "").encode("utf-8", "replace")
        if 200 <= int(f.get("status") or 0) < 300:
            if any(w in k for w in ("traversal", "lfi", "file-read", "file read")):
                if b"root:x:0:0:" in body or b"[fonts]" in body.lower() or b"for 16-bit app support" in body.lower():
                    return "validated", "recorded response holds the harmless known file", [f]
            if any(w in k for w in ("secret", "exposure", "disclosure", "leak", "config", "env", "actuator", "sourcemap")):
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
    if why:
        store.update_task(tid, status="failed", note=f"preflight: {why}")
        store.stream(tid, "status", status="failed", note=f"preflight: {why}")
        log(f"{tid}: preflight refused: {why}")
        return "failed"
    store.update_task(tid, status="running")
    store.stream(tid, "status", status="running")
    sandbox.start(tid)
    status, note, thin = "done", "", 0
    try:
        for rnd in range(t["rounds"] + 1, MAX_ROUNDS + 1):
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
                if cur["workers"] >= MAX_WORKERS_TASK or workers_today() >= MAX_WORKERS_DAY:
                    status, note = "done", "worker budget spent"
                    break
                if (STATE / "vpn_down").exists():
                    status, note = "failed", "vpn_down during the task"
                    break
                iid = store.add_intent(tid, rnd, it)
                store.update_task(tid, workers=cur["workers"] + 1)
                out = work(tid, iid, it)
                if not out:
                    store.finish_intent(iid, "failed", "worker returned nothing")
                    continue
                for fct in out.get("facts") or []:
                    if store.add_fact(tid, iid, fct.get("kind", "fact"), fct.get("key", ""), fct.get("value", "")):
                        store.stream(tid, "fact", intent=iid, fact_kind=str(fct.get("kind", ""))[:40],
                                     key=str(fct.get("key", ""))[:300], value=str(fct.get("value", ""))[:500])
                if out.get("ask_operator"):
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
                store.finish_intent(iid, "done", out.get("summary", ""))
                store.stream(tid, "intent-done", intent=iid, summary=out.get("summary", "")[:1500])
            if status != "done" or note:
                break
    finally:
        sandbox.stop(tid)
    if store.get_task(tid)["status"] == "stopping":
        status, note = "stopped", "stopped by the operator"
    if status == "done" and store.snapshot(tid)["asks"]:
        status = "needs-you"
    store.update_task(tid, status=status, note=note)
    store.stream(tid, "status", status=status, note=note)
    log(f"{tid}: {status} {note[:120]}")
    return status


def tick() -> None:
    with store.connect() as c:
        r = c.execute("SELECT id FROM tasks WHERE status='queued' ORDER BY created_at LIMIT 1").fetchone()
        busy = c.execute("SELECT COUNT(*) FROM tasks WHERE status='running'").fetchone()[0]
    if r and not busy:
        run_task(r["id"])


def main() -> int:
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)
    n = sub.add_parser("new")
    n.add_argument("--program", required=True)
    n.add_argument("--target", required=True)
    n.add_argument("--goal", default="Find a reportable, impactful vulnerability on this target and prove it with a benign PoC.")
    n.add_argument("--mode", default="on-demand", choices=["on-demand", "always-on"])
    r = sub.add_parser("run")
    r.add_argument("task")
    sub.add_parser("tick")
    a = ap.parse_args()
    if a.cmd == "new":
        print(store.new_task(a.program, a.target.lower(), a.goal, a.mode))
    elif a.cmd == "run":
        print(run_task(a.task))
    else:
        tick()
    return 0


if __name__ == "__main__":
    sys.exit(main())
