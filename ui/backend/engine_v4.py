"""recon-ui side of the v4 deep-target engine: list tasks, show one task's graph and its live
reasoning stream, queue a new task, ask a running one to stop. The engine itself runs in the
daemon's v4-engine lane (engine/v4/loop.py tick); nothing here sends target traffic."""
from __future__ import annotations

import json
import os
import re
import sys

from . import config, workspace

if str(config.REPO_DIR) not in sys.path:
    sys.path.insert(0, str(config.REPO_DIR))
from engine.v4 import sandbox, store  # noqa: E402

HOST_RE = re.compile(r"^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+(:\d{1,5})?$")


def tasks() -> dict:
    return {"tasks": store.list_tasks(100), "always_on": always_on()}


def always_on() -> dict:
    """The always-on picker's state, one line on the Engine page (engine/v4/picker.py)."""
    from engine.v4 import picker
    last = [r for r in picker.recent(200) if "picked" in r][-1:]
    if picker.KILL.exists():
        state = "off (kill switch state/kill/v4_always_on)"
    elif not picker.proven():
        state = "waiting: starts after the first live on-demand task finishes"
    else:
        state = "on"
    return {"state": state, "today": picker.picks_today(), "per_day": picker.PER_DAY,
            "last": last[0] if last else None}


def task(tid: str) -> dict | None:
    snap = store.snapshot(tid)
    return snap if snap["task"] else None


def stream(tid: str, after: int) -> dict:
    return {"events": store.read_stream(tid, max(0, after), 400)}


def create(program: str, target: str, goal: str, ws_key: str | None = None, lead: str | None = None) -> dict:
    program, target = program.strip(), target.strip().lower()
    if not program or not HOST_RE.match(target):
        raise ValueError("give a program and one host name")
    goal = goal.strip() or "Find a reportable, impactful vulnerability on this target and prove it with a benign PoC."
    # Scope, pays and the program's automation rules are checked when the engine picks it up,
    # against live data, so a stale form can never start a task on the wrong host.
    return {"id": store.new_task(program, target, goal[:1000], workspace=ws_key, lead=lead)}


def create_for_workspace(key: str, target: str, goal: str, lead: str | None) -> dict:
    """'Run task' from a program workspace: the task carries the workspace (STRIDE model, worked
    WSTG rows) and, when started from a follow-up, that lead as its goal."""
    ws = workspace.load(key)
    if not ws:
        raise ValueError("no such workspace")
    f = next((x for x in ws.get("followups") or [] if x.get("id") == lead), None) if lead else None
    if lead and not f:
        raise ValueError("no such follow-up")
    if f and not goal.strip():
        goal = f"Chase this lead to recovered impact or a clear negative: {f.get('label')}. {f.get('why') or ''}"
    return create(ws["key"], target, goal, ws["key"], f.get("id") if f else None)


def _rules(ws: dict) -> dict:
    try:
        progs = json.loads((config.STATE_DIR / "program_policy.json").read_text()).get("programs", {})
    except (OSError, ValueError):
        progs = {}
    # Display only (the engine re-reads the rules by the host's scope key when a task starts).
    # Workspace keys and policy handles differ in case and shape ("seek" vs "bugcrowd:SEEK").
    plat = (ws.get("platform") or "").lower()
    names = {n.lower() for n in workspace.program_ids(ws)}
    p = next((v for k, v in progs.items() if k.split(":", 1)[0].lower() == plat
              and (k.split(":", 1)[-1].lower() in names or (v.get("name") or "").strip().lower() in names)), {})
    free = p.get("mode") == "full" and p.get("scanner_ban") is False
    return {"read": bool(p), "profile": "full" if free else "manual", "rps": p.get("rps"),
            "scanner_ban": p.get("scanner_ban"), "ua_append": p.get("ua_append")}


def for_workspace(key: str) -> dict:
    """The program module's engine view: its tasks, the Needs-you queue (open asks), and WSTG
    coverage computed from the tests the engine actually ran (recorded traffic per test)."""
    ws = workspace.load(key)
    if not ws:
        raise ValueError("no such workspace")
    names = {w["id"]: w.get("name", "") for w in workspace.merge_reference(ws.get("wstg", []))}
    cov = store.coverage(ws["key"])
    for row in cov:
        row["name"] = names.get(row["wstg"], "")
    return {"tasks": store.list_tasks(50, workspace=ws["key"]), "asks": store.open_asks(ws["key"]),
            "coverage": cov, "rules": _rules(ws), "manual_requests": int(os.environ.get("V4_MANUAL_REQS", "600"))}


def answer(aid: int, text: str | None) -> dict:
    r = store.answer_ask(aid, (text or "").strip() or None)
    if r is None:
        raise ValueError("no open ask with that id")
    return r


def stop(tid: str) -> dict:
    t = store.get_task(tid)
    if not t:
        raise ValueError("no such task")
    if t["status"] == "queued":
        store.update_task(tid, status="stopped", note="stopped before it started")
        store.stream(tid, "status", status="stopped", note="stopped before it started")
    elif t["status"] == "running":
        store.update_task(tid, status="stopping")
        store.stream(tid, "status", status="stopping")
        sandbox.stop(tid)  # the worker's next command fails, so it wraps up now, not at its budget
    return {"status": store.get_task(tid)["status"]}
