"""recon-ui side of the v4 deep-target engine: list tasks, show one task's graph and its live
reasoning stream, queue a new task, ask a running one to stop. The engine itself runs in the
daemon's v4-engine lane (engine/v4/loop.py tick); nothing here sends target traffic."""
from __future__ import annotations

import re
import sys

from . import config

if str(config.REPO_DIR) not in sys.path:
    sys.path.insert(0, str(config.REPO_DIR))
from engine.v4 import sandbox, store  # noqa: E402

HOST_RE = re.compile(r"^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+(:\d{1,5})?$")


def tasks() -> dict:
    return {"tasks": store.list_tasks(100)}


def task(tid: str) -> dict | None:
    snap = store.snapshot(tid)
    return snap if snap["task"] else None


def stream(tid: str, after: int) -> dict:
    return {"events": store.read_stream(tid, max(0, after), 400)}


def create(program: str, target: str, goal: str) -> dict:
    program, target = program.strip(), target.strip().lower()
    if not program or not HOST_RE.match(target):
        raise ValueError("give a program and one host name")
    goal = goal.strip() or "Find a reportable, impactful vulnerability on this target and prove it with a benign PoC."
    # Scope, pays and the program's automation rules are checked when the engine picks it up,
    # against live data, so a stale form can never start a task on the wrong host.
    return {"id": store.new_task(program, target, goal[:1000])}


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
