"""Task store for the v4 engine: tasks, intents, facts, candidates, asks (one SQLite file) plus a
per-task stream.jsonl that recon-ui shows as the reasoning stream (docs/design_v4_engine.md, item 6).
"""
from __future__ import annotations

import hashlib
import json
import os
import sqlite3
import time
import uuid
from pathlib import Path

BASE = Path(os.environ.get("BASE_DIR", os.path.expanduser("~/recon")))
V4 = BASE / "v4"
DB = Path(os.environ.get("V4_DB", str(V4 / "engine.db")))

SCHEMA = """
CREATE TABLE IF NOT EXISTS tasks (
  id TEXT PRIMARY KEY, program TEXT NOT NULL, target TEXT NOT NULL, goal TEXT NOT NULL,
  mode TEXT NOT NULL DEFAULT 'on-demand',          -- on-demand | always-on
  status TEXT NOT NULL DEFAULT 'queued',           -- queued | running | done | cut | failed | needs-you
  richness INTEGER, rounds INTEGER NOT NULL DEFAULT 0, workers INTEGER NOT NULL DEFAULT 0,
  note TEXT, created_at REAL NOT NULL, updated_at REAL NOT NULL);
CREATE TABLE IF NOT EXISTS intents (
  id INTEGER PRIMARY KEY, task_id TEXT NOT NULL, round INTEGER NOT NULL, title TEXT NOT NULL,
  why TEXT, klass TEXT, plan TEXT, status TEXT NOT NULL DEFAULT 'pending', summary TEXT,
  created_at REAL NOT NULL, done_at REAL);
CREATE TABLE IF NOT EXISTS facts (
  id INTEGER PRIMARY KEY, task_id TEXT NOT NULL, intent_id INTEGER, kind TEXT NOT NULL,
  key TEXT NOT NULL, value TEXT, created_at REAL NOT NULL, UNIQUE(task_id, kind, key));
CREATE TABLE IF NOT EXISTS candidates (
  id INTEGER PRIMARY KEY, task_id TEXT NOT NULL, intent_id INTEGER, klass TEXT NOT NULL,
  url TEXT, method TEXT, claim TEXT, poc TEXT, oracle TEXT, status TEXT NOT NULL DEFAULT 'lead',
  verdict TEXT, finding_id INTEGER, fingerprint TEXT UNIQUE, created_at REAL NOT NULL);
CREATE TABLE IF NOT EXISTS asks (
  id INTEGER PRIMARY KEY, task_id TEXT NOT NULL, intent_id INTEGER, text TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'open', created_at REAL NOT NULL);
CREATE INDEX IF NOT EXISTS i_intents_task ON intents(task_id);
CREATE INDEX IF NOT EXISTS i_facts_task ON facts(task_id);
CREATE INDEX IF NOT EXISTS i_cand_task ON candidates(task_id);
"""
# Columns added for the program module (item 7). Older engine.db files gain them on first connect.
MIGRATE = {
    "tasks": {"workspace": "TEXT", "lead": "TEXT", "profile": "TEXT",
              "max_rounds": "INTEGER", "max_workers": "INTEGER"},
    "intents": {"wstg": "TEXT", "hosts": "TEXT", "reqs": "INTEGER"},
    "asks": {"answer": "TEXT", "answered_at": "REAL"},
}
_migrated = False


def connect() -> sqlite3.Connection:
    DB.parent.mkdir(parents=True, exist_ok=True)
    c = sqlite3.connect(str(DB), timeout=30)
    c.row_factory = sqlite3.Row
    global _migrated
    if not _migrated:
        c.executescript(SCHEMA)
        for table, cols in MIGRATE.items():
            have = {r[1] for r in c.execute(f"PRAGMA table_info({table})")}
            for col, typ in cols.items():
                if col not in have:
                    c.execute(f"ALTER TABLE {table} ADD COLUMN {col} {typ}")
        c.commit()
        _migrated = True
    return c


def task_dir(tid: str) -> Path:
    d = V4 / "tasks" / tid
    (d / "work").mkdir(parents=True, exist_ok=True)
    return d


def stream(tid: str, kind: str, **data) -> None:
    """Append one step to the task's reasoning stream (what recon-ui shows live). Recovered
    secrets are redacted here; the model saw them, the operator's screen and logs do not."""
    data = {k: (_redact(v) if isinstance(v, str) and k in ("out", "text", "value", "claim", "summary", "cmd") else v)
            for k, v in data.items()}
    rec = {"ts": round(time.time(), 2), "kind": kind, **data}
    with (task_dir(tid) / "stream.jsonl").open("a", encoding="utf-8") as f:
        f.write(json.dumps(rec, ensure_ascii=False) + "\n")


def read_stream(tid: str, after: int = 0, limit: int = 500) -> list[dict]:
    p = V4 / "tasks" / tid / "stream.jsonl"
    if not p.exists():
        return []
    out = []
    for i, line in enumerate(p.read_text(encoding="utf-8", errors="replace").splitlines()):
        if i < after:
            continue
        try:
            out.append({"n": i, **json.loads(line)})
        except ValueError:
            pass
        if len(out) >= limit:
            break
    return out


def new_task(program: str, target: str, goal: str, mode: str = "on-demand",
             workspace: str | None = None, lead: str | None = None) -> str:
    tid = time.strftime("%Y%m%d") + "-" + uuid.uuid4().hex[:6]
    now = time.time()
    with connect() as c:
        c.execute("INSERT INTO tasks(id, program, target, goal, mode, workspace, lead, created_at, updated_at) "
                  "VALUES (?,?,?,?,?,?,?,?,?)", (tid, program, target, goal, mode, workspace, lead, now, now))
    task_dir(tid)
    stream(tid, "status", status="queued", program=program, target=target, goal=goal, mode=mode,
           workspace=workspace, lead=lead)
    return tid


def update_task(tid: str, **kw) -> None:
    kw["updated_at"] = time.time()
    cols = ", ".join(f"{k}=?" for k in kw)
    with connect() as c:
        c.execute(f"UPDATE tasks SET {cols} WHERE id=?", (*kw.values(), tid))


def get_task(tid: str) -> dict | None:
    with connect() as c:
        r = c.execute("SELECT * FROM tasks WHERE id=?", (tid,)).fetchone()
    return dict(r) if r else None


def list_tasks(limit: int = 100, workspace: str | None = None) -> list[dict]:
    with connect() as c:
        if workspace:
            rows = c.execute("SELECT * FROM tasks WHERE workspace=? ORDER BY created_at DESC LIMIT ?",
                             (workspace, limit)).fetchall()
        else:
            rows = c.execute("SELECT * FROM tasks ORDER BY created_at DESC LIMIT ?", (limit,)).fetchall()
        out = []
        for r in rows:
            d = dict(r)
            d["counts"] = {k: c.execute(f"SELECT COUNT(*) FROM {t} WHERE task_id=?", (r["id"],)).fetchone()[0]
                           for k, t in (("intents", "intents"), ("facts", "facts"), ("candidates", "candidates"), ("asks", "asks"))}
            out.append(d)
    return out


def add_intent(tid: str, rnd: int, it: dict) -> int:
    with connect() as c:
        cur = c.execute("INSERT INTO intents(task_id, round, title, why, klass, plan, wstg, created_at) VALUES (?,?,?,?,?,?,?,?)",
                        (tid, rnd, str(it.get("title", ""))[:300], str(it.get("why", ""))[:1000],
                         str(it.get("class", ""))[:60], str(it.get("plan", ""))[:3000],
                         wstg_id(it.get("wstg")), time.time()))
        return int(cur.lastrowid)


def wstg_id(v) -> str | None:
    """'WSTG-ATHZ-02' from whatever the planner wrote ('wstg-athz-2', 'ATHZ-02 ...'), else None."""
    import re
    m = re.search(r"(?:WSTG-)?([A-Z]{4})-(\d{1,2})", str(v or "").upper())
    return f"WSTG-{m.group(1)}-{int(m.group(2)):02d}" if m else None


def finish_intent(iid: int, status: str, summary: str, hosts: list[str] | None = None, reqs: int | None = None) -> None:
    with connect() as c:
        c.execute("UPDATE intents SET status=?, summary=?, done_at=?, hosts=?, reqs=? WHERE id=?",
                  (status, summary[:4000], time.time(), json.dumps(hosts or []), reqs or 0, iid))


def add_fact(tid: str, iid: int | None, kind: str, key: str, value: str) -> bool:
    with connect() as c:
        cur = c.execute("INSERT OR IGNORE INTO facts(task_id, intent_id, kind, key, value, created_at) VALUES (?,?,?,?,?,?)",
                        (tid, iid, kind[:40], key[:500], value[:2000], time.time()))
        return cur.rowcount > 0


def fingerprint(klass: str, url: str, method: str) -> str:
    """Deterministic dedup (ARTEX idea): class + method + host/path, query values dropped."""
    from urllib.parse import urlsplit, parse_qsl
    u = urlsplit(url or "")
    q = ",".join(sorted(k for k, _ in parse_qsl(u.query, keep_blank_values=True)))
    return hashlib.sha1(f"{klass}|{(method or 'GET').upper()}|{u.hostname}|{u.path}|{q}".encode()).hexdigest()[:16]


def _redact(text: str) -> str:
    import sys
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
    from engine.impact import redact_text
    return redact_text(text)


def add_candidate(tid: str, iid: int | None, cand: dict) -> int | None:
    fp = fingerprint(cand.get("class", ""), cand.get("url", ""), cand.get("method", ""))
    cand = {**cand, "claim": _redact(str(cand.get("claim", ""))), "poc": _redact(str(cand.get("poc", "")))}
    with connect() as c:
        cur = c.execute(
            "INSERT OR IGNORE INTO candidates(task_id, intent_id, klass, url, method, claim, poc, oracle, fingerprint, created_at) "
            "VALUES (?,?,?,?,?,?,?,?,?,?)",
            (tid, iid, str(cand.get("class", ""))[:120], str(cand.get("url", ""))[:2000],
             str(cand.get("method", "GET")).upper()[:10], str(cand.get("claim", ""))[:3000],
             str(cand.get("poc", ""))[:3000], str(cand.get("oracle_hint", ""))[:500], fp, time.time()))
        return int(cur.lastrowid) if cur.rowcount else None


def set_candidate(cid: int, **kw) -> None:
    cols = ", ".join(f"{k}=?" for k in kw)
    with connect() as c:
        c.execute(f"UPDATE candidates SET {cols} WHERE id=?", (*kw.values(), cid))


def add_ask(tid: str, iid: int | None, text: str) -> None:
    with connect() as c:
        c.execute("INSERT INTO asks(task_id, intent_id, text, created_at) VALUES (?,?,?,?)", (tid, iid, text[:2000], time.time()))


def answer_ask(aid: int, answer: str | None) -> dict | None:
    """The operator answers (or, with None, dismisses) one ask. An answer becomes an 'operator'
    fact the planner reads, and a task that stopped to wait is queued again with two more rounds."""
    with connect() as c:
        a = c.execute("SELECT * FROM asks WHERE id=?", (aid,)).fetchone()
        if not a or a["status"] != "open":
            return None
        now = time.time()
        c.execute("UPDATE asks SET status=?, answer=?, answered_at=? WHERE id=?",
                  ("answered" if answer else "dismissed", (answer or "")[:2000], now, aid))
        t = c.execute("SELECT * FROM tasks WHERE id=?", (a["task_id"],)).fetchone()
    tid = a["task_id"]
    if not answer:
        stream(tid, "ask-dismissed", ask=aid)
        return {"task": tid, "resumed": False}
    add_fact(tid, a["intent_id"], "operator", f"answer to: {a['text'][:300]}", answer)
    stream(tid, "answer", ask=aid, text=answer[:1000])
    resumed = t["status"] in ("needs-you", "done", "cut")
    if resumed:
        update_task(tid, status="queued", note="resumed with the operator's answer",
                    max_rounds=max(t["max_rounds"] or int(os.environ.get("V4_MAX_ROUNDS", "6")), t["rounds"] + 2),
                    max_workers=max(t["max_workers"] or int(os.environ.get("V4_MAX_WORKERS", "14")), t["workers"] + 4))
        stream(tid, "status", status="queued", note="resumed with the operator's answer")
    return {"task": tid, "resumed": resumed}


def open_asks(workspace: str) -> list[dict]:
    with connect() as c:
        return [dict(r) for r in c.execute(
            "SELECT a.id, a.task_id, a.intent_id, a.text, a.created_at, t.target, t.status AS task_status "
            "FROM asks a JOIN tasks t ON t.id=a.task_id WHERE t.workspace=? AND a.status='open' ORDER BY a.id",
            (workspace,))]


def coverage(workspace: str) -> list[dict]:
    """WSTG coverage from what the engine actually ran: an intent tagged with a WSTG id that sent
    at least one request recorded by the proxy, on the hosts that traffic reached."""
    out: dict[str, dict] = {}
    with connect() as c:
        rows = c.execute(
            "SELECT i.id, i.task_id, i.title, i.wstg, i.hosts, i.reqs, i.done_at FROM intents i "
            "JOIN tasks t ON t.id=i.task_id WHERE t.workspace=? AND i.wstg IS NOT NULL AND i.status='done' "
            "AND COALESCE(i.reqs,0)>0 ORDER BY i.id", (workspace,)).fetchall()
        found = {r[0] for r in c.execute(
            "SELECT intent_id FROM candidates WHERE task_id IN (SELECT id FROM tasks WHERE workspace=?) "
            "AND finding_id IS NOT NULL", (workspace,))}
    for r in rows:
        row = out.setdefault(r["wstg"], {"wstg": r["wstg"], "tests": 0, "reqs": 0, "hosts": [],
                                         "findings": 0, "last": 0, "titles": []})
        row["tests"] += 1
        row["reqs"] += r["reqs"] or 0
        row["findings"] += 1 if r["id"] in found else 0
        row["last"] = max(row["last"], r["done_at"] or 0)
        for h in json.loads(r["hosts"] or "[]"):
            if h not in row["hosts"]:
                row["hosts"].append(h)
        if len(row["titles"]) < 5:
            row["titles"].append({"task": r["task_id"], "intent": r["id"], "title": r["title"]})
    return sorted(out.values(), key=lambda x: x["wstg"])


def snapshot(tid: str) -> dict:
    """Everything the planner needs (and recon-ui shows) for one task."""
    with connect() as c:
        t = c.execute("SELECT * FROM tasks WHERE id=?", (tid,)).fetchone()
        intents = [dict(r) for r in c.execute("SELECT id, round, title, klass, wstg, status, summary, hosts, reqs FROM intents WHERE task_id=? ORDER BY id", (tid,))]
        facts = [dict(r) for r in c.execute("SELECT kind, key, value FROM facts WHERE task_id=? ORDER BY id DESC LIMIT 120", (tid,))]
        cands = [dict(r) for r in c.execute("SELECT id, klass, url, method, claim, status, verdict, finding_id FROM candidates WHERE task_id=? ORDER BY id", (tid,))]
        asks = [dict(r) for r in c.execute("SELECT id, text, status, answer FROM asks WHERE task_id=? ORDER BY id", (tid,))]
    return {"task": dict(t) if t else None, "intents": intents, "facts": facts, "candidates": cands, "asks": asks}
