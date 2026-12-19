"""recon-ui backend — FastAPI app.

Single origin: serves the built SPA (ui/frontend/dist) + the /api surface.
Read routes are open on localhost; mutating/target routes are token + confirm
+ vpn gated (see safety.py). No pipeline logic lives here.
"""
from __future__ import annotations

import asyncio
import contextlib
import mimetypes
import os
import re
from typing import Any

import httpx

# PWA: ensure correct content types for the manifest + service worker
mimetypes.add_type("application/manifest+json", ".webmanifest")
mimetypes.add_type("text/javascript", ".js")

from fastapi import Depends, FastAPI, HTTPException, Request, WebSocket, WebSocketDisconnect
from fastapi.responses import FileResponse, JSONResponse, Response
from fastapi.staticfiles import StaticFiles

from . import (actions, claude_console, config, daemon, engine_v4, es, files, findings, jswatch, safety, swap, workspace,
               worklist)
from .runner import run_observability, run_recon, run_state
from .tasks import LANES, manager

app = FastAPI(title="recon-ui", version="0.1.0", docs_url=None, redoc_url=None, openapi_url=None)

def _walk_script_hash() -> str:
    """CSP source for the program-walk board's one inline script (tools/walk_report.py JS).

    The walk view shows that board in a srcdoc iframe, and a srcdoc frame inherits this page's
    policy, so `script-src 'self'` blocked the board's tab and expand/collapse script: the
    operator could not open "Full walk" (2026-12-16). Allowing that exact script by its hash
    keeps every other inline script blocked."""
    import base64
    import hashlib
    import importlib.util
    try:
        spec = importlib.util.spec_from_file_location(
            "walk_report_csp", str(config.REPO_DIR / "tools" / "walk_report.py"))
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)  # type: ignore[union-attr]
        js = mod.JS
        body = js[js.index(">") + 1: js.rindex("</script>")]
        return " 'sha256-" + base64.b64encode(hashlib.sha256(body.encode()).digest()).decode() + "'"
    except Exception:
        return ""


_CSP = (
    "default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; "
    f"script-src 'self'{_walk_script_hash()}; connect-src 'self' ws: wss:; "
    "frame-ancestors 'none'; base-uri 'none'"
)


@app.middleware("http")
async def security_gate(request: Request, call_next):
    # 1. Host-header allowlist — defeats DNS-rebinding.
    host = (request.headers.get("host") or "").lower()
    if host and host not in config.ALLOWED_HOSTS:
        return JSONResponse({"detail": f"host not allowed: {host}"}, status_code=403)

    # 2. Token on every /api route (reads included). Static SPA stays open so the
    #    page can load and prompt for the token.
    path = request.url.path
    if path.startswith("/api/"):
        if not safety.check_token(request.headers.get("x-recon-token")):
            return JSONResponse({"detail": "missing or invalid X-Recon-Token"}, status_code=401)

    resp: Response = await call_next(request)

    # 3. Hardened response headers on everything.
    resp.headers["Content-Security-Policy"] = _CSP
    resp.headers["X-Frame-Options"] = "DENY"
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["Referrer-Policy"] = "no-referrer"
    resp.headers["Permissions-Policy"] = "geolocation=(), microphone=(), camera=()"
    resp.headers["Cross-Origin-Opener-Policy"] = "same-origin"
    resp.headers["Server"] = "recon-ui"  # drop the uvicorn version banner
    # Cache policy: content-hashed /assets/ can live forever; the SPA shell, SW,
    # manifest and all API responses must revalidate so a rebuild is picked up
    # immediately (stale index.html -> old bundle was the "old nav" bug).
    if path.startswith("/assets/"):
        resp.headers["Cache-Control"] = "public, max-age=31536000, immutable"
    else:
        resp.headers["Cache-Control"] = "no-cache, must-revalidate"
    return resp


# --------------------------------------------------------------------------- status
def _ui_build() -> str:
    """Content hash of the currently-served bundle (the main JS asset filename changes every
    rebuild). A running tab compares this against the build it loaded and prompts a reload when
    it changes — so a rebuild is never silently stale behind SPA-internal navigation."""
    try:
        html = (config.FRONTEND_DIST / "index.html").read_text()
        m = re.search(r"/assets/(index-[A-Za-z0-9_-]+\.js)", html)
        return m.group(1) if m else ""
    except Exception:
        return ""


async def build_status() -> dict[str, Any]:
    es_health, = await asyncio.gather(es.cluster_health())
    return {
        "daemon": daemon.daemon_status(),
        "vpn": daemon.vpn_status(),
        "es": es_health,
        "queue": daemon.queue_depth(),
        "killswitches": daemon.killswitches(),
        "findings_by_state": findings.state_counts(),
        "ui_build": _ui_build(),
        "ai": claude_console.fallback_state(),
        "token_required": True,
    }


@app.get("/api/status")
async def api_status():
    return await build_status()


@app.get("/api/overview")
async def api_overview():
    """Everything the Command Center needs in one shot."""
    status = await build_status()
    return {
        **status,
        "recent_confirmed": findings.recent_confirmed(8),
        "tonight": files.latest_tonight(),
        "selfaudit": (daemon.selfaudit() or {}).get("summary") if daemon.selfaudit() else None,
    }


# --------------------------------------------------------------------------- findings (read)
@app.get("/api/findings")
async def api_findings(state: str | None = None, program: str | None = None,
                       vuln_class: str | None = None, verdict: str | None = None,
                       q: str | None = None, sort: str = "recent", order: str = "desc",
                       limit: int = 100, offset: int = 0):
    return findings.list_findings(state=state, program=program, vuln_class=vuln_class,
                                  verdict=verdict, q=q, sort=sort, order=order,
                                  limit=min(limit, 500), offset=offset)


@app.get("/api/findings/facets")
async def api_findings_facets():
    return findings.facets()


@app.get("/api/findings/{fid}")
async def api_finding(fid: int):
    f = findings.get_finding(fid)
    if not f:
        raise HTTPException(404, "finding not found")
    return f


# --------------------------------------------------------------------------- assets (read)
@app.get("/api/assets")
async def api_assets(q: str | None = None, program: str | None = None, priority: str | None = None,
                     cls: str | None = None, tech: str | None = None, kev: bool = False,
                     fresh: bool = False, pays: bool = False, include_benched: bool = False,
                     include_oos: bool = False, include_nopay: bool = False,
                     sort: str = "triage_score", order: str = "desc",
                     limit: int = 100, offset: int = 0):
    return await es.search(q=q, program=program, priority=priority, cls=cls, tech=tech, kev=kev,
                           fresh=fresh, pays=pays, include_benched=include_benched,
                           include_oos=include_oos, include_nopay=include_nopay,
                           sort=sort, order=order, limit=limit, offset=offset)


@app.get("/api/assets/facets")
async def api_asset_facets():
    return await es.facets()


@app.get("/api/worklist")
async def api_worklist():
    """Confirmed vulns only, behind the FP gate in worklist.py. Replaced /api/leads (live ES
    signal buckets) and /api/tonight (parsed briefing prose), which put notes like "SECURE" and
    "leakchain clean" on the board as leads."""
    return await asyncio.to_thread(worklist.build)


# NOTE: keep this AFTER /api/assets/facets so "facets" isn't captured as a host
@app.get("/api/assets/{host}")
async def api_asset(host: str):
    d = await es.host_detail(host)
    if not d:
        raise HTTPException(404, "host not found")
    return d


# --------------------------------------------------------------------------- notes + benched (worked knowledge)
@app.get("/api/notes")
async def api_notes(q: str | None = None):
    return {"stats": files.notes_stats(), "items": files.notes(q=q)}


@app.get("/api/ignores")
async def api_ignores():
    return files.active_ignores()


# --------------------------------------------------------------------------- briefings (read)
@app.get("/api/briefings")
async def api_briefings():
    return files.list_briefings()


@app.get("/api/briefings/{name}")
async def api_briefing(name: str):
    body = files.read_briefing(name)
    if body is None:
        raise HTTPException(404, "briefing not found")
    return {"name": name, "body": body}


@app.get("/api/telemetry/ai-accuracy")
async def api_ai_accuracy():
    res = await run_state("ai-accuracy")
    return res.json() or {"error": res.stderr or "unavailable"}


@app.get("/api/submissions")
async def api_submissions():
    return files.submissions()


@app.get("/api/selfaudit")
async def api_selfaudit():
    return daemon.selfaudit() or {"error": "no self-audit report"}


@app.get("/api/logs")
async def api_logs(tail: int = 200):
    return {"lines": daemon.tail_file(config.DAEMON_LOG, min(tail, 1000))}


# --------------------------------------------------------------------------- finding actions (mutating)
@app.post("/api/findings/{fid}/outcome")
async def api_outcome(fid: int, body: dict = Depends(safety.require_confirm)):
    res = body.get("resolution", "")
    return await actions.outcome(fid, res, float(body.get("bounty", 0) or 0))


@app.post("/api/findings/{fid}/reject")
async def api_reject(fid: int, body: dict = Depends(safety.require_confirm)):
    """The worklist's "Not real": dismiss a minted finding and record its FP signature
    (state.py ai-verdict fp), so the worklist gate holds back the same pattern from now on.
    The reason is prefixed "operator:" so the audit log tells it apart from Claude's verdicts."""
    reason = (body.get("reason") or "").strip() or "operator: not real"
    if not reason.startswith("operator"):
        reason = f"operator: {reason}"
    r = await run_state("ai-verdict", str(fid), "fp", "1.0", reason)
    return {"ok": r.ok, "error": None if r.ok else (r.stderr or r.stdout).strip()[:300]}


@app.post("/api/hosts/{host}/note")
async def api_note(host: str, body: dict = Depends(safety.require_confirm)):
    text = (body.get("text") or "").strip()
    if not text:
        raise HTTPException(400, "note text required")
    return await actions.note(host, text)


@app.post("/api/hosts/{host}/ignore")
async def api_ignore(host: str, body: dict = Depends(safety.require_confirm)):
    return await actions.ignore(host, (body.get("reason") or "manual").strip())


@app.post("/api/hosts/{host}/dismiss")
async def api_dismiss(host: str, body: dict = Depends(safety.require_confirm)):
    """Mark a lead/host FP or not-actionable — records a DEAD-verdict note so it
    stops being re-served in the worklist + nightly briefing (until re-armed)."""
    return await actions.dismiss(host, (body.get("kind") or "not-actionable").strip(),
                                 (body.get("reason") or "").strip(),
                                 (body.get("vuln_class") or "").strip())


@app.post("/api/hosts/{host}/fp")
async def api_fp(host: str, body: dict = Depends(safety.require_confirm)):
    tid = (body.get("template_id") or "").strip()
    if not tid:
        raise HTTPException(400, "template_id required")
    return await actions.mark_fp(host, tid)


@app.get("/api/scope/{host}")
async def api_scope(host: str):
    return await actions.scope(host)


# --------------------------------------------------------------------------- hunt control (tasks)
@app.get("/api/lanes")
async def api_lanes():
    return [{"lane": k, **v} for k, v in LANES.items()]


@app.get("/api/lanes/activity")
async def api_lanes_activity():
    """Full daemon-lane view (~50 lanes): killswitch state + yield + liveness for EVERY
    supervised lane, not just the on-demand LANES. Read-only (token-gated by the middleware)."""
    yl = None
    try:
        r = await run_observability("json")
        j = r.json()
        if isinstance(j, dict):
            yl = (j.get("yield_audit") or {}).get("lanes")
    except Exception:
        yl = None
    return daemon.lane_activity(yl)


@app.get("/api/lanes/{lane}/log")
async def api_lane_log(lane: str, tail: int = 200):
    """Tail one lane's log (its own file if present, else the daemon log filtered to the lane)."""
    return {"lane": lane, "lines": daemon.lane_log(lane, min(max(tail, 1), 1000))}


@app.get("/api/tasks")
async def api_tasks():
    return manager.list()


@app.get("/api/tasks/{tid}")
async def api_task(tid: int):
    t = manager.get(tid)
    if not t:
        raise HTTPException(404, "task not found")
    return {**t.snapshot(), "lines": list(t.lines)}


@app.post("/api/hunt/{lane}")
async def api_hunt(lane: str, body: dict = Depends(safety.require_confirm)):
    spec = LANES.get(lane)
    if not spec:
        raise HTTPException(404, f"unknown lane: {lane}")
    if spec["target"]:
        safety.require_vpn_up()  # fail-closed for target-facing lanes
    argv = ["bash", str(config.RECON_CTL), spec["sub"]]
    extra = body.get("args")
    if isinstance(extra, list):
        argv += [str(a) for a in extra][:8]
    t = await manager.spawn(f"{lane}", argv)
    return t.snapshot()


@app.get("/api/claude/config")
async def api_claude_config():
    """Is the in-UI Claude co-pilot wired up, and which models are offered."""
    return claude_console.available()


# --------------------------------------------------------------------------- AI model wizard
_AI_AGENT_MODEL_FILE = config.STATE_DIR / "ai_agent_model"   # persisted local-agent model choice
_OLLAMA_URL = os.environ.get("OLLAMA_URL", "http://127.0.0.1:11434")
_MODEL_RE = re.compile(r"^[A-Za-z0-9._:/-]{1,120}$")


@app.get("/api/ai/models")
async def api_ai_models():
    """State for the AI-model wizard: Claude status + installed local (Ollama) models + which one
    is the fallback agent + live failover state."""
    models, ollama_up = [], False
    try:
        async with httpx.AsyncClient(timeout=5) as cl:
            r = await cl.get(f"{_OLLAMA_URL}/api/tags")
            if r.status_code == 200:
                ollama_up = True
                for m in (r.json().get("models") or []):
                    models.append({"name": m.get("name"), "size_gb": round((m.get("size") or 0) / 1e9, 1)})
    except Exception:
        pass
    agent = "hermes3:8b"
    try:
        if _AI_AGENT_MODEL_FILE.exists():
            agent = (_AI_AGENT_MODEL_FILE.read_text().strip() or agent)
    except Exception:
        pass
    cfg = claude_console.available()
    return {
        "ollama_up": ollama_up,
        "ollama_models": sorted(models, key=lambda x: x["name"]),
        "agent_model": agent,
        "recommended": "hermes3:8b",
        "claude": {"bin": cfg.get("claude_bin"), "available": cfg.get("available"),
                   "provider": cfg.get("provider"), "provider_label": cfg.get("provider_label")},
        "fallback": claude_console.fallback_state(),
    }


@app.post("/api/ai/agent-model")
async def api_ai_set_agent_model(body: dict = Depends(safety.require_confirm)):
    """Pick which local model the co-pilot falls over to (persisted; read by the console script)."""
    m = (body.get("model") or "").strip()
    if not _MODEL_RE.match(m):
        raise HTTPException(400, "bad model name")
    try:
        _AI_AGENT_MODEL_FILE.write_text(m)
    except Exception as e:
        raise HTTPException(500, str(e))
    return {"ok": True, "agent_model": m}


@app.post("/api/ai/pull")
async def api_ai_pull(body: dict = Depends(safety.require_confirm)):
    """Pull a local (Ollama) model — streams progress to the task console."""
    m = (body.get("model") or "").strip()
    if not _MODEL_RE.match(m):
        raise HTTPException(400, "bad model name")
    t = await manager.spawn(f"ollama-pull:{m[:24]}", ["ollama", "pull", m])
    return {**t.snapshot(), "task_id": t.id}


@app.get("/api/claude/sessions")
async def api_claude_sessions():
    """List Co-Pilot conversations (newest first) so the operator can switch back in."""
    return claude_console.list_sessions()


@app.get("/api/claude/sessions/{sid}")
async def api_claude_session(sid: str):
    """Full transcript of one conversation, shaped for the chat UI."""
    if not claude_console.valid_session(sid):
        raise HTTPException(400, "bad session id")
    return {"session_id": sid, "turns": claude_console.load_transcript(sid)}


@app.post("/api/claude/sessions/{sid}/delete")
async def api_claude_session_delete(sid: str, body: dict = Depends(safety.require_confirm)):
    """Delete a Co-Pilot conversation (marker + transcript)."""
    if not claude_console.valid_session(sid):
        raise HTTPException(400, "bad session id")
    return claude_console.delete_session(sid)


@app.post("/api/claude/message")
async def api_claude_message(body: dict = Depends(safety.require_confirm)):
    """One conversational turn of the operator's driving console.

    Off-target by construction: the console runs `recon` commands + reads state;
    target-facing lanes it may invoke stay behind their own run_scanner/VPN gate,
    so no VPN gate is applied to the console turn itself.
    """
    message = (body.get("message") or "").strip()
    if not message:
        raise HTTPException(400, "message required")
    if len(message) > 16000:
        raise HTTPException(413, "message too long")
    sid = (body.get("session_id") or "").strip()
    if not claude_console.valid_session(sid):
        sid = claude_console.new_session_id()
    model = body.get("model")
    argv = claude_console.build_argv(sid, message, model)
    t = await manager.spawn(f"claude:{sid[:8]}", argv)
    return {**t.snapshot(), "session_id": sid}


@app.post("/api/verify")
async def api_verify(body: dict = Depends(safety.require_confirm)):
    host = (body.get("host") or "").strip()
    if not host:
        raise HTTPException(400, "host required")
    safety.require_vpn_up()
    argv = ["bash", str(config.RECON_CTL), "verify", host]
    t = await manager.spawn(f"verify:{host}", argv)
    return t.snapshot()


# Host-targeted on-demand actions — the operator drives a single host's whole
# test workflow from its drawer. Server-side whitelist: the client picks an
# action KEY, never an argv. (sub-args, target-facing?) — target lanes are
# VPN-gated fail-closed. These map to the same commands the copy-chips show.
HOST_ACTIONS: dict[str, tuple[list[str], bool, str]] = {
    "verify":       (["verify"], True, "Claude verify (multimodal + safe probes)"),
    "crawl":        (["params", "crawl-host"], True, "on-demand param crawl (katana+gau+CDX)"),
    "confirm-xss":  (["params", "confirm", "xss"], True, "XSS confirm (dalfox — must execute)"),
    "confirm-sqli": (["params", "confirm", "sqli"], True, "SQLi confirm ('vs'' diff → sqlmap)"),
    "arjun":        (["params", "arjun"], True, "active hidden-param discovery (arjun)"),
    "domxss":       (["domxss"], True, "DOM-XSS source→sink miner"),
    "graphql":      (["graphql", "check"], True, "GraphQL introspection → schema"),
    "wcd":          (["wcd", "confirm"], True, "web-cache deception confirm (WCVS)"),
}


@app.get("/api/host-actions")
async def api_host_actions():
    return [{"action": k, "target": v[1], "desc": v[2]} for k, v in HOST_ACTIONS.items()]


@app.post("/api/hosts/{host}/run")
async def api_host_run(host: str, body: dict = Depends(safety.require_confirm)):
    action = (body.get("action") or "").strip()
    spec = HOST_ACTIONS.get(action)
    if not spec:
        raise HTTPException(400, f"unknown host action: {action}")
    sub, target, _ = spec
    host = host.strip()
    if not host or any(c in host for c in " ;|&$`\n\t'\"\\"):
        raise HTTPException(400, "bad host")
    if target:
        safety.require_vpn_up()  # fail-closed for target-facing actions
    argv = ["bash", str(config.RECON_CTL), *sub, host]
    t = await manager.spawn(f"{action}:{host}", argv)
    return t.snapshot()


@app.post("/api/tasks/{tid}/stop")
async def api_task_stop(tid: int, body: dict = Depends(safety.require_confirm)):
    ok = await manager.stop(tid)
    if not ok:
        raise HTTPException(409, "task not running or not found")
    return {"ok": True}


@app.websocket("/api/tasks/{tid}/output")
async def ws_task_output(ws: WebSocket, tid: int):
    host = (ws.headers.get("host") or "").lower()
    if host and host not in config.ALLOWED_HOSTS:
        await ws.close(code=1008); return
    if not safety.check_token(ws.query_params.get("token")):
        await ws.close(code=1008); return
    await ws.accept()
    q = manager.subscribe(tid)
    if q is None:
        await ws.send_json({"type": "error", "error": "task not found"})
        await ws.close(); return
    try:
        while True:
            line = await q.get()
            if line is None:
                t = manager.get(tid)
                await ws.send_json({"type": "end", "state": t.state if t else "?"})
                break
            await ws.send_json({"type": "line", "data": line})
    except (WebSocketDisconnect, asyncio.CancelledError):
        pass
    finally:
        manager.unsubscribe(tid, q)


# --------------------------------------------------------------------------- ops (daemon control)
@app.post("/api/daemon/maintenance")
async def api_maintenance(body: dict = Depends(safety.require_confirm)):
    return await actions.maintenance((body.get("mode") or "status").strip())


@app.post("/api/daemon/rate")
async def api_rate(body: dict = Depends(safety.require_confirm)):
    return await actions.rate((body.get("profile") or "status").strip())


@app.get("/api/killswitches")
async def api_killswitches():
    return daemon.killswitches()


@app.post("/api/killswitch/{lane}")
async def api_killswitch(lane: str, body: dict = Depends(safety.require_confirm)):
    return actions.killswitch_set(lane, bool(body.get("on")))


# --------------------------------------------------------------------------- telemetry + reports
@app.get("/api/telemetry/counters")
async def api_counters():
    r = await run_observability("json")
    return r.json() or {"error": r.stderr or "unavailable"}


@app.get("/api/reports")
async def api_reports():
    return files.reports()


@app.get("/api/targets")
async def api_targets():
    return files.target_board()


@app.post("/api/targets/onboard")
async def api_targets_onboard(body: dict = Depends(safety.require_confirm)):
    key = (body.get("key") or "").strip()
    if not key:
        raise HTTPException(400, "program key required")
    r = await run_recon("targets", "onboard", key, timeout=120)
    return {"ok": r.ok, "result": (r.stdout or r.stderr).strip()[-4000:]}


@app.get("/api/digest")
async def api_digest():
    r = await run_observability("json")
    return r.json() or {"error": r.stderr or "unavailable"}


# --------------------------------------------------------------------------- program workspace
@app.get("/api/workspaces")
async def api_workspaces():
    """All engagement workspaces (with offline + live-joined counts) + seed candidates."""
    workspace.ensure_seeded()
    out = []
    for ws in workspace.list_all():
        name = workspace.program_ids(ws)
        counts = workspace.summarize(ws)
        try:
            counts["findings"] = findings.list_findings(program=name, limit=0)["total"]
        except Exception:
            pass
        try:
            counts["hosts"] = (await es.search(program=name, limit=0)).get("total") or 0
        except Exception:
            pass
        out.append({
            "key": ws["key"], "name": name, "platform": ws.get("platform"),
            "status": ws.get("status"), "current": ws.get("current", False),
            "added_at": ws.get("added_at"), "counts": counts,
        })
    return {"workspaces": out, "candidates": workspace.candidates()}


@app.post("/api/workspaces")
async def api_workspace_create(body: dict = Depends(safety.require_confirm)):
    """Create/activate a workspace (idempotent). Seeds WSTG+STRIDE+class templates."""
    key = (body.get("key") or "").strip()
    if not key:
        raise HTTPException(400, "workspace key required")
    try:
        return workspace.create(key, (body.get("name") or "").strip() or None,
                                (body.get("platform") or "").strip() or None)
    except ValueError as e:
        raise HTTPException(400, str(e))


@app.get("/api/wstg/reference")
async def api_wstg_reference():
    """Static WSTG v4.2 reference (objective/how_to/tools/url per test) + the STRIDE guide.

    Read-only grounding for the Guided walkthrough so no test is glossed over."""
    return {"wstg": workspace.wstg_reference(), "stride": workspace.STRIDE_GUIDE}


_WALK_REPORT = None


def _walk_report():
    """tools/walk_report.py, loaded once. It renders the program-walk board the artifact shows."""
    global _WALK_REPORT
    if _WALK_REPORT is None:
        import importlib.util
        spec = importlib.util.spec_from_file_location(
            "walk_report", str(config.REPO_DIR / "tools" / "walk_report.py"))
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)  # type: ignore[union-attr]
        _WALK_REPORT = mod
    return _WALK_REPORT


@app.get("/api/workspaces/{key}/walk")
async def api_workspace_walk(key: str):
    """The clean walk view (operator 2026-12-02: "each program page to have what the artifact
    has"): the same board tools/walk_report.py renders for the published artifact, generated live
    from this workspace. Returned as JSON because every /api call carries the token header, which
    an iframe src cannot send; the page puts it in a sandboxed iframe's srcdoc."""
    ws = workspace.load(key)
    if not ws:
        raise HTTPException(404, "workspace not found")
    try:
        accounts = workspace.get_accounts(key)
    except Exception:
        accounts = []
    body = await asyncio.to_thread(_walk_report().render, ws, accounts)
    page = ("<!doctype html><html><head><meta charset=utf-8>"
            "<meta name=viewport content=\"width=device-width,initial-scale=1\"></head><body>"
            f"{body}</body></html>")
    return {"key": key, "html": page}


# --------------------------------------------------------------------------- A/B swap co-pilot
# tools/swap_agent.mjs (Windows, CDP on the debug Brave) talks to the /api/swap/agent/* routes
# with the UI token; a browser page never calls them (an Origin header is refused). The operator
# routes drive the "A/B swaps" tab. Hard lines live in swap.py, not here.
def _agent_only(request: Request) -> None:
    if request.headers.get("origin"):
        raise HTTPException(403, "agent route")


@app.get("/api/swap/agent/config")
async def api_swap_agent_config(request: Request):
    _agent_only(request)
    return swap.agent_config()


@app.post("/api/swap/agent/poll")
async def api_swap_agent_poll(request: Request):
    _agent_only(request)
    return {"jobs": await asyncio.to_thread(swap.agent_poll, await request.json())}


@app.post("/api/swap/agent/flows")
async def api_swap_agent_flows(request: Request):
    _agent_only(request)
    body = await request.json()
    key = swap.active_key()
    if not key or body.get("key") != key:
        return {"kept": 0, "dropped": len(body.get("flows") or []), "detail": "capture not active for this program"}
    return await asyncio.to_thread(swap.ingest, key, (body.get("flows") or [])[:500])


@app.post("/api/swap/agent/result")
async def api_swap_agent_result(request: Request):
    _agent_only(request)
    return await asyncio.to_thread(swap.agent_result, await request.json())


@app.get("/api/swap/{key}")
async def api_swap(key: str):
    if not workspace.load(key):
        raise HTTPException(404, "workspace not found")
    return await asyncio.to_thread(swap.summary, key)


@app.get("/api/swap/{key}/job/{jid}")
async def api_swap_job(key: str, jid: str):
    d = await asyncio.to_thread(swap.swap_detail, key, jid)
    if not d:
        raise HTTPException(404, "no such swap")
    return d


@app.post("/api/swap/{key}/{action}")
async def api_swap_action(key: str, action: str, body: dict = Depends(safety.require_confirm)):
    if not workspace.load(key):
        raise HTTPException(404, "workspace not found")
    try:
        if action == "capture":
            return swap.set_capture(key, bool(body.get("on")))
        if action == "autoswap":
            return swap.set_autoswap(key, bool(body.get("on")))
        if action == "role":
            return swap.set_role(key, str(body.get("ctx") or ""), str(body.get("role") or ""))
        if action == "accounts":
            return {"accounts": swap.save_accounts(key, body.get("accounts") or [])}
        if action == "swap":
            ids = body.get("flows") or [body.get("flow")]
            return {"jobs": [swap.queue_swap(key, str(f))["id"] for f in ids if f][:25]}
        if action == "login":
            return {"job": swap.queue_login(key, str(body.get("role") or ""))["id"]}
    except ValueError as e:
        raise HTTPException(400, str(e))
    raise HTTPException(404, "unknown action")


# ---- JS change watcher (tools/js_watch.py) --------------------------------------------------
@app.get("/api/jswatch")
async def api_jswatch(days: int = 14):
    return await asyncio.to_thread(jswatch.view, max(1, min(days, 90)))


# ---- v4 deep-target engine (engine/v4) ------------------------------------------------------
@app.get("/api/engine/tasks")
async def api_engine_tasks():
    return await asyncio.to_thread(engine_v4.tasks)


@app.get("/api/engine/tasks/{tid}")
async def api_engine_task(tid: str):
    d = await asyncio.to_thread(engine_v4.task, tid)
    if not d:
        raise HTTPException(404, "no such task")
    return d


@app.get("/api/engine/tasks/{tid}/stream")
async def api_engine_stream(tid: str, after: int = 0):
    return await asyncio.to_thread(engine_v4.stream, tid, after)


@app.post("/api/engine/tasks")
async def api_engine_create(body: dict = Depends(safety.require_confirm)):
    try:
        return engine_v4.create(str(body.get("program") or ""), str(body.get("target") or ""),
                                str(body.get("goal") or ""))
    except ValueError as e:
        raise HTTPException(400, str(e))


@app.post("/api/engine/asks/{aid}/answer")
async def api_engine_answer(aid: int, body: dict = Depends(safety.require_confirm)):
    """Answer one ask from the Needs-you queue; the task that waited on it runs again."""
    if not str(body.get("answer") or "").strip():
        raise HTTPException(400, "answer text required")
    try:
        return await asyncio.to_thread(engine_v4.answer, aid, str(body["answer"])[:2000])
    except ValueError as e:
        raise HTTPException(404, str(e))


@app.post("/api/engine/asks/{aid}/dismiss")
async def api_engine_dismiss(aid: int, body: dict = Depends(safety.require_confirm)):
    try:
        return await asyncio.to_thread(engine_v4.answer, aid, None)
    except ValueError as e:
        raise HTTPException(404, str(e))


@app.get("/api/workspaces/{key}/engine")
async def api_workspace_engine(key: str):
    try:
        return await asyncio.to_thread(engine_v4.for_workspace, key)
    except ValueError as e:
        raise HTTPException(404, str(e))


@app.post("/api/workspaces/{key}/engine/tasks")
async def api_workspace_engine_create(key: str, body: dict = Depends(safety.require_confirm)):
    try:
        return engine_v4.create_for_workspace(key, str(body.get("target") or ""), str(body.get("goal") or ""),
                                              str(body.get("lead") or "") or None)
    except ValueError as e:
        raise HTTPException(400, str(e))


@app.post("/api/engine/tasks/{tid}/stop")
async def api_engine_stop(tid: str, body: dict = Depends(safety.require_confirm)):
    try:
        return engine_v4.stop(tid)
    except ValueError as e:
        raise HTTPException(404, str(e))


@app.get("/api/workspaces/{key}")
async def api_workspace(key: str):
    """Full workspace + LIVE joins: in-scope+paying ES hosts and findings.db rows.

    Each WSTG item carries the merged static reference so the UI always has substance."""
    ws = workspace.load(key)
    if not ws:
        raise HTTPException(404, "workspace not found")
    name = workspace.program_ids(ws)
    try:
        hosts = (await es.search(program=name, limit=200)).get("items", [])
    except Exception:
        hosts = []
    try:
        fnd = findings.list_findings(program=name, limit=200)["items"]
    except Exception:
        fnd = []
    ws["wstg"] = workspace.merge_reference(ws.get("wstg", []))
    return {**ws, "hosts": hosts, "findings": fnd}


@app.post("/api/workspaces/{key}/guide")
async def api_workspace_guide(key: str, body: dict = Depends(safety.require_confirm)):
    """AI-guided, program-specific guidance for one STRIDE/WSTG step.

    Off-target by construction (Claude reasoning over context, no target packets) so no VPN
    gate — it streams to the frontend over the existing task-output WS like the co-pilot."""
    ws = workspace.load(key)
    if not ws:
        raise HTTPException(404, "workspace not found")
    phase = (body.get("phase") or "").strip().lower()
    if phase not in ("stride", "wstg"):
        raise HTTPException(400, "phase must be 'stride' or 'wstg'")
    ident = (body.get("id") or "").strip()
    host = (body.get("host") or "").strip()
    if host and any(c in host for c in " ;|&$`\n\t'\"\\"):
        raise HTTPException(400, "bad host")
    if phase == "wstg" and ident not in workspace.wstg_reference():
        raise HTTPException(400, "unknown WSTG id")
    if phase == "stride" and ident.upper()[:1] not in workspace.STRIDE_GUIDE:
        raise HTTPException(400, "unknown STRIDE category")
    name = workspace.program_ids(ws)
    try:
        hosts = (await es.search(program=name, limit=25)).get("items", [])
    except Exception:
        hosts = []
    endpoints = files.program_endpoints([h.get("host") for h in hosts])
    prompt = workspace.build_guide_prompt(ws, phase, ident, host, hosts, endpoints)
    sid = claude_console.new_session_id()
    argv = claude_console.build_argv(sid, prompt, body.get("model"))
    label = (ident or host or key)[:16]
    t = await manager.spawn(f"guide:{phase}:{label}", argv)
    return {**t.snapshot(), "session_id": sid, "task_id": t.id}


@app.post("/api/workspaces/{key}/generate")
async def api_workspace_generate(key: str, body: dict = Depends(safety.require_confirm)):
    """DERIVE the STRIDE model + WSTG relevance ranking from this program's real surface.

    Off-target by construction (reasoning over ES hosts / jsintel endpoints / worked-knowledge,
    no target packets) so no VPN gate — streams like the co-pilot. The frontend reviews the draft
    and applies it via POST /api/workspaces/{key}/model, so a generation never silently rewrites
    the operator's checklist."""
    ws = workspace.load(key)
    if not ws:
        raise HTTPException(404, "workspace not found")
    name = workspace.program_ids(ws)
    try:
        hosts = (await es.search(program=name, limit=40)).get("items", [])
    except Exception:
        hosts = []
    endpoints = files.program_endpoints([h.get("host") for h in hosts])
    try:
        host_set = {(x.get("host") or "") for x in hosts}
        killed = {h: c for h, c in files.killed_host_classes().items() if h in host_set}
    except Exception:
        killed = {}
    # retained reconstructed source = the authz/ownership decision points (app-model feedstock)
    try:
        source = files.program_source([h.get("host") for h in hosts])
    except Exception:
        source = {}
    prompt = workspace.build_model_prompt(ws, hosts, endpoints, killed, source)
    sid = claude_console.new_session_id()
    argv = claude_console.build_argv(sid, prompt, body.get("model"))
    t = await manager.spawn(f"model:{key[:20]}", argv)
    return {**t.snapshot(), "session_id": sid, "task_id": t.id,
            "surface": {"hosts": len(hosts), "endpoints": len(endpoints), "killed": len(killed),
                        "source_files": (source or {}).get("files", 0),
                        "authz_points": len((source or {}).get("authz") or [])}}


@app.post("/api/workspaces/{key}/model")
async def api_workspace_model(key: str, body: dict = Depends(safety.require_confirm)):
    """Apply a reviewed generated model. Accepts either the parsed object (`model`) or the raw
    Claude reply (`text`) to parse. Additive: settled WSTG items are never re-decided."""
    raw = body.get("model")
    try:
        model = raw if isinstance(raw, dict) else workspace.parse_model(body.get("text") or "")
        if not (model.get("stride") or model.get("wstg")):
            raise ValueError("model contained no usable stride or wstg rows")
        return workspace.apply_model(key, model)
    except KeyError:
        raise HTTPException(404, "workspace not found")
    except ValueError as e:
        raise HTTPException(400, str(e))


@app.post("/api/workspaces/{key}/delete")
async def api_workspace_delete(key: str, body: dict = Depends(safety.require_confirm)):
    """Delete a workspace. Irreversible — the engagement record lives only in this file, so the
    response reports exactly what was discarded. Host notes/findings are untouched (ledger + ES)."""
    try:
        return workspace.delete(key)
    except KeyError:
        raise HTTPException(404, "workspace not found")


@app.post("/api/workspaces/{key}/followup")
async def api_workspace_followup(key: str, body: dict = Depends(safety.require_confirm)):
    """PICK a pursue-item into the follow-up queue, bound to the step that surfaced it.

    Deliberately does not run or navigate anywhere: picking parks the lead so the STRIDE/WSTG
    walk continues uninterrupted, and the queue becomes the record of what the walk turned up
    but has not done yet."""
    try:
        return workspace.add_followup(key, body.get("wid"), body.get("item") or {})
    except KeyError:
        raise HTTPException(404, "workspace not found")
    except ValueError as e:
        raise HTTPException(400, str(e))


@app.post("/api/workspaces/{key}/followup/status")
async def api_workspace_followup_status(key: str, body: dict = Depends(safety.require_confirm)):
    try:
        return workspace.set_followup(key, str(body.get("id") or ""), str(body.get("status") or ""))
    except KeyError as e:
        raise HTTPException(404, f"not found: {e}")
    except ValueError as e:
        raise HTTPException(400, str(e))


@app.post("/api/workspaces/{key}/step-card")
async def api_workspace_step_card(key: str, body: dict = Depends(safety.require_confirm)):
    """Parse a guide reply into its step card (found / record / pursue), and persist the evidence
    onto the checklist item so the step KEEPS what it found across navigation.

    Lives server-side so action ids validate against the same lane table the runner uses. Only the
    evidence is stored — status/note stay the operator's call via the card's save button. A reply
    with no card returns {"card": null} rather than an error."""
    card = workspace.parse_step_card(body.get("text") or "")
    wid = (body.get("wid") or "").strip().upper()
    if card and wid:
        try:
            workspace.save_step_card(key, wid, card)
        except KeyError:
            pass            # unknown workspace/test: still return the card rather than 404 the step
    return {"card": card}


@app.get("/api/workspaces/{key}/actions")
async def api_workspace_actions(key: str, id: str = ""):
    """Runnable lanes for a WSTG test, with the generated targets pre-bound. Read-only."""
    ws = workspace.load(key)
    if not ws:
        raise HTTPException(404, "workspace not found")
    wid = (id or "").strip().upper()
    if wid:
        item = next((w for w in (ws.get("wstg") or []) if w.get("id") == wid), None)
        return {"id": wid, "actions": workspace.wstg_actions(wid, item)}
    out: dict[str, Any] = {}
    for w in (ws.get("wstg") or []):
        acts = workspace.wstg_actions(w.get("id"), w)
        if acts:
            out[w["id"]] = acts
    return {"actions": out}


@app.post("/api/workspaces/{key}/action")
async def api_workspace_action(key: str, body: dict = Depends(safety.require_confirm)):
    """RUN one of a test's offered lanes. Target-facing, so it is VPN fail-closed; the argv is
    rebuilt server-side from the action id (the client never supplies a command)."""
    ws = workspace.load(key)
    if not ws:
        raise HTTPException(404, "workspace not found")
    wid = (body.get("id") or "").strip().upper()
    try:
        sub = workspace.resolve_action(wid, (body.get("action") or "").strip(), body.get("target"))
    except ValueError as e:
        raise HTTPException(400, str(e))
    safety.require_vpn_up()  # fail-closed for target-facing lanes
    argv = ["bash", str(config.RECON_CTL), *sub]
    t = await manager.spawn(f"wstg:{wid[-6:]}:{sub[0]}", argv)
    return {**t.snapshot(), "task_id": t.id, "cmd": " ".join(sub)}


@app.post("/api/hosts/{host}/autonote")
async def api_host_autonote(host: str, body: dict = Depends(safety.require_confirm)):
    """Draft a concise host note (where testing of this host stands) via Claude.

    Off-target by construction (reasoning over ES/findings/existing-notes context, no target
    packets, no tool-driving) so no VPN gate — streams like the co-pilot. The frontend confirms/
    edits the draft, then persists it via POST /api/hosts/{host}/note."""
    if any(c in host for c in " ;|&$`\n\t'\"\\"):
        raise HTTPException(400, "bad host")
    try:
        doc = await es.host_detail(host)
    except Exception:
        doc = None
    try:
        fnd = findings.list_findings(q=host, limit=25).get("items", [])
    except Exception:
        fnd = []
    notes = (doc or {}).get("host_notes") or []
    prompt = workspace.build_host_note_prompt(host, doc, fnd, notes)
    sid = claude_console.new_session_id()
    argv = claude_console.build_argv(sid, prompt, body.get("model"))
    t = await manager.spawn(f"autonote:host:{host[:24]}", argv)
    return {**t.snapshot(), "session_id": sid, "task_id": t.id}


@app.post("/api/workspaces/{key}/autonote")
async def api_workspace_autonote(key: str, body: dict = Depends(safety.require_confirm)):
    """Draft a concise engagement-summary note for the program via Claude. Off-target (reasoning
    over ES/findings/coverage context) so no VPN gate; streams like the co-pilot. The frontend
    confirms/edits the draft, then persists it via POST /api/workspaces/{key}/note."""
    ws = workspace.load(key)
    if not ws:
        raise HTTPException(404, "workspace not found")
    name = workspace.program_ids(ws)
    try:
        hosts = (await es.search(program=name, limit=25)).get("items", [])
    except Exception:
        hosts = []
    try:
        fnd = findings.list_findings(program=name, limit=30).get("items", [])
    except Exception:
        fnd = []
    endpoints = files.program_endpoints([h.get("host") for h in hosts])
    prompt = workspace.build_program_note_prompt(ws, hosts, endpoints, fnd)
    sid = claude_console.new_session_id()
    argv = claude_console.build_argv(sid, prompt, body.get("model"))
    t = await manager.spawn(f"autonote:prog:{key[:24]}", argv)
    return {**t.snapshot(), "session_id": sid, "task_id": t.id}


@app.post("/api/workspaces/{key}/wstg")
async def api_workspace_wstg(key: str, body: dict = Depends(safety.require_confirm)):
    wid = (body.get("id") or "").strip()
    status = (body.get("status") or "").strip()
    if not wid or not status:
        raise HTTPException(400, "id and status required")
    try:
        return workspace.update_wstg(key, wid, status, body.get("note"))
    except KeyError:
        raise HTTPException(404, "workspace or WSTG item not found")
    except ValueError as e:
        raise HTTPException(400, str(e))


@app.post("/api/workspaces/{key}/stride")
async def api_workspace_stride(key: str, body: dict = Depends(safety.require_confirm)):
    hosts = body.get("hosts")
    try:
        return workspace.update_stride(
            key, (body.get("cat") or "").strip(), (body.get("threat") or "").strip(),
            sid=(body.get("id") or "").strip() or None, note=body.get("note"),
            status=body.get("status"),
            hosts=hosts if isinstance(hosts, list) else None)
    except KeyError:
        raise HTTPException(404, "workspace not found")
    except ValueError as e:
        raise HTTPException(400, str(e))


@app.post("/api/workspaces/{key}/class")
async def api_workspace_class(key: str, body: dict = Depends(safety.require_confirm)):
    try:
        return workspace.set_class(key, (body.get("cls") or "").strip(),
                                   (body.get("status") or "").strip())
    except KeyError:
        raise HTTPException(404, "workspace not found")
    except ValueError as e:
        raise HTTPException(400, str(e))


@app.post("/api/workspaces/{key}/note")
async def api_workspace_note(key: str, body: dict = Depends(safety.require_confirm)):
    try:
        return workspace.add_note(key, (body.get("text") or "").strip())
    except KeyError:
        raise HTTPException(404, "workspace not found")
    except ValueError as e:
        raise HTTPException(400, str(e))


@app.post("/api/workspaces/{key}/stride/delete")
async def api_workspace_stride_delete(key: str, body: dict = Depends(safety.require_confirm)):
    cat = (body.get("cat") or "").strip()
    sid = (body.get("id") or "").strip()
    if not cat or not sid:
        raise HTTPException(400, "cat and id required")
    try:
        return workspace.delete_stride(key, cat, sid)
    except KeyError:
        raise HTTPException(404, "workspace not found")


@app.post("/api/workspaces/{key}/note/delete")
async def api_workspace_note_delete(key: str, body: dict = Depends(safety.require_confirm)):
    idx = body.get("index")
    if not isinstance(idx, int) or idx < 0:
        raise HTTPException(400, "valid index required")
    try:
        return workspace.delete_note(key, idx)
    except KeyError:
        raise HTTPException(404, "workspace not found")


# --------------------------------------------------------------------------- hunter by vuln-class
# Per-class hunting cockpit: pick a class → its fitting in-scope+paying targets (ES triage_classes),
# the SAFE confirm primitive for that class, the on-demand command, and the KB methodology doc.
HUNTER_CLASSES: list[dict] = [
    {"cls": "xss", "label": "Cross-Site Scripting", "kb": "class-xss.md",
     "confirm": "dalfox — marker must EXECUTE (reflection ≠ XSS)", "cmd": "recon-params confirm xss <host>"},
    {"cls": "sqli", "label": "SQL Injection", "kb": "class-sqli.md",
     "confirm": "' vs '' error/boolean differential → sqlmap PoC-depth", "cmd": "recon-params confirm sqli <host>"},
    {"cls": "idor", "label": "IDOR / BOLA", "kb": "class-idor.md",
     "confirm": "TWO OWNED accounts, swap owned IDs (human-confirmed)", "cmd": "recon-hunter (safe-probe + plan)"},
    {"cls": "ssrf", "label": "SSRF", "kb": "class-ssrf.md",
     "confirm": "OUT-OF-BAND callback to an interactsh canary", "cmd": ""},
    {"cls": "graphql", "label": "GraphQL", "kb": "class-graphql.md",
     "confirm": "introspection schema → reason (read-only, never a mutation)", "cmd": "recon-graphql <host>"},
    {"cls": "takeover", "label": "Subdomain Takeover", "kb": "class-takeover.md",
     "confirm": "NXDOMAIN / unclaimed provider fingerprint", "cmd": ""},
    {"cls": "bucket", "label": "Cloud Buckets", "kb": "class-bucket-exposure.md",
     "confirm": "read-only ACL/list; public-WRITE = confirmed", "cmd": "recon-buckets"},
    {"cls": "cache", "label": "Web-Cache Deception", "kb": "class-cache-deception.md",
     "confirm": "cacheability flip under our OWN cache-buster (never poison shared)", "cmd": "recon-wcd <host>"},
    {"cls": "nday", "label": "n-day / KEV", "kb": "class-nday.md",
     "confirm": "version-reason the KEV/CVE match into range", "cmd": "recon-nday"},
    {"cls": "secrets", "label": "Leaked Secrets", "kb": "class-clientside-secrets.md",
     "confirm": "trufflehog --only-verified (LIVE secret)", "cmd": ""},
    {"cls": "blindxss", "label": "Blind / Stored XSS", "kb": "class-blind-xss.md",
     "confirm": "interactsh beacon fires later (e.g. admin console)", "cmd": "recon-blindxss"},
    {"cls": "domxss", "label": "DOM XSS", "kb": "class-domxss.md",
     "confirm": "dalfox --deep-domxss --force-headless-verification (EXECUTION)", "cmd": "recon-domxss <host>"},
    {"cls": "ssti", "label": "SSTI", "kb": "",
     "confirm": "{{a*b}} evaluates to the product (math only, never RCE)", "cmd": ""},
    {"cls": "redirect", "label": "Open Redirect", "kb": "",
     "confirm": "param drives Location: to OUR canary host", "cmd": "recon-params confirm redirect <host>"},
    {"cls": "jwt", "label": "JWT attacks", "kb": "class-jwt-attacks.md",
     "confirm": "alg-confusion / weak-secret on an OWNED token (human)", "cmd": ""},
    {"cls": "smuggling", "label": "Request Smuggling", "kb": "class-request-smuggling.md",
     "confirm": "CL.TE / TE.CL timing differential (careful, in-scope only)", "cmd": ""},
]


@app.get("/api/hunter/classes")
async def api_hunter_classes():
    """The vuln-class registry with a live count of in-scope + paying targets per class."""
    async def count(c: dict) -> dict:
        try:
            r = await es.search(cls=c["cls"], pays=True, limit=0)
            n = r.get("total", 0)
        except Exception:
            n = 0
        return {**c, "count": n, "kb_exists": bool(c["kb"])}
    rows = await asyncio.gather(*[count(c) for c in HUNTER_CLASSES])
    return {"classes": sorted(rows, key=lambda x: -x["count"])}


@app.get("/api/hunter/{cls}")
async def api_hunter_class(cls: str, limit: int = 60):
    """Ranked in-scope + paying targets for one class + its metadata (confirm primitive, KB, cmd)."""
    meta = next((c for c in HUNTER_CLASSES if c["cls"] == cls), None)
    if not meta:
        raise HTTPException(404, "unknown class")
    r = await es.search(cls=cls, pays=True, limit=min(limit, 200), sort="triage_score", order="desc")
    return {"meta": meta, "total": r.get("total", 0), "items": r.get("items", [])}


# lane-level "start" command per class — a dedicated recon lane where a real one exists, else the
# universal `mood <cls>` worklist generator (broad match over tech/classes/notes/title → ranked
# scope+paying targets). Only confirmed dispatcher subcommands go here; everything else uses mood.
_HUNTER_START = {
    "bucket": ["buckets"],
}


@app.post("/api/hunter/{cls}/run")
async def api_hunter_run(cls: str, body: dict = Depends(safety.require_confirm)):
    """START hunting a class: run its lane (bucket/nday/blindxss/graphql) or the `mood <cls>`
    worklist generator. Streams to the task console."""
    if not next((c for c in HUNTER_CLASSES if c["cls"] == cls), None):
        raise HTTPException(404, "unknown class")
    sub = _HUNTER_START.get(cls, ["mood", cls])
    argv = ["bash", str(config.RECON_CTL), *sub]
    t = await manager.spawn(f"hunt:{cls}", argv)
    return {**t.snapshot(), "task_id": t.id}


@app.post("/api/workspaces/{key}/status")
async def api_workspace_status(key: str, body: dict = Depends(safety.require_confirm)):
    try:
        return workspace.set_status(key, body.get("status"), body.get("current"))
    except KeyError:
        raise HTTPException(404, "workspace not found")
    except ValueError as e:
        raise HTTPException(400, str(e))


# --------------------------------------------------------------------------- global search
@app.get("/api/search")
async def api_search(q: str):
    q = q.strip()
    if len(q) < 2:
        return {"hosts": [], "findings": [], "notes": [], "programs": []}
    import asyncio as _a

    async def hosts():
        # global search casts wide — include OOS + non-paying so nothing is hidden
        r = await es.search(q=q, limit=8, include_benched=True,
                            include_oos=True, include_nopay=True)
        return r.get("items", [])

    hosts_r, = await _a.gather(hosts())
    fnd = findings.list_findings(q=q, limit=8)["items"]
    nts = files.notes(q=q, limit=8)
    tb = files.target_board().get("programs", [])
    ql = q.lower()
    progs = [p for p in tb if ql in (p.get("name", "") + " " + p.get("key", "")).lower()][:8]
    return {"hosts": hosts_r, "findings": fnd, "notes": nts, "programs": progs}


# --------------------------------------------------------------------------- live stream
@app.websocket("/api/stream")
async def ws_stream(ws: WebSocket):
    # Host check + token via query param (WS can't carry custom headers in browsers).
    host = (ws.headers.get("host") or "").lower()
    if host and host not in config.ALLOWED_HOSTS:
        await ws.close(code=1008)
        return
    if not safety.check_token(ws.query_params.get("token")):
        await ws.close(code=1008)
        return
    await ws.accept()
    try:
        while True:
            await ws.send_json({"type": "status", "data": await build_status()})
            await asyncio.sleep(4)
    except (WebSocketDisconnect, asyncio.CancelledError):
        return
    except Exception:
        with contextlib.suppress(Exception):
            await ws.close()


# --------------------------------------------------------------------------- static SPA
if config.FRONTEND_DIST.exists():
    app.mount("/assets", StaticFiles(directory=str(config.FRONTEND_DIST / "assets")), name="assets")

    _DIST_ROOT = config.FRONTEND_DIST.resolve()

    @app.get("/{full_path:path}")
    async def spa(full_path: str):
        if full_path.startswith("api/"):
            raise HTTPException(404, "not found")
        index = _DIST_ROOT / "index.html"
        if full_path:
            # confine to dist — resolve() collapses ../ so traversal can't escape
            cand = (_DIST_ROOT / full_path).resolve()
            if (cand == _DIST_ROOT or _DIST_ROOT in cand.parents) and cand.is_file():
                return FileResponse(str(cand))
        return FileResponse(str(index))
else:
    @app.get("/")
    async def placeholder():
        return JSONResponse({
            "recon-ui": "backend up",
            "frontend": "not built yet — run tools/start_ui.sh or vite build",
            "try": ["/api/status", "/api/overview", "/api/findings", "/api/assets"],
        })
