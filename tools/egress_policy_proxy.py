"""mitmproxy addon: every request to a bug-bounty asset carries that program's required
identification and is paced to what its rules allow. Run by the daemon as:

    mitmdump -q --listen-host 127.0.0.1 -p 8890 --set confdir=~/recon/state/mitm \
             --set ssl_insecure=true -s tools/egress_policy_proxy.py

WHY (operator 2026-12-02): the pipeline goes fully active on every program, and most programs
require their own User-Agent tag or header and ban high-traffic automation. Our tools never sent
a tag. Doing it per tool would mean editing ~40 lanes and missing some; instead every target-
facing lane gets HTTP(S)_PROXY pointing here (run_scanner), and this one place applies the rules.
curl, httpx, nuclei, katana and Python honour the proxy env; dalfox gets --proxy explicitly.

Per request:
  1. host -> program via scripts/recon_scope_check.sh --batch (cached per host, on disk too).
  2. In scope: append the program's tag to the User-Agent (never replace), add its headers,
     and wait for the host's token bucket (rps from tools/program_policy.py: 8/s where rules
     allow automation, 1/s where they ban it or are unread).
  3. Not in scope (OAST collectors, S3 endpoints, CDNs a tool fetches): passed through untouched.
  4. Scope lookup FAILED: refused with 503. Untagged traffic to an unknown asset is the one
     outcome this exists to prevent, so the failure mode is closed.
Policy file is re-read when it changes. A per-minute summary goes to state/egress_policy_stats.json.
"""
from __future__ import annotations

import asyncio
import ipaddress
import json
import re
import os
import socket
import subprocess
import time
from pathlib import Path

from mitmproxy import http, tls

BASE = Path(os.environ.get("RECON_BASE", os.path.expanduser("~/recon")))
REPO = Path(os.environ.get("RECON_REPO", os.path.expanduser("~/recon-ctl")))
POLICY = BASE / "state" / "program_policy.json"
# v4 (2026-12-18): a second instance runs in front of the engine's sandbox. Its own state files
# (EGRESS_INSTANCE suffix) so two proxies never clobber each other's host map and stats.
_SFX = f".{os.environ['EGRESS_INSTANCE']}" if os.environ.get("EGRESS_INSTANCE") else ""
HOSTMAP = BASE / "state" / f"egress_host_program{_SFX}.json"
STATS = BASE / "state" / f"egress_policy_stats{_SFX}.json"
SCOPE = REPO / "scripts" / "recon_scope_check.sh"
# STRICT (sandbox instance): an out-of-scope host is refused, not tunnelled, so an agent can
# reach only in-scope assets of focused programs, our own APIs and OAST collectors. RECORD:
# every in-scope request and response is written to v4/flows/<day>.jsonl with the task id the
# sandbox puts in its proxy credentials, so a finding can cite the exact traffic behind it.
STRICT = os.environ.get("EGRESS_STRICT") == "1"
RECORD = os.environ.get("EGRESS_RECORD") == "1"
FLOWS = BASE / "v4" / "flows"
# STRICT: every engine task is bound to ONE program by v4/run/tasks/<task>.json, written by the
# engine before its sandbox starts: {"program": "<platform>:<handle>" (or "*" for a lab), "cap":
# <requests or null>}. A bound task reaches only that program's hosts (focus does not apply: the
# operator committed to it) and stops at its cap with a 429. A request with no binding is refused:
# the sandbox picks its own proxy username, so an unknown one must not fall through to anything.
BINDINGS = BASE / "v4" / "run" / "tasks"
BODY_CAP = 262144
REDACT = {"authorization", "cookie", "set-cookie", "proxy-authorization", "x-api-key"}
# EGRESS_METHODS (engine instance): the only HTTP methods an in-scope request may use, e.g.
# "GET,HEAD,OPTIONS,POST". Anything else (PUT/PATCH/DELETE) is refused with a 405 before it
# leaves, so no agent can change or delete a target's data whatever its prompt says.
METHODS = {m.strip().upper() for m in os.environ.get("EGRESS_METHODS", "").split(",") if m.strip()}
DEFAULT_UA = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
              "(KHTML, like Gecko) Chrome/149.0.0.0 Safari/537.36")
DEFAULT_TAG = "bug-bounty-eldoktor1"
LOCAL = {"localhost", "127.0.0.1", "::1"}
# Endpoints the pipeline itself uses, never tested. Several belong to companies that run bug
# bounties with these very hosts in scope (HackerOne, YesWeHack, Anthropic, GitHub), so the
# scope lookup would otherwise treat our own API calls as target traffic: decrypt them, tag them
# and pace them. Tunnelled untouched instead.
OWN_INFRA = {
    "api.hackerone.com", "hackerone.com", "api.yeswehack.com", "yeswehack.com", "api.intigriti.com",
    "bugcrowd.com", "api.anthropic.com", "statsig.anthropic.com", "claude.ai", "console.anthropic.com",
    "api.github.com", "github.com", "raw.githubusercontent.com", "objects.githubusercontent.com",
    "codeload.github.com", "discord.com", "discordapp.com", "am.i.mullvad.net", "crt.sh",
    "services.nvd.nist.gov", "www.cisa.gov", "api.shodan.io", "search.censys.io",
    "app.intigriti.com", "www.intigriti.com", "registry.npmjs.org", "pypi.org",
    "files.pythonhosted.org", "proxy.golang.org", "api.osv.dev", "epss.empiricalsecurity.com",
}
OAST_SUFFIXES = (".oast.pro", ".oast.fun", ".oast.live", ".oast.site", ".oast.online", ".oast.me",
                 ".interact.sh")

import sys  # noqa: E402
sys.path.insert(0, str(Path(__file__).resolve().parent))
import focus  # noqa: E402  (tools/focus.py: the programs the pipeline may touch)


# EGRESS_LAB_HOSTS (tests only): "host:port" lab targets a strict instance may still reach on a
# local address. Never set on a live instance.
LAB = {h.strip().lower() for h in os.environ.get("EGRESS_LAB_HOSTS", "").split(",") if h.strip()}


def _own(host: str) -> bool:
    """Our own endpoints, tunnelled untouched. In STRICT mode (the engine sandbox) loopback is
    NOT ours: it would hand a worker the host's own services and the daemon's non-strict proxy."""
    if host in LOCAL:
        return not STRICT
    return host in OWN_INFRA or host.endswith(OAST_SUFFIXES)


class EgressPolicy:
    def __init__(self) -> None:
        self.policy: dict = {}
        self.policy_mtime = 0.0
        self.hostmap: dict[str, str | None] = {}
        self.buckets: dict[str, list[float]] = {}   # host -> [tokens, last_ts]
        self.locks: dict[str, asyncio.Lock] = {}
        self.lookup_lock = asyncio.Lock()
        self.tasks: dict[str, str] = {}   # client connection id -> engine task (proxy username)
        self.task_reqs: dict[str, int] = {}  # engine task -> requests sent (STRICT cap)
        self.stats: dict[str, dict[str, int]] = {}
        self.stats_ts = time.time()
        try:
            self.hostmap = json.loads(HOSTMAP.read_text())
        except (OSError, ValueError):
            self.hostmap = {}
        self._load_policy()

    # ------------------------------------------------------------------ policy
    def _load_policy(self) -> None:
        try:
            m = POLICY.stat().st_mtime
        except OSError:
            return
        if m != self.policy_mtime:
            try:
                self.policy = json.loads(POLICY.read_text()).get("programs", {})
                self.policy_mtime = m
            except ValueError:
                pass

    def _rules(self, key: str) -> dict:
        self._load_policy()
        p = self.policy.get(key)
        if p:
            return p
        platform = key.split(":", 1)[0]
        return {"ua_append": DEFAULT_TAG, "headers": {}, "mode": "low", "rps": 1.0, "platform": platform}

    # ------------------------------------------------------------------ scope
    def _scope_lookup(self, host: str) -> str | None:
        """'platform:handle' for an in-scope host, '' for out of scope. Raises on failure."""
        out = subprocess.run(["bash", str(SCOPE), "--batch"], input=host + "\n",
                             capture_output=True, text=True, timeout=60)
        if out.returncode != 0 or not out.stdout.strip():
            raise RuntimeError(f"scope check failed: rc={out.returncode}")
        row = json.loads(out.stdout.strip().splitlines()[0])
        if row.get("in_scope") and not row.get("out_of_scope") and row.get("program"):
            return f"{row.get('platform')}:{row.get('program')}"
        return ""

    async def _program(self, host: str) -> str | None:
        if host in self.hostmap:
            return self.hostmap[host]
        async with self.lookup_lock:
            if host in self.hostmap:
                return self.hostmap[host]
            key = await asyncio.to_thread(self._scope_lookup, host)
            self.hostmap[host] = key
            try:
                tmp = HOSTMAP.with_suffix(".tmp")
                tmp.write_text(json.dumps(self.hostmap))
                tmp.replace(HOSTMAP)
            except OSError:
                pass
            return key

    # ------------------------------------------------------------------ pacing
    async def _pace(self, host: str, rps: float) -> None:
        lock = self.locks.setdefault(host, asyncio.Lock())
        async with lock:
            tokens, last = self.buckets.get(host, [1.0, time.monotonic()])
            now = time.monotonic()
            tokens = min(max(rps, 1.0), tokens + (now - last) * rps)
            if tokens < 1.0:
                await asyncio.sleep((1.0 - tokens) / rps)
                now = time.monotonic()
                tokens = 1.0
            self.buckets[host] = [tokens - 1.0, now]

    def _count(self, key: str, what: str) -> None:
        s = self.stats.setdefault(key, {})
        s[what] = s.get(what, 0) + 1
        if time.time() - self.stats_ts >= 60:
            try:
                STATS.write_text(json.dumps({"window_end": int(time.time()), "by_program": self.stats}, indent=1))
            except OSError:
                pass
            self.stats, self.stats_ts = {}, time.time()

    # ------------------------------------------------------------------ hooks
    def _off_focus(self, key: str, host: str) -> bool:
        """An in-scope host whose program is outside the focus (tools/focus.py). Counted with a
        sample host per program, so collateral (a tool's own endpoint caught by it) is visible."""
        if not key or focus.allows(key):
            return False
        s = self.stats.setdefault("_focus_refused", {})
        s[key] = s.get(key, 0) + 1
        samples = self.stats.setdefault("_focus_refused_sample", {})
        samples.setdefault(key, host)
        return True

    def _task(self, flow: http.HTTPFlow) -> str:
        """The engine task behind a request: the username of the sandbox's proxy credentials
        (HTTPS_PROXY=http://<task>:x@proxy). mitmproxy's proxyauth (run with proxyauth=any)
        strips the header and keeps (user, password) in flow.metadata, per connection."""
        cred = flow.metadata.get("proxyauth")
        if cred and cred[0]:
            self.tasks[flow.client_conn.id] = str(cred[0])[:80]
        return self.tasks.get(flow.client_conn.id, "")

    @staticmethod
    def _binding(task: str) -> dict | None:
        """The program an engine task is bound to (STRICT). The username is '<task>' or
        '<task>.<intent>'; only the task part names the binding file."""
        tid = re.sub(r"[^A-Za-z0-9-]", "", (task or "").split(".", 1)[0])[:40]
        if not tid:
            return None
        try:
            b = json.loads((BINDINGS / f"{tid}.json").read_text())
            return b if isinstance(b, dict) and b.get("program") else None
        except (OSError, ValueError):
            return None

    def _bound_refusal(self, task: str, key: str) -> str | None:
        """STRICT: why this task may not reach this program, or None."""
        b = self._binding(task)
        if not b:
            self._count("_unbound_refused", "refused")
            return "no engine task bound to these credentials"
        if b["program"] != "*" and key and key.lower() != str(b["program"]).lower():
            self._count("_other_program_refused", "refused")
            return "host belongs to another program than this task's"
        return None

    async def http_connect(self, flow: http.HTTPFlow) -> None:
        """Refuse an off-focus HTTPS host at CONNECT, so no tunnel and no TLS ever opens: the tool
        sees a proxy error, not a target response it could record as a live host. In STRICT mode
        an out-of-scope host is refused the same way."""
        self._task(flow)
        host = (flow.request.pretty_host or "").lower().rstrip(".")
        if not host or _own(host) or not (focus.enabled() or STRICT):
            return
        try:
            key = await self._program(host)
        except Exception:  # noqa: BLE001
            return  # the request hook refuses failed lookups
        if STRICT and not key:
            self._count("_strict_refused", "refused")
            flow.response = http.Response.make(403, b"egress-policy: host not in scope (strict)",
                                               {"Content-Type": "text/plain"})
        elif STRICT:
            why = self._bound_refusal(self._task(flow), key)
            if why:
                flow.response = http.Response.make(403, f"egress-policy: {why}".encode(),
                                                   {"Content-Type": "text/plain"})
        elif self._off_focus(key, host):
            flow.response = http.Response.make(403, b"egress-policy: program not in focus",
                                               {"Content-Type": "text/plain"})

    async def server_connect(self, data) -> None:
        """STRICT: never open a connection to a loopback, private, link-local or reserved address,
        whatever name led there. An in-scope name can resolve inside (a stale record, or on
        purpose); the sandbox must not reach the host, the LAN or a cloud metadata service."""
        if not STRICT or not data.server.address:
            return
        host, port = str(data.server.address[0]).lower(), data.server.address[1]
        if f"{host}:{port}" in LAB:
            return
        try:
            infos = await asyncio.to_thread(socket.getaddrinfo, host, port, 0, socket.SOCK_STREAM)
        except OSError:
            return  # unresolvable: mitmproxy's own connect fails the same way
        for info in infos:
            ip = ipaddress.ip_address(info[4][0].split("%")[0])
            if not ip.is_global:
                self._count("_strict_internal", "refused")
                data.server.error = f"egress-policy: {host} resolves to non-public {ip} (strict)"
                return

    async def tls_clienthello(self, data: tls.ClientHelloData) -> None:
        """Only decrypt traffic to in-scope assets. Everything else the daemon reaches (Claude,
        GitHub, NVD, Shodan, crt.sh, Discord, OAST collectors) is tunnelled untouched, so those
        clients never see our CA and their TLS is not ours to touch. A failed scope lookup is
        intercepted, so the request hook can refuse it."""
        sni = (data.client_hello.sni or "").lower().rstrip(".")
        if not sni or _own(sni):
            data.ignore_connection = True
            return
        try:
            key = await self._program(sni)
        except Exception:  # noqa: BLE001
            return
        if not key:
            data.ignore_connection = True

    async def request(self, flow: http.HTTPFlow) -> None:
        host = (flow.request.pretty_host or "").lower().rstrip(".")
        if not host or _own(host):
            return
        try:
            key = await self._program(host)
        except Exception as e:  # noqa: BLE001
            self._count("_lookup_failed", "refused")
            flow.response = http.Response.make(
                503, f"egress-policy: scope lookup failed for {host}: {e}".encode(),
                {"Content-Type": "text/plain"})
            return
        task = self._task(flow)
        flow.request.headers.pop("Proxy-Authorization", None)  # never forwarded to a target
        if not key:
            if STRICT:
                self._count("_strict_refused", "refused")
                flow.kill()
                return
            self._count("_out_of_scope", "passed")
            return
        if METHODS and flow.request.method.upper() not in METHODS:
            self._count("_method_refused", "refused")
            flow.response = http.Response.make(
                405, f"egress-policy: {flow.request.method} not allowed for engine tasks".encode(),
                {"Content-Type": "text/plain"})
            return
        if STRICT:
            why = self._bound_refusal(task, key)
            if why:
                flow.response = http.Response.make(403, f"egress-policy: {why}".encode(),
                                                   {"Content-Type": "text/plain"})
                return
            tid = task.split(".", 1)[0]
            cap = (self._binding(task) or {}).get("cap")
            n = self.task_reqs.get(tid, 0) + 1
            if cap and n > int(cap):
                self._count("_task_cap_refused", "refused")
                flow.response = http.Response.make(
                    429, f"egress-policy: this task's request budget ({cap}) is spent".encode(),
                    {"Content-Type": "text/plain"})
                return
            self.task_reqs[tid] = n
        elif self._off_focus(key, host):
            flow.kill()  # plain-HTTP to an off-focus program: drop, never a fake response
            return
        rules = self._rules(key)
        ua = flow.request.headers.get("User-Agent", "").strip() or DEFAULT_UA
        tag = (rules.get("ua_append") or DEFAULT_TAG).strip()
        if tag and tag not in ua:
            ua = f"{ua} {tag}"
        flow.request.headers["User-Agent"] = ua
        for name, value in (rules.get("headers") or {}).items():
            flow.request.headers[name] = value
        await self._pace(host, float(rules.get("rps") or 1.0))
        flow.metadata["v4"] = {"program": key, "task": task}
        self._count(key, "tagged")

    def response(self, flow: http.HTTPFlow) -> None:
        """RECORD: one JSON line per in-scope exchange, as it went to the target (tag included),
        secrets in headers redacted, bodies capped. The flow id is the evidence reference."""
        meta = flow.metadata.get("v4")
        if not RECORD or not meta or flow.response is None:
            return

        def _hdrs(h) -> dict:
            return {k: ("<redacted>" if k.lower() in REDACT else v) for k, v in h.items(multi=False)}

        def _body(m) -> tuple[str, bool]:
            raw = m.get_content(strict=False) or b""
            return raw[:BODY_CAP].decode("utf-8", "replace"), len(raw) > BODY_CAP

        try:
            req_body, req_cut = _body(flow.request)
            resp_body, resp_cut = _body(flow.response)
            rec = {
                "id": flow.id, "ts": round(flow.request.timestamp_start, 3), "task": meta["task"],
                "program": meta["program"], "method": flow.request.method, "url": flow.request.pretty_url,
                "req_headers": _hdrs(flow.request.headers), "req_body": req_body, "req_truncated": req_cut,
                "status": flow.response.status_code, "resp_headers": _hdrs(flow.response.headers),
                "resp_body": resp_body, "resp_truncated": resp_cut,
            }
            FLOWS.mkdir(parents=True, exist_ok=True)
            day = time.strftime("%Y-%m-%d", time.gmtime())
            with (FLOWS / f"{day}.jsonl").open("a", encoding="utf-8") as f:
                f.write(json.dumps(rec, ensure_ascii=False) + "\n")
        except Exception:  # noqa: BLE001  recording must never break the traffic it records
            self._count("_record_failed", "errors")


addons = [EgressPolicy()]
