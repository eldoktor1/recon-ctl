#!/usr/bin/env python3
"""JS change watcher: what did this target ship since our last look?

    python3 tools/js_watch.py cycle            # daemon lane "jswatch": re-check the hosts that are due
    python3 tools/js_watch.py host <host>      # re-check one host now (same gates)
    python3 tools/js_watch.py stats [--days N] # daily counts (JSON)
    python3 tools/js_watch.py recent [--days N] [--limit N]   # newest routes (JSON, recon-ui)

WHY (Researcher handoff 2026-12-18, docs/research/automation-reading-list_2026-12-18.md): the
hackbots that publish real numbers (Sorensen, rez0/xssdoctor, Belt) get their findings from
noticing what CHANGED, not from more scanners. recon_jsintel.sh mines each host ONCE and
jsintel_seen_hosts.txt then excludes it forever, so code a target ships after our first pass was
invisible. Here every host's JS is tracked by URL -> sha256; on a cadence it is re-fetched (through
the egress policy proxy, paced, conditional GETs, content-hashed bundle names never re-fetched)
and only files whose content we have not seen before are mined again (jsluice, plus the original
source when a bundle points at an external source map). Routes are diffed against everything this
host ever showed us (endpoints.jsonl is imported as the baseline once). A route that appears is
written to endpoints.jsonl with `new_since`, to new_routes.jsonl, and its host goes to the
ai-hunter's priority queue (state/hunter_priority.txt) so the hunt looks at new code first.

TRANSITION rule (CLAUDE.md): the first look at a host is a silent baseline. Only a change surfaces.

Gates: vpn_down absent; kill switch state/kill/v2_jswatch; the egress proxy env present (fails
closed without it); every host scope + per-asset pays checked live (recon_scope_check.sh) and its
program inside the focus set when focus is on. GET only, public JS only, nothing executed.
"""
from __future__ import annotations

import argparse
import fcntl
import hashlib
import json
import os
import re
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urljoin, urlsplit

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO / "tools"))
import focus  # noqa: E402  tools/focus.py: the programs the pipeline may send traffic to
BASE = Path(os.environ.get("BASE_DIR", os.path.expanduser("~/recon")))
STATE = BASE / "state"
JSR = BASE / "js_recon"
DB = Path(os.environ.get("JSW_DB", str(JSR / "jswatch.db")))
EP_STORE = Path(os.environ.get("JS_ENDPOINT_STORE", str(JSR / "endpoints.jsonl")))
NEW_STORE = JSR / "new_routes.jsonl"
PRIORITY = STATE / "hunter_priority.txt"
SCOPE = REPO / "scripts" / "recon_scope_check.sh"

HOSTS_PER_CYCLE = int(os.environ.get("JSW_HOSTS", "30"))
RECHECK_H = float(os.environ.get("JSW_RECHECK_H", "24"))
PER_HOST = int(os.environ.get("JSW_PER_HOST", "40"))        # JS files fetched per host per check
MAXBYTES = int(os.environ.get("JSW_MAXBYTES", "3000000"))
GAP = float(os.environ.get("JSW_GAP", "0.4"))               # seconds between requests to one host
MIN_EPS = int(os.environ.get("JSW_MIN_EPS", "3"))           # first-party routes to count as an app
NEW_CAP = int(os.environ.get("JSW_NEW_CAP", "200"))         # new routes surfaced per host per check
BACKOFF_H = (6, 24, 72, 168)                                # after 1, 2, 3, 4+ blocked checks in a row
UA = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0 Safari/537.36"

SCHEMA = """
CREATE TABLE IF NOT EXISTS hosts (
  host TEXT PRIMARY KEY, program TEXT, platform TEXT, status TEXT, baseline_at REAL,
  last_checked REAL, next_due REAL, blocks INTEGER NOT NULL DEFAULT 0, files INTEGER, routes INTEGER, note TEXT);
CREATE TABLE IF NOT EXISTS js_files (
  host TEXT NOT NULL, url TEXT NOT NULL, sha256 TEXT, size INTEGER, etag TEXT, last_modified TEXT,
  first_seen REAL NOT NULL, last_seen REAL NOT NULL, last_changed REAL, PRIMARY KEY (host, url));
CREATE INDEX IF NOT EXISTS i_js_sha ON js_files(host, sha256);
CREATE TABLE IF NOT EXISTS routes (
  host TEXT NOT NULL, norm TEXT NOT NULL, route TEXT NOT NULL, program TEXT, source_url TEXT,
  first_seen REAL NOT NULL, last_seen REAL NOT NULL, new_since REAL, PRIMARY KEY (host, norm));
CREATE INDEX IF NOT EXISTS i_routes_new ON routes(new_since);
CREATE TABLE IF NOT EXISTS runs (
  ts REAL NOT NULL, hosts INTEGER, baselined INTEGER, fetched INTEGER, changed_files INTEGER,
  new_routes INTEGER, blocked INTEGER, secs REAL);
CREATE TABLE IF NOT EXISTS meta (k TEXT PRIMARY KEY, v TEXT);
"""

# Same route filter as recon_jsintel.sh (static assets, vendor dirs, CDNs are not API surface).
ASSET = re.compile(r"\.(css|js|mjs|cjs|map|png|jpe?g|gif|svg|webp|ico|woff2?|ttf|eot|otf|scss|sass|less|md|txt|html?|xml|ya?ml|pdf)(\?|$)", re.I)
NOISE = re.compile(r"node_modules|/static/|/assets/|/dist/|/build/|/fonts?/|/img/|/images/|/css/|/vendor/|cdn\.|googleapis|gstatic|fontawesome|jsdelivr|unpkg", re.I)
LOC = re.compile(r"^(?:[a-z]{2}|[a-z]{2}[-_][a-z]{2})$", re.I)
UUID = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$", re.I)
HEXRUN = re.compile(r"^[0-9a-f]{12,}$", re.I)
SCRIPT_SRC = re.compile(r"<script\b[^>]*?\bsrc\s*=\s*[\"']([^\"'>\s]+)", re.I)
PRELOAD = re.compile(r"<link\b[^>]*?\brel\s*=\s*[\"'](?:modulepreload|preload)[\"'][^>]*?\bhref\s*=\s*[\"']([^\"'>\s]+\.m?js[^\"'>\s]*)", re.I)
SOURCEMAP = re.compile(r"sourceMappingURL=([^\s'\"*]+)")
# A bundle name carrying a content hash (main.3f9c2a1b.js, chunk-ABCD1234.js, 123.abcdef12.chunk.js)
# is immutable: the same URL always serves the same bytes, so it is never fetched twice.
HASHED = re.compile(r"[.\-_](?=[0-9a-f]*\d)[0-9a-f]{8,}[.\-_]|[.\-_](?=[0-9a-zA-Z_-]*\d)[0-9a-zA-Z_-]{8,}\.m?js$", re.I)
CDN_OK = (".cloudfront.net", ".azureedge.net", ".akamaized.net", ".fastly.net", ".b-cdn.net", ".vercel.app", ".netlify.app")
SLD2 = {"co", "com", "net", "org", "gov", "ac", "edu", "or", "ne", "go", "gob", "nic"}


def log(msg: str) -> None:
    print(f"[{datetime.now(timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')} JSWATCH] {msg}", file=sys.stderr, flush=True)


# --------------------------------------------------------------------------------- pure helpers
def site(host: str) -> str:
    parts = (host or "").lower().strip(".").split(".")
    if len(parts) >= 3 and len(parts[-1]) == 2 and parts[-2] in SLD2:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])


def same_site(url_host: str, host: str) -> bool:
    url_host = (url_host or "").lower()
    return site(url_host) == site(host) or url_host.endswith(CDN_OK)


def script_urls(html: str, base_url: str, host: str) -> list[str]:
    """First-party script URLs a page loads (script src + module preloads), resolved, deduped."""
    out = []
    for m in list(SCRIPT_SRC.finditer(html)) + list(PRELOAD.finditer(html)):
        u = urljoin(base_url, m.group(1).replace("&amp;", "&"))
        p = urlsplit(u)
        if p.scheme in ("http", "https") and same_site(p.hostname or "", host) and u not in out:
            out.append(u)
    return out


def norm(route: str) -> str:
    """Route identity for the diff: query and ids dropped, so a build id or an object id in a path
    is not a 'new route' every deploy."""
    r = route.split("#", 1)[0].split("?", 1)[0].strip().lower()
    if "://" in r:
        r = urlsplit(r).path or "/"
    segs = []
    for s in r.split("/"):
        if not s:
            segs.append(s)
        elif LOC.match(s):
            segs.append("{loc}")
        elif UUID.match(s) or HEXRUN.match(s):
            segs.append("{id}")
        elif s.isdigit():
            segs.append("{n}")
        else:
            segs.append(re.sub(r"\d{3,}", "{n}", s))
    return "/".join(segs) or "/"


def keep_route(url: str, host: str) -> str | None:
    """jsluice output -> a first-party API route worth diffing, or None."""
    u = (url or "").strip()
    if len(u) < 3 or ASSET.search(u) or NOISE.search(u):
        return None
    if u.startswith("/") and not u.startswith("//"):
        return u if re.match(r"^/[A-Za-z0-9_{$:.-]", u) else None
    if u.startswith(("http://", "https://")):
        h = (urlsplit(u).hostname or "").lower()
        return u if h and site(h) == site(host) else None
    return None


def fragments(raw: list[str]) -> set[str]:
    """jsluice also emits the string pieces of a concatenated route ('/api/users/' + id + '/role'
    gives '/api/users/EXPR/role' plus '/api/users/' and '/role'). The pieces are not routes."""
    out = set()
    for u in raw:
        if "EXPR" in u:
            out |= {p for p in u.split("EXPR") if p}
    return out - {u for u in raw if "EXPR" in u}


def chunk_urls(routes_raw: list[str], base_url: str, host: str) -> list[str]:
    """Lazy-loaded JS chunks a changed bundle names (one level deep): where new routes live."""
    out = []
    for u in routes_raw:
        if not re.search(r"\.m?js(\?|$)", u or "", re.I):
            continue
        full = urljoin(base_url, u)
        p = urlsplit(full)
        if p.scheme in ("http", "https") and same_site(p.hostname or "", host) and full not in out:
            out.append(full)
    return out


# --------------------------------------------------------------------------------- store
def connect() -> sqlite3.Connection:
    DB.parent.mkdir(parents=True, exist_ok=True)
    c = sqlite3.connect(str(DB), timeout=60)
    c.row_factory = sqlite3.Row
    c.executescript(SCHEMA)
    return c


def import_baseline(c: sqlite3.Connection) -> None:
    """Once: every route jsintel ever mined is the baseline, so none of it reads as 'new'."""
    if c.execute("SELECT v FROM meta WHERE k='baseline_imported'").fetchone() or not EP_STORE.exists():
        return
    n = 0
    with EP_STORE.open(encoding="utf-8", errors="replace") as fh:
        for line in fh:
            try:
                o = json.loads(line)
            except ValueError:
                continue
            h, ep = (o.get("host") or "").strip().lower(), (o.get("endpoint") or "").strip()
            r = keep_route(ep, h) if h else None
            if not r:
                continue
            ts = _ts(o.get("at"))
            c.execute("INSERT OR IGNORE INTO routes(host, norm, route, program, first_seen, last_seen) VALUES (?,?,?,?,?,?)",
                      (h, norm(r), r, o.get("program") or "", ts, ts))
            n += 1
    c.execute("INSERT OR REPLACE INTO meta(k, v) VALUES ('baseline_imported', ?)", (str(time.time()),))
    c.commit()
    log(f"baseline: imported {n} jsintel route(s) from {EP_STORE.name}")


def _ts(s) -> float:
    try:
        return datetime.strptime(str(s), "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc).timestamp()
    except ValueError:
        return time.time()


# --------------------------------------------------------------------------------- gates
def gate_error() -> str | None:
    if (STATE / "vpn_down").exists():
        return "vpn_down is set"
    if (STATE / "kill" / "v2_jswatch").exists():
        return "kill switch v2_jswatch"
    if not (os.environ.get("https_proxy") or os.environ.get("HTTPS_PROXY")) and os.environ.get("JSW_ALLOW_DIRECT") != "1":
        return "no egress proxy in the environment (run from the daemon)"
    return None


def scope_batch(hosts: list[str]) -> dict[str, dict]:
    if not hosts:
        return {}
    r = subprocess.run(["bash", str(SCOPE), "--batch"], input="\n".join(hosts) + "\n",
                       capture_output=True, text=True, timeout=300)
    out = {}
    for line in r.stdout.splitlines():
        try:
            o = json.loads(line)
        except ValueError:
            continue
        out[(o.get("host") or "").lower()] = o
    return out


def allowed(s: dict) -> bool:
    if not (s.get("in_scope") and s.get("pays") and not s.get("out_of_scope") and s.get("program")):
        return False
    return focus.allows(f"{s.get('platform')}:{s.get('program')}")


# --------------------------------------------------------------------------------- fetch
def fetch(url: str, etag: str | None = None, lm: str | None = None, follow: bool = False,
          maxbytes: int = MAXBYTES) -> tuple[int, str, bytes, dict]:
    """(status, final url, body, headers). curl honours the daemon's proxy + CA env."""
    with tempfile.TemporaryDirectory() as d:
        body, hdr = Path(d) / "b", Path(d) / "h"
        cmd = ["curl", "-sS", "-m", "25", "--compressed", "--max-filesize", str(maxbytes), "-A", UA,
               "-o", str(body), "-D", str(hdr), "-w", "%{http_code} %{url_effective}"]
        if follow:
            cmd += ["-L", "--max-redirs", "3"]
        if etag:
            cmd += ["-H", f"If-None-Match: {etag}"]
        if lm:
            cmd += ["-H", f"If-Modified-Since: {lm}"]
        r = subprocess.run(cmd + [url], capture_output=True, text=True, timeout=40)
        code, _, final = (r.stdout or "0 ").partition(" ")
        headers: dict[str, str] = {}
        if hdr.exists():
            for line in hdr.read_text(errors="replace").splitlines():   # last block wins (redirects)
                if line.upper().startswith("HTTP/"):
                    headers = {}
                elif ":" in line:
                    k, v = line.split(":", 1)
                    headers[k.strip().lower()] = v.strip()
        data = body.read_bytes() if body.exists() else b""
        try:
            return int(code), final.strip() or url, data, headers
        except ValueError:
            return 0, url, data, headers


def jsluice_urls(files: list[Path]) -> list[str]:
    if not files or not shutil.which("jsluice"):
        return []
    r = subprocess.run(["jsluice", "urls", *map(str, files)], capture_output=True, text=True, timeout=120)
    out = []
    for line in r.stdout.splitlines():
        try:
            u = json.loads(line).get("url")
        except ValueError:
            continue
        if u and u not in out:
            out.append(u)
    return out


def sourcemap_files(js_url: str, body: bytes, work: Path) -> list[Path]:
    """The original source behind a changed bundle, when it names an external source map."""
    sm = shutil.which("sourcemapper")
    m = SOURCEMAP.search(body[-4000:].decode("utf-8", "replace"))
    if not sm or not m or m.group(1).startswith("data:"):
        return []
    out = work / ("sm_" + hashlib.sha1(js_url.encode()).hexdigest()[:10])
    subprocess.run([sm, "-jsurl", js_url, "-output", str(out)], capture_output=True, timeout=60)
    return [p for p in out.rglob("*") if p.is_file() and p.suffix in (".js", ".jsx", ".ts", ".tsx", ".vue", ".mjs")
            and "node_modules" not in p.parts][:400]


# --------------------------------------------------------------------------------- one host
def check_host(c: sqlite3.Connection, host: str, s: dict) -> dict:
    now = time.time()
    st = {"host": host, "fetched": 0, "changed": 0, "new": 0, "baseline": False, "blocked": False}
    row = c.execute("SELECT * FROM hosts WHERE host=?", (host,)).fetchone()
    first = not c.execute("SELECT 1 FROM js_files WHERE host=? LIMIT 1", (host,)).fetchone()
    st["baseline"] = first
    known = {r["url"]: dict(r) for r in c.execute("SELECT * FROM js_files WHERE host=?", (host,))}
    shas = {r["sha256"] for r in known.values() if r["sha256"]}

    code, final, html, _ = fetch(f"https://{host}/", follow=True, maxbytes=2_000_000)
    st["fetched"] += 1
    if code in (403, 429, 503) or code == 0:
        blocks = (row["blocks"] if row else 0) + 1
        wait = BACKOFF_H[min(blocks, len(BACKOFF_H)) - 1] * 3600
        c.execute("INSERT INTO hosts(host, program, platform, status, last_checked, next_due, blocks, note) VALUES (?,?,?,?,?,?,?,?) "
                  "ON CONFLICT(host) DO UPDATE SET status=excluded.status, last_checked=excluded.last_checked, "
                  "next_due=excluded.next_due, blocks=excluded.blocks, note=excluded.note",
                  (host, s.get("program"), s.get("platform"), "blocked", now, now + wait, blocks, f"root answered {code}"))
        c.commit()
        st["blocked"] = True
        return st
    queue = script_urls(html.decode("utf-8", "replace"), final, host)
    changed: list[tuple[str, bytes]] = []
    seen_now: set[str] = set()
    raw_routes: list[tuple[str, str]] = []          # (route as jsluice wrote it, the JS file it came from)
    with tempfile.TemporaryDirectory() as d:
        work = Path(d)
        i = 0
        while queue and st["fetched"] < PER_HOST + 1:
            u = queue.pop(0)
            if u in seen_now:
                continue
            seen_now.add(u)
            k = known.get(u)
            if k and HASHED.search(urlsplit(u).path):      # content-hashed name: same bytes forever
                c.execute("UPDATE js_files SET last_seen=? WHERE host=? AND url=?", (now, host, u))
                continue
            time.sleep(GAP)
            code, _, body, hdrs = fetch(u, k and k.get("etag"), k and k.get("last_modified"))
            st["fetched"] += 1
            if code == 304 and k:
                c.execute("UPDATE js_files SET last_seen=? WHERE host=? AND url=?", (now, host, u))
                continue
            if code in (429, 403) and not body:
                break                                         # the edge is pushing back: stop this host
            if code != 200 or not body:
                continue
            sha = hashlib.sha256(body).hexdigest()
            is_new_content = sha not in shas
            c.execute("INSERT INTO js_files(host, url, sha256, size, etag, last_modified, first_seen, last_seen, last_changed) "
                      "VALUES (?,?,?,?,?,?,?,?,?) ON CONFLICT(host, url) DO UPDATE SET sha256=excluded.sha256, "
                      "size=excluded.size, etag=excluded.etag, last_modified=excluded.last_modified, last_seen=excluded.last_seen, "
                      "last_changed=CASE WHEN js_files.sha256 IS excluded.sha256 THEN js_files.last_changed ELSE excluded.last_changed END",
                      (host, u, sha, len(body), hdrs.get("etag"), hdrs.get("last-modified"), now, now, now if is_new_content else None))
            if not is_new_content:
                continue
            shas.add(sha)
            changed.append((u, body))
            f = work / f"{i}.js"
            i += 1
            f.write_bytes(body.replace(b"\0", b""))
            raw = jsluice_urls([f, *sourcemap_files(u, body, work)])
            raw_routes.extend((x, u) for x in raw)
            queue.extend(x for x in chunk_urls(raw, u, host) if x not in seen_now)
        st["changed"] = len(changed)

    have = {r["norm"] for r in c.execute("SELECT norm FROM routes WHERE host=?", (host,))}
    fresh = []
    pieces = fragments([u for u, _ in raw_routes])
    for u, src in raw_routes:
        if u in pieces:
            continue
        r = keep_route(u, host)
        if not r:
            continue
        n = norm(r)
        if n in have:
            c.execute("UPDATE routes SET last_seen=? WHERE host=? AND norm=?", (now, host, n))
            continue
        have.add(n)
        surfaced = not first and len(fresh) < NEW_CAP
        c.execute("INSERT INTO routes(host, norm, route, program, source_url, first_seen, last_seen, new_since) VALUES (?,?,?,?,?,?,?,?)",
                  (host, n, r, s.get("program"), src, now, now, now if surfaced else None))
        if surfaced:
            fresh.append(r)
    st["new"] = len(fresh)
    nfiles = c.execute("SELECT COUNT(*) FROM js_files WHERE host=?", (host,)).fetchone()[0]
    nroutes = len(have)
    c.execute("INSERT INTO hosts(host, program, platform, status, baseline_at, last_checked, next_due, blocks, files, routes, note) "
              "VALUES (?,?,?,?,?,?,?,0,?,?,?) ON CONFLICT(host) DO UPDATE SET program=excluded.program, platform=excluded.platform, "
              "status=excluded.status, baseline_at=COALESCE(hosts.baseline_at, excluded.baseline_at), last_checked=excluded.last_checked, "
              "next_due=excluded.next_due, blocks=0, files=excluded.files, routes=excluded.routes, note=excluded.note",
              (host, s.get("program"), s.get("platform"), "watched", now, now, now + RECHECK_H * 3600, nfiles, nroutes,
               f"{len(changed)} changed file(s), {len(fresh)} new route(s)" if not first else "baseline"))
    c.commit()
    if fresh:
        surface(host, s, fresh, [u for u, _ in changed], now)
    return st


def surface(host: str, s: dict, routes: list[str], files: list[str], now: float) -> None:
    """New routes -> endpoints.jsonl (the hunter's feedstock, flagged new_since), new_routes.jsonl
    (recon-ui + daily count) and the ai-hunter's priority queue."""
    at = datetime.fromtimestamp(now, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    JSR.mkdir(parents=True, exist_ok=True)
    with EP_STORE.open("a", encoding="utf-8") as ep, NEW_STORE.open("a", encoding="utf-8") as nw:
        for r in routes:
            ep.write(json.dumps({"host": host, "program": s.get("program") or "", "endpoint": r,
                                 "source": "jsdiff", "at": at, "new_since": at}) + "\n")
            nw.write(json.dumps({"host": host, "program": s.get("program") or "", "platform": s.get("platform") or "",
                                 "route": r, "new_since": at, "js": files[:5]}) + "\n")
    STATE.mkdir(parents=True, exist_ok=True)
    with PRIORITY.open("a", encoding="utf-8") as pq:
        fcntl.flock(pq, fcntl.LOCK_EX)
        pq.write(f"{host}\t{at}\tjsdiff:{len(routes)}\n")
    log(f"   ✨ {host}: {len(routes)} NEW route(s) in {len(files)} changed file(s) -> hunter priority")


# --------------------------------------------------------------------------------- selection
def candidates(c: sqlite3.Connection, limit: int) -> list[str]:
    """Due hosts: committed-workspace programs first, then never-checked, then oldest check.
    Only hosts jsintel showed to be applications (>= MIN_EPS first-party routes)."""
    now = time.time()
    focus_progs = set()
    for p in (BASE / "workspaces").glob("*.json"):
        try:
            w = json.loads(p.read_text())
        except (OSError, ValueError):
            continue
        if w.get("status", "active") == "active":
            focus_progs |= {str(w.get("key") or "").lower(), str(w.get("name") or "").lower()}
    rows = c.execute(
        "SELECT r.host, MAX(r.program) AS program, COUNT(*) AS n, h.next_due, h.last_checked FROM routes r "
        "LEFT JOIN hosts h ON h.host=r.host GROUP BY r.host HAVING n >= ? "
        "AND (h.next_due IS NULL OR h.next_due <= ?) AND COALESCE(h.status,'') NOT IN ('oos')", (MIN_EPS, now)).fetchall()
    rows = sorted(rows, key=lambda r: (0 if (r["program"] or "").lower() in focus_progs else 1,
                                       0 if r["last_checked"] is None else 1, r["last_checked"] or 0, -r["n"]))
    fan = fanout(c)
    out = []
    for r in rows:
        if r["host"] in fan:
            c.execute("INSERT INTO hosts(host, status, last_checked, next_due, note) VALUES (?,?,?,?,?) "
                      "ON CONFLICT(host) DO UPDATE SET status=excluded.status, next_due=excluded.next_due, note=excluded.note",
                      (r["host"], "fanout", now, now + 30 * 86400, fan[r["host"]]))
            continue
        out.append(r["host"])
        if len(out) >= limit:
            break
    c.commit()
    return out


def fanout(c: sqlite3.Connection, group_min: int = 5) -> dict[str, str]:
    """Hosts that are one product deployed per customer: 5+ siblings under one parent domain with
    near-identical route sets (<tenant>.statuspage.io, <customer>.kchat.infomaniak.com, UniFi
    consoles). A customer's instance is not ours to touch even under a wildcard, and a change there
    is the vendor's product change anyway. Bottom-k sketch of the normalised routes, grouped by
    (parent, sketch)."""
    import zlib
    per: dict[str, list[int]] = {}
    for r in c.execute("SELECT host, norm FROM routes"):
        per.setdefault(r["host"], []).append(zlib.crc32(r["norm"].encode()) & 0xFFFFFFFF)
    groups: dict[tuple, list[str]] = {}
    for h, hs in per.items():
        if h.count(".") < 2:
            continue
        key = (h.split(".", 1)[1], tuple(sorted(set(hs))[:8]))
        groups.setdefault(key, []).append(h)
    out = {}
    for (parent, _), hosts in groups.items():
        if len(hosts) >= group_min:
            for h in hosts:
                out[h] = f"product fan-out: {len(hosts)} near-identical sibling(s) under {parent}"
    # A parent mostly made of fan-out is a tenant namespace: its odd-one-out children (a customer
    # with a custom build, fewer routes) are customers too. The parent host itself stays watched.
    kids: dict[str, list[str]] = {}
    for h in per:
        if h.count(".") >= 2:
            kids.setdefault(h.split(".", 1)[1], []).append(h)
    for parent, hosts in kids.items():
        n = sum(1 for h in hosts if h in out)
        if len(hosts) >= 10 and n / len(hosts) >= 0.5:
            for h in hosts:
                out.setdefault(h, f"tenant namespace: {n} of {len(hosts)} hosts under {parent} are one product")
    return out


def cycle(only: str | None = None) -> int:
    why = gate_error()
    if why:
        log(f"refusing: {why}")
        return 0
    STATE.mkdir(parents=True, exist_ok=True)
    lock = open(STATE / "jswatch.lock", "w")
    try:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        log("already running")
        return 0
    t0 = time.time()
    c = connect()
    import_baseline(c)
    pool = [only.lower()] if only else candidates(c, HOSTS_PER_CYCLE * 3)
    scopes = scope_batch(pool)
    picked = []
    for h in pool:
        s = scopes.get(h, {})
        if allowed(s):
            picked.append((h, s))
        else:
            c.execute("INSERT INTO hosts(host, status, last_checked, next_due, note) VALUES (?,?,?,?,?) "
                      "ON CONFLICT(host) DO UPDATE SET status=excluded.status, last_checked=excluded.last_checked, "
                      "next_due=excluded.next_due, note=excluded.note",
                      (h, "oos" if not (s.get("in_scope") and s.get("pays")) else "unfocused", time.time(),
                       time.time() + 7 * 86400, "not in scope+paying" if not (s.get("in_scope") and s.get("pays")) else "program outside focus"))
        if len(picked) >= HOSTS_PER_CYCLE:
            break
    c.commit()
    tot = {"hosts": 0, "baselined": 0, "fetched": 0, "changed": 0, "new": 0, "blocked": 0}
    log(f"🔁 {len(picked)} host(s) due (pool {len(pool)})")
    for h, s in picked:
        if gate_error():
            log("gate closed mid-run: stopping")
            break
        try:
            st = check_host(c, h, s)
        except Exception as e:  # noqa: BLE001  one bad host never stops the cycle
            log(f"   {h}: error {e}")
            continue
        tot["hosts"] += 1
        tot["baselined"] += 1 if st["baseline"] else 0
        tot["fetched"] += st["fetched"]
        tot["changed"] += st["changed"]
        tot["new"] += st["new"]
        tot["blocked"] += 1 if st["blocked"] else 0
    c.execute("INSERT INTO runs VALUES (?,?,?,?,?,?,?,?)", (t0, tot["hosts"], tot["baselined"], tot["fetched"],
                                                            tot["changed"], tot["new"], tot["blocked"], time.time() - t0))
    c.commit()
    log(f"done · {tot['hosts']} host(s) ({tot['baselined']} baseline) · {tot['fetched']} request(s) · "
        f"{tot['changed']} changed file(s) · ✨ {tot['new']} new route(s) · {tot['blocked']} blocked")
    return tot["new"]


# --------------------------------------------------------------------------------- reports
def stats(days: int) -> dict:
    c = connect()
    since = time.time() - days * 86400
    daily: dict[str, dict] = {}
    for r in c.execute("SELECT new_since, host FROM routes WHERE new_since >= ?", (since,)):
        d = datetime.fromtimestamp(r["new_since"], timezone.utc).strftime("%Y-%m-%d")
        row = daily.setdefault(d, {"day": d, "new_routes": 0, "hosts": set(), "changed_files": 0, "checked": 0})
        row["new_routes"] += 1
        row["hosts"].add(r["host"])
    for r in c.execute("SELECT ts, hosts, changed_files FROM runs WHERE ts >= ?", (since,)):
        d = datetime.fromtimestamp(r["ts"], timezone.utc).strftime("%Y-%m-%d")
        row = daily.setdefault(d, {"day": d, "new_routes": 0, "hosts": set(), "changed_files": 0, "checked": 0})
        row["changed_files"] += r["changed_files"] or 0
        row["checked"] += r["hosts"] or 0
    out = [{**v, "hosts": len(v["hosts"])} for _, v in sorted(daily.items(), reverse=True)]
    watched = c.execute("SELECT COUNT(*) FROM hosts WHERE status='watched'").fetchone()[0]
    return {"daily": out, "watched_hosts": watched}


def recent(days: int, limit: int) -> list[dict]:
    c = connect()
    rows = c.execute("SELECT host, route, program, source_url, new_since FROM routes WHERE new_since >= ? "
                     "ORDER BY new_since DESC LIMIT ?", (time.time() - days * 86400, limit)).fetchall()
    return [dict(r) for r in rows]


def main() -> int:
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("cycle")
    h = sub.add_parser("host")
    h.add_argument("host")
    s = sub.add_parser("stats")
    s.add_argument("--days", type=int, default=14)
    r = sub.add_parser("recent")
    r.add_argument("--days", type=int, default=7)
    r.add_argument("--limit", type=int, default=200)
    a = ap.parse_args()
    if a.cmd == "cycle":
        cycle()
    elif a.cmd == "host":
        cycle(a.host)
    elif a.cmd == "stats":
        print(json.dumps(stats(a.days)))
    else:
        print(json.dumps(recent(a.days, a.limit)))
    return 0


if __name__ == "__main__":
    sys.exit(main())
