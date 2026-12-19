#!/usr/bin/env python3
"""
recon_firebase.py — Firebase databases readable (or writable) by anyone.

Repeatedly described as one of the most common findings in bug bounty, and it survives
because the Firebase web config is *meant* to be public — the API key in a bundle is not the
secret. The security boundary is the database RULES, and the default permissive rule set
(`".read": true`) ships in every tutorial. Teams copy it, launch, and never revisit it.

That makes it a perfect unattended lane:

    JS bundle -> firebase project id -> GET https://<project>.firebaseio.com/.json

SIGN-UP CHAIN (v4 item 8, 2026-12-18): the web API key in the same bundle -> GET
identitytoolkit /v1/projects?key= (read-only: project + authorised domains = provenance) ->
a lead in firebase/signup_leads.jsonl. The second half, `signup-check <host> [--anonymous]`,
creates an identity and reads with it, so it is OPERATOR-STARTED only (authenticated testing
stays human-in-the-loop): email sign-up probed with a password that cannot succeed, and with
--anonymous one throwaway identity, one document per collection the app names, then deleted.

The response IS the proof. Either the database hands its contents to an anonymous request or
it returns `Permission denied`. There is no judgement call, so there is nothing to get wrong.

WRITE TESTING IS OFF BY DEFAULT. A writable database is a higher-severity finding, but
proving it means writing to someone's production data. Behind `--writecheck` it PUTs a single
benign marker to a namespaced key we own (`/.__recon_probe_<id>`) and DELETEs it immediately —
never touching an existing path. Off unless the operator asks for it.

HARD LINE: we count and type what comes back, never copy it. A finding says "readable, ~3,400
records including email and phone", never the records.
"""
from __future__ import annotations

import argparse
import base64
import json
import os
import re
import ssl
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone

BASE_DIR = os.environ.get("BASE_DIR", os.path.expanduser("~/recon"))
STATE_DIR = os.environ.get("STATE_DIR", os.path.join(BASE_DIR, "state"))
REPO_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCOPE_CHECK = os.path.join(REPO_DIR, "scripts", "recon_scope_check.sh")
ENDPOINTS = os.path.join(BASE_DIR, "js_recon", "endpoints.jsonl")
AUDIT = os.path.join(STATE_DIR, "firebase_audit.jsonl")
OUT_DIR = os.path.join(BASE_DIR, "firebase")

sys.path.insert(0, REPO_DIR)
from engine import impact  # noqa: E402

UA = ("Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) "
      "Chrome/127.0.0.0 Safari/537.36")
TIMEOUT = float(os.environ.get("FB_TIMEOUT", "15"))
CAP = int(os.environ.get("FB_CAP", str(4 * 1024 * 1024)))
MIN_GAP = float(os.environ.get("FB_MIN_GAP", "0.8"))

# Where a Firebase project id shows up in a bundle or page.
PROJ_PATTERNS = [
    re.compile(r"https?://([a-z0-9-]+)\.firebaseio\.com", re.I),
    re.compile(r"https?://([a-z0-9-]+)-default-rtdb\.[a-z0-9-]+\.firebasedatabase\.app", re.I),
    re.compile(r"""["']databaseURL["']\s*:\s*["']https?://([a-z0-9-]+)[.-]""", re.I),
    re.compile(r"""["']projectId["']\s*:\s*["']([a-z0-9-]{4,})["']""", re.I),
    re.compile(r"""["']storageBucket["']\s*:\s*["']([a-z0-9-]{4,})\.(?:appspot\.com|firebasestorage\.app)""", re.I),
]

# Regional RTDB hosts — a project may live in any of these.
DB_HOSTS = [
    "https://{p}.firebaseio.com/.json",
    "https://{p}-default-rtdb.firebaseio.com/.json",
    "https://{p}-default-rtdb.europe-west1.firebasedatabase.app/.json",
    "https://{p}-default-rtdb.asia-southeast1.firebasedatabase.app/.json",
]
# Cloud Storage bucket listing for the same project.
STORAGE = "https://firebasestorage.googleapis.com/v0/b/{p}.appspot.com/o?maxResults=50"


def utc() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def log(m: str) -> None:
    print(f"[firebase] {m}", file=sys.stderr, flush=True)


def audit(rec: dict) -> None:
    os.makedirs(STATE_DIR, exist_ok=True)
    rec.setdefault("at", utc())
    with open(AUDIT, "a", encoding="utf-8") as f:
        f.write(json.dumps(rec) + "\n")


def scope_ok(host: str) -> tuple[bool, str]:
    if not os.path.exists(SCOPE_CHECK):
        return False, "scope resolver missing (fail-closed)"
    try:
        d = json.loads(subprocess.run(["bash", SCOPE_CHECK, host], capture_output=True,
                                      text=True, timeout=45).stdout)
    except Exception as e:
        return False, f"scope check failed: {e}"
    if not d.get("in_scope"):
        return False, "not in scope"
    if not d.get("pays"):
        return False, "does not pay for this asset"
    if d.get("out_of_scope"):
        return False, "explicitly out of scope"
    return True, d.get("program") or ""


_last = [0.0]


def req(url: str, method: str = "GET", data: bytes | None = None,
        headers: dict | None = None) -> tuple[int, bytes]:
    gap = time.time() - _last[0]
    if gap < MIN_GAP:
        time.sleep(MIN_GAP - gap)
    _last[0] = time.time()
    r = urllib.request.Request(url, method=method, data=data)
    r.add_header("User-Agent", UA)
    if data is not None:
        r.add_header("Content-Type", "application/json")
    for k, v in (headers or {}).items():
        r.add_header(k, v)
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    try:
        with urllib.request.build_opener(urllib.request.HTTPSHandler(context=ctx)).open(
                r, timeout=TIMEOUT) as resp:
            return resp.status, resp.read(CAP)
    except urllib.error.HTTPError as e:
        try:
            return e.code, e.read(8192)
        except Exception:
            return e.code, b""
    except Exception:
        return 0, b""


# The web API key (public by design: it identifies the project, it authorises nothing) and the
# collection / RTDB paths the app's own code names: what the signup check reads with a token.
KEY_RX = re.compile(r"""["']?apiKey["']?\s*:\s*["'](AIza[0-9A-Za-z_\-]{35})["']""")
COLL_RX = [
    re.compile(r"""\bcollection\(\s*[A-Za-z_$][\w$.]*\s*,\s*["']([A-Za-z0-9_-]{2,40})["']"""),  # v9 modular
    re.compile(r"""\.collection\(\s*["']([A-Za-z0-9_-]{2,40})["']"""),                          # v8
    re.compile(r"""\bdoc\(\s*[A-Za-z_$][\w$.]*\s*,\s*["']([A-Za-z0-9_-]{2,40})["']"""),
    re.compile(r"""\.ref\(\s*["']/?([A-Za-z0-9_-]{2,40})(?:/|["'])"""),                         # RTDB
]


def firebase_refs(host: str, max_js: int = 10) -> dict:
    """Firebase project ids, web API keys and collection names in this host's own pages,
    its Firebase Hosting config (/__/firebase/init.js) and its bundles."""
    found: set[str] = set()
    keys: set[str] = set()
    colls: set[str] = set()

    def scan(txt: str) -> None:
        for rx in PROJ_PATTERNS:
            for m in rx.finditer(txt):
                found.add(m.group(1).lower())
        keys.update(KEY_RX.findall(txt))
        for rx in COLL_RX:
            colls.update(rx.findall(txt))

    urls = [f"https://{host}/"]
    code, body = req(urls[0])
    if code == 200 and body:
        for m in re.finditer(rb"""<script[^>]+src=["']([^"']+\.m?js[^"']*)["']""", body, re.I):
            u = urllib.parse.urljoin(f"https://{host}/", m.group(1).decode("utf-8", "replace"))
            if urllib.parse.urlsplit(u).netloc == host:
                urls.append(u)
        scan(body.decode("utf-8", "replace"))
    code, body = req(f"https://{host}/__/firebase/init.js")
    if code == 200 and b"initializeApp" in body:
        scan(body.decode("utf-8", "replace"))
    if os.path.exists(ENDPOINTS):
        for line in open(ENDPOINTS, encoding="utf-8", errors="replace"):
            if host in line and "firebase" in line.lower():
                for rx in PROJ_PATTERNS:
                    for m in rx.finditer(line):
                        found.add(m.group(1).lower())

    for u in urls[1:max_js + 1]:
        code, body = req(u)
        if code != 200 or not body:
            continue
        scan(body.decode("utf-8", "replace"))

    return {"projects": {p for p in found if p and len(p) >= 4 and not p.startswith("your-")},
            "keys": keys, "collections": sorted(c for c in colls if not c.startswith("$"))[:20]}


def projects_for(host: str, max_js: int = 10) -> set[str]:
    return firebase_refs(host, max_js)["projects"]


IDTK = "https://identitytoolkit.googleapis.com/v1"
SIGNUP_LEADS = os.path.join(OUT_DIR, "signup_leads.jsonl")


def _origin(host: str) -> dict:
    """Browser keys are often restricted to the app's own referrer: say where we came from."""
    return {"Referer": f"https://{host}/", "Origin": f"https://{host}"}


def auth_config(key: str, host: str, refs: dict | None = None) -> dict:
    """GET /v1/projects?key=: the project the web key belongs to and the domains it trusts for
    sign-in. Read-only, the same call the Firebase JS SDK makes. Whether sign-up is OPEN is not
    returned to an API-key caller (developer-only fields), so it is learnt by signup-check."""
    code, body = req(f"{IDTK}/projects?key={urllib.parse.quote(key)}", headers=_origin(host))
    if code != 200:
        return {}
    try:
        d = json.loads(body)
    except ValueError:
        return {}
    projs = sorted((refs or {}).get("projects") or [])
    project = d.get("projectId") or (projs[0] if len(projs) == 1 else "")
    return {"project": project, "authorized_domains": d.get("authorizedDomains") or []}


def _root(host: str) -> str:
    parts = host.lower().split(".")
    return ".".join(parts[-3:]) if len(parts) > 2 and len(parts[-2]) <= 3 and len(parts[-1]) == 2 else ".".join(parts[-2:])


def provenance(host: str, cfg: dict) -> bool:
    """The project trusts the target's own domain for sign-in: it is the target's project, not a
    name match (the namespace is global, and another company's project is not ours to test)."""
    root = _root(host)
    return any(d.lower() == root or d.lower().endswith("." + root) for d in cfg.get("authorized_domains") or [])


def record_signup_leads(host: str, program: str, refs: dict) -> list[dict]:
    """One lead per project the target owns: the chain's read-only half. The other half (create
    an identity, read with it) is operator-started: `recon_firebase.py signup-check <host>`."""
    seen = set()
    try:
        seen = {json.loads(l).get("project") for l in open(SIGNUP_LEADS, encoding="utf-8")}
    except (OSError, ValueError):
        pass
    out = []
    for key in sorted(refs["keys"])[:4]:
        cfg = auth_config(key, host, refs)
        if not cfg.get("project") or cfg["project"] in seen:
            continue
        lead = {"host": host, "program": program, "project": cfg["project"], "key_prefix": key[:10],
                "authorized_domains": cfg["authorized_domains"][:12], "provenance": provenance(host, cfg),
                "collections": refs["collections"], "at": utc()}
        out.append(lead)
        seen.add(cfg["project"])
        log(f"  signup lead: project {cfg['project']} (provenance {'yes' if lead['provenance'] else 'NO'}), "
            f"{len(refs['collections'])} collection name(s) in the bundle")
    if out:
        os.makedirs(OUT_DIR, exist_ok=True)
        with open(SIGNUP_LEADS, "a", encoding="utf-8") as f:
            for lead in out:
                f.write(json.dumps(lead) + "\n")
    return out


def test_project(proj: str, writecheck: bool) -> dict:
    res = {"project": proj, "readable": False, "writable": False, "db_url": "",
           "storage_objects": 0, "records": 0, "kinds": [], "bytes": 0}

    for tmpl in DB_HOSTS:
        url = tmpl.format(p=proj)
        code, body = req(url)
        if code == 200 and body and body.strip() not in (b"null", b"{}", b"[]"):
            res["readable"] = True
            res["db_url"] = url
            res["bytes"] = len(body)
            cls = impact.classify_data(body, source=f"firebase:{proj}")
            res["records"] = cls["records"]
            res["kinds"] = cls["kinds"]
            res["pii"] = cls
            res["secrets"] = impact.scan_secrets(body, f"firebase:{proj}")
            log(f"    READABLE {url} — {len(body)}B, {cls['reason']}")
            break
        if code == 401 or b"Permission denied" in body:
            log(f"    {url} -> permission denied (correct)")
            break

    # Storage bucket listing is a separate, equally common misconfiguration.
    code, body = req(STORAGE.format(p=proj))
    if code == 200 and b'"items"' in body:
        try:
            res["storage_objects"] = len(json.loads(body).get("items") or [])
        except Exception:
            pass
        if res["storage_objects"]:
            log(f"    storage bucket listable — {res['storage_objects']} object(s)")

    if writecheck and res["readable"]:
        # Namespaced key we own, written then immediately removed. Never touches an
        # existing path, and only ever runs when the operator explicitly asks.
        marker = "__recon_probe_" + base64.b32encode(os.urandom(5)).decode().strip("=").lower()
        wurl = res["db_url"].replace("/.json", f"/{marker}.json")
        code, _ = req(wurl, "PUT", json.dumps({"t": utc(), "by": "authorized-bbp-test"}).encode())
        if code == 200:
            res["writable"] = True
            log(f"    *** WRITABLE — marker accepted at {marker}, deleting")
            req(wurl, "DELETE")
    return res


def run_host(host: str, dry: bool, writecheck: bool) -> dict:
    ok, program = scope_ok(host)
    if not ok:
        log(f"SKIP {host}: {program}")
        return {"host": host, "skipped": program}

    refs = firebase_refs(host)
    projs = refs["projects"]
    if refs["keys"] and not dry:
        record_signup_leads(host, program, refs)
    if not projs:
        return {"host": host, "program": program, "projects": []}
    log(f"{host} ({program}) — {len(projs)} firebase project(s): {', '.join(sorted(projs))}")

    results = [test_project(p, writecheck) for p in sorted(projs)]
    hits = [r for r in results if r["readable"] or r["writable"] or r["storage_objects"]]
    res = {"host": host, "program": program, "projects": results, "hits": hits}
    audit({"host": host, "program": program,
           "projects": [r["project"] for r in results],
           "readable": [r["project"] for r in results if r["readable"]],
           "writable": [r["project"] for r in results if r["writable"]]})

    if hits and not dry:
        res["finding_id"] = mint(res)
    elif not hits:
        log(f"{host}: all {len(projs)} project(s) correctly locked down")
    return res


def mint(res: dict) -> int | None:
    from engine import state
    best = max(res["hits"], key=lambda r: (r["writable"], r["records"], r["storage_objects"]))
    secrets = best.get("secrets") or []
    pii = best.get("pii")
    score, conf, headline = impact.severity_for(secrets, pii)
    if best["writable"]:
        score = max(score, 19)
        headline = f"unauthenticated WRITE to the Firebase database; {headline}"
        conf = 0.95
    if not score:
        # Readable but nothing sensitive — still a real misconfiguration, but modest.
        if best["readable"] or best["storage_objects"]:
            score, conf = 10, 0.9
            headline = (f"Firebase database readable without authentication "
                        f"({best['bytes']} bytes)" if best["readable"] else
                        f"Firebase storage bucket listable ({best['storage_objects']} objects)")
        else:
            return None
    ev = {
        "chain": "JS bundle -> firebase project id -> anonymous database read",
        "projects": [{k: v for k, v in r.items() if k not in ("secrets", "pii")}
                     for r in res["projects"]],
        "credentials_redacted": secrets[:20],
        "personal_data": pii,
        "impact": headline,
        "method": ("anonymous GET of the project's .json endpoint; contents counted and typed, "
                   "never copied. Write test (if run) used a namespaced marker key that was "
                   "deleted immediately and never touched existing data."),
        "at": utc(),
    }
    conn = state.connect()
    state.init_db(conn)
    fid = state.record_confirmed(
        conn, res["host"], url=best.get("db_url") or f"https://{res['host']}/",
        program=res["program"] or None,
        signal_class="firebase", vuln_class="unauth-firebase-database",
        score=score, evidence=ev, confidence=conf)
    conn.close()
    log(f"  minted finding #{fid} — {headline}")
    return fid


FIRESTORE = "https://firestore.googleapis.com/v1/projects/{p}/databases/(default)/documents/{c}?pageSize=1"


def _err(body: bytes) -> str:
    try:
        return str((json.loads(body).get("error") or {}).get("message") or "")
    except ValueError:
        return body[:120].decode("utf-8", "replace")


def signup_check(host: str, anonymous: bool) -> dict:
    """OPERATOR-STARTED half of the chain (never run by the daemon): does the target's Firebase
    project let anyone sign up, and does an identity anyone can mint read data the app treats as
    login-only? (rez0's top critical started here: harvested key -> open signup -> authed surface.)

    1. Email sign-up, probed with a sign-up that CANNOT succeed (a 1-character password): enabled
       answers WEAK_PASSWORD, disabled answers OPERATION_NOT_ALLOWED. No account is created.
    2. With --anonymous only: create ONE anonymous identity (no email, no profile, nothing a real
       user owns), read ONE document per collection the app's own code names, unauthenticated
       first and then with the token, and DELETE the identity at the end. Contents are counted and
       typed, never kept; the token is never written anywhere.
    Refused unless the host is in scope and paying AND the project trusts the target's domain."""
    ok, program = scope_ok(host)
    if not ok:
        return {"host": host, "refused": program}
    refs = firebase_refs(host)
    if not refs["keys"]:
        return {"host": host, "program": program, "refused": "no Firebase web API key in the host's pages or bundles"}
    out = {"host": host, "program": program, "projects": []}
    for key in sorted(refs["keys"])[:3]:
        cfg = auth_config(key, host, refs)
        if not cfg.get("project"):
            continue
        res = {"project": cfg["project"], "provenance": provenance(host, cfg),
               "authorized_domains": cfg["authorized_domains"][:12]}
        out["projects"].append(res)
        if not res["provenance"]:
            res["refused"] = "project does not trust the target's domain: not provably the target's, not tested"
            continue
        q = f"?key={urllib.parse.quote(key)}"
        probe = {"email": f"bbp-probe-{base64.b32encode(os.urandom(5)).decode().strip('=').lower()}@example.com",
                 "password": "1", "returnSecureToken": False}
        code, body = req(f"{IDTK}/accounts:signUp{q}", "POST", json.dumps(probe).encode(), headers=_origin(host))
        msg = _err(body)
        res["email_signup"] = ("open" if "WEAK_PASSWORD" in msg else
                               "closed" if re.search(r"OPERATION_NOT_ALLOWED|ADMIN_ONLY|DISABLED", msg) else
                               f"unclear ({code} {msg[:80]})")
        log(f"  {cfg['project']}: email sign-up {res['email_signup']}")
        if not anonymous:
            continue
        code, body = req(f"{IDTK}/accounts:signUp{q}", "POST", json.dumps({"returnSecureToken": True}).encode(), headers=_origin(host))
        try:
            tok = json.loads(body).get("idToken") if code == 200 else None
        except ValueError:
            tok = None
        res["anonymous_signup"] = "open" if tok else f"closed ({_err(body)[:80]})"
        log(f"  {cfg['project']}: anonymous sign-up {res['anonymous_signup']}")
        if not tok:
            continue
        reads, best = [], None
        try:
            for c in refs["collections"][:8]:
                url = FIRESTORE.format(p=cfg["project"], c=urllib.parse.quote(c))
                u0, _ = req(url)
                u1, b1 = req(url, headers={"Authorization": f"Bearer {tok}"})
                row = {"collection": c, "unauthenticated": u0, "anonymous_token": u1}
                if u1 == 200 and b"documents" in b1:
                    pii = impact.classify_data(b1, "application/json", f"firestore:{cfg['project']}/{c}")
                    sec = impact.scan_secrets(b1, f"firestore:{cfg['project']}/{c}")
                    row.update(records=pii.get("records"), kinds=pii.get("kinds"), secret_kinds=sorted({x["kind"] for x in sec}))
                    if u0 != 200 and (pii.get("is_pii") or sec):
                        cand = (impact.severity_for(sec, pii), c, pii, sec)
                        best = cand if best is None or cand[0][0] > best[0][0] else best
                reads.append(row)
                log(f"    {c}: unauth {u0}, anonymous token {u1}" + (f", {row.get('records')} record(s) {row.get('kinds')}" if "records" in row else ""))
        finally:
            dc, db = req(f"{IDTK}/accounts:delete{q}", "POST", json.dumps({"idToken": tok}).encode(), headers=_origin(host))
            res["identity_deleted"] = dc == 200
            log(f"  anonymous identity {'deleted' if dc == 200 else 'NOT deleted (' + _err(db)[:60] + ')'}")
            tok = None
        res["reads"] = reads
        if best:
            (score, conf, headline), coll, pii, sec = best
            ev = {"chain": "web API key -> project trusts target domain -> anonymous self-signup -> "
                           "login-only collection read with a throwaway identity",
                  "project": cfg["project"], "authorized_domains": res["authorized_domains"],
                  "collection": coll, "reads": reads, "personal_data": pii,
                  "credentials_redacted": sec[:20],
                  "impact": f"{headline} from Firestore '{coll}' with an identity anyone can create",
                  "method": ("operator-started; one anonymous identity created and deleted; one document per "
                             "collection, counted and typed, never kept; token never stored"),
                  "at": utc()}
            from engine import state
            conn = state.connect()
            state.init_db(conn)
            res["finding_id"] = state.record_confirmed(
                conn, host, url=FIRESTORE.format(p=cfg["project"], c=coll), program=program or None,
                signal_class="firebase", vuln_class="firebase-anon-signup-read",
                score=score, evidence=ev, confidence=conf)
            conn.close()
            log(f"  minted finding #{res['finding_id']}: {ev['impact']}")
    audit({"signup_check": host, "program": program,
           "projects": [{k: v for k, v in r.items() if k != "reads"} for r in out["projects"]]})
    return out


def main() -> int:
    if sys.argv[1:2] == ["signup-check"]:
        sp = argparse.ArgumentParser(prog="recon_firebase.py signup-check",
                                     description="OPERATOR-STARTED: is the target's Firebase sign-up open, and "
                                                 "what does a throwaway identity read?")
        sp.add_argument("host")
        sp.add_argument("--anonymous", action="store_true",
                        help="create one anonymous identity, read one document per named collection, delete it")
        b = sp.parse_args(sys.argv[2:])
        if os.path.exists(os.path.join(STATE_DIR, "vpn_down")):
            log("vpn_down — refusing (fail-closed)")
            return 2
        print(json.dumps(signup_check(b.host, b.anonymous), indent=1))
        return 0
    ap = argparse.ArgumentParser(description="Find Firebase databases open to anonymous access.")
    ap.add_argument("host", nargs="+")
    ap.add_argument("--writecheck", action="store_true",
                    help="also test WRITE with a namespaced marker (operator-authorised only)")
    ap.add_argument("--dry-run", action="store_true")
    a = ap.parse_args()
    if os.path.exists(os.path.join(STATE_DIR, "vpn_down")):
        log("vpn_down — refusing (fail-closed)")
        return 2

    runs = []
    for h in a.host:
        try:
            runs.append(run_host(h, a.dry_run, a.writecheck))
        except Exception as e:
            log(f"{h}: error {str(e)[:140]}")

    os.makedirs(OUT_DIR, exist_ok=True)
    out = os.path.join(OUT_DIR, f"firebase_{datetime.now().strftime('%Y-%m-%d')}.md")
    hits = [r for r in runs if r.get("hits")]
    L = [f"# Firebase exposure — {utc()}", "",
         f"**{len(hits)} host(s) with an openly accessible Firebase project.**", ""]
    for r in hits:
        L.append(f"## {r['host']} ({r.get('program','')})")
        for p in r["hits"]:
            bits = []
            if p["readable"]:
                bits.append(f"DB readable ({p['bytes']}B, ~{p['records']} records "
                            f"{', '.join(p['kinds'])})")
            if p["writable"]:
                bits.append("**DB WRITABLE**")
            if p["storage_objects"]:
                bits.append(f"storage listable ({p['storage_objects']} objects)")
            L.append(f"- `{p['project']}` — {'; '.join(bits)}")
        L.append("")
    open(out, "w", encoding="utf-8").write("\n".join(L))
    log(f"report → {out}")
    print(json.dumps([{"host": r.get("host"), "hits": len(r.get("hits", []))} for r in runs])[:800])
    return 0


if __name__ == "__main__":
    sys.exit(main())
