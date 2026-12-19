#!/usr/bin/env python3
"""recon-audit — the standing, automated self-audit of the recon pipeline.

Codifies the manual `docs/audit_*.md` battery into a repeatable set of invariant
checks. DRY-RUN by default: it only *detects* and reports. Under `--apply` it
auto-fixes ONLY a narrow, reversible data/state whitelist (see WHITELIST below);
everything else is detect-only -> a ready-to-paste Claude-Code fix-prompt + an
#ops alarm.

  selfaudit.py            -> dry-run; writes the report + selfaudit_latest.json
  selfaudit.py --apply    -> dry-run + the whitelist remediation (operator-only)
  selfaudit.py --json     -> print the machine-readable result to stdout

HARD FIX-AUTHORITY BOUNDARY (enforced here, non-negotiable): this routine MUST
NEVER edit code/config logic, touch nftables/iptables/Mullvad/egress, clear
$STATE_DIR/vpn_down, disable a safety gate, auto-submit/ignore/fp, or restart the
daemon. The ONLY mutations it may perform are the item-2 whitelist below.

Output shape mirrors docs/audit_2026-06-11.md (severity-grouped markdown).
"""
from __future__ import annotations
import os, sys, io, json, re, subprocess, time, datetime as _dt

# ---------------------------------------------------------------------------
# Config (all overridable via env so the daemon/watchdog/operator agree)
# ---------------------------------------------------------------------------
HOME       = os.path.expanduser("~")
BASE_DIR   = os.path.expanduser(os.environ.get("BASE_DIR", "~/recon"))
STATE_DIR  = os.path.join(BASE_DIR, "state")
REPO_DIR   = os.environ.get("RECON_REPO_DIR") or os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ES_URL     = os.environ.get("ES_URL", "http://127.0.0.1:9200")
ES_INDEX   = os.environ.get("RECON_ES_INDEX", "recon_alive")
V3_DB      = os.path.expanduser(os.environ.get("V3_DB", os.path.join(BASE_DIR, "v3/findings.db")))
VPN_CHECK  = os.path.join(REPO_DIR, "scripts", "recon_vpn_check.sh")

DOCS_DIR   = os.path.join(REPO_DIR, "docs")
LATEST_JSON = os.path.join(STATE_DIR, "selfaudit_latest.json")
ACTIONS_LOG = os.path.join(STATE_DIR, "selfaudit_actions.jsonl")

# thresholds (hours unless noted)
SCOPE_MAX_AGE_H   = float(os.environ.get("AUDIT_SCOPE_MAX_AGE_H", "26"))  # scope_db cadence is 24h (SCOPE_DB_INTERVAL) — 8h guaranteed a daily false-warn; 26h = 2h margin
KEV_MAX_AGE_H     = float(os.environ.get("AUDIT_KEV_MAX_AGE_H", "12"))
VULNFEED_MAX_AGE_H = float(os.environ.get("AUDIT_VULNFEED_MAX_AGE_H", "3"))
LOCK_STALE_MIN    = float(os.environ.get("AUDIT_LOCK_STALE_MIN", "120"))
SELFAUDIT_INTERVAL_H = float(os.environ.get("AUDIT_INTERVAL_H", "6"))
OPS_COOLDOWN_H    = float(os.environ.get("AUDIT_OPS_COOLDOWN_H", "12"))
ES_MIN_DOCS       = int(os.environ.get("AUDIT_ES_MIN_DOCS", "1000"))
QUEUE_BACKLOG_WARN = int(os.environ.get("AUDIT_QUEUE_BACKLOG_WARN", "2000"))
QUEUE_BULK_WARN    = int(os.environ.get("AUDIT_QUEUE_BULK_WARN", "10000"))  # deprioritized bulk_ pile size that never drains -> surface it
DRAIN_STALE_MIN   = float(os.environ.get("AUDIT_DRAIN_STALE_MIN", "20"))   # validate lock older => not draining
DAEMON_CHILD_FLOOR = int(os.environ.get("AUDIT_DAEMON_CHILD_FLOOR", "12")) # supervise subshells expected
SCANNER_USER      = os.environ.get("SCANNER_USER", "reconrun")            # run_scanner drops to this uid
LANE_CRED_RE      = re.compile(r"(?:\$HOME|~)/(\.recon_[a-z0-9_]+)")            # $HOME creds a lane script reads

# append-only / growth stores -> (path, threshold_MB, auto_rotatable)
# auto_rotatable=False for LOAD-BEARING ledgers (dedup memory / permanent
# worked-knowledge): rotating them would break the pipeline, so they are
# detect-only even under --apply. Only plain logs are auto-rotated.
GROWTH_STORES = [
    (os.path.join(STATE_DIR, "known_hosts.txt"),      400, False),  # ever-seen dedup ledger — NEVER auto-rotate
    (os.path.join(STATE_DIR, "true_fresh.jsonl"),     200, False),
    (os.path.join(STATE_DIR, "ignored.jsonl"),         50, False),  # TTL logic depends on it
    (os.path.join(STATE_DIR, "host_notes.jsonl"),      50, False),  # permanent worked-knowledge
    (os.path.join(BASE_DIR,  "vuln/vuln_targets.jsonl"), 250, False),  # regenerated each cycle; flag only
    (os.path.join(BASE_DIR,  "vuln/vuln_feed.jsonl"),  200, False),
    (os.path.join(BASE_DIR,  "cve/kev_targets.jsonl"), 100, False),
    (os.path.join(BASE_DIR,  "logs/recon_daemon.log"), 200, True),   # plain log — safe to archive
    (os.path.join(BASE_DIR,  "logs/watchdog.log"),      50, True),
]

# scripts retired in prior audits — flag if a reference survives but the file is gone (audit F2/F3)
RETIRED_SCRIPTS = [
    "recon_killswitch.sh", "recon_ai_idor.sh", "recon_ai_monitor.sh",
    "wait_es.sh", "orchestrator.py", "tier.py", "recon_leads_digest.sh",
]   # NOTE: recon_dast.sh is NOT retired — it is the active blind-plant / autonomous-XSS engine.

SEV_ORDER = {"HIGH": 0, "MEDIUM": 1, "LOW": 2, "INFO": 3, "OK": 4}
SEV_EMOJI = {"HIGH": "🔴", "MEDIUM": "🟠", "LOW": "🟡", "INFO": "🔵", "OK": "✅"}


def _now() -> _dt.datetime:
    return _dt.datetime.now(_dt.timezone.utc)


def _today() -> str:
    return _now().strftime("%Y-%m-%d")


def _iso() -> str:
    return _now().strftime("%Y-%m-%dT%H:%M:%SZ")


def _age_h(path: str):
    try:
        return round((time.time() - os.path.getmtime(path)) / 3600.0, 2)
    except Exception:
        return None


def _vpn_pause_age_h():
    """Hours since $STATE_DIR/vpn_down was tripped, or None if the pipeline is not paused.
    Prefers the flag's own `tripped_at=` stamp; falls back to its mtime. READ-ONLY — this
    routine never clears vpn_down (hard fix-authority boundary)."""
    f = os.path.join(STATE_DIR, "vpn_down")
    if not os.path.isfile(f):
        return None
    try:
        m = re.search(r"tripped_at=(\S+)", open(f, encoding="utf-8", errors="replace").read())
        if m:
            t = _dt.datetime.strptime(m.group(1), "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=_dt.timezone.utc)
            return round((_now() - t).total_seconds() / 3600.0, 2)
    except Exception:
        pass
    return _age_h(f)


def _size_mb(path: str):
    try:
        return round(os.path.getsize(path) / 1048576.0, 1)
    except Exception:
        return None


def finding(cid, severity, status, detail, remediation_class="human", **extra):
    """status: ok|warn|fail|na ; remediation_class: auto|claude-code|human|none."""
    d = {"id": cid, "severity": severity, "status": status, "detail": detail,
         "remediation_class": remediation_class}
    d.update(extra)
    return d


# ===========================================================================
# CHECKS  (each returns one finding dict; pure detection, no mutation)
# ===========================================================================
def chk_vpn() -> dict:
    vpn_down = os.path.join(STATE_DIR, "vpn_down")
    flag = os.path.isfile(vpn_down)
    word, rc = "no-checker", 2
    if os.path.isfile(VPN_CHECK):
        try:
            p = subprocess.run(["bash", VPN_CHECK, "--cached"], capture_output=True,
                               text=True, timeout=20, env={**os.environ, "STATE_DIR": STATE_DIR})
            word, rc = (p.stdout.strip() or "?"), p.returncode
        except Exception as e:
            word, rc = f"checker-error:{e}", 2
    # coherence: vpn_down set => scanning is paused (correct). Egress confirmed but
    # flag still set => the guard hasn't cleared a stuck flag (warn; NEVER auto-clear).
    if flag and rc == 0:
        return finding("vpn.coherence", "MEDIUM", "warn",
                       f"egress reports Mullvad ({word}) but $STATE_DIR/vpn_down is still set "
                       "— scanning is paused on a possibly-stuck flag. Only vpnguard may clear it.",
                       remediation_class="human")
    if flag:
        return finding("vpn.coherence", "INFO", "ok",
                       f"vpn_down set and egress not confirmed ({word}) — pipeline correctly paused.",
                       remediation_class="none")
    if rc != 0:
        return finding("vpn.egress", "HIGH", "fail",
                       f"VPN/egress NOT confirmed on Mullvad ({word}) and no vpn_down flag set "
                       "— scanners may egress off-VPN. Investigate vpnguard.",
                       remediation_class="human")
    return finding("vpn.egress", "OK", "ok", f"Mullvad egress confirmed ({word}); vpn_down clear.",
                   remediation_class="none")


def chk_scope_fresh() -> dict:
    prog = os.path.join(BASE_DIR, "scope/programs.json")
    pat  = os.path.join(BASE_DIR, "scope/inscope_patterns.tsv")
    age = _age_h(prog)
    pat_ok = os.path.isfile(pat) and os.path.getsize(pat) > 0
    if age is None:
        return finding("scope.fresh", "HIGH", "fail", f"scope/programs.json missing ({prog}).",
                       remediation_class="claude-code")
    if not pat_ok:
        return finding("scope.fresh", "HIGH", "fail", "inscope_patterns.tsv missing/empty — scope gate is blind.",
                       remediation_class="claude-code")
    if age > SCOPE_MAX_AGE_H:
        return finding("scope.fresh", "MEDIUM", "warn",
                       f"scope/programs.json is {age}h old (> {SCOPE_MAX_AGE_H}h) — scope-db (24h cadence) may be stalled.",
                       remediation_class="claude-code")
    return finding("scope.fresh", "OK", "ok", f"scope fresh ({age}h); inscope_patterns.tsv non-empty.",
                   remediation_class="none")


def chk_feed_stale() -> list:
    out = []
    kev = os.path.join(BASE_DIR, "cve/kev.json")
    a = _age_h(kev)
    if a is None:
        out.append(finding("feed.kev", "MEDIUM", "warn", f"cve/kev.json missing ({kev}).", remediation_class="claude-code"))
    elif a > KEV_MAX_AGE_H:
        out.append(finding("feed.kev", "MEDIUM", "warn", f"cve/kev.json {a}h old (> {KEV_MAX_AGE_H}h) — cve-kev loop stalled?", remediation_class="claude-code"))
    else:
        out.append(finding("feed.kev", "OK", "ok", f"kev.json fresh ({a}h).", remediation_class="none"))
    vf = os.path.join(BASE_DIR, "vuln/vuln_feed.jsonl")
    a = _age_h(vf)
    if a is None:
        out.append(finding("feed.vuln", "MEDIUM", "warn", f"vuln/vuln_feed.jsonl missing ({vf}).", remediation_class="claude-code"))
    elif a > VULNFEED_MAX_AGE_H:
        # vuln-feed runs under run_scanner, so vpn_down PAUSES its producer (cve-kev above is
        # NOT scanner-gated, hence no pause attribution there). Staleness fully accounted for by
        # the pause is the egress gate working, not a stalled loop — warning on it emits a
        # claude-code fix-prompt for a non-bug (same STARVED-vs-BROKEN rule as the queue check).
        pause = _vpn_pause_age_h()
        if pause is not None and (a - pause) <= VULNFEED_MAX_AGE_H:
            out.append(finding("feed.vuln", "INFO", "ok",
                               f"vuln_feed.jsonl {a}h old, but the pipeline has been vpn_down-paused for {pause}h "
                               f"(feed was fresh when the pause began) — staleness attributed to the pause, not a stalled loop.",
                               remediation_class="none"))
        else:
            tail = f" (vpn_down-paused {pause}h — does NOT account for the age)" if pause is not None else ""
            out.append(finding("feed.vuln", "MEDIUM", "warn",
                               f"vuln/vuln_feed.jsonl {a}h old (> {VULNFEED_MAX_AGE_H}h) — vuln-feed loop stalled?" + tail,
                               remediation_class="claude-code"))
    else:
        out.append(finding("feed.vuln", "OK", "ok", f"vuln_feed.jsonl fresh ({a}h).", remediation_class="none"))
    return out


def _es_pw() -> str:
    """ES password, netrc-FIRST then the legacy ~/.recon_es_pass. Parses the netrc file by hand
    (NOT the stdlib netrc module — it rejects a file it doesn't OWN, blocking reconrun on the
    d0k-owned ACL-shared netrc). Direct read honours the ACL — robust to which user runs us."""
    try:
        toks = open(os.path.join(HOME, ".recon_es_netrc"), encoding="utf-8").read().split()
        if "password" in toks:
            return toks[toks.index("password") + 1]
    except Exception:
        pass
    try:
        return open(os.path.join(HOME, ".recon_es_pass"), encoding="utf-8").read().strip()
    except Exception:
        return ""


def _es_get(path: str):
    import urllib.request, base64
    pw = _es_pw()
    headers = {}
    if pw:
        headers["Authorization"] = "Basic " + base64.b64encode(f"elastic:{pw}".encode()).decode()
    req = urllib.request.Request(f"{ES_URL}{path}", headers=headers)
    with urllib.request.urlopen(req, timeout=10) as r:
        return json.load(r)


def chk_es() -> dict:
    try:
        h = _es_get("/_cluster/health")
        status = h.get("status", "?")
        c = _es_get(f"/{ES_INDEX}/_count")
        docs = int(c.get("count", -1))
    except Exception as e:
        return finding("es.health", "HIGH", "fail", f"ES unreachable / {ES_INDEX} not queryable: {e}",
                       remediation_class="human")
    if status == "red":
        return finding("es.health", "HIGH", "fail", f"ES cluster RED; {ES_INDEX} docs={docs}.",
                       remediation_class="human")
    if docs < ES_MIN_DOCS:
        return finding("es.health", "HIGH", "fail",
                       f"{ES_INDEX} doc count collapsed to {docs} (< {ES_MIN_DOCS}) — index may have been wiped/reindexed wrong.",
                       remediation_class="human")
    return finding("es.health", "OK", "ok", f"ES {status}; {ES_INDEX} docs={docs}.", remediation_class="none")


def _sql(query: str):
    p = subprocess.run(["sqlite3", "-readonly", V3_DB, query], capture_output=True, text=True, timeout=20)
    if p.returncode != 0:
        raise RuntimeError(p.stderr.strip() or "sqlite3 error")
    return p.stdout.strip()


def chk_sqlite() -> list:
    out = []
    if not os.path.isfile(V3_DB):
        return [finding("db.open", "HIGH", "fail", f"findings.db missing ({V3_DB}).", remediation_class="human")]
    try:
        integ = _sql("PRAGMA integrity_check;")
        if integ != "ok":
            out.append(finding("db.integrity", "HIGH", "fail", f"findings.db integrity_check: {integ[:200]}", remediation_class="human"))
        else:
            out.append(finding("db.integrity", "OK", "ok", "findings.db opens; integrity_check ok.", remediation_class="none"))
    except Exception as e:
        return [finding("db.open", "HIGH", "fail", f"findings.db unreadable: {e}", remediation_class="human")]
    # reporter-feed sanity: confirmed+real rows must carry evidence
    try:
        bad = _sql("SELECT COUNT(*) FROM findings WHERE state='confirmed' AND ai_verdict='real' "
                   "AND (evidence IS NULL OR evidence='');")
        n = int(bad or 0)
        if n > 0:
            out.append(finding("db.reporter_feed", "MEDIUM", "warn",
                               f"{n} confirmed+real finding(s) lack evidence — reporter would emit an empty PoC.",
                               remediation_class="claude-code"))
        else:
            out.append(finding("db.reporter_feed", "OK", "ok", "no evidence-less confirmed+real rows.", remediation_class="none"))
    except Exception as e:
        out.append(finding("db.reporter_feed", "LOW", "warn", f"reporter-feed query failed: {e}", remediation_class="human"))
    # FP-signature / knowledge_base freshness: tables present + JSON columns parse
    out.append(_chk_fp_kb())
    return out


def _chk_fp_kb() -> dict:
    try:
        fp = int(_sql("SELECT COUNT(*) FROM false_positive_signatures;") or 0)
        kb = int(_sql("SELECT COUNT(*) FROM knowledge_base;") or 0)
    except Exception as e:
        return finding("db.fp_kb", "MEDIUM", "warn",
                       f"false_positive_signatures / knowledge_base not queryable: {e}", remediation_class="claude-code")
    # JSON-validity of the findings evidence column (the concrete JSON store)
    bad_json = 0
    try:
        rows = _sql("SELECT evidence FROM findings WHERE evidence IS NOT NULL AND evidence!='' LIMIT 200;")
        for line in rows.splitlines():
            if not line.strip():
                continue
            try:
                json.loads(line)
            except Exception:
                bad_json += 1
    except Exception:
        pass
    if bad_json > 0:
        return finding("db.fp_kb", "LOW", "warn",
                       f"fp_sigs={fp} kb={kb} present, but {bad_json}/200 sampled evidence rows are not valid JSON.",
                       remediation_class="claude-code")
    return finding("db.fp_kb", "OK", "ok",
                   f"false_positive_signatures ({fp}) + knowledge_base ({kb}) queryable; sampled evidence JSON valid.",
                   remediation_class="none")


def chk_lane_yield() -> list:
    """Reuse engine/observability.yield_audit — flag any RUNNING lane producing 0 confirmed/0 real."""
    out = []
    try:
        sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
        import state as S
        import observability as OBS
        conn = S.connect(); S.init_db(conn)
        ya = OBS.yield_audit(conn)
    except Exception as e:
        return [finding("yield.audit", "LOW", "warn", f"per-lane yield audit unavailable: {e}", remediation_class="human")]
    sz = ya.get("silent_zero", [])
    if sz:
        for l in sz:
            crit = " (CRITICAL value-engine lane)" if l.get("critical") else ""
            out.append(finding(f"yield.{re.sub(r'[^a-z0-9]+','_',l['lane'].lower()).strip('_')}",
                               "MEDIUM" if not l.get("critical") else "HIGH", "warn",
                               f"lane '{l['lane']}' SILENT-ZERO over {ya.get('window_d')}d "
                               f"({l.get('input')} {l.get('input_label')}, 0 confirmed, 0 real){crit}.",
                               remediation_class="claude-code"))
    else:
        out.append(finding("yield.audit", "OK", "ok",
                           f"no silent-zero lanes over {ya.get('window_d')}d window.", remediation_class="none"))
    # Portscan does not mint (since 2026-08-22 it hands open critical ports to the portproto lane,
    # which speaks the protocol and mints on recovered impact), so counting portscan findings
    # flagged a lane that works as designed (2026-12-18). Its output is hosts scanned and
    # critical ports handed on, both recorded in ES; silent-zero means it scanned nothing.
    try:
        running = os.path.isfile(os.path.join(STATE_DIR, "portscan.lock"))
        scanned = _es_search_count({"query": {"range": {"portscan_at": {"gte": "now-14d"}}}})
        handed = _es_search_count({"query": {"bool": {"filter": [
            {"range": {"portscan_at": {"gte": "now-14d"}}}, {"range": {"portscan_critical": {"gte": 1}}}]}}})
        if scanned < 0:
            pass  # ES unreachable: es.* checks report that
        elif running and scanned == 0:
            out.append(finding("yield.portscan", "MEDIUM", "warn",
                               "portscan lane is scheduled but scanned 0 hosts in 14d (no portscan_at "
                               "updates in ES) — silent-zero offender.", remediation_class="claude-code"))
        else:
            out.append(finding("yield.portscan", "OK", "ok",
                               f"portscan scanned {scanned} host(s)/14d, handed {max(handed, 0)} with "
                               "critical ports to portproto.", remediation_class="none"))
    except Exception:
        pass
    return out


def chk_dangling_refs() -> dict:
    """Flag references to RETIRED scripts whose file no longer exists (audit F2/F3)."""
    scan_dirs = [os.path.join(REPO_DIR, d) for d in ("scripts", "tools", "engine")]
    # which retired names are actually gone from disk?
    existing = set()
    for d in scan_dirs:
        for root, _, files in os.walk(d):
            for f in files:
                existing.add(f)
    gone = [s for s in RETIRED_SCRIPTS if s not in existing]
    hits = {}
    for name in gone:
        refs = []
        try:
            p = subprocess.run(
                # exclude the auditor's own files — they NAME retired scripts as data, not refs
                ["grep", "-rnI", "--include=*.sh", "--include=*.py",
                 "--exclude=selfaudit.py", "--exclude=recon_selfaudit.sh",
                 name, *scan_dirs],
                capture_output=True, text=True, timeout=30)
            for line in p.stdout.splitlines():
                refs.append(line.split(":", 2)[0])
        except Exception:
            pass
        refs = sorted(set(r for r in refs))
        if refs:
            hits[name] = refs
    if hits:
        detail = "; ".join(f"{n} (gone) still referenced by {', '.join(os.path.relpath(r, REPO_DIR) for r in v[:4])}"
                           for n, v in hits.items())
        return finding("refs.dangling", "MEDIUM", "fail",
                       f"dangling references to deleted scripts: {detail}", remediation_class="claude-code",
                       hits={n: [os.path.relpath(r, REPO_DIR) for r in v] for n, v in hits.items()})
    return finding("refs.dangling", "OK", "ok", "no references to retired/deleted scripts.", remediation_class="none")


def chk_validators() -> dict:
    """The deterministic validators (engine/validators.py) still reject every known FP shape and
    still pass every live lane's real shape. A miss means `real` is either open to an FP class
    again or closed to a lane that works."""
    try:
        sys.path.insert(0, REPO_DIR)
        from engine import validators
        res = validators.fixtures()
    except Exception as e:  # noqa: BLE001
        return finding("validators.fixtures", "HIGH", "fail", f"validator suite did not run: {e}",
                       remediation_class="claude-code")
    if res["misses"]:
        detail = "; ".join(f"{m['name']} (want {m['want']}, got {m['got']}: {m['why'][:80]})" for m in res["misses"][:6])
        return finding("validators.fixtures", "HIGH", "fail", f"{len(res['misses'])} fixture miss(es): {detail}",
                       remediation_class="claude-code", misses=res["misses"])
    return finding("validators.fixtures", "OK", "ok",
                   f"{res['must_reject']} must-reject and {res['must_pass']} must-pass fixtures hold.",
                   remediation_class="none")


def _pid_alive(pid: int) -> bool:
    try:
        os.kill(pid, 0)
        return True
    except Exception:
        return False


def chk_daemon() -> list:
    out = []
    pidf = os.path.join(STATE_DIR, "recon_daemon.pid")
    pid = None
    try:
        pid = int(open(pidf).read().strip())
    except Exception:
        pid = None
    if pid is None:
        out.append(finding("daemon.pid", "MEDIUM", "warn", "recon_daemon.pid missing/empty — daemon not started?", remediation_class="human"))
        return out
    if not _pid_alive(pid):
        out.append(finding("daemon.pid", "MEDIUM", "warn",
                           f"recon_daemon.pid={pid} but no live process (post-reboot stale PID).",
                           remediation_class="auto", pid=pid))
        return out
    out.append(finding("daemon.pid", "OK", "ok", f"daemon alive (pid={pid}).", remediation_class="none"))
    # child supervise loops: each `supervise_loop ... &` is a backgrounded SUBSHELL of the
    # daemon (the function name never appears in argv), so count direct children of the pid.
    try:
        ps = subprocess.run(["pgrep", "-P", str(pid)], capture_output=True, text=True, timeout=10)
        nchild = len([x for x in ps.stdout.split() if x.strip()])
        if nchild < DAEMON_CHILD_FLOOR:
            out.append(finding("daemon.loops", "MEDIUM", "warn",
                               f"daemon has only {nchild} child loops (< {DAEMON_CHILD_FLOOR} expected) — loops may have died.",
                               remediation_class="human"))
        else:
            out.append(finding("daemon.loops", "OK", "ok", f"{nchild} supervised child loops alive.", remediation_class="none"))
    except Exception:
        pass
    return out


def _validate_draining() -> bool:
    """validate loops hold flock on validate*.lock; the lock mtime refreshes each cycle.
    A fresh validate lock = validate is actively cycling (a reliable drain signal even
    though the loop itself is a sleeping subshell with no greppable argv)."""
    import glob
    for lock in glob.glob(os.path.join(STATE_DIR, "validate*.lock")):
        a = _age_h(lock)
        if a is not None and a * 60.0 < DRAIN_STALE_MIN:
            return True
    return False


def chk_queue() -> dict:
    import glob
    qi = os.path.join(BASE_DIR, "queue", "inbox")
    inbox   = len(glob.glob(os.path.join(qi, "*.txt")))
    bulk    = len(glob.glob(os.path.join(qi, "bulk_*.txt")))
    restale = len(glob.glob(os.path.join(qi, "restale_*.txt")))
    active  = inbox - bulk - restale     # the fast-drain queue fresh producers gate on (they exclude bulk_/restale_)
    proc    = len(glob.glob(os.path.join(BASE_DIR, "queue", "processing", "*.txt")))
    draining = _validate_draining()
    # Trend memory (mirrors chk_spool): a backlog that is NOT shrinking run-over-run is chronic —
    # validate cycles but producers outpace it. This is the blind spot that let a 47k bulk pile
    # soft-warn "watch it drain" for weeks without ever escalating.
    prev_f = os.path.join(STATE_DIR, ".selfaudit_queue_inbox_prev")
    prev = None
    try: prev = int(open(prev_f).read().strip())
    except Exception: prev = None
    try: open(prev_f, "w").write(str(inbox))
    except Exception: pass

    # BROKEN = the fast-drain queue piled up AND validate is NOT cycling (stale lock) => page.
    if active >= QUEUE_BACKLOG_WARN and not draining:
        return finding("queue.state", "HIGH", "fail",
                       f"queue BROKEN: active inbox={active} and validate not draining (no validate*.lock newer than {DRAIN_STALE_MIN}min).",
                       remediation_class="human")
    if active >= QUEUE_BACKLOG_WARN:
        # cycling but not shrinking across runs = chronic; producers outpace the validator => escalate.
        if prev is not None and inbox >= prev:
            return finding("queue.state", "HIGH", "fail",
                           f"queue backlog CHRONIC: active inbox={active} (total={inbox}, bulk={bulk}) NOT shrinking (was {prev} last run) "
                           f"— validate cycles but producers outpace it. Find the flooding producer / drain or purge.",
                           remediation_class="human")
        return finding("queue.state", "MEDIUM", "warn",
                       f"queue backlog high (active inbox={active} >= {QUEUE_BACKLOG_WARN}, was {prev}); validate cycling and shrinking — watch it drain.",
                       remediation_class="human")
    # Deprioritized bulk pile: drains LAST (every fresh producer excludes bulk_*), so it can sit
    # indefinitely. Not a page, but never let a large stale pile hide — surface it with the purge cmd.
    if bulk >= QUEUE_BULK_WARN:
        return finding("queue.state", "MEDIUM", "warn",
                       f"deprioritized bulk pile: {bulk} bulk_*.txt jobs (active queue healthy at {active}); bulk drains last so this "
                       f"sits indefinitely — purge if stale: find {qi} -maxdepth 1 -name 'bulk_*.txt' -delete.",
                       remediation_class="human")
    if inbox == 0 and not draining:
        return finding("queue.state", "INFO", "ok", "queue STARVED (empty inbox, validate idle) — idle, not broken.", remediation_class="none")
    return finding("queue.state", "OK", "ok",
                   f"queue healthy (inbox={inbox}, active={active}, bulk={bulk}, processing={proc}, validate cycling).",
                   remediation_class="none")


def _es_search_count(body: dict) -> int:
    """POST a search body to _count. Returns -1 on any error (caller treats as 'unknown')."""
    import urllib.request, base64
    pw = _es_pw()
    headers = {"Content-Type": "application/json"}
    if pw:
        headers["Authorization"] = "Basic " + base64.b64encode(f"elastic:{pw}".encode()).decode()
    req = urllib.request.Request(f"{ES_URL}/{ES_INDEX}/_count",
                                 data=json.dumps(body).encode(), headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=10) as r:
            return int(json.load(r).get("count", -1))
    except Exception:
        return -1


def chk_board_coverage() -> list:
    """TARGETING-AIM invariant (not plumbing): every top-N pick on the Under-Hunted
    Target Board must actually reach enumeration. A pick that is marked onboarded but
    has 0 resolved hosts in recon_alive is a SILENT onboard failure — the selection
    layer named a fresh, low-dup target and the funnel never walked it (one-shot
    onboard ledger with no yield check, broken root extraction, or a dead drain lane).
    This is exactly the gap that let the board keep advertising Hypixel while it had 0
    enumerated hosts. Detect-only; roots are matched label-independently so a program
    stored under a different triage_program key still counts."""
    out = []
    topn = int(os.environ.get("AUDIT_BOARD_TOPN", "5"))
    board = os.path.join(BASE_DIR, "briefings", "targets_latest.json")
    onboarded_f = os.path.join(STATE_DIR, "targets_onboarded.txt")
    if not os.path.isfile(board):
        return [finding("board.coverage", "LOW", "warn",
                        f"target board {board} missing — under-hunted selection layer not generating.",
                        remediation_class="human")]
    try:
        progs = (json.load(open(board, encoding="utf-8")).get("programs") or [])[:topn]
    except Exception as e:
        return [finding("board.coverage", "LOW", "warn", f"target board unreadable: {e}", remediation_class="human")]
    try:
        onboarded = set(l.strip() for l in open(onboarded_f, encoding="utf-8") if l.strip())
    except Exception:
        onboarded = set()

    dark = []          # onboarded-but-0-hosts (the real defect)
    unwalked = []      # top pick, not onboarded, 0 hosts (onboard hasn't fired yet)
    root_users = {}    # root -> [pick names]  (shared-root anomaly = broken extraction)
    es_ok = True
    for r in progs:
        if not r.get("pays"):
            continue
        name = r.get("name") or r.get("key") or "?"
        roots = [x for x in (r.get("roots") or []) if x]
        for rt in roots:
            root_users.setdefault(rt, []).append(name)
        if not roots:
            dark.append(f"{name} (no roots extracted)")
            continue
        should = ([{"match_phrase": {"root_domain": rt}} for rt in roots]
                  + [{"match_phrase": {"host": rt}} for rt in roots])
        n = _es_search_count({"query": {"bool": {"should": should, "minimum_should_match": 1}}})
        if n < 0:
            es_ok = False
            continue
        if n == 0:
            (dark if (r.get("key") in onboarded) else unwalked).append(name)

    # shared-root anomaly: >1 distinct pick pinned to the SAME single root = extraction bug
    shared = {rt: u for rt, u in root_users.items() if len(set(u)) > 1}

    if not es_ok and not dark and not unwalked:
        return [finding("board.coverage", "LOW", "warn", "ES count unavailable — board coverage not verified.",
                        remediation_class="human")]
    if dark:
        out.append(finding("board.coverage", "MEDIUM", "warn",
                           f"{len(dark)} top-{topn} board pick(s) ONBOARDED but 0 enumerated hosts (silent onboard "
                           f"failure — fresh target dark): {', '.join(dark[:6])}. The board is advertising targets "
                           f"the funnel never walked.", remediation_class="claude-code"))
    if shared:
        anom = "; ".join(f"{rt} ← {', '.join(sorted(set(u)))}" for rt, u in list(shared.items())[:4])
        out.append(finding("board.roots", "MEDIUM", "warn",
                           f"{len(shared)} root(s) shared across DISTINCT board picks (broken root extraction — the "
                           f"picks will enumerate the wrong surface): {anom}.", remediation_class="claude-code"))
    if unwalked:
        out.append(finding("board.coverage_pending", "LOW", "warn",
                           f"{len(unwalked)} top-{topn} pick(s) not yet enumerated (0 hosts, onboard not fired): "
                           f"{', '.join(unwalked[:6])}.", remediation_class="human"))
    if not out:
        out.append(finding("board.coverage", "OK", "ok",
                           f"all payable top-{topn} board picks have enumerated hosts.", remediation_class="none"))
    return out


def chk_spool() -> dict:
    failed = os.path.join(BASE_DIR, "spool", "failed")
    try:
        n = len([f for f in os.listdir(failed)]) if os.path.isdir(failed) else 0
    except Exception:
        n = 0
    prev_f = os.path.join(STATE_DIR, ".selfaudit_spool_failed_prev")
    prev = None
    try:
        prev = int(open(prev_f).read().strip())
    except Exception:
        prev = None
    try:
        open(prev_f, "w").write(str(n))
    except Exception:
        pass
    if n == 0:
        return finding("spool.backlog", "OK", "ok", "spool/failed empty.", remediation_class="none")
    growing = prev is not None and n > prev
    sev = "MEDIUM" if growing else "LOW"
    return finding("spool.backlog", sev, "warn",
                   f"spool/failed has {n} item(s)" + (f" (was {prev} last run — GROWING)" if growing else "")
                   + " — retryable to ES ingest.",
                   remediation_class="auto", failed_count=n)


def chk_perms() -> list:
    out = []
    # firstblood/ owned by reconrun
    fb = os.path.join(BASE_DIR, "firstblood")
    try:
        import pwd
        st = os.stat(fb)
        owner = pwd.getpwuid(st.st_uid).pw_name
        if owner != "reconrun":
            out.append(finding("perm.firstblood", "MEDIUM", "warn",
                               f"firstblood/ owned by {owner}, expected reconrun.", remediation_class="auto", path=fb))
        else:
            out.append(finding("perm.firstblood", "OK", "ok", "firstblood/ owned by reconrun.", remediation_class="none"))
    except Exception as e:
        out.append(finding("perm.firstblood", "LOW", "warn", f"firstblood/ stat failed: {e}", remediation_class="human"))
    # ~/.recon_es_pass chmod 600
    esp = os.path.join(HOME, ".recon_es_pass")
    try:
        mode = os.stat(esp).st_mode & 0o777
        if mode != 0o600:
            out.append(finding("perm.es_pass", "MEDIUM", "warn",
                               f"~/.recon_es_pass mode is {oct(mode)}, expected 0o600.", remediation_class="auto", path=esp))
        else:
            out.append(finding("perm.es_pass", "OK", "ok", "~/.recon_es_pass is 0600.", remediation_class="none"))
    except Exception as e:
        out.append(finding("perm.es_pass", "LOW", "warn", f"~/.recon_es_pass stat failed: {e}", remediation_class="human"))
    return out


def _scanner_launched_scripts() -> set:
    """Lane scripts the daemon launches via run_scanner (i.e. they execute as SCANNER_USER).

    Resolved from recon_daemon.sh: `VAR="${VAR:-$(script_path name.sh)}"` gives VAR -> name,
    and every `run_scanner ... "$VAR"` marks that lane as scanner-launched. Derived, not
    hardcoded, so a new lane is covered the moment it is wired into the daemon.
    """
    daemon = os.path.join(REPO_DIR, "scripts", "recon_daemon.sh")
    try:
        text = io.open(daemon, encoding="utf-8", errors="replace").read()
    except Exception:
        return set()
    var2script = dict(re.findall(r'^([A-Z0-9_]+)="\$\{\1:-\$\(script_path ([A-Za-z0-9_.]+)\)\}"',
                                 text, re.M))
    out = set()
    for line in text.splitlines():
        if "run_scanner" not in line or line.lstrip().startswith("#"):
            continue
        for var in re.findall(r'run_scanner[^\n]*?\$\{?([A-Z0-9_]+)\}?', line):
            name = var2script.get(var)
            if name and name.endswith(".sh"):
                out.add(name)
    return out


def _readable_by(user: str, path: str):
    """True/False if we can decide, None if the probe itself is unavailable."""
    try:
        p = subprocess.run(["sudo", "-n", "-u", user, "test", "-r", path],
                           capture_output=True, text=True, timeout=15)
    except Exception:
        return None
    if p.returncode == 0:
        return True
    # sudo itself refused (no passwordless rule) -> we cannot decide; do not cry wolf.
    if "sudo:" in (p.stderr or ""):
        return None
    return False


def _read_is_guarded(body: str, cred: str) -> bool:
    """True when the lane tests readability before using the cred (documented fallback).

    e.g. recon_validate.sh: `[[ -z "$ES_PASS" && -r "$HOME/.recon_es_pass" ]] && ...`
    falls back to ~/.recon_es_netrc, so an unreadable file degrades gracefully and is
    not the silent-no-op failure this check exists to catch.
    """
    return re.search(r'-r\s+"?(?:\$HOME|~|\$\{HOME\})/' + re.escape(cred), body) is not None


def chk_lane_creds() -> dict:
    """Credential files a scanner lane reads must be readable by SCANNER_USER.

    run_scanner drops the lane to SCANNER_USER but passes HOME=/home/<operator>, so a
    0600 operator-owned secret is silently unreadable: the lane logs one "Permission
    denied" and degrades to a no-op forever. That is exactly how the Wayback/CDX
    archive proxy (~/.recon_cdx_url|key) died unnoticed for 16 days while the params
    lane kept reporting success. Working creds carry an explicit `user:<SCANNER_USER>:r`
    ACL (see ~/.recon_es_netrc); the drift is a missing ACL, never a chmod.

    DETECT-ONLY (remediation_class=human): granting a uid read on a secret is an
    operator decision, deliberately outside the --apply whitelist.
    """
    scripts_dir = os.path.join(REPO_DIR, "scripts")
    lanes = _scanner_launched_scripts()
    if not lanes:
        return finding("perm.lane_creds", "LOW", "na",
                       "could not resolve the run_scanner lane set from recon_daemon.sh — lane-cred readability not verified.",
                       remediation_class="human")
    broken, guarded, checked, undecided = [], [], 0, 0
    for name in sorted(lanes):
        sp = os.path.join(scripts_dir, name)
        try:
            body = io.open(sp, encoding="utf-8", errors="replace").read()
        except Exception:
            continue
        for cred in sorted(set(LANE_CRED_RE.findall(body))):
            cpath = os.path.join(HOME, cred)
            if not os.path.isfile(cpath):
                continue          # absent by choice = the lane's documented no-op, not drift
            checked += 1
            ok = _readable_by(SCANNER_USER, cpath)
            if ok is None:
                undecided += 1
            elif not ok:
                if _read_is_guarded(body, cred):
                    guarded.append((name, cred))
                else:
                    broken.append((name, cred))
    if broken:
        detail = ("credential(s) unreadable by " + SCANNER_USER + " — the owning lane is silently degraded: "
                  + "; ".join("%s needs ~/%s" % (n, c) for n, c in broken)
                  + ". Grant a read ACL (setfacl -m u:%s:r ~/<file>), matching ~/.recon_es_netrc." % SCANNER_USER)
        return finding("perm.lane_creds", "MEDIUM", "fail", detail,
                       remediation_class="human",
                       broken=[{"lane": n, "cred": c} for n, c in broken],
                       checked=checked, scanner_user=SCANNER_USER)
    if checked == 0 or undecided == checked:
        return finding("perm.lane_creds", "LOW", "na",
                       "lane-cred readability not verifiable (no passwordless sudo to %s from this uid)." % SCANNER_USER,
                       remediation_class="human", checked=checked)
    note = ""
    if guarded:
        note = (" %d unreadable but -r-guarded with a documented fallback (%s) — degraded by design, not drift."
                % (len(guarded), ", ".join("~/%s" % c for _, c in guarded)))
    return finding("perm.lane_creds", "OK", "ok",
                   "all %d lane credential(s) reachable by %s.%s" % (checked, SCANNER_USER, note),
                   remediation_class="none", checked=checked,
                   guarded=[{"lane": n, "cred": c} for n, c in guarded])


def chk_growth() -> list:
    out = []
    for path, thresh_mb, rotatable in GROWTH_STORES:
        mb = _size_mb(path)
        if mb is None:
            continue
        if mb > thresh_mb:
            out.append(finding(f"growth.{os.path.basename(path)}",
                               "LOW", "warn",
                               f"{os.path.relpath(path, BASE_DIR)} is {mb}MB (> {thresh_mb}MB threshold)"
                               + (" — auto-rotatable log." if rotatable else " — load-bearing ledger; rotation needs a brain."),
                               remediation_class="auto" if rotatable else "claude-code",
                               path=path, size_mb=mb, rotatable=rotatable))
    if not out:
        out.append(finding("growth.stores", "OK", "ok", "no append-only store past its growth threshold.", remediation_class="none"))
    return out


FUNNEL_REAL_STALE_D     = int(os.environ.get("FUNNEL_REAL_STALE_D", "14"))
FUNNEL_REPORTED_STALE_D = int(os.environ.get("FUNNEL_REPORTED_STALE_D", "21"))


def _days_since(iso_str):
    if not iso_str:
        return None
    from datetime import datetime, timezone
    try:
        dt = datetime.fromisoformat(iso_str.strip().replace("Z", "+00:00"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return (datetime.now(timezone.utc) - dt).total_seconds() / 86400.0
    except Exception:
        return None


def chk_funnel_recency() -> list:
    """The submission funnel must MOVE: a finding must survive review (a `real` AI verdict) and
    reach a report on some cadence. chk_lane_yield checks that lanes MINT findings; this checks
    that findings SURVIVE review — the blind spot that let a 40-day 100%-fp stall report all-green
    (the reviewer was correctly refuting noise, but nothing flagged that ZERO reals were getting
    through). HIGH here means: investigate intake noise + needs-human escalation, NOT the reviewer."""
    out = []
    if not os.path.isfile(V3_DB):
        return out  # db.open already HIGH-fails
    try:
        last_real = _sql("SELECT COALESCE(MAX(ai_reviewed_at),'') FROM findings WHERE ai_verdict='real';")
    except Exception as e:
        return [finding("funnel.real_recency", "LOW", "warn",
                        f"real-verdict recency query failed: {e}", remediation_class="human")]
    try:
        last_reported = _sql("SELECT COALESCE(MAX(at),'') FROM audit_log WHERE to_state='reported';")
    except Exception:
        last_reported = ""
    dreal, drep = _days_since(last_real), _days_since(last_reported)
    if dreal is None:
        out.append(finding("funnel.real_recency", "INFO", "warn",
                           "no `real` AI verdict on record yet — funnel unproven (fresh DB or a long dry spell).",
                           remediation_class="human"))
    elif dreal > FUNNEL_REAL_STALE_D:
        out.append(finding("funnel.real_recency", "HIGH", "fail",
                           f"no `real` AI verdict in {dreal:.0f}d (> {FUNNEL_REAL_STALE_D}d) — the review→report "
                           f"funnel is stalled (every finding auto-fp'd). Check intake noise + needs-human "
                           f"escalation and fresh surface, not the reviewer.", remediation_class="human"))
    else:
        out.append(finding("funnel.real_recency", "OK", "ok",
                           f"last `real` verdict {dreal:.1f}d ago.", remediation_class="none"))
    if drep is not None:
        if drep > FUNNEL_REPORTED_STALE_D:
            out.append(finding("funnel.reported_recency", "HIGH", "fail",
                               f"nothing reached state=reported in {drep:.0f}d (> {FUNNEL_REPORTED_STALE_D}d) — "
                               f"submission pipeline dry.", remediation_class="human"))
        else:
            out.append(finding("funnel.reported_recency", "OK", "ok",
                               f"last report {drep:.1f}d ago.", remediation_class="none"))
    return out


def run_checks() -> list:
    checks = []
    checks.append(chk_vpn())
    checks.append(chk_scope_fresh())
    checks.extend(chk_feed_stale())
    checks.append(chk_es())
    checks.extend(chk_sqlite())
    checks.extend(chk_lane_yield())
    checks.extend(chk_funnel_recency())
    checks.append(chk_validators())
    checks.append(chk_dangling_refs())
    checks.extend(chk_daemon())
    checks.append(chk_queue())
    checks.extend(chk_board_coverage())
    checks.append(chk_spool())
    checks.extend(chk_perms())
    checks.append(chk_lane_creds())
    checks.extend(chk_growth())
    return checks


# ===========================================================================
# AUTO-REMEDIATION  (item-2 whitelist ONLY — idempotent, reversible, logged)
# ===========================================================================
def _log_action(check_id, action, before, after):
    rec = {"ts": _iso(), "check_id": check_id, "action": action,
           "before": before, "after": after, "reverted": False}
    try:
        os.makedirs(STATE_DIR, exist_ok=True)
        with open(ACTIONS_LOG, "a", encoding="utf-8") as f:
            f.write(json.dumps(rec) + "\n")
    except Exception:
        pass
    return rec


def _lock_has_holder(path: str) -> bool:
    for tool in (["fuser", "-s", path], ["lsof", "-t", path]):
        try:
            p = subprocess.run(tool, capture_output=True, text=True, timeout=8)
            if p.returncode == 0 and (tool[0] == "fuser" or p.stdout.strip()):
                return True
        except FileNotFoundError:
            continue
        except Exception:
            return True  # uncertain -> treat as held (fail-safe; never remove a live lock)
    return False


def remediate(checks: list) -> list:
    """Apply ONLY the whitelist. Each action idempotent + reversible + logged."""
    actions = []
    by_id = {c["id"]: c for c in checks}

    # 1) stale validate.*.lock with no live owner, older than LOCK_STALE_MIN
    import glob
    for lock in glob.glob(os.path.join(STATE_DIR, "validate.*.lock")):
        try:
            age_min = (time.time() - os.path.getmtime(lock)) / 60.0
        except Exception:
            continue
        if age_min < LOCK_STALE_MIN:
            continue
        if _lock_has_holder(lock):
            continue
        try:
            os.remove(lock)
            actions.append(_log_action("lock.stale", "remove_stale_validate_lock", lock, "removed"))
        except Exception:
            pass

    # 2) clear daemon PID file IFF the PID is dead (never start anything)
    c = by_id.get("daemon.pid")
    if c and c.get("remediation_class") == "auto" and c.get("pid"):
        pidf = os.path.join(STATE_DIR, "recon_daemon.pid")
        if os.path.isfile(pidf) and not _pid_alive(int(c["pid"])):
            try:
                os.remove(pidf)
                actions.append(_log_action("daemon.pid", "clear_dead_pid_file", str(c["pid"]), "removed"))
            except Exception:
                pass

    # 3) re-apply known-good perms (only if drifted)
    c = by_id.get("perm.es_pass")
    if c and c.get("status") == "warn" and c.get("path"):
        try:
            before = oct(os.stat(c["path"]).st_mode & 0o777)
            os.chmod(c["path"], 0o600)
            actions.append(_log_action("perm.es_pass", "chmod_600", before, "0o600"))
        except Exception:
            pass
    c = by_id.get("perm.firstblood")
    if c and c.get("status") == "warn" and c.get("path"):
        # chown to reconrun needs root — try sudo -n, degrade gracefully (no failure)
        try:
            p = subprocess.run(["sudo", "-n", "chown", "reconrun:reconrun", c["path"]],
                               capture_output=True, text=True, timeout=15)
            if p.returncode == 0:
                actions.append(_log_action("perm.firstblood", "chown_reconrun", "drifted", "reconrun:reconrun"))
            else:
                actions.append(_log_action("perm.firstblood", "chown_reconrun_NEEDS_SUDO", "drifted", "skipped (no passwordless sudo)"))
        except Exception:
            pass

    # 4) retry spool/failed -> pending (the validate/ingest loop re-picks pending)
    c = by_id.get("spool.backlog")
    if c and c.get("remediation_class") == "auto" and c.get("failed_count", 0) > 0:
        failed = os.path.join(BASE_DIR, "spool", "failed")
        pending = os.path.join(BASE_DIR, "spool", "pending")
        moved = 0
        try:
            os.makedirs(pending, exist_ok=True)
            for f in os.listdir(failed):
                src = os.path.join(failed, f)
                if os.path.isfile(src):
                    os.replace(src, os.path.join(pending, f))
                    moved += 1
            if moved:
                actions.append(_log_action("spool.backlog", "retry_failed_to_pending", f"{moved} in failed/", f"{moved} -> pending/"))
        except Exception:
            pass

    # 5) rotate (archive, never delete) auto-rotatable logs past threshold
    arch = os.path.join(BASE_DIR, "archive")
    for c in checks:
        if not c["id"].startswith("growth.") or c.get("remediation_class") != "auto":
            continue
        path = c.get("path")
        if not path or not c.get("rotatable") or not os.path.isfile(path):
            continue
        try:
            os.makedirs(arch, exist_ok=True)
            stamp = _now().strftime("%Y%m%dT%H%M%SZ")
            dest = os.path.join(arch, f"{os.path.basename(path)}.{stamp}")
            os.replace(path, dest)
            # recreate an empty file so the writer keeps appending
            open(path, "a").close()
            actions.append(_log_action(c["id"], "rotate_log_to_archive", f"{path} ({c.get('size_mb')}MB)", dest))
        except Exception:
            pass

    return actions


# ===========================================================================
# REPORT + FIX-PROMPTS + #ops
# ===========================================================================
def render_report(checks: list, actions: list, apply_mode: bool) -> str:
    by_sev = {}
    for c in checks:
        by_sev.setdefault(c["severity"], []).append(c)
    n_high = len([c for c in checks if c["severity"] == "HIGH" and c["status"] != "ok"])
    n_med = len([c for c in checks if c["severity"] == "MEDIUM" and c["status"] != "ok"])
    L = [f"# recon self-audit — {_today()}  (generated {_iso()})", ""]
    L.append(f"Automated invariant battery (the standing version of docs/audit_*.md). "
             f"Mode: **{'APPLY' if apply_mode else 'DRY-RUN'}**. "
             f"Unresolved: **{n_high} HIGH**, {n_med} MEDIUM. "
             f"{'No' if not actions else len(actions)} auto-remediation action(s) this run.")
    L.append("")
    L.append("Legend: **🔴 HIGH** (page-worthy) · **🟠 MEDIUM** · **🟡 LOW** · **🔵 INFO** · **✅ OK**. "
             "remediation_class: `auto` (whitelist, --apply only) · `claude-code` (fix-prompt) · `human`.")
    for sev in ("HIGH", "MEDIUM", "LOW", "INFO", "OK"):
        rows = by_sev.get(sev, [])
        if not rows:
            continue
        L.append(f"\n## {SEV_EMOJI[sev]} {sev}")
        for c in rows:
            mark = {"ok": "✅", "warn": "⚠️", "fail": "❌", "na": "—"}.get(c["status"], "·")
            L.append(f"- {mark} **{c['id']}** [{c['remediation_class']}] — {c['detail']}")
    if actions:
        L.append("\n## 🔧 Auto-remediation actions (this run)")
        for a in actions:
            L.append(f"- `{a['check_id']}` {a['action']}: {a['before']} → {a['after']}")
    L.append("")
    return "\n".join(L) + "\n"


def write_fixprompts(checks: list) -> str | None:
    cc = [c for c in checks if c["remediation_class"] == "claude-code" and c["status"] != "ok"]
    if not cc:
        return None
    path = os.path.join(DOCS_DIR, f"selfaudit_fixprompt_{_today()}.md")
    L = [f"# recon-audit fix-prompts — {_today()}", "",
         "Each block is ready to paste into Claude Code. recon-audit DETECTED these but "
         "**never auto-applies** code/config fixes (hard fix-authority boundary).", ""]
    for c in cc:
        L.append(f"## {c['id']}  ({c['severity']})")
        L.append(f"> {c['detail']}")
        L.append("")
        L.append("```")
        L.append(f"In the recon-ctl repo, address self-audit finding `{c['id']}`:")
        L.append(f"  {c['detail']}")
        if c.get("hits"):
            for name, refs in c["hits"].items():
                L.append(f"  - {name} is referenced by: {', '.join(refs)} — either restore the script or remove the dead references.")
        L.append("Make the minimal fix. Do NOT touch egress/scope/safety gates or restart the daemon.")
        L.append(f"Accept: re-run `recon-audit` and confirm `{c['id']}` reports ✅ OK.")
        L.append("```")
        L.append("")
    try:
        os.makedirs(DOCS_DIR, exist_ok=True)
        open(path, "w", encoding="utf-8").write("\n".join(L) + "\n")
    except Exception:
        return None
    return path


def _ops_hook() -> str:
    for p in (os.path.join(HOME, ".recon_discord_ops"),
              os.path.join(os.environ.get("RECON_DISCORD_DIR", os.path.join(STATE_DIR, "discord")), "ops")):
        try:
            if os.path.isfile(p):
                h = open(p, encoding="utf-8").read().strip()
                if h:
                    return h
        except Exception:
            pass
    return ""


def _ops_post(hook: str, msg: str) -> bool:
    # Discord/Cloudflare 403s the default Python-urllib User-Agent, so a UA is REQUIRED
    # (this is why the bash discord_post via curl works but a bare urllib post silently fails).
    import urllib.request
    try:
        req = urllib.request.Request(hook, data=json.dumps({"content": msg[:1900]}).encode(),
                                     headers={"Content-Type": "application/json",
                                              "User-Agent": "recon-audit/1.0 (+selfaudit)"})
        with urllib.request.urlopen(req, timeout=15) as r:
            return 200 <= getattr(r, "status", 200) < 300
    except Exception:
        return False


def ops_alarm(checks: list, fixprompt_path: str | None, dry: bool = False) -> dict:
    """ONE #ops alarm summarizing claude-code/human findings. Dedup + cooldown: re-alarm
    only when the open-finding fingerprint changes OR the cooldown elapses. dry=True builds
    and previews the exact line WITHOUT posting (and without touching the cooldown marker)."""
    actionable = [c for c in checks if c["status"] != "ok" and c["remediation_class"] in ("claude-code", "human")]
    if not actionable:
        # recovered -> clear the marker so the next outage alarms immediately
        try:
            os.remove(os.path.join(STATE_DIR, ".selfaudit_ops_alarm"))
        except Exception:
            pass
        return {"fired": False, "reason": "no actionable findings"}
    import hashlib
    fp = hashlib.sha1(("|".join(sorted(c["id"] for c in actionable))).encode()).hexdigest()[:12]
    n_high = len([c for c in actionable if c["severity"] == "HIGH"])
    cc = len([c for c in actionable if c["remediation_class"] == "claude-code"])
    hum = len([c for c in actionable if c["remediation_class"] == "human"])
    ids = ", ".join(c["id"] for c in actionable[:8])
    msg = (f"🩺 **recon-audit {_today()}** — {len(actionable)} open finding(s): "
           f"{n_high} HIGH · {cc} claude-code · {hum} human. [{ids}]"
           + (f"\nFix-prompts: `{os.path.relpath(fixprompt_path, REPO_DIR)}`" if fixprompt_path else ""))
    if dry:
        print(f"[selfaudit] #ops PREVIEW (not sent):\n{msg}", file=sys.stderr)
        return {"fired": False, "reason": "dry preview", "fingerprint": fp, "message": msg}
    mark = os.path.join(STATE_DIR, ".selfaudit_ops_alarm")
    prev_fp, prev_ts = None, 0.0
    try:
        d = json.loads(open(mark).read())
        prev_fp, prev_ts = d.get("fp"), float(d.get("ts", 0))
    except Exception:
        pass
    now = time.time()
    if fp == prev_fp and (now - prev_ts) < OPS_COOLDOWN_H * 3600:
        return {"fired": False, "reason": "cooldown/dedup", "fingerprint": fp, "message": msg}
    hook = _ops_hook()
    if not hook:
        return {"fired": False, "reason": "no #ops webhook", "fingerprint": fp, "message": msg}
    if _ops_post(hook, msg):
        try:
            open(mark, "w").write(json.dumps({"fp": fp, "ts": int(now)}))
        except Exception:
            pass
        return {"fired": True, "fingerprint": fp, "message": msg}
    return {"fired": False, "reason": "post failed", "fingerprint": fp, "message": msg}


# ===========================================================================
def main(argv) -> int:
    apply_mode = "--apply" in argv
    as_json = "--json" in argv
    no_ops = "--no-ops" in argv  # for testing without firing Discord

    checks = run_checks()
    actions = remediate(checks) if apply_mode else []
    if apply_mode and actions:
        # re-run detection so the report/JSON reflect the post-fix state
        checks = run_checks()

    fixprompt_path = write_fixprompts(checks)
    ops = ops_alarm(checks, fixprompt_path, dry=no_ops)

    n_high_unresolved = len([c for c in checks if c["severity"] == "HIGH" and c["status"] != "ok"])
    result = {
        "generated_at": _iso(), "day": _today(), "apply_mode": apply_mode,
        "summary": {
            "total": len(checks),
            "high_unresolved": n_high_unresolved,
            "by_status": {s: len([c for c in checks if c["status"] == s]) for s in ("ok", "warn", "fail", "na")},
        },
        "checks": checks, "actions": actions,
        "fixprompt_file": fixprompt_path, "ops_alarm": ops,
        "exit_high": n_high_unresolved > 0,
    }

    # machine-readable
    try:
        os.makedirs(STATE_DIR, exist_ok=True)
        with open(LATEST_JSON, "w", encoding="utf-8") as f:
            json.dump(result, f, indent=2, default=str)
    except Exception as e:
        print(f"[selfaudit] WARN: could not write {LATEST_JSON}: {e}", file=sys.stderr)

    report = render_report(checks, actions, apply_mode)
    try:
        os.makedirs(DOCS_DIR, exist_ok=True)
        with open(os.path.join(DOCS_DIR, f"audit_{_today()}.md"), "w", encoding="utf-8") as f:
            f.write(report)
    except Exception as e:
        print(f"[selfaudit] WARN: could not write report: {e}", file=sys.stderr)

    if as_json:
        print(json.dumps(result, indent=2, default=str))
    else:
        print(report)
        print(f"[selfaudit] {LATEST_JSON} written; HIGH unresolved={n_high_unresolved}; "
              f"ops={ops.get('fired')}; fixprompts={fixprompt_path}", file=sys.stderr)

    return 1 if result["exit_high"] else 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
