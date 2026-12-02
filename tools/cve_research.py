#!/usr/bin/env python3
"""CVE research lane: a new CVE with NO public detection yet gets one, and is raced against our
hosts the same hour. Runs unattended; nothing here waits on the operator.

WHY (operator 2026-12-02: "continuously does research on any new CVE ... checks our programs and
assets once anything new drops ... it should work on its own ... it should feed the pipeline").
The n-day race (recon_ndayrace.py) fires NEW nuclei templates, which is the best signal once a
template exists. But in the last 14 days ~3,100 critical/high CVEs had no template at all, and
that gap, between disclosure and the community template, is where being first pays. Nothing
covered it: vuln_feed only matched them to hosts by technology and left a list.

Per run (hourly, MAX_PER_RUN CVEs, KEV first):
  1. Candidates: vuln/vuln_feed.jsonl rows published within FRESH_DAYS, critical/high or KEV,
     no template, that vuln/vuln_targets.jsonl matched to at least one in-scope paying host.
  2. Research: headless Claude with WebSearch/WebFetch ONLY (no shell, no files) reads the
     advisory, patch and any write-up, and returns a structured detection, or "not detectable
     safely". Its output is data; the harness decides what runs.
  3. Build a nuclei template from that spec (GET/HEAD only, two or more AND-ed matchers so a
     product fingerprint alone never matches), validate it with nuclei, then pass it through the
     n-day race's own template-safety gate (no code execution, secrets, metadata, brute force;
     the operator's 2026-11-20 waivers for OOB-callback RCE proof and harmless-file reads apply).
  4. Fire it at the matched hosts. Traffic goes through the egress policy proxy (each program's
     tag, paced to its rules) because the daemon exports the proxy env to this lane.
  5. A match is minted as an n-day finding whose evidence names the generated template; the
     autonomous verifier (engine/verify_findings.py) re-fires it and Claude judges it before
     anything reaches Discord. A CVE is researched once (ledger), whatever the outcome.

Generated templates: ~/recon/nuclei-custom/cve-research/<CVE>.yaml
Ledger:              ~/recon/state/cve_research.jsonl
"""
from __future__ import annotations

import importlib.util
import json
import os
import re
import shutil
import subprocess
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

import yaml

BASE = Path(os.environ.get("BASE_DIR", os.path.expanduser("~/recon")))
REPO = Path(__file__).resolve().parent.parent
FEED = BASE / "vuln" / "vuln_feed.jsonl"
TARGETS = BASE / "vuln" / "vuln_targets.jsonl"
OUT_DIR = BASE / "nuclei-custom" / "cve-research"
LEDGER = BASE / "state" / "cve_research.jsonl"
SCOPE = REPO / "scripts" / "recon_scope_check.sh"
CLAUDE = os.environ.get("CLAUDE_BIN") or shutil.which("claude") or os.path.expanduser("~/.local/bin/claude")
MODEL = os.environ.get("CVE_RESEARCH_MODEL", "sonnet")
FRESH_DAYS = int(os.environ.get("CVE_RESEARCH_FRESH_DAYS", "14"))
MAX_PER_RUN = int(os.environ.get("CVE_RESEARCH_MAX", "4"))
MAX_HOSTS = int(os.environ.get("CVE_RESEARCH_MAX_HOSTS", "40"))
TIMEOUT = int(os.environ.get("CVE_RESEARCH_TIMEOUT", "420"))

SCHEMA = json.dumps({
    "type": "object", "additionalProperties": False,
    "required": ["detectable", "reason", "confidence", "sources"],
    "properties": {
        "detectable": {"type": "boolean"},
        "reason": {"type": "string"},
        "confidence": {"type": "number", "minimum": 0, "maximum": 1},
        "sources": {"type": "array", "items": {"type": "string"}},
        "proof_type": {"type": "string", "enum": ["version-in-range", "response-signature",
                                                   "oob-callback", "harmless-file-read"]},
        "requests": {"type": "array", "maxItems": 3, "items": {
            "type": "object", "additionalProperties": False,
            "required": ["method", "path", "matchers"],
            "properties": {
                "method": {"type": "string", "enum": ["GET", "HEAD"]},
                "path": {"type": "string"},
                "headers": {"type": "object", "additionalProperties": {"type": "string"}},
                "matchers": {"type": "array", "minItems": 2, "maxItems": 5, "items": {
                    "type": "object", "additionalProperties": False, "required": ["type"],
                    "properties": {
                        "type": {"type": "string", "enum": ["word", "regex", "status", "dsl"]},
                        "part": {"type": "string", "enum": ["body", "header", "all", "interactsh_protocol"]},
                        "words": {"type": "array", "items": {"type": "string"}},
                        "regex": {"type": "array", "items": {"type": "string"}},
                        "status": {"type": "array", "items": {"type": "integer"}},
                        "dsl": {"type": "array", "items": {"type": "string"}},
                        "condition": {"type": "string", "enum": ["and", "or"]},
                        "negative": {"type": "boolean"}}}}}}},
    }})

PROMPT = """You are building a SAFE, deterministic, unauthenticated detection for a freshly published
vulnerability, to check assets of authorized bug-bounty programs before public templates exist.

CVE: {cve}
Title: {title}
Product: {product} (vendor {vendor})
Severity: {severity}  CVSS: {cvss}  EPSS: {epss}  CISA KEV: {kev}
Summary: {summary}
Example matched hosts (technology fingerprints only): {hosts}

Research it now with WebSearch and WebFetch: the vendor advisory, the fix commit or patch diff,
and any public write-up or proof of concept. Then decide whether an internet-facing instance can
be checked SAFELY with at most 3 GET/HEAD requests.

Allowed proofs:
- version-in-range: an unauthenticated endpoint or asset reveals the exact version, and the
  version is inside the affected range (express the range with a dsl or regex matcher).
- response-signature: a response that only a vulnerable build returns.
- oob-callback: command or SSRF injection whose only effect is a DNS/HTTP callback to
  {{{{interactsh-url}}}} (match part interactsh_protocol). No other command output.
- harmless-file-read: path traversal reading a harmless world-readable file (/etc/hostname,
  /etc/passwd, win.ini) and matching its known content.
Never: anything that writes, deletes, logs in, brute-forces, reads secrets or keys, touches cloud
metadata, executes code with visible output, or needs authentication.

Every request needs at least TWO matchers that must ALL hold: one that proves the product is
present, one that proves the vulnerable condition. A product fingerprint alone is not a check.
Paths start with "/" and are relative to the base URL. If you cannot build a safe check that
meets these rules, return detectable=false with the reason. Cite the URLs you relied on.
"""


def log(m: str) -> None:
    print(f"[cve-research] {m}", file=sys.stderr, flush=True)


def _ndayrace():
    spec = importlib.util.spec_from_file_location("recon_ndayrace", REPO / "scripts" / "recon_ndayrace.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)  # type: ignore[union-attr]
    return mod


def _date(s: str) -> datetime | None:
    try:
        d = datetime.fromisoformat((s or "").replace("Z", "+00:00"))
    except ValueError:
        return None
    return d if d.tzinfo else d.replace(tzinfo=timezone.utc)


def _truthy(v) -> bool:
    return v is True or str(v).lower() == "true"


def _researched() -> set[str]:
    out: set[str] = set()
    try:
        for line in LEDGER.read_text().splitlines():
            try:
                out.add(json.loads(line)["cve"])
            except (ValueError, KeyError):
                pass
    except OSError:
        pass
    return out


def _record(row: dict) -> None:
    LEDGER.parent.mkdir(parents=True, exist_ok=True)
    with LEDGER.open("a") as f:
        f.write(json.dumps({**row, "at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")}) + "\n")


def candidates() -> list[dict]:
    cutoff = datetime.now(timezone.utc) - timedelta(days=FRESH_DAYS)
    hosts_by_cve: dict[str, list[dict]] = {}
    for line in TARGETS.read_text().splitlines():
        try:
            t = json.loads(line)
        except ValueError:
            continue
        if not (_truthy(t.get("triage_in_scope")) and _truthy(t.get("triage_pays"))) or _truthy(t.get("triage_out_of_scope")):
            continue
        for v in t.get("matched_vulns") or []:
            vid = (v.get("id") if isinstance(v, dict) else str(v)) or ""
            hosts_by_cve.setdefault(vid.upper(), []).append(t)
    done = _researched()
    out = []
    for line in FEED.read_text().splitlines():
        try:
            v = json.loads(line)
        except ValueError:
            continue
        cve = (v.get("id") or "").upper()
        if not cve.startswith("CVE-") or cve in done or _truthy(v.get("template_available")):
            continue
        pub = _date(v.get("published") or "")
        if not pub or pub < cutoff:
            continue
        kev = _truthy(v.get("kev"))
        if (v.get("severity") or "").lower() not in ("critical", "high") and not kev:
            continue
        hosts = hosts_by_cve.get(cve) or []
        if not hosts:
            continue
        v["_hosts"] = hosts
        v["_kev"] = kev
        out.append(v)

    def num(x) -> float:
        try:
            return float(x)
        except (TypeError, ValueError):
            return 0.0
    out.sort(key=lambda v: (not v["_kev"], -num(v.get("cvss")), -num(v.get("epss")), -len(v["_hosts"])))
    return out


def research(v: dict) -> dict | None:
    sample = [f"{h.get('host')} [{', '.join((h.get('tech') or [])[:6])}] status {h.get('status_code')}"
              for h in v["_hosts"][:5]]
    prompt = PROMPT.format(cve=v.get("id"), title=v.get("title") or "", product=v.get("product") or "",
                           vendor=v.get("vendor") or "", severity=v.get("severity") or "",
                           cvss=v.get("cvss") or "", epss=v.get("epss") or "", kev=v["_kev"],
                           summary=(v.get("summary") or "")[:1200], hosts="; ".join(sample))
    try:
        r = subprocess.run([CLAUDE, "-p", prompt, "--model", MODEL, "--tools", "WebSearch WebFetch",
                            "--allowedTools", "WebSearch WebFetch", "--permission-mode", "dontAsk",
                            "--no-session-persistence", "--json-schema", SCHEMA, "--output-format", "json"],
                           capture_output=True, text=True, timeout=TIMEOUT, stdin=subprocess.DEVNULL)
        return json.loads(r.stdout or "{}").get("structured_output")
    except (subprocess.TimeoutExpired, ValueError, OSError) as e:
        log(f"{v.get('id')}: research failed: {str(e)[:120]}")
        return None


def _matcher(m: dict) -> dict | None:
    t = m.get("type")
    out: dict = {"type": t}
    if m.get("part"):
        out["part"] = m["part"]
    key = {"word": "words", "regex": "regex", "status": "status", "dsl": "dsl"}.get(t)
    vals = m.get(key) if key else None
    if not vals:
        return None
    out[key] = vals
    if m.get("condition"):
        out["condition"] = m["condition"]
    if m.get("negative"):
        out["negative"] = True
    return out


def build_template(v: dict, spec: dict) -> Path | None:
    reqs = []
    for rq in spec.get("requests") or []:
        path = rq.get("path") or ""
        if not path.startswith("/") or "\n" in path:
            return None
        matchers = [m for m in (_matcher(x) for x in rq.get("matchers") or []) if m]
        positive = [m for m in matchers if not m.get("negative")]
        if len(positive) < 2:
            return None
        block = {"method": rq["method"], "path": ["{{BaseURL}}" + path],
                 "matchers-condition": "and", "matchers": matchers}
        hdrs = {k: str(val) for k, val in (rq.get("headers") or {}).items()
                if k.lower() not in ("cookie", "authorization", "host", "content-length")}
        if hdrs:
            block["headers"] = hdrs
        reqs.append(block)
    if not reqs:
        return None
    cve = v["id"].upper()
    sev = (v.get("severity") or "high").lower()
    tpl = {
        "id": f"cve-research-{cve.lower()}",
        "info": {
            "name": f"{cve} {(v.get('title') or v.get('product') or '')[:80]} (researched detection)",
            "author": "recon-ctl-cve-research",
            "severity": sev if sev in ("critical", "high", "medium", "low") else "high",
            "description": (f"Generated by tools/cve_research.py before a public template existed. "
                            f"Proof type: {spec.get('proof_type')}. {spec.get('reason', '')[:400]}"),
            "reference": [s for s in spec.get("sources") or [] if s.startswith("http")][:6],
            "tags": f"cve,cve-research,{cve.lower()}",
            "metadata": {"generated-by": "cve_research.py", "confidence": spec.get("confidence")},
        },
        "http": reqs,
    }
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    path = OUT_DIR / f"{cve}.yaml"
    path.write_text(yaml.safe_dump(tpl, sort_keys=False, allow_unicode=True))
    try:
        r = subprocess.run(["nuclei", "-validate", "-t", str(path), "-duc", "-silent"],
                           capture_output=True, text=True, timeout=120, stdin=subprocess.DEVNULL)
        if r.returncode != 0:
            log(f"{cve}: generated template failed nuclei validation: {(r.stderr or r.stdout)[-200:]}")
            path.unlink(missing_ok=True)
            return None
    except (subprocess.TimeoutExpired, OSError):
        path.unlink(missing_ok=True)
        return None
    return path


def programs_for(hosts: list[str]) -> dict[str, str]:
    try:
        r = subprocess.run(["bash", str(SCOPE), "--batch"], input="\n".join(hosts) + "\n",
                           capture_output=True, text=True, timeout=120)
        out = {}
        for line in r.stdout.splitlines():
            row = json.loads(line)
            if row.get("in_scope") and not row.get("out_of_scope") and row.get("pays"):
                out[row["host"]] = row.get("program") or ""
        return out
    except (subprocess.TimeoutExpired, ValueError, OSError):
        return {}


def mint(hit: dict, cve: str, tpl_path: Path, v: dict, spec: dict, program: str) -> int | None:
    sys.path.insert(0, str(REPO))
    from engine import state
    host = (hit.get("host") or hit.get("matched-at") or "").replace("https://", "").replace("http://", "").split("/")[0]
    sev = (v.get("severity") or "high").lower()
    score = {"critical": 20, "high": 17}.get(sev, 12)
    if _truthy(v.get("kev")):
        score = max(score, 19)
    ev = {
        "chain": "fresh CVE without a public template -> researched detection -> template fired -> matched",
        "cve": cve, "template": str(tpl_path), "template_name": f"{cve} researched detection",
        "proof_type": spec.get("proof_type"), "sources": spec.get("sources"),
        "research_confidence": spec.get("confidence"), "severity": sev, "kev": _truthy(v.get("kev")),
        "matched_at": hit.get("matched-at"), "matcher": hit.get("matcher-name"),
        "extracted": hit.get("extracted-results"),
        "impact": f"{cve}: {(v.get('title') or v.get('summary') or '')[:200]}",
        "at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
    }
    conn = state.connect()
    state.init_db(conn)
    fid = state.record_confirmed(conn, host, url=hit.get("matched-at") or f"https://{host}",
                                 program=program or None, signal_class="n-day",
                                 vuln_class=f"{cve}-confirmed", score=score, evidence=ev,
                                 confidence=min(0.9, float(spec.get("confidence") or 0.6)))
    conn.close()
    return fid


def main() -> int:
    # nuclei reads stdin when it is not a terminal; detach it so a child never swallows the
    # caller's input (it ate the rest of a heredoc during testing).
    devnull = os.open(os.devnull, os.O_RDONLY)
    os.dup2(devnull, 0)
    if (BASE / "state" / "vpn_down").exists():
        log("vpn_down: refusing (fail-closed)")
        return 2
    if not FEED.exists() or not TARGETS.exists():
        log("vuln feed not built yet")
        return 0
    nday = _ndayrace()
    cands = candidates()
    log(f"{len(cands)} fresh template-less CVE(s) with matching in-scope paying hosts; researching up to {MAX_PER_RUN}")
    totals = {"researched": 0, "templates": 0, "fired": 0, "matches": 0}
    for v in cands[:MAX_PER_RUN]:
        cve = v["id"].upper()
        totals["researched"] += 1
        spec = research(v)
        if not spec:
            _record({"cve": cve, "outcome": "research-failed"})
            continue
        if not spec.get("detectable"):
            _record({"cve": cve, "outcome": "not-detectable", "reason": spec.get("reason", "")[:300]})
            log(f"{cve}: not safely detectable ({spec.get('reason', '')[:100]})")
            continue
        tpl_path = build_template(v, spec)
        if not tpl_path:
            _record({"cve": cve, "outcome": "template-rejected"})
            log(f"{cve}: spec did not meet the template rules")
            continue
        tpl = nday.parse_template(str(tpl_path))
        if not tpl or not tpl["safe"]:
            reasons = ", ".join((tpl or {}).get("unsafe_reasons") or ["unparseable"])
            _record({"cve": cve, "outcome": "refused-unsafe", "reasons": reasons, "template": str(tpl_path)})
            log(f"{cve}: REFUSED by the template-safety gate ({reasons})")
            continue
        totals["templates"] += 1
        hosts = sorted({h["host"] for h in v["_hosts"] if h.get("host")})
        prog = programs_for(hosts)
        hosts = [h for h in hosts if h in prog][:MAX_HOSTS]
        if not hosts:
            _record({"cve": cve, "outcome": "no-in-scope-hosts", "template": str(tpl_path)})
            continue
        log(f"{cve} [{v.get('severity')}]{' KEV' if v['_kev'] else ''} -> firing researched template at {len(hosts)} host(s)")
        hits = nday.fire(str(tpl_path), hosts)
        totals["fired"] += 1
        fids = []
        for hit in hits:
            host = (hit.get("host") or "").replace("https://", "").replace("http://", "").split("/")[0]
            fid = mint(hit, cve, tpl_path, v, spec, prog.get(host, ""))
            fids.append(fid)
            log(f"    *** MATCH {cve} on {host} -> finding #{fid} (queued for autonomous verify)")
        totals["matches"] += len(fids)
        _record({"cve": cve, "outcome": "fired", "template": str(tpl_path), "hosts": len(hosts),
                 "matches": len(fids), "finding_ids": fids, "proof_type": spec.get("proof_type")})
    log(f"DONE {json.dumps(totals)}")
    print(json.dumps(totals))
    return 0


if __name__ == "__main__":
    sys.exit(main())
