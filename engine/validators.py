#!/usr/bin/env python3
"""Deterministic validators: a finding may be judged `real` only when the validator for its class
passes on the evidence the lane stored. No model and no network: the evidence either proves the
primitive or it does not.

WHY (Researcher handoff 2026-12-18, item 2): of 331 judged findings 328 were false positives, and
every one of them was decided by a model reading prose. The professional systems (XBOW, the
2025-2026 hackbots) let a model PROPOSE and a deterministic check CONFIRM. Here:

    check(finding) -> ("pass" | "fail" | "none", why)

    pass  the stored evidence demonstrates the class's primitive (recovered credential or personal
          data, a claimable resource, an executed payload, a differential, an issued credential)
    fail  the evidence positively shows it is not one: discovery without impact, a scan artifact,
          an error string parsed as data, a third-party repo, a shared tenant
    none  no validator for this class or shape: never `real` on its own, a human decides

Wired in two places, so no path can skip it:
  * engine/state.record_ai_verdict: `real` without a pass is written as needs-human.
  * engine/verify_findings: a fail is recorded as fp before any model is paid to read it.

`must_reject` / `must_pass` fixtures (engine/validator_fixtures.json) run in recon-audit, so a
validator that starts letting a known FP shape through, or starts refusing a lane's real shape,
is caught as a HIGH.

CLI:
  validators.py check <finding-id>       one finding from findings.db
  validators.py fixtures                 run the fixture suite (exit 1 on any miss)
  validators.py history                  what the validators say about every judged finding
"""
from __future__ import annotations

import json
import os
import re
import sys
from pathlib import Path
from typing import Callable

PASS, FAIL, NONE = "pass", "fail", "none"
Result = tuple[str, str]

HERE = Path(__file__).resolve().parent
FIXTURES = HERE / "validator_fixtures.json"

TENANT = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\.", re.I)
DOMAIN = re.compile(r"^(?=.{4,253}$)([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}\.?$", re.I)
# Credential kinds that are public by design or need a human to judge their restrictions.
SOFT_KINDS = {"google-api-key"}


def _ev(f: dict) -> dict:
    ev = f.get("evidence")
    if isinstance(ev, str):
        try:
            ev = json.loads(ev or "{}")
        except ValueError:
            return {}
    return ev if isinstance(ev, dict) else {}


def _status(x) -> int:
    try:
        return int(x or 0)
    except (TypeError, ValueError):
        return 0


def _impact(ev: dict) -> Result:
    """Recovered credentials or personal data, as engine/impact.py records them."""
    creds = ev.get("credentials_redacted") or ev.get("secrets") or []
    kinds = {c.get("kind") for c in creds if isinstance(c, dict) and c.get("kind")}
    pii = ev.get("personal_data") or {}
    if kinds - SOFT_KINDS:
        return PASS, "recovered credential(s): " + ", ".join(sorted(kinds))
    if isinstance(pii, dict) and pii.get("is_pii") and _status(pii.get("records")) >= 1:
        return PASS, f"recovered personal data: ~{pii.get('records')} record(s) ({', '.join(pii.get('kinds') or [])})"
    if kinds:
        return NONE, "only key kinds that can be public by design (" + ", ".join(sorted(kinds)) + "); a human checks restrictions"
    return FAIL, "no recovered credential or personal data in the evidence: an endpoint that answers is discovery, not a finding"


# ------------------------------------------------------------------------------- per class
def v_portscan(ev: dict, f: dict) -> Result:
    ports = ev.get("open_ports") or []
    if len(ports) > 6:
        return FAIL, f"{len(ports)} ports 'open' on one host is a scan artifact (CDN or tarpit ACKs every port)"
    if not ev.get("service_evidence"):
        return FAIL, "port number alone: no protocol was spoken, so nothing shows unauthenticated access"
    return NONE, "service evidence present; the unauth-service lane is the validated path"


def v_unauth_service(ev: dict, f: dict) -> Result:
    svcs = [s for s in (ev.get("services") or []) if isinstance(s, dict) and s.get("authed") is False]
    if svcs:
        return PASS, "protocol spoken, unauthenticated access confirmed: " + ", ".join(sorted({s.get("service", "?") for s in svcs}))
    return FAIL, "no service answered unauthenticated"


def v_data_exposure(ev: dict, f: dict) -> Result:
    if ev.get("credentials_redacted") or ev.get("personal_data"):
        return _impact(ev)
    red = ev.get("redacted") or {}
    if _status(red.get("hardcoded_key_count")) or _status(red.get("jwt_count")):
        return NONE, "regex counts of key/JWT shapes, nothing recovered and verified; a human reads the body"
    return FAIL, ("regex field/phone/email counts only (no recovered secret, no personal-data verdict): "
                  "phone counts misfire on versions, MACs and timestamps")


def v_takeover(ev: dict, f: dict) -> Result:
    if ev.get("verdict") == "claimable" or ev.get("confirmation_route") or "claimable" in str(ev.get("chain", "")):
        return PASS, f"claimable resource confirmed via {ev.get('confirmation_route') or ev.get('route') or 'the lane'}"
    return FAIL, "HTTP fingerprint or CNAME only: the target was never shown NXDOMAIN and unclaimed"


def v_dangling_ns(ev: dict, f: dict) -> Result:
    ns, apex = str(ev.get("dangling_ns") or ""), str(ev.get("registrable_apex") or "")
    if not DOMAIN.match(ns) or not DOMAIN.match(apex):
        return FAIL, f"nameserver/apex is not a hostname ({ns[:40]!r}): a resolver error was parsed as data"
    if "nxdomain" not in str(ev.get("reason", "")).lower():
        return NONE, "delegation looks dangling but NXDOMAIN of the apex is not recorded"
    return PASS, f"NS {ns} sits under {apex}, NXDOMAIN on more than one resolver (registrable)"


def v_data_leak(ev: dict, f: dict) -> Result:
    if ev.get("chain"):
        return _impact(ev)
    if "thirdparty" in (f.get("vuln_class") or "") or ev.get("ownership") not in ("owned",):
        return FAIL, f"secret lives in {ev.get('repo') or 'a repo'} not shown to be owned by the program (third party or unproven)"
    if ev.get("verified") is not True:
        return FAIL, "secret not live-verified"
    return PASS, f"live-verified {ev.get('detector')} in program-owned repo {ev.get('repo')}"


def v_graphql(ev: dict, f: dict) -> Result:
    ex = ev.get("executed") or []
    for h in ex:
        if not isinstance(h, dict):
            continue
        pii, creds = h.get("personal_data") or {}, h.get("credentials") or []
        if creds or (isinstance(pii, dict) and pii.get("is_pii")):
            return PASS, f"unauthenticated query {h.get('field')} returned " + ("credentials" if creds else "personal data")
    if ex:
        return FAIL, "queries executed but returned no personal data or credentials"
    return FAIL, "introspection / schema only: on by default in most servers and the most duplicated GraphQL report"


def v_ai_hunter(ev: dict, f: dict) -> Result:
    gate = ev.get("impact_gate")
    if isinstance(gate, dict):
        if gate.get("mint") and _status(gate.get("score")) > 0:
            return PASS, f"probe response carried impact: {gate.get('impact') or ev.get('impact')}"
        return FAIL, "impact gate found nothing recoverable in the probe response"
    return FAIL, "model hypothesis with no impact gate on a probe response: a lead, never a finding"


def v_nosqli(ev: dict, f: dict) -> Result:
    if ev.get("true_branch") and ev.get("false_branch"):
        t, fl = ev["true_branch"], ev["false_branch"]
        if 200 <= _status(t.get("status")) < 300 and 200 <= _status(fl.get("status")) < 300 and t.get("len") != fl.get("len"):
            return PASS, "opposite operators on the same value give different 2xx results"
    return FAIL, ("a 4xx-to-2xx flip on one operator is an error page versus a page, not query semantics: "
                  "needs two opposite operators, both 2xx, differing")


def v_auth_bypass(ev: dict, f: dict) -> Result:
    paths = [p for p in (ev.get("paths") or []) if isinstance(p, dict)]
    good = [p for p in paths if _status(p.get("baseline_code")) in (401, 403) and 200 <= _status(p.get("code")) < 300
            and p.get("differs_from_root") is True]
    if good:
        return PASS, f"{good[0].get('path')} blocked ({good[0].get('baseline_code')}) and reachable via {good[0].get('technique')}"
    return FAIL, "a 200 on a variant path without the blocked baseline and a body unlike the SPA shell proves nothing"


def v_xss(ev: dict, f: dict) -> Result:
    if ev.get("probe") == "browser-xss" and (ev.get("payload") or ev.get("poc_url")):
        return PASS, f"payload executed in headless Chromium ({ev.get('context') or 'context n/a'})"
    if ev.get("probe") == "interactsh-blindxss":
        if ev.get("correlation_token") and (ev.get("injected_host") or "").lower() == (f.get("host") or "").lower():
            return PASS, "blind payload planted only in this host called back with its token"
        return NONE, "blind callback not correlated to this host"
    return FAIL, "reflection without recorded execution"


def v_sqli(ev: dict, f: dict) -> Result:
    if ev.get("probe") == "sqlmap" and (ev.get("dbms") or ev.get("evidence")):
        return PASS, f"sqlmap confirmed injection ({ev.get('dbms') or 'dbms n/a'})"
    if ev.get("context") == "sqli-error-diff" and ev.get("evidence"):
        return PASS, f"DB error on ' and not on '' ({ev.get('evidence')})"
    return FAIL, "no injection differential recorded"


def v_param(context: str, what: str) -> Callable[[dict, dict], Result]:
    def v(ev: dict, f: dict) -> Result:
        if ev.get("context") == context and ev.get("evidence"):
            return PASS, f"{what}: {ev.get('evidence')}"
        return FAIL, f"no {what} recorded"
    return v


def v_ssrf(ev: dict, f: dict) -> Result:
    if ev.get("attribution") in ("exact", "same-/24"):
        return PASS, f"{ev.get('callback_protocol')} callback from {ev.get('callback_remote_ip')} ({ev.get('attribution')} to target)"
    return NONE, "callback not attributed to the target (link unfurler, WAF prefetch or crawler possible)"


def v_cognito(ev: dict, f: dict) -> Result:
    if str(ev.get("access_key_id", "")).startswith(("ASIA", "AKIA")) and ev.get("verdict") in ("issued", None):
        return PASS, "AWS credentials issued to an unauthenticated identity"
    return FAIL, "no credentials issued"


def v_bucket(ev: dict, f: dict) -> Result:
    if ev.get("access") in ("public-write", "write-acl", "full-control"):
        return PASS, f"{ev.get('access')} on {ev.get('bucket')}"
    if ev.get("chain"):
        if not ev.get("provenance"):
            return FAIL, "bucket name match without target provenance (the S3 namespace is global)"
        return _impact(ev)
    return FAIL, "readable bucket without write access or recovered content"


def v_wcd_purge(ev: dict, f: dict) -> Result:
    if re.search(r"HTTP (200|204)\b", str(ev.get("evidence", ""))):
        return PASS, "unauthenticated PURGE accepted"
    return FAIL, "PURGE not accepted"


def v_authdiff(ev: dict, f: dict) -> Result:
    a, u = ev.get("authenticated") or {}, ev.get("unauthenticated") or {}
    if not (200 <= _status(u.get("status")) < 300) or _status(u.get("len")) <= 0:
        return FAIL, "unauthenticated side did not get the content"
    la, lu = _status(a.get("len")), _status(u.get("len"))
    if la and abs(la - lu) / max(la, lu) <= 0.1 and (a.get("body_head") or "")[:200] == (u.get("body_head") or "")[:200]:
        return PASS, "unauthenticated response matches the authenticated one"
    return FAIL, "unauthenticated response differs from the authenticated one (likely a login or shell page)"


def v_swap(ev: dict, f: dict) -> Result:
    a, b, base = ev.get("account_a") or {}, ev.get("account_b_replay") or {}, ev.get("account_b_own_baseline")
    if not (200 <= _status(b.get("status")) < 300) or _status(b.get("len")) <= 0:
        return FAIL, "account B was refused or got nothing"
    if (a.get("body_head") or "")[:300] != (b.get("body_head") or "")[:300]:
        return FAIL, "account B's response is not account A's object"
    if base and (base.get("body_head") or "")[:300] == (b.get("body_head") or "")[:300]:
        return FAIL, "account B got the same body as its own baseline (endpoint is not object-scoped)"
    return PASS, "account B received account A's object, different from B's own"


def v_jwt(ev: dict, f: dict) -> Result:
    if ev.get("secret_redacted") and str(ev.get("alg", "")).upper().startswith("HS"):
        return PASS, f"{ev.get('alg')} signing secret cracked offline"
    return FAIL, "no signing secret recovered"


def v_claimable(key: str) -> Callable[[dict, dict], Result]:
    def v(ev: dict, f: dict) -> Result:
        if ev.get(key):
            return PASS, f"{key.replace('_', ' ')}: {', '.join(map(str, ev[key][:3]))}"
        return FAIL, f"no {key.replace('_', ' ')}"
    return v


def v_nday(ev: dict, f: dict) -> Result:
    if ev.get("template") and ev.get("matched_at"):
        return PASS, f"template {ev.get('template')} matched {ev.get('matched_at')} (re-fired by the verifier)"
    return FAIL, "no template match recorded"


def v_v4(ev: dict, f: dict) -> Result:
    if ev.get("flow_id") and str(ev.get("oracle", "")).startswith("recorded response holds"):
        return PASS, ev["oracle"]
    return FAIL, "no oracle held on proxy-recorded traffic"


def v_impact(ev: dict, f: dict) -> Result:
    return _impact(ev)


REGISTRY: dict[str, Callable[[dict, dict], Result]] = {
    "portscan": v_portscan,
    "unauth-service": v_unauth_service,
    "unauth-data-exposure": v_data_exposure,
    "exposed-actuator": v_impact,
    "actuator-chain": v_impact,
    "panel-chain": v_impact,
    "mobile-app": v_impact,
    "firebase": v_impact,
    "exposure": v_impact,
    "info-disclosure": v_impact,
    "takeover": v_takeover,
    "takeover-dangling-ns": v_dangling_ns,
    "data-leak": v_data_leak,
    "graphql": v_graphql,
    "ai-hunter": v_ai_hunter,
    "nosqli": v_nosqli,
    "auth-bypass": v_auth_bypass,
    "xss": v_xss,
    "blind-xss": v_xss,
    "sqli": v_sqli,
    "ssti": v_param("ssti-eval", "template evaluated our arithmetic"),
    "redirect": v_param("open-redirect", "Location header pointed at our canary"),
    "ssrf-oob": v_ssrf,
    "cognito-unauth": v_cognito,
    "bucket-exposure": v_bucket,
    "wcd-purge": v_wcd_purge,
    "authdiff": v_authdiff,
    "authz-swap": v_swap,
    "jwt": v_jwt,
    "depconf": v_claimable("claimable_packages"),
    "dangling-script": v_claimable("claimable_origins"),
    "n-day": v_nday,
}


def lane_of(signal_class: str | None) -> str:
    sc = (signal_class or "").split(":")[0]
    return "v4" if sc.startswith("v4-") else sc


def check(f: dict) -> Result:
    """Validate one finding row (needs host, signal_class, vuln_class, evidence)."""
    ev = _ev(f)
    if not ev:
        return FAIL, "no evidence stored: nothing proves the claim"
    host = (f.get("host") or "").lower()
    if TENANT.match(host):
        return FAIL, "shared multi-tenant host (UUID label): another customer's instance, never ours to test"
    lane = lane_of(f.get("signal_class"))
    fn = v_v4 if lane == "v4" else REGISTRY.get(lane)
    if fn is None:
        return NONE, f"no validator for class {lane or '?'}"
    try:
        return fn(ev, f)
    except Exception as e:  # noqa: BLE001  a validator bug must never let a finding through
        return NONE, f"validator error ({type(e).__name__}): a human decides"


# ------------------------------------------------------------------------------- CLI
def _conn():
    sys.path.insert(0, str(HERE.parent))
    from engine import state
    c = state.connect()
    return c


def fixtures() -> dict:
    data = json.loads(FIXTURES.read_text())
    miss = []
    for want, rows in (("reject", data["must_reject"]), ("pass", data["must_pass"])):
        for row in rows:
            got, why = check(row)
            ok = got == FAIL if want == "reject" else got == PASS
            if not ok:
                miss.append({"name": row.get("name"), "want": want, "got": got, "why": why})
    return {"must_reject": len(data["must_reject"]), "must_pass": len(data["must_pass"]), "misses": miss}


def history() -> dict:
    c = _conn()
    rows = c.execute("SELECT id,host,signal_class,vuln_class,evidence,ai_verdict FROM findings "
                     "WHERE ai_verdict IN ('fp','real')").fetchall()
    out = {"fp": {PASS: 0, FAIL: 0, NONE: 0}, "real": {PASS: 0, FAIL: 0, NONE: 0}, "fp_not_rejected": [], "real_detail": []}
    for r in rows:
        r = dict(r)
        got, why = check(r)
        out[r["ai_verdict"]][got] += 1
        if r["ai_verdict"] == "fp" and got != FAIL:
            out["fp_not_rejected"].append({"id": r["id"], "class": lane_of(r["signal_class"]), "got": got, "why": why[:140]})
        if r["ai_verdict"] == "real":
            out["real_detail"].append({"id": r["id"], "class": lane_of(r["signal_class"]), "got": got, "why": why[:140]})
    return out


def main(argv: list[str]) -> int:
    cmd = argv[0] if argv else "fixtures"
    if cmd == "check" and len(argv) > 1:
        r = _conn().execute("SELECT * FROM findings WHERE id=?", (int(argv[1]),)).fetchone()
        if not r:
            print(json.dumps({"error": "no such finding"}))
            return 1
        got, why = check(dict(r))
        print(json.dumps({"id": int(argv[1]), "validator": got, "why": why}))
        return 0
    if cmd == "fixtures":
        res = fixtures()
        print(json.dumps(res, indent=1))
        return 1 if res["misses"] else 0
    if cmd == "history":
        print(json.dumps(history(), indent=1))
        return 0
    print(__doc__)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
