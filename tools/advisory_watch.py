#!/usr/bin/env python3
"""advisory_watch: start the n-day race from the ADVISORY, not the CVE record.

WHY (Researcher handoff 2026-12-18, item 3; Fastly's 2026 threat report): exploitation probing
started 40 minutes after technical details on one Atlassian bug, within 3 hours of the Next.js
PoC, and before the vendor advisory in 2 of 6 cases; CVE records lagged vendor advisories by up
to a week. cve_research raced from vuln_feed.jsonl, i.e. CVE records, so it started last.

Every 15 minutes (daemon lane advisory-watch), three sources, newest first:
  1. GitHub reviewed advisories (critical + high), INCLUDING the ones with no CVE yet; package
     names count toward the product match.
  2. Vendor advisory feeds for products on our estate (each URL checked by hand 2026-12-18).
  3. New public PoC repositories (GitHub search, repos created in the last 3 days with a CVE id
     in the name). Recorded as a URL only: nothing is cloned, downloaded or run.
Each advisory gets the time we FIRST saw it, its CVEs, and the technology signals it names
(engine/tech_aliases.py, the same list the CVE feed uses). Signals map to our in-scope paying
hosts through vuln/vuln_targets.jsonl. Advisories with hosts are what cve_research takes FIRST;
when its check fires, engine/race_timing.py logs the hours from publication to first check.

This lane sends nothing to a target: GitHub and vendor sites only.

Store: ~/recon/vuln/advisories.jsonl (rewritten each run, last KEEP_DAYS days)
CLI:   advisory_watch.py run | list [--hours N] | timing [days]
"""
from __future__ import annotations

import email.utils
import hashlib
import json
import os
import re
import sys
import time
import urllib.error
import urllib.request
import xml.etree.ElementTree as ET
from datetime import datetime, timedelta, timezone
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO))
from engine.tech_aliases import signals_for, signals_for_packages  # noqa: E402

BASE = Path(os.environ.get("BASE_DIR", os.path.expanduser("~/recon")))
VULN = BASE / "vuln"
STORE = VULN / "advisories.jsonl"
TARGETS = VULN / "vuln_targets.jsonl"
FEED = VULN / "vuln_feed.jsonl"
KILL = BASE / "state" / "kill" / "v2_advisory_watch"
KEEP_DAYS = int(os.environ.get("ADV_KEEP_DAYS", "30"))
POC_DAYS = int(os.environ.get("ADV_POC_DAYS", "3"))
UA = "recon-ctl advisory-watch (security research; contact via program platform)"

CVE_RX = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.I)
SEV_RX = re.compile(r"\b(critical|high|medium|moderate|low)\b", re.I)

GHSA = ("https://api.github.com/advisories?type=reviewed&per_page=100&sort=published"
        "&direction=desc&severity={sev}")
POC_SEARCH = ("https://api.github.com/search/repositories?q=CVE+in:name+created:%3E%3D{since}"
              "&sort=updated&order=desc&per_page=100")

# (name, url, signal for every item or None to match the text, title must match or None)
VENDOR_FEEDS = [
    ("gitlab", "https://docs.gitlab.com/releases/patch-releases.xml", "tech:gitlab", None),
    ("fortinet", "https://filestore.fortinet.com/fortiguard/rss/ir.xml", "tech:fortinet", None),
    ("grafana", "https://grafana.com/security/security-advisories/index.xml", "tech:grafana", None),
    ("jenkins", "https://www.jenkins.io/security/advisories/rss.xml", "tech:jenkins", None),
    ("spring", "https://spring.io/security.atom", "tech:spring-actuator", None),
    ("paloalto", "https://security.paloaltonetworks.com/rss.xml", "tech:paloalto", None),
    ("drupal", "https://classic.drupal.org/security/rss.xml", "tech:drupal", None),
    ("wordpress", "https://wordpress.org/news/category/security/feed/", "tech:wordpress", None),
    ("django", "https://www.djangoproject.com/rss/weblog/", "tech:django-debug", re.compile(r"secur", re.I)),
    ("rails", "https://rubyonrails.org/feed.xml", "tech:rails", re.compile(r"secur|CVE-", re.I)),
    ("msrc", "https://api.msrc.microsoft.com/update-guide/rss", None, None),
]


def log(m: str) -> None:
    print(f"[{datetime.now(timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')} ADVISORY] {m}", file=sys.stderr, flush=True)


def now() -> datetime:
    return datetime.now(timezone.utc)


def iso(d: datetime | None) -> str | None:
    return d.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ") if d else None


def parse_date(s: str | None) -> datetime | None:
    if not s:
        return None
    s = s.strip()
    try:
        d = email.utils.parsedate_to_datetime(s)
    except (TypeError, ValueError, IndexError):
        try:
            d = datetime.fromisoformat(s.replace("Z", "+00:00"))
        except ValueError:
            return None
    return d if d.tzinfo else d.replace(tzinfo=timezone.utc)


def get(url: str, accept: str = "*/*", timeout: int = 40) -> bytes | None:
    hdr = {"User-Agent": UA, "Accept": accept}
    if "api.github.com" in url and os.environ.get("GITHUB_TOKEN"):
        hdr["Authorization"] = f"Bearer {os.environ['GITHUB_TOKEN']}"
    try:
        with urllib.request.urlopen(urllib.request.Request(url, headers=hdr), timeout=timeout) as r:
            return r.read(20_000_000)
    except (urllib.error.URLError, TimeoutError, OSError) as e:
        if "Tunnel connection failed: 403" in str(e):
            # the site is itself a bounty target the egress policy does not allow right now
            # (outside focus): the proxy decides, this lane does not go around it
            log(f"skipped {url[:90]}: refused by the egress policy (in-scope host outside focus)")
        else:
            log(f"fetch failed {url[:90]}: {str(e)[:100]}")
        return None


def strip_html(s: str) -> str:
    return re.sub(r"\s+", " ", re.sub(r"<[^>]+>", " ", s or "")).strip()


def adv_id(source: str, key: str) -> str:
    return f"ADV-{source.upper()}-{hashlib.sha1(key.encode()).hexdigest()[:10].upper()}"


# ------------------------------------------------------------------------------- sources
def ghsa() -> list[dict]:
    out = []
    for sev in ("critical", "high"):
        raw = get(GHSA.format(sev=sev), "application/vnd.github+json")
        try:
            items = json.loads(raw or b"[]")
        except ValueError:
            items = []
        for a in items if isinstance(items, list) else []:
            if a.get("withdrawn_at") or (a.get("summary") or "").startswith("Duplicate Advisory"):
                continue
            pkgs = [f"{(v.get('package') or {}).get('ecosystem', '')}:{(v.get('package') or {}).get('name', '')}"
                    for v in a.get("vulnerabilities") or [] if v.get("package")]
            refs =[r for r in a.get("references") or [] if isinstance(r, str)]
            cves = sorted({c.upper() for c in CVE_RX.findall(" ".join([a.get("cve_id") or "", *refs]))})
            text = " ".join([a.get("summary") or "", (a.get("description") or "")[:1500]])
            out.append({
                "id": a.get("ghsa_id"), "kind": "ghsa", "source": "github-advisory",
                "title": (a.get("summary") or "")[:200], "summary": strip_html(a.get("description") or "")[:700],
                "url": a.get("html_url"), "published": a.get("published_at"), "cves": cves,
                "severity": (a.get("severity") or "").lower(), "packages": pkgs[:10],
                # the vulnerable package decides the product; prose only when no package is named
                "signals": signals_for_packages(pkgs) if pkgs else signals_for(text),
                "poc_urls": [r for r in refs if re.search(r"poc|exploit|proof-of-concept|exploit-db", r, re.I)][:5],
            })
    return [a for a in out if a.get("id")]


def vendor(name: str, url: str, signal: str | None, title_rx) -> list[dict]:
    raw = get(url, "application/rss+xml, application/atom+xml, application/xml, text/xml")
    if not raw:
        return []
    try:
        root = ET.fromstring(raw)
    except ET.ParseError as e:
        log(f"{name}: unparseable feed ({e})")
        return []
    cut = now() - timedelta(days=KEEP_DAYS)
    out = []
    for el in root.iter():
        tag = el.tag.split("}")[-1]
        if tag not in ("item", "entry"):
            continue
        f = {c.tag.split("}")[-1]: c for c in el}
        title = strip_html((f.get("title").text if f.get("title") is not None else "") or "")
        link = ""
        if f.get("link") is not None:
            link = f["link"].get("href") or (f["link"].text or "")
        body = ""
        for k in ("description", "summary", "content", "encoded"):
            if f.get(k) is not None and (f[k].text or ""):
                body = strip_html(f[k].text)
                break
        when = None
        for k in ("pubDate", "published", "updated", "date"):
            if f.get(k) is not None and f[k].text:
                when = parse_date(f[k].text)
                if when:
                    break
        if not when or when < cut or not title:
            continue
        if title_rx and not title_rx.search(title + " " + body[:300]):
            continue
        text = f"{title} {body[:1500]}"
        sigs = [signal] if signal else signals_for(text)
        if not sigs:
            continue  # a product we do not run (most of MSRC)
        sev = SEV_RX.search(title) or SEV_RX.search(body[:400])
        out.append({
            "id": adv_id(name, link or title), "kind": "vendor", "source": name, "title": title[:200],
            "summary": body[:700], "url": link, "published": iso(when),
            "cves": sorted({c.upper() for c in CVE_RX.findall(text)}),
            "severity": (sev.group(1).lower().replace("moderate", "medium") if sev else ""),
            "signals": sigs, "poc_urls": [],
        })
    return out


def poc_repos() -> dict[str, list[str]]:
    """CVE -> new PoC repo URLs. Name and URL only; repos are never cloned or run."""
    since = (now() - timedelta(days=POC_DAYS)).strftime("%Y-%m-%d")
    raw = get(POC_SEARCH.format(since=since), "application/vnd.github+json")
    try:
        items = (json.loads(raw or b"{}") or {}).get("items") or []
    except ValueError:
        items = []
    out: dict[str, list[str]] = {}
    for r in items:
        for c in CVE_RX.findall(f"{r.get('full_name', '')} {r.get('description') or ''}"):
            out.setdefault(c.upper(), []).append(r.get("html_url"))
    return out


# ------------------------------------------------------------------------------- matching
def host_map() -> dict[str, list[str]]:
    """signal -> in-scope, paying, not-out-of-scope hosts (from the feed's own matching)."""
    out: dict[str, set] = {}
    try:
        for line in TARGETS.read_text().splitlines():
            try:
                t = json.loads(line)
            except ValueError:
                continue
            ok = str(t.get("triage_in_scope")).lower() == "true" and str(t.get("triage_pays")).lower() == "true" \
                and str(t.get("triage_out_of_scope")).lower() != "true"
            if ok and t.get("matched_signal") and t.get("host"):
                out.setdefault(t["matched_signal"], set()).add(t["host"])
    except OSError:
        pass
    return {k: sorted(v) for k, v in out.items()}


def feed_records(cves: set[str]) -> dict[str, dict]:
    out: dict[str, dict] = {}
    if not cves:
        return out
    try:
        with FEED.open() as fh:
            for line in fh:
                if "CVE-" not in line or not any(c in line for c in cves):
                    continue
                v = json.loads(line)
                if (v.get("id") or "").upper() in cves:
                    out[v["id"].upper()] = v
    except (OSError, ValueError):
        pass
    return out


def load() -> dict[str, dict]:
    out = {}
    try:
        for line in STORE.read_text().splitlines():
            try:
                a = json.loads(line)
                out[a["id"]] = a
            except (ValueError, KeyError):
                pass
    except OSError:
        pass
    return out


def run() -> dict:
    if KILL.exists():
        log("killswitch v2_advisory_watch set: skipping")
        return {}
    t0 = time.time()
    store = load()
    seen_at = iso(now())
    fresh: list[dict] = []
    try:
        fresh += ghsa()
    except Exception as e:  # noqa: BLE001  one bad source never stops the others
        log(f"ghsa failed: {e}")
    for name, url, sig, rx in VENDOR_FEEDS:
        try:
            fresh += vendor(name, url, sig, rx)
        except Exception as e:  # noqa: BLE001
            log(f"{name} failed: {e}")
    pocs = {}
    try:
        pocs = poc_repos()
    except Exception as e:  # noqa: BLE001
        log(f"poc search failed: {e}")

    hosts = host_map()
    new = 0
    for a in fresh:
        old = store.get(a["id"])
        a["first_seen"] = (old or {}).get("first_seen") or seen_at
        new += 0 if old else 1
        store[a["id"]] = {**(old or {}), **a}

    # PoC repos: attach to an advisory that names the CVE, else start a record from the CVE feed.
    by_cve: dict[str, list[str]] = {}
    for k, a in store.items():
        for c in a.get("cves") or []:
            by_cve.setdefault(c, []).append(k)
    orphans = {c for c in pocs if c not in by_cve and c not in store}
    feed = feed_records(orphans)
    for c, urls in pocs.items():
        keys = by_cve.get(c) or ([c] if c in store else [])
        if not keys and c in feed:
            v = feed[c]
            store[c] = {"id": c, "kind": "poc", "source": "github-poc", "title": (v.get("title") or "")[:200],
                        "summary": (v.get("summary") or "")[:700], "url": urls[0], "published": v.get("published"),
                        "cves": [c], "severity": (v.get("severity") or "").lower(),
                        "signals": v.get("match_signals") or signals_for(" ".join([v.get("product") or "", v.get("title") or "", v.get("summary") or ""])),
                        "poc_urls": [], "first_seen": seen_at}
            keys = [c]
            new += 1
        for k in keys:
            a = store[k]
            known = set(a.get("poc_urls") or [])
            add = [u for u in urls if u and u not in known]
            if add:
                a["poc_urls"] = (a.get("poc_urls") or []) + add[:5]
                a["poc_first_seen"] = a.get("poc_first_seen") or seen_at

    cut = now() - timedelta(days=KEEP_DAYS)
    kept, matched = [], 0
    for a in store.values():
        if (parse_date(a.get("first_seen")) or now()) < cut:
            continue
        hs = sorted({h for s in a.get("signals") or [] for h in hosts.get(s, [])})
        a["hosts_n"] = len(hs)
        a["hosts"] = hs[:60]
        a["poc_public"] = bool(a.get("poc_urls"))
        matched += 1 if hs else 0
        kept.append(a)
    kept.sort(key=lambda a: a.get("first_seen") or "", reverse=True)
    VULN.mkdir(parents=True, exist_ok=True)
    tmp = STORE.with_suffix(".tmp")
    tmp.write_text("".join(json.dumps(a) + "\n" for a in kept))
    tmp.replace(STORE)
    res = {"advisories": len(kept), "new": new, "matched_to_hosts": matched,
           "poc_cves": len(pocs), "secs": round(time.time() - t0, 1)}
    log(f"done · {len(kept)} advisories kept · {new} new · {matched} on our hosts · {len(pocs)} CVE(s) with fresh PoC repos")
    return res


def main(argv: list[str]) -> int:
    cmd = argv[0] if argv else "run"
    if cmd == "run":
        print(json.dumps(run()))
        return 0
    if cmd == "list":
        hours = int(argv[argv.index("--hours") + 1]) if "--hours" in argv else 72
        cut = now() - timedelta(hours=hours)
        for a in load().values():
            if (parse_date(a.get("first_seen")) or cut) >= cut and a.get("hosts_n"):
                print(json.dumps({k: a.get(k) for k in ("id", "source", "severity", "cves", "signals", "hosts_n",
                                                         "poc_public", "published", "first_seen", "title")}))
        return 0
    if cmd == "timing":
        from engine import race_timing
        print(json.dumps(race_timing.stats(int(argv[1]) if len(argv) > 1 else 30), indent=1))
        return 0
    print(__doc__)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
