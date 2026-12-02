# Hunt picks from the latest CVEs, filtered for dups (2026-11-20)

## CVE TO HUNT NEW HOSTS FOR (2026-11-27)

**Pick: CVE-2026-136716, Drupal installer resume takeover (SA-CORE-2026-019, 2026-11-25, exploited).**
Playbook and safe one-request check: `docs/knowledge/tech-drupal.md`.
- Drupal is everywhere on government, education and enterprise scopes (~31,500 internet-facing on
  affected branches per StepSecurity's Shodan count).
- It is state-based, not version-based: version scanners cannot see it and no nuclei template was
  found for it or for Fail2Install on 2026-11-27. Hits are rare but each is a site takeover.
- Safe proof: one GET of /core/install.php; an installer form instead of "already installed" is the
  finding. Stop there.
- Trap: HackerOne treats third-party zero-days within 30 days as case-by-case (window to
  2026-12-25); some YesWeHack programs exclude recent CVEs outright.

Rejected this week:
| CVE | Why not |
|---|---|
| CVE-2026-132165 Drupal Fail2Install (KEV 11-24) | trigger is DB/port exhaustion = DoS; completion reinstalls a live site |
| CVE-2026-132224 Optimizely Web Experimentation (KEV 11-24) | SaaS signup flaw, vendor-fixed 11-17; nothing on customer hosts to find |
| CVE-2026-131914 Idunno.AntiCsrf (KEV 11-24) | no patch and fingerprintable, but proof is .NET deserialization RCE (NEVER list) |
| Mitel MiCollab AWV, 5 CVEs (KEV 11-25) | proof is command injection / file upload RCE; rare on bounty scopes |
| Xen Orchestra, Juniper SSR, Danfoss (KEV 11-25) | admin appliances, rarely in bounty scope |
| NGINX / Apache HTTP/2 (CVE-2026-123633/123007, 119618) | public PoCs crash only = DoS |

## YESWEHACK / INTIGRITI ONLY (2026-11-21; operator dropped Audible: Amazon blocks AI agents)

Measured from each platform's own public API (polite, 1 req/s):
- **YesWeHack, all 50 public bounty programs:** points earned per submitted report, all-time. That is the
  sum of the program's ranking points (5-50 points per ACCEPTED report, tied to the bounty grid) divided by
  total reports, so it already counts dups, N/A and RTFS against the program. Reports this month = live crowd.
- **Intigriti, all 91 paying public programs:** researchers on the leaderboard in the last 90 days vs all
  time, plus hours since anyone last submitted. Intigriti publishes NO submission counts, so a paid
  share cannot be computed; dups earn 1/5 reputation, so the leaderboard also includes dup-only hunters.
  Leads only, not ranked on outcome.

| YWH program | Pts per report | Reports this month | Fit |
|---|---|---|---|
| ATG | 6.68 | 18 | Swedish horse betting, BankID KYC: skip |
| **OVHcloud** | **5.98** | **18** | email-only signup, huge authed API, IDOR / privesc / business logic all qualify |
| Moneybox | 4.93 | 7 | UK KYC: skip |
| Telenor Sweden | 4.88 | 161 | Swedish customer, crowded |
| Sogexia | 4.67 | 8 | French neobank KYC: skip |
| MediaMarktSaturn | 4.44 | 47 | ecommerce |
| OTTO | 4.39 | 37 | German ecommerce, Low EUR 250 |
| Infomaniak | 4.01 | 527 | most crowded; BAC mostly excluded |
| TeamViewer | 3.52 | 45 | best grid on Critical assets (200/1,000/4,000/10,000) |
| BlaBlaCar, Outscale, DataDome, Dana, VFS, Sante Publique | n/a | | hall of fame hidden, cannot score |

**PICK: OVHcloud (YesWeHack).** 2nd-best accepted value per report of all 50 YWH programs and the best
that fits us, with only 18 reports this month (10 in the last 7 days) for a provider that size = low
dup pressure. Scope: api.ovh.com + www.ovh.com (HIGH value: Low EUR 100, Medium 300, High 1,000,
Critical 12,500), *.soyoustart.com LOW. Qualifying: IDOR, horizontal/vertical privesc, auth bypass,
business logic with real impact, SSRF/XXE/LFI, SQLi, XSS. Non-qualifying: user enumeration, rate
limits, session expiry, blind SSRF without impact, info disclosure without impact, self-XSS, low CSRF,
subdomain takeover without full PoC. No scanners generating large traffic; apply YWH hunting UA.
Signup is email-only (OVHcloud docs); identity checks only on some orders, so two owned accounts
are cheap. Some API objects may need a cheap service (domain or small VPS) to exist. Untouched by us:
0 submissions, 2 hosts in ES, no notes.
Runner-up: TeamViewer (YWH), higher payouts, 3.52 pts/report, 45 reports/month.
Intigriti quiet-but-paying leads (unmeasured on outcome): Leapsome (14 paid researchers in 90 days,
5 days since last submission), Exoscale (14, 2 days), Simscale (20), Doccle (6).

## CROSS-PLATFORM VERDICT (2026-11-20; superseded by the section above)

**Question:** which program gives the highest chance of a PAID report with the lowest dup risk, for
this operator (web/API skills, two owned accounts, the recon-ctl pipeline, not console/hardware, not
US-resident-only KYC)?

### How each platform was measured (only what the platform itself publishes)
| Platform | Coverage | Metric | Dup signal inside it? |
|---|---|---|---|
| HackerOne | 207 public bounty programs from the opportunities page; 71 read in detail on their program pages | **paid share** = 90-day bounties paid / average bounty / 90-day reports received. Two estimators: severity-weighted 90-day average, and lifetime $ per resolved report; shown as a range | Yes. Dups, N/A, informative all count against it |
| YesWeHack | all 52 public bounty programs (public API) | **minimum accepted share** = ranked hunters / total reports (each ranked hunter has at least one accepted report, so the true share is higher) + reports this month (crowd) | Partly. Lower bound only, lifetime |
| Intigriti | all 95 paying public programs (public list) | **hours since anyone last submitted** (crowd activity) + bounty range | Crowd only, no outcome data published |
| Bugcrowd | 297 public engagements listed | not measurable: pages show rewarded count + 3-month average payout but no submission count, so no share can be computed; CrowdStream is empty logged out | No |

Method notes: HackerOne program pages were read at human pace (one every 10s+) after a Cloudflare
block on fast reads; the remaining ~120 HackerOne programs are the large crowds (more hackers paid),
which rank worse on dup risk by construction. A paid share above 100% (eero, FloQast) means money paid
in the window covers reports received before it; treat those as "pays a lot, small intake", not a rate.

### HackerOne, measured paid share (90 days), filtered for fit
| Program | Reports 90d | Paid 90d | Paid share | Fit for us |
|---|---|---|---|---|
| **Audible** | 57 | $24,400 | **21-71%** (lifetime $2,074/resolved vs $600 avg bounty) | web `*.audible.*` + apps, free accounts anywhere via `@wearehackerone.com`, two-account authz testing. Signal 1.0 (trial reports below it) |
| Varonis | 103 | $10-15k | ~24-34% | open scope `*.varonis.com/.io`; Signal 0.0; small payouts (Low $133); 6 hosts already dead in our notes |
| Palantir Public | 56 | $19,500 | 14-29% | public infra + cloud only, NOT in our ES (no domain list) = untouched by our pipeline; min $250; slow triage (55% resp. eff.); Signal 1.0; recon-automation hunters active (nagli, m0chan) |
| Capital One | 78 | $15,600 | ~26% | US KYC for most flows |
| KOHO | 97 | $16,168 | ~23% | Canada KYC fintech |
| Robinhood | 178 | $80-85k | 14-18% | US/UK/EU accounts; Bitstamp in scope |
| WisdomTree | 74 | $72,950 | 15-26% | US-only app (state-by-state), no test accounts |
| Visa / Coupang TW / 3CX / Faraday / S-Pankki | 53-582 | | 16-18% | mixed |
| Nintendo | 95 | $57,500 | ~57% | SKIP: Switch/Switch 2 kernel, TrustZone, system processes only (console specialist) |
| Tor Project | 75 | $7,950 | ~21% | SKIP: Tor Browser only |
| Mergify, Coupang, NBA, Neon, Unico, Stripchat, Braze, ... | | | 2-7% | low |
| Agoda, Omarchy, NetScaler, Alsco, Bumba, Blend, Oasis, Coinmate | | $0 | 0% | paid nothing in 90 days |

### YesWeHack, minimum accepted share (lifetime) + crowd this month
| Program | Min. accepted | Reports this month | Rewards | Fit |
|---|---|---|---|---|
| Alasco | >=35% | 2 | EUR 50-1,000 | B2B SaaS, needs company accounts, small payouts |
| Moneybox | >=30% | 7 | EUR 50-2,000 | UK KYC |
| Quebec gov | >=25% | 4 | $50-3,000 | gov services |
| Sogexia | >=22% | 8 | EUR 100-2,000 | neobank KYC |
| Mon Espace Sante | >=20% | 15 | avg EUR 725 | French health ID |
| **OVHcloud** | **>=18%** | **18** | EUR 100 / 300 / 1,000 / 10,000 | api.ovh.com + www.ovh.com, free accounts worldwide, large authed REST API = two-account authz testing; no Signal gate |
| Infomaniak | >=10% | 501 | avg EUR 758 | crowded |

### Intigriti, quietest paying programs (days since anyone submitted)
Tweakers 42d, LivePerson 36d, Belfius 25d (up to EUR 7,500), 12build 25d, Probiller 23d, Nexo 4.5d,
Farfetch 4.3d, Leapsome 4.2d. Quiet = low dup pressure, but Intigriti publishes no outcome data, so
these are leads for a second look, not ranked picks.

### PICK
1. **Audible (HackerOne).** Highest measured paid share of any web program that fits us (21-71%),
   small intake (57 reports in 90 days), Low $200 / Medium $600 / High $2-6k, 95% response efficiency,
   Fast Payment. Free accounts anywhere (`<h1user>@wearehackerone.com`), so two-account authz/IDOR
   testing works, the one class of ours that has not dup'd. Rules: UA `audibleresearcher_<h1user>`,
   scanners max 5 req/s with that UA, self-hosted blind-XSS collector only, OpSec/leaked creds = points
   only, user enumeration / hardcoded API keys / cert pinning excluded. Check: our H1 Signal (below
   1.0 = trial reports).
2. **OVHcloud (YesWeHack)** if the Signal gate bites: >=18% accepted (lower bound), only 18 reports this
   month, free accounts, big authed API, no Signal requirement.
3. **Palantir Public (HackerOne)** for the recon pipeline: 14-29%, untouched by our ES, min $250. It is
   unauth infra (the class that dup'd for us before), so it ranks third.
Keep SEEK alive (3 reports open) in parallel.

Question: given the newest CVEs and published vulns, what should we hunt?
Answer: do not race the CVEs. Use them only where our estate actually runs the tech AND the bug
needs depth the crowd will not put in. Today that leaves almost nothing on the CVE side.

## 1. Fresh CVEs vs our paying estate (ES `recon_alive`, in-scope + pays + not benched)

| CVE / product | What | Our hosts | Verdict |
|---|---|---|---|
| CVE-2026-119618 Apache httpd mod_http2 2.4.55-2.4.70 | race / heap corruption, unauth, HTTP/2 only | ~70 by `Server:` string | SKIP. Public PoC is crash-only = DoS (excluded almost everywhere). Most hits are Amazon Linux / Debian builds that backport fixes, so the version string lies. Every scanner races it. |
| CVE-2026-90436 Apache Axis 1.x (Confluence DC Remote API, N-able N-central) | unsafe reflection in SOAP fault, unauth RCE, KEV 2026-11-18, Metasploit module 11-17 | 14 "confluence" hits, almost all statuspage.io noise | SKIP. Metasploit module out = the crowd owns it. RCE is also on our NEVER list beyond a safe detect. |
| CVE-2026-129448 Apache Roller XML-RPC deser | unauth RCE, exploited | 0 | none |
| CVE-2026-90817 REDCap | RCE, KEV 11-18 | 0 | none |
| LiteLLM (CVE-2026-40217 post-auth; CVE-2026-42208 pre-auth SQLi) | AI gateway | 0 | none |
| CVE-2026-115731 Puppet Enterprise | deser, KEV 11-17 | 0 real | none |
| CVE-2026-123890 vCenter, Synology DSM | auth bypass / RCE | 0 | none |
| CVE-2026-119977 WordPress core update TOCTOU | race during live auto-update only | 195 WP | SKIP. Not a standing target; window is seconds. |

Unverified: CVE numbers above come from secondary sources (CISA alerts confirmed for the KEV batches of
11-10, 11-13, 11-17, 11-18). NVD-check before minting anything.

## 2. Why our reports dup (from `~/.recon_submissions.jsonl`, 28 lines)

All 6 duplicates were reachable WITHOUT depth: subdomain takeover (mongodb), xmlrpc pingback (23andme),
unauth API endpoint (bullish), a JS-bundle config param (booking), a manifest XML injection
(cloudflare), and an advisory-twin (octopus). Each is what a stranger's scanner, JS read, or advisory
read produces within hours. The N/A pile is the same shape (takeover claims, xmlrpc, theoretical XSS).

The reports that have NOT come back dup: SEEK authed cross-tenant business logic (forced account
association, missing object-level authz on reinstate, unauth referee endpoints). Two owned accounts,
hours inside one app. That is the lane.

## 3. What to hunt instead (ranked)

1. **Authed cross-tenant business logic on multi-tenant B2B apps** (the SEEK pattern). Employer/admin
   portals, team/org membership, invite/reinstate/transfer flows, GraphQL mutations taking an
   account/user id. Pick from `briefings/targets_unsaturated_*.md` (obscurity-scored, crowded brands
   killed). Two owned accounts.
2. **Gated features the crowd cannot reach** (InsiderPhD, Bugcrowd LevelUp "8 ways to almost never get
   a dupe"): paid tiers, region-locked flows, partner/merchant portals, B2B signup that needs a company.
3. **Fresh MCP / AI-agent endpoints, tested authed for tool-level authz.** MCP authorization is still
   optional in the July 2026 spec; 2026 advisories (Grafana MCP session spoofing, Dolt MCP, LiteLLM
   CVE-2026-59822 any-bearer MCP session) show tools running with the server's own credentials. The
   unauth `tools/list` check will be a nuclei template soon (dup-bound); the cross-tenant `tools/call`
   with an owned second account is not. Live in our estate: `exp-app-partner-mcp.{prod,rc}.ep.viator.com`
   (first seen 2026-11-16), `genai-*.mcp.digitalocean.com` (crowded brand, lower priority).
   Excluded: `*.staging.corp.mongodb.com` agentic demos (`*.corp.*` is out of scope).

## 4. Across ALL platforms (operator: "look across all platforms, I just want something that pays")

Method: diffed arkadiyt/bounty-targets-data at 2026-10-20 vs today (H1, Bugcrowd, Intigriti, YWH) for
new paying programs and new bounty-eligible assets, then read the program pages.

**Pick 1: Atlassian Marketplace vendor apps (Bugcrowd).** 99 vendor programs under the Atlassian
Marketplace Bounty Program, max $1,500 each (P4 ~$100). Most are tiny vendors with one or two apps, so
few hunters per program. Their stated #1 focus is "Cross Instance Data Leakage/Access", which is the
two-owned-tenant skill that SEEK proved. Setup is free: two Jira/Confluence Cloud free sites
(@bugcrowdninja.com), install the app trial on both. Freshest scope (added in the last month): Bytera
(new program), StonikByte (+7 apps), Easy Agile (+2), DevAcrobats (+2), Okapya, Resolution, Deviniti.
Angles: Forge warm-process module-level cache not keyed by cloudId (Atlassian's own docs warn about it),
app REST/resolver endpoints that trust a client-supplied issue/project/cloud id, missing Jira permission
checks in the app's own API, stored XSS in app UI (Atlassian says XSS + IDOR are the top paid classes).
Exclusions to respect: Forge/Confluence platform bugs go to Atlassian not the vendor; exposed context
tokens without impact are declined. Search snippet (unverified on the page, stats did not render):
Deviniti paid 72 vulns in 3 months, avg $300.

**Pick 2: Infomaniak S3aaS (YWH).** Brand-new S3-compatible object storage (press release Nov 2026, EUR/CHF
300 trial credit). The program page explicitly invites cross-tenant tests between your own orgs. Program
pays up to EUR 7,000 on Critical assets; check the S3 assets' value tier. Caveats: very crowded (~250
reports/week), public buckets and presigned URLs are by design, and BAC/business-logic only pays when
data crosses the org boundary. Also Challenge #6 Node.js hosting: 30 days free, +50% on first valid report.
Rules: UA `Infomaniak-YWH-Bugbounty`, @yeswehack.ninja accounts, no scanners.

**vs the current program (Octopus Deploy, Bugcrowd), checked 2026-11-20:** Octopus page shows 50 vulns
rewarded and a $1,270 average payout over the last 3 months, P4 $200-300, P3 $500-1,000, P1 $6,000, and
RBAC privilege escalation as its stated #1 priority. Marketplace vendor pages hide their stats and reward
chart when logged out, so their numbers stay unverified. Verdict: STAY on Octopus and finish ATHZ (the
program's priority, and where our lab + decompiled source is a depth edge); keep Marketplace as the
fallback lane. Avoid anything adjacent to a fresh Octopus advisory (that is how bb9577b8 dup'd).

Not picked: Lightspark / Nord / 1Password / BoursoBank (new public programs get swarmed in week one),
Coupang / Shopify / Stripe / Visa (crowded brands).

## Sources
- CISA KEV alerts: https://www.cisa.gov/news-events/alerts/2026/11/18/cisa-adds-four-known-exploited-vulnerabilities-catalog , https://www.cisa.gov/news-events/alerts/2026/11/17/cisa-adds-one-known-exploited-vulnerability-catalog , https://www.cisa.gov/news-events/alerts/2026/11/13/cisa-adds-two-known-exploited-vulnerabilities-catalog , https://www.cisa.gov/news-events/alerts/2026/11/10/cisa-adds-six-known-exploited-vulnerabilities-catalog
- Confluence / Axis: https://jira.atlassian.com/browse/CONFSERVER-104610 , https://www.rapid7.com/blog/post/etr-rapid7-detected-exploitation-of-cve-2026-90436-against-atlassian-confluence-data-center-n-able-n-central-also-exploited/ , https://openwall.com/lists/oss-security/2026/11/06/12
- Apache Roller: https://socprime.com/blog/cve-2026-129448-critical-apache-roller-rce-flaw-exploited-in-the-wild/
- Apache httpd mod_http2: https://gbhackers.com/critical-apache-http-server-vulnerability/
- LiteLLM: https://obsidiansecurity.com/blog/litellm-privilege-escalation-rce , https://securityonline.info/cisa-adds-4-exploited-flaws-kev-synology-litellm/
- MCP: https://www.pillar.security/blog/the-security-risks-of-model-context-protocol-mcp , https://www.cloudsek.com/blog/aivigil-mcp-security-case-study , https://ultralab.tw/en/blog/mcp-server-auth-epidemic-2026 , https://www.valyu.ai/blogs/mcp-ai-agent-vulnerabilities
- Dup avoidance: https://www.bugcrowd.com/resources/levelup/8-ways-to-almost-never-get-a-dupe-again/ , https://www.bugcrowd.com/blog/the-three-principles-of-bug-bounty-duplicates/
- PortSwigger 2026: https://portswigger.net/research/can-ai-do-novel-security-research
- Atlassian Marketplace: https://bugcrowd.com/engagements/deviniti , https://bugcrowd.com/engagements/bytera-market , https://bugcrowd.com/engagements/toolsplus , https://developer.atlassian.com/platform/marketplace/pentesting-bugbounty-starter-guide/ , https://developer.atlassian.com/platform/forge/security , https://community.developer.atlassian.com/t/raising-the-bar-on-marketplace-cloud-app-security-together/98750
- Infomaniak: https://yeswehack.com/programs/infomaniak-bug-bounty-program , https://via.tt.se/pressmeddelande/4630198/infomaniak-launches-a-new-sovereign-s3-compatible-object-storage-service-with-predictable-costs?lang=en
- Scope feed: https://github.com/arkadiyt/bounty-targets-data
