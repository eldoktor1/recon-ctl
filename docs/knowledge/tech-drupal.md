# Drupal: attack surface and hunt notes

Researched 2026-11-27. Sources at the bottom. Read before hunting any Drupal host.

## Fingerprint (find the hosts)
- Response headers: `X-Generator: Drupal <major> (https://www.drupal.org)`, `X-Drupal-Cache`,
  `X-Drupal-Dynamic-Cache`.
- HTML: `<meta name="Generator" content="Drupal <major> ...">`, `data-drupal-selector`,
  `drupalSettings`, assets under `/core/misc/drupal.js` and `/sites/default/files/`.
- The generator header and meta tag give the MAJOR version only. They cannot separate a patched
  10.6.23 from a vulnerable 10.6.22, so version-based "outdated Drupal" reports have no proof.
- Internet scale (StepSecurity, Shodan, 2026-11-26): about 55,800 internet-facing Drupal services,
  about 31,500 on affected branches, about 15,000 on end-of-life 8/9. Heavy in government,
  higher-education and enterprise scopes.
- Our ES under-detects Drupal: `tech:Drupal` matched only 6 paying hosts on 2026-11-27, so find hosts
  by probing in-scope domains for the fingerprints above, not by trusting Wappalyzer tags.

## The installer takeover pair (November 2026)
| | CVE-2026-132165 "Fail2Install" | CVE-2026-136716 |
|---|---|---|
| Advisory | SA-CORE-2026-017, 2026-11-18 | SA-CORE-2026-019, 2026-11-25 |
| Fixed | 10.6.22, 11.3.22, 11.4.13 | 10.6.23, 11.3.23, 11.4.14 PLUS `drush updatedb` |
| Exploited | yes, from 2026-11-19; CISA KEV 2026-11-24 | yes (per Drupal) |
| Trigger | make the DB refuse early connections (fill 100 PostgreSQL slots, invalid-UTF-8 Referer doubling MySQL connections, or exhaust ~28k ephemeral ports on PHP-FPM) | site left in an "unusual or incomplete install state": `install_task` recorded but not `done`, no `install_time` |
| Result | installer shows setup forms on a live site -> attacker DB / admin account; SQLite file path ending in .php in web root + `.php/core/x.php` .htaccess bypass -> RCE | unauthenticated visitor resumes the unfinished install -> site takeover |

### Bug bounty verdict
- **Fail2Install: do NOT hunt.** Every trigger is resource exhaustion against the target, which is
  DoS (forbidden on essentially every program) and the completion step reinstalls a production site
  (destruction, on our NEVER list).
- **CVE-2026-136716: huntable, carefully.** It depends on stored state, not version, so version
  scanners miss it and no nuclei template was found for either CVE on 2026-11-27. Hits will be rare
  but each is a site takeover.

### Safe check for CVE-2026-136716 (operator runs it; one request per host)
1. Apply the program's research User-Agent. One `GET /core/install.php`, no redirect following, no
   retries, never in parallel bursts (bursts are the Fail2Install trigger).
2. Read the result:
   - 403 / 404: installer blocked. Not vulnerable. Note it.
   - 200 "Drupal already installed" page: completed state. Not vulnerable to this. Note it.
   - 200 with an installer form (language, profile, database, or "Configure site"): candidate.
     STOP. Do not submit any form, do not request again. Screenshot the page and its URL.
   - 500 or connection errors: stop; do not repeat.
3. Residual risk, state it in any report: on a site really in the stuck state, loading the installer
   can advance a non-interactive installer step. That is why it is one request and then stop.
4. The PoC is the reachable resume form. Completing it (admin account, DB repoint) is takeover of a
   live site and is never done.

### Eligibility traps
- HackerOne core ineligibles: third-party zero-days publicly disclosed within the last 30 days are
  case-by-case. For 136716 (disclosed 2026-11-25) that window runs to 2026-12-25.
- Many YesWeHack programs exclude "recently disclosed 0-day (less than XX days since patch)": OVH has
  it, and Vinci (our largest Drupal estate) says "less than 30 days since patch release", so 136716
  is not reportable there before 2026-12-25. Read each program's list; never argue past an exclusion.
- Bugcrowd hides targets on login-only briefs (CMS, CFR, Comcast show as redacted in the public
  feed), so the scope checker reports them out of scope until the operator reads the brief.
- Shodan sees CDN edges, not the CMS behind them; a direct tech-detect pass finds far more Drupal.
- Worklist: `~/recon/briefings/cve_2026_136716_drupal_2026-11-27.md`.
- "Outdated Drupal" or "install.php reachable" without the resume form is a known N/A.

## Earlier 2026 Drupal core issues (context)
- CVE-2026-9082 (May): unauth SQLi in the DB abstraction API, PostgreSQL sites only, exploited.
- CVE-2026-108097 (October): Field UI RCE, exploitable only with certain contributed-module
  combinations.

## Sources
- https://www.drupal.org/sa-core-2026-017
- https://labs.cloudsecurityalliance.org/research/csa-research-note-drupal-fail2install-ai-found-installer-tak/
- https://hivesecurity.gitlab.io/blog/drupal-cve-2026-136716-installer-takeover/
- https://www.cisa.gov/news-events/alerts/2026/11/24/cisa-adds-three-known-exploited-vulnerabilities-catalog
- https://www.runzero.com/blog/drupal-core/
- https://computingforgeeks.com/drupal-cve-2026-136716/
