# process: OSINT and research reading for any program (Phase 1 input)

Standard for every committed program. Run it in Phase 1 of [[process-stride-wstg]], before the app
model is written, and keep feeding it while the walk runs. It is reading only: nothing here sends
test traffic to the target.

Origin: the Researcher session's briefing of 2026-12-18 (sent at the operator's request), made the
standard methodology for all programs by the operator on 2026-12-19. Field notes from the TeamViewer
walk (2026-12-18/19) are folded in where they proved useful.

---

## 1. Why this comes first
- Dups come from whatever a scanner or an AI pass reaches in minutes. Everyone's machine reaches the
  same things, so that output is a duplicate by construction (Intigriti head of triage, 2026).
- The test for every note: **would a stranger's scan find this in an hour?** If yes, it is not where
  the money is. Push depth where the answer is no: authz across roles and tenants, business logic,
  multi-step flows, flows that are inconvenient to reach.
- OSINT is how you learn the parts of the app the UI hides (routes, flags, internal names, old
  versions) before you spend a single request.

## 2. Program research before the app (JR0ch17 method)
Pick one core app, not the widest recon. Before browsing it:
- Read its API docs, developer portal, OpenAPI/Swagger, changelog and status page.
- Read job postings and the engineering blog/talks for stack, cloud provider, internal product names
  and naming conventions.
- Build a **roles-and-permissions chart** from the docs and pricing pages (who can do what, per plan).
- Then browse everything through the proxy with a fixed question list: imports/exports, webhooks,
  template engines, infrastructure-as-code, internal routing, password reset, 2FA, invitations,
  sharing and revoke, billing and plan changes.

## 3. Company OSINT (reading only, company level)
- **GitHub: the company's own orgs and repos.** SDKs, API clients, open-source components, CI configs,
  issue trackers, old forks. Mine them for API routes, internal hostnames, feature flags, auth flows
  and tech versions the web app hides. Also check our ghleaks output (`scripts/recon_ghleaks.sh`)
  for the program's domains.
- **Company presence:** use only the company page, job postings and engineering blogs/talks. An
  employee's public GitHub is used only when it holds the company's code. Record the repo, never the
  person.
- **Client code the company ships** (learned on TeamViewer):
  - Front-end bundles and their source maps. A public `.js.map` with `sourcesContent` is the original
    source; rebuild it (`docs/knowledge/tech-js-recon.md`) and read where redirects, tokens and
    authorization decisions happen. The map alone is not a finding (info disclosure without PoC).
  - Environment/config files the client loads, which often name staging, trunk and regional hosts.
  - Mobile apps: fetch the store build, verify the signer certificate (provenance) before reading,
    never install. Read the manifest (exported components, deep links, custom schemes, backup flags)
    and strings for hosts and endpoints. iOS builds are usually encrypted; note that and move on.
- **Hostname sets:** certificate transparency (crt.sh, certspotter), subfinder passive sources and
  our ES, resolved through a public resolver. Third-party lookups only, nothing sent to the target.
  Record what was searched, because a negative is only as wide as its sources.

## 4. Lines (hard)
- No profiles of individuals, no contacting anyone, no social engineering (programs ban it).
- Nothing logged-in or bulk on LinkedIn: it bans scraping, and it would be the operator's account.
- A credential found anywhere: record where it is and that it exists, redacted. Never use it; hand it
  to the Hunter agent. Many programs ban pivoting with disclosed credentials.
- Hosts found by OSINT are not in scope because they exist. Check the scope list before any request;
  non-prod hosts named in client config are usually out of scope.

## 5. The API returns more than the UI shows
From the information-disclosure article the Researcher shared (Samadhan Shimple, Medium); the
canonical test is OWASP WSTG API testing "Testing for Excessive Data Exposure":
https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/12-API_Testing/03-Testing_for_Excessive_Data_Exposure
- Read the raw JSON behind every screen, not the rendered page.
- Note fields the UI hides: role, tenant or company id, emails, internal flags, other users' ids,
  plan or license state.
- Compare the same call as account A and account B. A field that differs by role, or that shows
  another tenant's data, is the lead.

## 6. Notes discipline
- **Funnel every note:** note, then lead, then primitive, then finding. A primitive alone is never the
  report. For each primitive, write down which chain it could join (an id leak plus a missing authz
  check is an IDOR; an open redirect plus a token in the URL is an account takeover).
- **Every negative names what was searched and how** (memory `negative-names-the-query`).
- **Keep an app model before testing:** objects, roles, money, and where authz is enforced. Phase 1 of
  [[process-stride-wstg]] writes it into the workspace.
- **Where it goes:** what you learn about this program goes into the workspace and `host_notes`.
  Reusable method goes into `docs/knowledge/`.
- Walker sessions map, read and record only. Anything to test goes to the Hunter agent session.

## 7. Reading list (read once, re-read when stuck)
Full notes with links: `docs/research/reading-list_2026-12-18.md` and
`docs/research/automation-reading-list_2026-12-18.md`. What to take from each:

**Why we get dups**
- Intigriti, "The AI impact: a triager's perspective" (2026): AI pushes everyone to the same findings.
- YesWeHack, interview with Rhynorater (Jun 2026): AI follows the angle a human chose; it does not
  choose the angle.
- pmnh, "Reflecting on 2 Years of Bug Bounty" (2022): an IDOR on an unguessable id with no oracle is
  not reportable; "if you have to ask whether it is a bug, it is not".

**How to look where others do not**
- Bugcrowd LevelUp, "How to Find Better Bugs with JR0ch17": the method in section 2.
- James Kettle, "Hunting evasive vulnerabilities" (PortSwigger): attention traps, visible defences,
  "armoured by inconvenience". The inconvenient path is the one nobody walked.
- Critical Thinking podcast ep. 82, "Part-Time Bug Bounty": picking programs by impact and payout
  when hunting evenings.

**Techniques scanners cannot find yet**
- PortSwigger "Top 10 web hacking techniques of 2025": ORM leaks through search/filter/sort fields,
  error-based blind SSTI, SSRF made visible with redirect loops.
- elttam, "plORMbing your Django ORM" (and the Prisma/Beego follow-ups): relational filter payloads.
  Any admin console with a filter box is a candidate, tested with our own two accounts.
- Frans Rosen, "Account hijacking using dirty dancing in sign-in OAuth flows" (Detectify): break the
  OAuth flow so the code stays in the URL, then leak it through a third-party script or postMessage
  listener on the landing page. Applies to any "Sign in with Google/Apple/Microsoft".

**How working hackbots find bugs (what to copy, what to skip)**
- Philip Sorensen, "Building a bug bounty hackbot" (2026): diff runs; new or changed JS means new
  routes. Takeover checks must reject by structure; pin DNS to public resolvers.
- Joseph Thacker and xssdoctor, "The Bug Bounty Singularity" (2026): stay logged in; keep effort on
  rich targets; a validator whose only job is to kill findings.
- Elliot Belt, "Studying LLM Workflows Until They Actually Find Cool Bugs" (2026): deterministic
  validators; never report a primitive alone; chain-finding raises high and critical share.
- XBOW, "The Road to Top 1", with Utku Sen's critique: automation wins scanner classes; authenticated
  and business-logic bugs stay human work. That is our lane.
- Jake Garnier, "Building an Autonomous Bug-Bounty Hunter That Doesn't Eat Itself": budgets are hard
  caps in code, not requests in a prompt.
- Fastly 2026 threat report (Help Net Security): exploitation starts from vendor advisories and public
  PoCs, often before the CVE record. Race from the advisory.

## 8. Checklist (copy into the workspace note for the program)
- [ ] Company GitHub orgs and repos read; ghleaks output checked for the program's domains.
- [ ] API docs, developer portal, changelog, job posts, engineering blog read.
- [ ] Roles-and-permissions chart written from docs and pricing.
- [ ] Client bundles, source maps and config files read; mobile apps provenance-checked and read.
- [ ] Hostname sets pulled (CT, passive, ES) and resolved publicly; sources named.
- [ ] Raw API JSON compared with the UI, as A and as B, on every screen walked.
- [ ] Every note funnelled (note, lead, primitive, chain); every negative names its query.
- [ ] Program facts in the workspace/host_notes; reusable method appended here or in a class/tech doc.
