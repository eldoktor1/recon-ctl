# Pipeline review vs comparable systems, and what to build next (2026-12-18)

Researcher session, for the Pipeline app dev session. Ranked by expected effect on the one metric that
matters: a valid PAID report.

## 1. Where we are (measured today)
| Measure | Value |
|---|---|
| Daemon loops alive | 71 (self-audit 2026-12-18) |
| Hosts in `recon_alive` | 552,343 (517,432 in scope + paying) |
| Findings ever minted (`~/recon/v3/findings.db`) | 333 |
| Judged `real` | 3, all 2026-06-09..13 (graphql introspection, an info exposure, an open bucket) |
| `real` in the last 188 days | 0 (self-audit HIGH `funnel.real_recency`) |
| Reached `reported` in 188 days | 0 (self-audit HIGH `funnel.reported_recency`) |
| Last mint | 2026-12-02 (nosqli, fp) |
| Biggest FP lanes, all time | unauth-data-exposure 115/115 fp, portscan 102/102, takeover + dangling-ns 47/47, ai-hunter 35/37 |
| Operator's ledger | 28 submissions, $0 paid. 6 dups, all no-depth finds. Only the SEEK reports (two owned accounts, cross-tenant business logic) never came back dup. |

Reading: the August gates (chain-to-impact, transition gate, verify panel) did their job. FP mints
stopped. But nothing replaced them, because **unauthenticated breadth is not where payable bugs are on
the programs we hunt**. Every lane can be healthy and the funnel still produces zero.

## 2. What comparable systems do that we don't
| System | What matters for us | Source |
|---|---|---|
| rez0 + xssdoctor hackbot (2026) | 126 bugs in 5 months, 77 accepted, 35 dup, 14 N/A, top bounty $15k. Four rules: (1) stream every agent command/request/conclusion so a human can watch and steer; (2) keep the bot hacking: loop that turns each weak signal into follow-up tasks, plus an **orchestrator that judges target richness** and cuts thin targets; (3) an adversarial **validator** whose job is to kill findings (cut FP 80% to 60%); (4) **"let a real browser do the logging in"**: one physical machine with a real browser keeps sessions for test accounts alive, and the bot only asks it for a live session. Their words: the biggest quality jump came from staying logged in, not from a better model. Skills: JS source-to-sink, feature flags, hidden routes, IDOR. | https://josephthacker.com/hacking/2026/07/01/we-built-a-hackbot.html |
| XBOW | Topped the HackerOne US leaderboard (June 2025). Core idea: per-class **validators** (headless browser proves XSS executes, canaries for OOB), plus human review before submit. Business logic stays its weak spot. | https://www.hackerone.com/blog/ai-hackbots-security-testing-update , https://www.darkreading.com/vulnerabilities-threats/ai-based-pen-tester-top-bug-hunter-hackerone |
| HackerOne on hackbots | "Strong validation capabilities will become a defining characteristic for all successful hackbots." Points researchers at Burp MCP and AI that "hacks together with you" (FUZZ-E as a scout). | https://www.hackerone.com/blog/ai-hackbots-security-testing-update |
| Strix (open source) | Graph of specialised agents sharing discoveries, intercepting proxy (Caido), browser for auth flows, every finding must carry a working PoC. | https://github.com/UseStrix/strix |
| Burp Repeater Strike | From ONE confirmed IDOR, AI writes probes + regexes and replays them across the whole proxy history to find its siblings. | https://portswigger.net/research/repeater-strike-manual-testing-amplified |
| Attack-surface monitoring vendors | Baseline + diff, alert on change (we already have this: transition gate). | general ASM write-ups |

## 3. Gaps, ranked
1. **No authenticated testing at scale.** The pipeline is unauth-only by doctrine; `recon_authdiff.py`
   compares auth vs no-auth but is operator-run and has no second account. The class that pays us
   (cross-account IDOR/BAC, SEEK) needs two live sessions.
2. **No live loop between the operator's browsing and the pipeline.** The operator says hunting with us
   is not engaging ("I don't want to just stare at the screen"). The hackbot authors found the human
   steering loop was the secret ingredient, not autonomy.
3. **Breadth without depth.** 71 loops spread thin across 517k hosts; ai-hunter ran a short pass per host
   and gave up (35/37 fp). No richness judge decides where to keep digging.
4. **Thin observability of agent reasoning.** We log outcomes, not the hunt.
5. **Lanes with zero real output for 6 months keep their budget** (portscan, unauth exposure, takeover).

## 4. What to build (in this order)

### P1. Live hunt co-pilot over Burp (interactive mode) — biggest engagement + payout lever
Operator browses the target in the debug Brave as account A; Burp captures everything.
- A watcher reads new Burp proxy history (Burp MCP `get_proxy_http_history_regex`, or the Burp project
  export) for in-scope hosts only, every few seconds.
- It builds a per-program **object map**: endpoint template, HTTP method, every object id in path/query/body
  (numeric, UUID, slug), which account it came from, response shape.
- It ranks candidate authz tests (object read/write by id, role-gated actions, tenant/org ids) and shows
  them live in a recon-ui panel next to the walk view ("12 swap candidates, 3 new since you opened Billing").
- One click per candidate: replay the request with **account B's session** (A's object, B's cookie) and show
  the side-by-side diff with a verdict: `B got A's data`, `blocked`, `same as B's own`.
- Repeater Strike idea: when one swap is confirmed, generate the sibling probes for every endpoint that
  shares the id pattern and queue them.
Acceptance: on a live session the panel shows new candidates within 10 s of the operator's click; every
swap is logged with both responses; a confirmed swap drafts the report skeleton with the evidence.

### P2. Session broker (real browser keeps A/B sessions alive)
- Per program: two operator-created test accounts (`recon_account.py` already creates and vaults them).
- The broker lives on the Windows side (debug Brave profiles or two isolated CDP contexts), keeps each
  session fresh (re-login on expiry is the OPERATOR's; the broker only reuses live cookies/tokens and
  flags expiry), and serves "give me a live session for <program>/<A|B>" to P1 and P3.
- Never logs cookie/token values; evidence keeps header names only (same rule as authdiff).

### P3. Authenticated swap lane (autonomous, owned accounts only) — needs an operator decision
Extends `recon_authdiff.py` from auth-vs-nobody to **A-vs-B**: replay requests captured from A with B's
session, GET/HEAD by default, only ids that appeared in A's own traffic (never synthesised, never
enumerated), per-program opt-in, scope+pays gate, egress proxy, anti-burn.
- **Doctrine conflict, operator must decide:** CLAUDE.md says no autonomous authenticated requests
  against live targets. Options: (a) keep P3 operator-triggered only (P1 click), or (b) allow an
  overnight run on programs the operator explicitly flags, owned accounts only, read-only methods. The
  hackbot evidence says (b) is where the volume comes from.

### P4. Deep-target orchestrator (richness judge + persistence)
Replace "one short ai-hunter pass per host" with: pick N committed targets (the ranked target set
already exists), run a looping worker per target that turns every weak signal into follow-up tasks, and
an orchestrator that scores richness (authed surface size, distinct object types, roles, money flows)
and either says "keep digging" or cuts the target. Budget follows richness, not host count.

### P5. Per-class validators, measured
- IDOR validator: A's object returned to B, content differs from B's own object, and matches A's.
- Auth-bypass validator: same request no-session vs session (authdiff, reuse).
- Keep XSS (headless execution), SQLi (differential), OOB (interactsh).
- Report the FP rate per lane weekly (mints -> real -> accepted -> paid). Rez0's honest number was 60% FP
  after validation; measure ours the same way.

### P6. Reasoning stream
Stream each hunter/worker step (command, request, conclusion) to a recon-ui log view per target, so the
operator can watch and steer, and so a dead loop is visible.

### P7. Rebalance budget by yield
Lanes with 0 `real` in 180 days drop to low cadence (portscan, unauth-data-exposure, takeover-cname,
dangling-ns), keeping their transition-gate value for fresh surface. The freed budget goes to P3/P4.
Small chain worth adding: harvested Google API key -> Identity Toolkit `getProjectConfig` -> Firebase
project with open email signup -> new authed surface (rez0's top critical started exactly there).

## 5. Decisions only the operator can make
1. P3 autonomy: operator-click only, or overnight on flagged programs (owned accounts, read-only)?
2. Which programs get two test accounts first (current: TeamViewer, Infomaniak; SEEK already has them).
