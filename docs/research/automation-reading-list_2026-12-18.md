# Automation reading list: how working hackbots find bugs fast (2026-12-18)

Rules: 2025-2026 only, no tool-install tutorials, every source opened and read. Ranked by how much
it would change our pipeline. Gaps against our code are in the last section.

## The reading list

1. **Building a bug bounty hackbot** (Philip Sorensen, 14 Oct 2026)
   https://philipsoerensen.com/blog/building-a-bug-bounty-hackbot
   The most honest numbers published. 96 programs, 25,517 hosts, 41,088 endpoints, 7,196 JS files
   tracked. 2,441 flagged, 2,244 thrown out before a report, 54 confirmed, 24 reported, 36 dups.
   Key lessons:
   - "Diffing runs is the real feature." Per-program SQLite tracking endpoints, JS files BY HASH and
     response hashes, so the bot asks "what is new since last run", not "what hosts exist".
     New or changed JS = new routes = new bugs.
   - Scope is code: every tool starts OFF per program until the policy is read; gate fails closed.
   - Takeover check was wrong on 2,016 of 2,016: dangling names inside the company's own locked
     zone, Cloudflare CNAME flattening, provider-assigned names. Now rejected by STRUCTURE in code.
   - His own DNS lied (Tailscale MagicDNS returned NXDOMAIN): fake takeovers AND silently dropped
     live hosts. Fix: one DNS module pinned to public resolvers.
   - Real browser only for the login; export the session, workers test in headless Playwright.

2. **The Bug Bounty Singularity: Our Hackbot** (Joseph Thacker / rez0 + xssdoctor, 1 Jul 2026)
   https://josephthacker.com/hacking/2026/07/01/we-built-a-hackbot.html
   126 bugs in 5 months, 77 accepted, 35 dup, 88 high/critical, top bounty $15k. Logs always; an
   orchestrator that judges target richness and keeps the bot on rich targets; a validator whose
   only job is to kill findings; staying logged in mattered more than a better model.
   (Already summarised in pipeline-improvements_2026-12-18.md; listen-along: Critical Thinking
   Ep. 175 "Rhyno's Hackbot Setup" (21 May 2026) and Ep. 181, Joseph + xssdoctor on building it.)

3. **Studying LLM Workflows Until They Actually Find Cool Bugs** (Elliot Belt, 19 May 2026, 42 min)
   https://felixbillieres.github.io/posts/llm-bug-bounty-pipeline-2026/
   "Configuration beats capability", with sources for every number. Most useful parts:
   - A DETERMINISTIC validator, separate from the detector: nine engines (canary file, headless XSS,
     OOB callback, timing stats, boolean/error SQLi, SSTI, IDOR, OAuth/JWT, race, CVE existence) and
     a 39-case "must reject" anti-cheat test suite in CI. One LLM judging another LLM is biased.
   - Funnel: notes, leads, primitives, findings, reports. "Never report a primitive alone": each
     primitive must list five chain hypotheses and test two. A once-per-session chain-finder over
     ~80 canonical chain templates. Cites XBOW: chain-finding moves high+critical share from ~10% to
     25-40%.
   - Caps: 4-6 concurrent hunters (a published case got banned at 10), small skill set; many
     short independent attempts beat one long one (Naptime, Heelan's ksmbd numbers).
   - One human gate, right before anything external. Zero gates = bans; many gates = no work done.

4. **The Road to Top 1: How XBOW Did It** (XBOW, 24 Jun 2025)
   https://xbow.com/blog/top-1-how-xbow-did-it/
   Target scoring on cheap signals (look, WAF, status, redirects, login forms, endpoint count, tech).
   Clones and staging copies collapsed with SimHash on content plus image hashes of screenshots,
   so effort goes to unique apps. Validators per class (headless browser proves XSS ran).
   Real outcome: ~1,060 submitted, 130 resolved, 208 dup, 209 informative.
   Read with the critique: **Does XBOW deserve the hype?** (Utku Sen, ex-HackerOne triage, 25 Jun 2025)
   https://utkusen.substack.com/p/does-xbow-ai-hacker-deserve-the-hype
   Mostly VDP points and classic scanner classes; authenticated and business-logic bugs stay unsolved
   by automation. That is the space where we, with two owned accounts, are not competing with bots.

5. **Building an Autonomous Bug-Bounty Hunter That Doesn't Eat Itself** (Jake Garnier, 2025)
   https://jakegarnier.com/blog/hackbot-architecture
   How to run an agent unattended for days: every iteration a FRESH session, memory lives outside the
   conversation (task board, working-memory file, credential store, knowledge vault). Dumb bash loop
   around a smart worker. "The prompt asks nicely, the handler enforces": the bot was told 5
   objectives and did 26, so every budget is a hard cap in code, measured on re-sent context tokens.

6. **Security advisories aren't always the starting gun for exploitation** (Help Net Security on
   Fastly's 2026 Threat Insights Report, 17 Dec 2026)
   https://www.helpnetsecurity.com/2026/12/17/fastly-vulnerability-exploitation-attempts-report/
   For n-day racing: probing started 40 minutes after technical details on one Atlassian bug, within
   3 hours of the Next.js PoC, and before the vendor advisory in 2 of 6 cases. CVE records lagged
   vendor advisories by up to a week. A race keyed on CVE records starts last.

Also relevant, already on the first list: Intigriti head of triage (2026) on why AI speeds everyone
to the same dups; Rhynorater interview (Jun 2026): four Claude panes beside manual hacking plus a
validator agent.

## Where we stand against these (checked in our code today)

| What they do | Us | Gap |
|---|---|---|
| Re-check JS and endpoints every run, alert on NEW routes (Sorensen) | `recon_jsintel.sh` mines each host ONCE (`jsintel_seen_hosts.txt`) and never revisits | **Biggest gap.** Code shipped after our first pass is invisible to us. |
| Deterministic validator per class + must-reject test suite (Belt, XBOW) | VERIFY is an LLM consensus panel; deterministic checks only inside some lanes; no anti-cheat tests | Our 333 minted / 328 FP fits "LLM judging LLM". |
| Collapse clones/staging pipeline-wide (XBOW SimHash + screenshot hash) | Near-duplicate logic only inside `recon_ai_hunter.sh` | Effort and dup risk spread across copies. |
| FP shapes rejected by structure in code (Sorensen takeovers, Google browser keys) | Patterns written in CLAUDE.md; not all enforced in checks | Worth an audit against our lanes. |
| Chain-finder over confirmed primitives (Belt) | Chain-to-impact law per lane; no cross-finding chain pass | Primitives from different lanes never meet. |
| Race from vendor advisories and public PoCs (Fastly data) | `tools/cve_research.py` starts from `vuln_feed.jsonl` rows with CVSS/EPSS, i.e. CVE records | We start up to a week late. |
| Fresh session per iteration, hard caps in code (Garnier) | v4 engine loop exists (`engine/v4/loop.py`); not checked here | Check before building. |

The common thread across all six: the money is not in more scanners. It is in (1) noticing what
CHANGED today, and (2) a validator that says no.
