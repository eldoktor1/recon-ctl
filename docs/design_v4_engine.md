# recon-ctl v4: an active engine, and a program module that runs on it

Status: building (operator 2026-12-18: "consolidate your list and the researchers list and start
building"). The original phase plan below is merged with the Researcher's brief
(`docs/research/pipeline-improvements_2026-12-18.md`) into one build order.

## Consolidated build order (2026-12-18)

Why authenticated work moved to the front: 333 findings minted, 3 ever real (June), 0 real and 0
reported in 188 days. The August gates stopped the false positives, but unauthenticated breadth has
not produced a payable bug since. The only reports that never came back duplicate were cross-account
tests with two owned accounts (SEEK). The hackbot that reported 77 accepted bugs in 5 months says its
biggest jump came from staying logged in through a real browser.

| # | Build | From | Done when |
|---|---|---|---|
| 1 | Recording + strict egress proxy | v4 phase 1 | every in-scope request a task sends is recorded with its task id; the sandbox instance refuses out-of-scope hosts |
| 2 | Session broker: live A/B sessions per program from the debug Brave, header names only in any log | brief P2 | `session(program, "A"/"B")` returns live auth headers; expiry flagged for the operator |
| 3 | Live hunt co-pilot over Burp: watcher builds a per-program object/id map from proxy history, ranks authz candidates in a recon-ui panel, one-click A/B replay with diff and verdict, sibling probes after a confirmed swap | brief P1 | candidates appear within 10 s of the operator's click; every swap logged with both responses |
| 4 | A/B swap lane, unattended on flagged programs (per-program flag file, default off; GET/HEAD; only ids seen in A's own traffic; proxy-paced) | brief P3 | an overnight run on a flagged program produces logged swaps and nothing else |
| 5 | Per-class validators (IDOR: A's object to B, differs from B's own; auth bypass; XSS; SQLi; OOB) + weekly funnel report per lane (mints, real, accepted, paid) | brief P5, v4 phase 3 | every mint passes a validator; the funnel report exists |
| 6 | Deep-target engine: looping planner/worker per committed target in the sandbox, richness judge that keeps digging or cuts, reasoning stream in recon-ui | brief P4 + P6, v4 phase 2 | a target task runs, streams its steps, and is cut or kept by the judge |
| 7 | Program module v2 on the engine (one folder per program, needs-you queue, coverage from executed tests) | v4 phase 4 | Infomaniak and TeamViewer run as engine tasks |
| 8 | Rebalance by yield (0-real lanes to low cadence) + Google API key to Firebase signup chain, then delete dead lanes | brief P7, v4 phase 6 | budget follows yield; dead lanes removed |

Status 2026-12-18: item 1 done (proxy recording + strict, tested). Items 2 + 3 first slice done:
`tools/swap_agent.mjs` (Windows, CDP) captures per browser context, replays A's request inside B's
context, keeps sessions alive and re-logs in from the vault; `ui/backend/swap.py` builds the object
map, ranks candidates (sibling boost after a hit), judges blocked / B's own / public / B got A's data /
differs; recon-ui tab "A/B swaps". Tested end to end against a local fake app (leaky, secure and
session-scoped endpoints all judged right; a 401 on the session check re-logged B in unattended).
Deviation from the brief: traffic comes from the browser over CDP, not from Burp history, because
WSL cannot reach Windows localhost and because replaying inside B's context means session values
never leave the browser. Requests still go out through Burp, so Burp history stays the record.

Item 4 done as the per-program auto-swap toggle (refused where the program bans automated tools);
a B-got-A-data swap mints an `authz-swap` finding into the verify panel.
Item 5: funnel done (`tools/funnel.py`, weekly `funnel` lane; `state/lane_funnel.json`,
`briefings/funnel_<date>.md`). Unvalidated classes it names: unauth-data-exposure, portscan,
takeover-dangling-ns, info-disclosure. Item 8 cadence done: 0-real lanes run x4 slower
(`state/lane_cadence`, read live by `supervise_loop`).
Item 6 first slice built, not yet proven on a live target:
- `docker/v4-sandbox` image (22 Go tools), `--network none`, its only exit a unix socket to the
  strict v4 proxy (`scripts/recon_v4_proxy.sh`, :8898): out-of-scope hosts refused, loopback and
  anything resolving to a private address refused (tested: host services, ES, metadata, 10/8),
  PUT/PATCH/DELETE refused, every exchange recorded under the task id.
- `engine/v4/`: task store + reasoning stream, planner (opus, no tools) with a richness score that
  cuts thin targets, workers (sonnet) whose ONLY tool is a command in the sandbox (stdio MCP),
  validators that check the proxy's recorded traffic (file read, recovered secrets, personal data),
  fingerprint dedup, mint into findings.db. Daemon lane `v4-engine` runs queued tasks.
- recon-ui page "Engine": queue a task, live reasoning stream, tests, facts, candidates, stop.
- Lab run passed 2026-12-18 (local fake billing app, after the WSL Claude login was renewed): round 1
  mined the JS, found the "TODO remove before go-live" route leaking AWS + DB credentials and the
  path traversal on the export param; both validated on recorded traffic and minted; round 2 the
  planner scored richness 2 and ended it. 11 sandbox commands, 81 recorded exchanges. Evidence,
  candidates and the stream now carry redacted secrets only (`impact.redact_text`).
- Next: first live on-demand task on a committed program, then always-on picks from the fresh feed.
- Always-on picker built 2026-12-18 (`engine/v4/picker.py`, phase 5): fresh CT hosts (72h) in
  scope, paying, in focus, on programs that allow automation; no tenants, corp hosts or benched
  hosts; one per parent domain, one at a time, 3 a day. Gated in code until a live on-demand task
  has run to an end. Deleting the old lanes (phase 6) waits for the engine to prove itself on a
  real lead, as decided; the 0-real lanes already run 4x slower.

Item 7 first slice built 2026-12-18 (program module on the engine):
- Each program workspace has an "Engine" tab: run a task on one of its hosts or on an open
  follow-up (the lead becomes the goal), a Needs-you queue, its tasks, and WSTG coverage.
- The planner reads the workspace's STRIDE threats and hand-worked WSTG rows, and tags every test
  with a WSTG id. Coverage is computed from the proxy's recorded traffic per test (the sandbox's
  proxy username is `<task>.<intent>`), so a row counts only when requests were actually sent,
  and on the hosts they reached.
- Needs you: a worker's ask is answered in the tab (or on the Engine page). The answer becomes an
  `operator` fact the planner reads first and the task is queued again with two more rounds.
- Every task is bound in the strict proxy to its ONE program (`v4/run/tasks/<task>.json`), with a
  request cap. Unbound, wrong-program and over-cap requests are refused (unit-tested in-process).
- Programs whose rules ban scanners (Infomaniak, TeamViewer: "no automated scanners or tools that
  generate large amount of network traffic", "limit yourself about requests per second") run
  MANUAL tasks, operator-started only: scanners and fuzzers deleted from the sandbox before the
  first command, the program's 1 req/s pace, at most `V4_MANUAL_REQS` (600) requests per task.
  Always-on never runs there.
- Workers stay unauthenticated: account steps come back as asks (the A/B swap tab covers authed
  IDOR). A task left `running` by a restart is failed after 15 min so it cannot block the queue.
- Lab end to end with a workspace, 2026-12-18 (manual profile, lab program at 1 req/s, lead f1):
  4 tests, each WSTG-tagged (INFO-05, CONF-02, ATHZ-02 x2), 14 requests all GET/HEAD, every one
  attributed `<task>.<intent>` and carrying the program's UA tag; coverage per WSTG row from that
  traffic; the debug-config secret validated and minted redacted; binding removed at the end.
  Two fixes from it: a worker's status note ("No blocker. Used 3 of 12...") had parked the task
  in needs-you (asks are now only real operator walls), and a candidate class cut at 60 chars
  ("...Sensitive Data Exposu") skipped the data oracle (class kept to 120, access-control words
  reach the secrets/personal-data oracle, a URL field naming two URLs checks both). The invoice
  list stayed a lead, correctly: the lab's fake customers use `@example.test`, which
  `impact.classify_data` treats as sample data. The first Infomaniak task is the live check.

Item 8 Firebase sign-up chain built 2026-12-18 (`scripts/recon_firebase.py`):
- Unattended half (the existing `firebase` lane): the web API key in the host's pages, its
  `/__/firebase/init.js` and its bundles, then `GET identitytoolkit /v1/projects?key=` with the
  host as referrer (read-only, the SDK's own call): the project and the domains it trusts for
  sign-in. A project that trusts the target's own domain is the target's (provenance; the
  project namespace is global). Each becomes a lead in `firebase/signup_leads.jsonl` with the
  collection names the app's code uses.
- Operator-started half, `recon_firebase.py signup-check <host> [--anonymous]`: email sign-up
  probed with a password that cannot succeed (enabled answers WEAK_PASSWORD, nothing created);
  with `--anonymous`, ONE throwaway anonymous identity reads one document per named collection
  unauthenticated and then with its token, and is deleted at the end. A login-only collection
  that hands personal data or credentials to that identity mints `firebase-anon-signup-read`
  (validator: recovered impact). Kept operator-started because it authenticates against the
  target's project (authenticated testing stays human-in-the-loop).
- Not yet run against a live project.

Item 5 validators built 2026-12-18 (`engine/validators.py`, Researcher handoff item 2):
- One deterministic validator per signal class, over the evidence the lane stored, no model and
  no network: pass (primitive demonstrated), fail (positively not one), none (human decides).
- `state.record_ai_verdict` writes `real` only on a pass; anything else becomes needs-human,
  whoever asked. `verify_findings` records a fail as fp before paying a model to read it.
- On the 328 historical fps: 326 rejected. The 2 that pass are real primitives with an
  eligibility problem (Cognito in Amazon's dead zone; a verified key in GitLab's public OSS
  mirror), which stays the panel's call. The 3 historical `real`s would not pass: #28 is
  introspection only (now the #1 dup by doctrine), #67 and #68 were minted in June with no
  stored evidence. None of the three was paid.
- `engine/validator_fixtures.json`: 22 must-reject (one per historical FP shape) and 22
  must-pass (each live lane's real shape), run by recon-audit as `validators.fixtures` (HIGH on
  any miss).
- Known consequence: the nosqli worker's 4xx-to-2xx flip and the bypass lane's baseline-less 200
  can never pass; both lanes need a proper differential before they can produce a `real`.

Advisory-first n-day race built 2026-12-18 (`tools/advisory_watch.py`, Researcher handoff item 3):
- Every 15 min: GitHub reviewed advisories (critical/high, including those with no CVE yet),
  11 vendor feeds checked by hand (GitLab, Fortinet, Grafana, Jenkins, Spring, MSRC, Palo Alto,
  Drupal, WordPress, Django, Rails) and GitHub repos created in the last 3 days with a CVE id in
  the name (URL only; nothing is cloned or run). No target traffic.
- GHSA advisories match on the vulnerable PACKAGE (`engine/tech_aliases.PACKAGE_SIGNALS`), so a
  Laravel app's bug does not land on every Laravel host. Prose matching is whole-word.
- `cve_research` takes these FIRST (published, or given a public PoC, within 72h; PoC first,
  then critical, high, unknown; DoS skipped), then the CVE feed as before.
- Fixed on the way: the feed marked a GHSA advisory with a PoC link as `template_available`, so
  research skipped exactly those; and a research run that failed settled the CVE forever (a KEV
  Vite RCE on 8 in-scope hosts was dropped that way on 2 Dec). A failed run now gets one retry.
- `engine/race_timing.py` logs, per id, the hours from publication and from first sight to the
  first safe check (`state/nday_race_timing.jsonl`; `advisory_watch.py timing`), for both the
  researched path and the nuclei-template race.

The always-on scheduler (old phase 5) folds into 6: the scheduler is the orchestrator picking
targets. First real user of 2 and 3: the live TeamViewer hunt (Burp project `teamviewer`).

## TL;DR

- recon-ctl gets an ARTEX-style engine: a planner that splits a goal into tests, workers that run
  real tools in a throwaway sandbox, and a record of every request sent. It is rebuilt in our
  stack, not copied: ARTEX is AGPL-3.0.
- Where we beat ARTEX: bug-bounty scope and pays gating, each program's rules enforced at the
  network layer, a finding only counts after a deterministic check re-runs it, fresh-surface
  autopilot, and it runs on your Max plan instead of an API bill.
- Two run modes: **always-on** (a task starts on every fresh in-scope paying host) and
  **on-demand** (you start a task on a program or one lead, e.g. Infomaniak H15).
- Claude only (Max plan), for planner, worker, verifier and report writer.
- The program module becomes a front end to the same engine: one folder per program, rules
  compiled into the proxy, leads as structured rows, a "needs you" queue, coverage computed from
  what was actually run.
- Built in 6 phases. The old lanes are deleted only in the last phase, after the new engine has
  proven itself on a real lead.

## Decisions already made (operator, 2026-11-20 and 2026-12-02)

| Topic | Decision |
|---|---|
| Autonomy | Fully active and unattended on in-scope paying targets |
| Authenticated testing | Not in always-on mode. On-demand program tasks may use the program's two owned accounts |
| Always-on targets | Fresh surface only |
| Old lanes | Lean core, delete the rest (last phase) |
| Unattended proof allowed | RCE via a benign out-of-band callback; path traversal reading a harmless known file; vendor-default credentials on an exposed panel (log in once, screenshot, log out) |
| Run modes | Both always-on and on-demand |
| Models | Claude Code on the Max plan only |
| ARTEX | Keep installed for now, decide after the new engine proves itself |
| Delivery | This doc first, then build in phases |

## What ARTEX does that we take (ideas, not code)

Read from github.com/BaaRai/ARTEX at 8f91643 (about 120k lines of Go plus a Next.js UI).

| ARTEX idea | What it means for us |
|---|---|
| Planner / worker split, with a goal, intent, fact and finding graph per task | Replaces our free-text notes and hand-kept follow-ups. Every test is a row with its result |
| Recording MITM proxy; every finding is bound to the exact request and response | No more loose `requests/*.req` files. Evidence is captured automatically |
| Deterministic finding fingerprint (class, asset, endpoint or parameter) before registering | Dedup in code, not by judgment |
| "Adversarial gate" in the worker prompt: argue reachability, preconditions, downstream controls, scope and simpler explanations before reporting; findings need a measured impact | Same doctrine as ours; we enforce it with code checks as well as the prompt |
| Discovery gate: a route cannot be called "exhausted" without a real wordlist run and other checks | Our "no premature exhaustion" rule, enforced in code |
| Scan-output parsers (nmap, nuclei, httpx, ffuf) turn tool output into typed assets and facts | Tool output never reaches the model as instructions |
| Untrusted-output framing: tool output wrapped in nonce markers | Prompt-injection defence for anything a target returns |
| Approval gate on commands (argv-prefix rules) and a target gate checked again at connect time | Scope enforced at the moment a connection is made, not just at planning |
| Per-host noise governor (rate, burst, jitter, backoff on 429/503) | Applies to all agent traffic, not only our safe probes |
| Token and turn budgets with a forced wrap-up | Caps Max usage per task |
| `ask_operator`: on an environmental block, stop and hand the operator one copy-paste command | Matches our probe doctrine |
| Reporter role that writes the report when a finding is confirmed | Same as our report author, triggered automatically |
| Credentials sealed at rest (AES-GCM) | For the program accounts' tokens |

## Where recon-ctl beats ARTEX

1. **Bug-bounty aware.** Per-asset scope and pays across 5 platforms, program exclusions,
   duplicate history. ARTEX knows only the scope rows you type in.
2. **Program rules enforced at the network layer.** Each program's policy compiles into the
   proxy: required User-Agent rewritten onto every request, banned hosts dropped, rate capped,
   scanners refused on "no automated scanners" programs. In ARTEX the UA covers only some
   request paths, and a curl from the shell carries its own.
3. **A finding counts only after a deterministic check passes.** A model claim is a candidate.
   The harness replays the recorded request and checks a class-specific oracle (below). ARTEX
   relies on the model's self-check plus traffic binding.
4. **Fresh-surface autopilot.** CT and scope-change feeds start tasks automatically. ARTEX has
   no continuous mode.
5. **Max plan, no API bill.** Claude Code headless with an OAuth token, the same way job-agent
   runs it in Docker.
6. **Lean.** Target size is a few thousand lines of Python on SQLite, not 120k lines on Postgres.

## Architecture

```
 fresh feed (CT, new scope assets)        operator (/program, recon-ui)
            |                                        |
            v                                        v
      [task queue]  <---- scope + pays gate + program policy ---->
            |
            v
      planner (claude -p, no shell) --- intents ---> worker (claude -p + Bash, sandbox)
            ^                                              |
            |                                   all target traffic
            |                                              v
       graph store (SQLite)  <--- flows, facts ---  recording proxy (mitmproxy)
            |                                       UA rewrite, host allowlist,
            v                                       rate limit, scanner block
   candidate finding ---> validator (harness, no model)    |
            |                 replay + oracle              v
            v                                     host Mullvad exit           
   fingerprint dedup ---> report writer ---> #review + recon-ui worklist
```

### Components

| Component | Job | Built from |
|---|---|---|
| Task store | `tasks`, `intents`, `facts`, `findings`, `assets`, `flows` tables in one SQLite file | extends `findings.db` / `engine/state.py` |
| Policy compiler | Program policy JSON to proxy rules (UA, host allow/deny, rate, scanner ban) | new; reads `scope/`, the workspace policy snapshot |
| Recording proxy | mitmproxy addon: enforce policy, record flows, refuse anything off the allowlist (fail closed) | new, about 300 lines |
| Sandbox | Docker image with the tools; network only to the proxy; Claude Code inside, authed by OAuth token | new image; tools from the current box |
| Planner | Reads the graph, writes intents, judges goals; has no shell | `claude -p` with a JSON schema |
| Worker | Claims one intent, runs tools in the sandbox, writes facts and candidates | `claude -p` with Bash in the container |
| Validator | Replays the candidate's recorded request and checks its class oracle | new; uses `engine/impact.py` |
| Dedup | Fingerprint plus our findings and notes history | new |
| Reporter | Writes the report for a validated finding | existing report author |
| Scheduler | Starts tasks from the fresh feed or the operator; enforces daily Max budget | replaces `recon_daemon.sh` lanes |

### Validators (the XBOW lesson)

| Class | Oracle the harness checks |
|---|---|
| XSS | Headless Chromium runs the PoC URL and our unique marker executes |
| SQLi | Boolean or error differential reproduces, then sqlmap confirms the banner only |
| SSRF, blind injection, RCE | An interactsh callback carrying this candidate's unique token arrives |
| Path traversal / file read | Response matches the expected content of the harmless file named in the PoC |
| Exposure chains (actuator, bucket, .env, source maps) | `impact.scan_secrets` / `classify_data` find recovered credentials or personal data |
| Takeover | Claimability check (NXDOMAIN, NoSuchBucket, unclaimed fingerprint) |
| Default credentials | Login response shows an authenticated page; screenshot saved; logout sent |
| Access control (on-demand, owned accounts only) | Account B's request returns account A's object, with A's own read as the positive control |

Anything without an oracle stays a lead for the operator. It never becomes a finding by itself.

### Hard lines (unchanged, enforced in the proxy where possible)

Owned accounts only; never another user's object (ARTEX allows up to three; we allow none). No data
harvest, no money movement, no destructive actions, no denial of service. Proof stops at the
benign primitive listed above.

## The program module, rebuilt on the engine

What hurts today (measured on the Infomaniak workspace): 45 long free-text notes, 23 follow-ups
mixing tests with operator chores, leads in separate markdown files, loose request files instead
of recorded traffic, the UA tag appended by hand in each script, and coverage that is a
hand-set status per WSTG row (51 done, 22 n/a, 24 in progress, 0 findings).

| Today | v4 |
|---|---|
| Workspace JSON + `leads/*.md` + `bin/*.sh` + `requests/` + `enum/` spread over one folder | One program folder: `program.json` (state), `policy.json`, `assets`, `accounts` (sealed), `flows/` (recorded) |
| Policy read by eye; UA added per script | `policy.json` compiled into the proxy; every request obeys it automatically |
| Notes and follow-ups as prose | Graph rows: hypothesis, planned test, executed (with flows), verdict (finding or negative) |
| Operator chores buried in follow-ups | A separate **Needs you** queue: one command or one click each, ordered by what it unblocks |
| WSTG status set by hand | Coverage computed from executed tests anchored to assets; a WSTG row is done when a test ran on its hosts |
| Lead handed to the Hunter session by message | "Run task" on a lead starts an on-demand engine task with the program's accounts and policy |
| Walk artifact built from the JSON | Same artifact, generated from the graph, same URL |

STRIDE first and the WSTG order stay. They become how the planner seeds intents for a program
task, instead of a checklist filled in by hand.

## Phases (each ends with something running end to end)

| # | Phase | Done when |
|---|---|---|
| 1 | Sandbox + recording proxy + policy compiler | One curl from the sandbox to an Infomaniak host arrives with the tagged UA, through Mullvad, recorded; an off-scope host is refused |
| 2 | Task store + planner/worker loop + budgets + `ask_operator` | A task runs against a local vulnerable lab app and writes intents and facts |
| 3 | Validators + dedup + reporter | The lab task produces validated findings with replayable flows and no unvalidated ones |
| 4 | Program module v2 + on-demand mode | Infomaniak migrated; H15 runs as an on-demand task with A/B accounts and returns a verdict |
| 5 | Always-on fresh-surface scheduler | Daemon starts tasks on fresh hosts within the daily Max budget |
| 6 | Delete the old lanes | Only the v4 core, the scope DB, the fresh feed, the tunnel pool and recon-ui remain |

## Open questions (answer before phase 4)

1. Daily Max budget for the always-on mode: how many task-hours per day may it spend?
2. Should on-demand program tasks replace the Hunter session for lead validation, or feed it?
3. Burp stays available for your manual work; the engine uses mitmproxy so it runs without Burp
   open. OK?
