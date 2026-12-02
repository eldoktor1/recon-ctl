# recon-ctl v4: an active engine, and a program module that runs on it

Status: DRAFT for operator approval, 2026-12-02. Nothing here is built yet.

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
            v                                     Mullvad tunnel pool (gluetun)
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
