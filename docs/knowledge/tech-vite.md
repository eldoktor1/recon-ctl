# Vite dev server: attack surface and hunt notes

Researched 2026-12-14 (picked from vulmon.com/trends). Sources at the bottom.

## Why exposed Vite dev servers matter
A Vite **dev** server (`vite`, `npm run dev`) serves the project's source modules on demand. It is only
meant for localhost; it becomes reachable when started with `--host` / `server.host`, or when a reverse
proxy forwards public traffic to 127.0.0.1:5173. Production builds (`vite build`, static files) and
`vite preview` are NOT dev servers and are not affected by the CVE below.
They live on short-lived dev / staging / preview / feature-branch hosts, which the crowd rarely re-scans.

## Fingerprint
- Dev server: the root HTML contains `<script type="module" src="/@vite/client">`. Often also
  `/@react-refresh`, `/src/main.tsx`, `/node_modules/.vite/deps/`.
- Production build: hashed bundle `/assets/index-<hash>.js`, no `/@vite/client`.
- The default template title (`Vite + React + TS`, `Vite App`) appears on BOTH dev and production, so a
  title alone proves nothing (2026-12-14: ledger-sell.moonpay.com had the title but was a prod build).
- `/__vite_ping` is not reliable (SPA fallback answers it).
- The dev server never discloses its version in headers or body.
- Shodan: `http.html:"/@vite/client"` (~18k services worldwide on 2026-12-14). Bounty assets mostly sit
  behind CDNs, so Shodan hostname/cert filters found none on paying scopes; probing in-scope hosts finds
  more.

## CVE-2026-140097 (GHSA-p4f5-76q4-ffq7): virtual-module injection -> file read / RCE
- Vite builds two stub modules, `__vite-browser-external:<suffix>` and
  `__vite-optional-peer-dep:<suffix>`, by pasting the request-derived id into a template literal
  unescaped. Any client can request them under `/@id/`. A backtick in the suffix becomes module code.
- File read: injected `import '/@fs/<path>'` adds a file outside `server.fs` allow to the module graph, then
  `GET /@fs/<path>` returns it. RCE: Vite `eval`s `import.meta.glob` / `new Worker` options; reachable via
  `globalThis.process.getBuiltinModule("node:child_process")`.
- Affected: vite 4.0.0 to 6.4.5 (no 4.x/5.x fix), 7.0.0 to 7.3.7, 8.0.0 to 8.1.6, 8.2.0 to 8.2.4, 8.3.0 to
  8.3.6, vite-plus up to 1.5.0. Fixed: 6.4.6, 7.3.8, 8.1.7, 8.2.6 (8.2.5 never reached npm), 8.3.7,
  vite-plus 1.5.1.
- Timeline: fixes 2026-11-09, advisory 2026-11-10, CVE + public PoC 2026-11-30, exploitation from 12-01
  (VulnCheck), Unit 42 report 12-10 (Havoc implant), CISA KEV 2026-12-11.
- No official nuclei template found on 2026-12-14.

### Safe version check (no injection, no file read, no code execution)
Only on a host already fingerprinted as a dev server: one `GET /@id/__vite-browser-external:fs`. That is
the same stub Vite serves when client code imports a Node built-in.
- Patched (6.4.6+ / 7.3.8+ / Rolldown fix): body contains `const path = "fs"` and `Module "${path}"`.
- Vulnerable: body contains `Module "fs" has been externalized` with the id pasted in directly.
- Anything else: unknown; do not escalate to an injection.
The fix commits (vite e5f23b6 / 4b42910, Rolldown 04a3d02) are exactly this change, so the structure is
a reliable version oracle.

### Proof for a report, and where it stops
- Exposed dev server + the stub structure above = vulnerable, network-reachable instance.
- The file-read and RCE primitives are on our NEVER list (file-read CVEs, RCE). Do not request `/@fs/`
  outside the allow list and never inject glob/Worker payloads.
- If a program demands more than the structural proof, the most a report shows is an inert break-out:
  a suffix that closes the literal and adds a harmless `export const` marker, proving request data becomes
  module code. It runs nothing on the server. Operator call, one request.

### Eligibility timing
- 30-day "recent CVE" clauses: patch 11-09 / advisory 11-10, so YWH "less than 30 days since patch" and
  HackerOne core-ineligible "disclosed within 30 days" have both passed. Visa (N<31 days) passed.
  MercadoLibre counts from CVE publication (11-30), so it opens 2026-12-30.
- A bare "exposed dev server" without the CVE proof is often closed as informative.

## Sources
- https://vulmon.com/vulnerabilitydetails?qid=CVE-2026-140097
- https://corgea.com/research/cve-2026-140097-vite-dev-server-virtual-module-injection-exploited-december-2026
- https://github.com/foxcornlab/vite-scanner
- https://labs.cloudsecurityalliance.org/research/csa-research-note-vite-cve-2026-140097-dev-server-exploitati/
- https://atlasum.net/blog/vite-dev-server-virtual-module-rce
