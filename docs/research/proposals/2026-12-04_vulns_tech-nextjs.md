# PROPOSAL (proposal) for docs/knowledge/tech-nextjs.md — vulns 2026-12-04
_Review and apply manually; not auto-merged into the KB._

## CVE-2026-119348 — self-hosted App Router / fetch-cache response-framing smuggling
Self-hosted (NOT Vercel-hosted) Next.js apps whose App Router Route Handlers or fetch-cache replay
forward an upstream fetch's response unchanged can leak mismatched framing headers (content-length /
content-encoding / transfer-encoding vs actual body) because the fetch layer silently decodes
compression but preserves original headers — a request-smuggling primitive against whatever reverse
proxy fronts the Next.js server.
- Affected: self-hosted App Router, next < 15.5.29 / < 16.4.5. Fixed 2026-11-03.
- Detect (unauth-safe): Next.js build-id/framework fingerprint + version; confirm deployment is
  self-hosted (not vercel.app / x-vercel-id headers) and uses Route Handlers that proxy an external fetch.
- Confirming exploitation needs an active desync differential probe, same care as our existing
  request-smuggling primitive — version+self-hosted match alone is a LEAD, not confirmed.
Sources: https://security.snyk.io/vuln/SNYK-JS-NEXT-22733204, https://dev.to/parsajiravand/nextjs-response-injection-the-bug-behind-cve-2026-119348-jan
