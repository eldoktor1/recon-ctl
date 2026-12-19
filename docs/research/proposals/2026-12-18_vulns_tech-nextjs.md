# PROPOSAL (proposal) for docs/knowledge/tech-nextjs.md — vulns 2026-12-18
_Review and apply manually; not auto-merged into the KB._

## CVE-2025-29927 — middleware auth-bypass via `x-middleware-subrequest` (KEV-listed 2026-12-16)
Self-hosted (non-Vercel) Next.js only. Affected: 11.1.4-12.3.4, 13.x<13.5.9, 14.x<14.2.25, 15.x<15.2.3.
Send `x-middleware-subrequest: middleware:middleware:middleware:middleware:middleware` to a path the app
gates in middleware (not a route handler/page-level check). Middleware is skipped entirely — if the
protected content/response comes back vs a bare request getting redirected/401, that diff IS the exploit
(behavioral primitive, not version-only). Check for Vercel hosting first (`x-vercel-id` header etc.) —
Vercel-hosted deployments are auto-protected and this doesn't apply. CVSS 9.1.
Sources: https://github.com/advisories/GHSA-f82v-jwr5-mffw
