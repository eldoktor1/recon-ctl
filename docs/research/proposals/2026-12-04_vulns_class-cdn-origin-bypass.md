# PROPOSAL (proposal) for docs/knowledge/class-cdn-origin-bypass.md — vulns 2026-12-04
_Review and apply manually; not auto-merged into the KB._

## HTTP/2 frame-fragmentation WAF-inspection bypass (CVE-2026-13762, Amazon CloudFront+WAF, patched 2026-12)
Technique class: a CDN inspects only the first HTTP/2 DATA frame of a request body (WAF layer), while the
edge (CloudFront) reassembles the full fragmented body before forwarding to origin — a payload split across
frames defeats body-inspection managed rules without the origin app ever seeing a difference.
AWS fixed this server-side (no customer action) — not testable on CloudFront anymore. Keep as a probe
idea: on any other CDN+WAF combo in our top-tech (Cloudflare, Google Cloud CDN), test whether a
WAF-blocked payload (e.g. a canary SQLi/XSS string) succeeds when split across multiple small HTTP/2
DATA frames vs. one frame. Safe probe: send the canary pattern fragmented, confirm it's NOT blocked
(403/WAF page) where the unfragmented version IS blocked — a differential, non-destructive primitive.
Sources: https://www.sentinelone.com/vulnerability-database/cve-2026-13762/, https://github.com/advisories/ghsa-9jjc-h3c2-fw2v
