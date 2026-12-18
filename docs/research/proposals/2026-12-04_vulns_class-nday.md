# PROPOSAL (proposal) for docs/knowledge/class-nday.md — vulns 2026-12-04
_Review and apply manually; not auto-merged into the KB._

## CVE-2026-119618 Apache mod_http2 — PoC status update (2026-12-04)
A GitHub repo (cveForge/CVE-2026-119618) publishes a "weaponised PoC driver" (header-table shaping +
allocator free-list priming + controlled heap overlap, RCE roadmap) for the assign_headers() race.
Singapore CSA claimed active exploitation + public PoC (mid-Nov 2026); independent researchers could
NOT verify a working PoC as of 2026-11-13, and it is not in CISA KEV. Treat as LEAD only — confirmed
version 2.4.55-2.4.70 + HTTP/2 (ALPN h2) active is the detection bar, same as before; do not upgrade to
P0 on the PoC-claim alone, verification is contested.
Sources: https://github.com/cveForge/CVE-2026-119618, https://socprime.com/blog/cve-2026-119618-critical-apache-http-2-flaw-enables-remote-code-execution/
