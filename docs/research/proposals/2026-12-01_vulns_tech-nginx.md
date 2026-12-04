# PROPOSAL (proposal) for docs/knowledge/tech-nginx.md — vulns 2026-12-01
_Review and apply manually; not auto-merged into the KB._

## NGINX2Root (Nov 2026) — CVE-2026-123007/123633/121810/123634/113425
- Affected: nginx 1.9.5 – 1.31.8 (our fingerprinted Nginx:1.29.7 is in-range). Fixed: 1.31.9 mainline / 1.30.7 stable.
- Per-CVE precondition (version alone is NOT enough — check the feature):
  - 123007, 123633: HTTP/2 must be enabled (check ALPN `h2` offered, not just `Server:` header — header may be suppressed).
  - 121810: HTTP/3/QUIC listener active.
  - 123634: `resolver` directive + request-derived `proxy_pass` + `mirror` directive combined.
  - 113425: mail proxy module configured (unlikely on bug-bounty web edges).
- Exploitability: 123007 has a public PoC (Rapid7/Stephen Fewer) but needs ~128GB of HTTP/2 traffic + x86-64 + ASLR bypass — crash-grade, RCE not independently reproduced by researchers for any of the five. Treat as `recon_nday.sh` LEAD (in-range version + precondition fingerprint), never P0 without an actual RCE PoC.
- Detect unauth-safe: version string if unsuppressed; ALPN `h2`/`h3` negotiation as the feature-precondition signal.
- Sources: https://www.tenable.com/blog/nginx2root-cve-2026-123007-frequently-asked-questions-about-five-critical-nginx , https://thehackernews.com/2026/11/10-year-old-nginx-http2-flaw-lets.html
