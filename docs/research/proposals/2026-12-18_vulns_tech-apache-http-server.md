# PROPOSAL (proposal) for docs/knowledge/tech-apache-http-server.md — vulns 2026-12-18
_Review and apply manually; not auto-merged into the KB._

## CVE-2026-137827 (added 2026-12-18)
- mod_http2 missing-sync heap corruption → crash / potential unauth RCE.
- Affected: 2.4.17–2.4.71. Fixed: 2.4.72 (2026-12-09).
- Precondition (not default, not remotely fingerprintable yet): HTTP/2 enabled AND reverse-DNS
  lookup of client address active (`Require host` or `HostnameLookups On`).
- Status: no public exploit/PoC, no known external detection for the reverse-DNS precondition.
  Treat version+HTTP/2(ALPN h2) match as LEAD only — do not mint without a working PoC or a
  reliable precondition signal.
- Source: https://thehackernews.com/2026/12/apache-patches-critical-http2-flaw-that.html
