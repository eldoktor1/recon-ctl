# PROPOSAL (proposal) for docs/knowledge/tech-apache-http-server.md — vulns 2026-12-20
_Review and apply manually; not auto-merged into the KB._

## CVE-2026-137827 — mod_http2 heap corruption (2.4.17–2.4.71, fixed 2.4.72)
- Needs HTTP/2 explicitly enabled AND HostnameLookups On / Require host ACLs — neither default.
- No safe unauth fingerprint; triggering it is a crash/DoS primitive — version+config LEAD only, never actively probe (violates non-destructive doctrine).
- Source: https://thehackernews.com/2026/12/apache-patches-critical-http2-flaw-that.html
