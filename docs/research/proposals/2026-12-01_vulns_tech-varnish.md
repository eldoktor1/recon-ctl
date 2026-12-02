# PROPOSAL (proposal) for docs/knowledge/tech-varnish.md — vulns 2026-12-01
_Review and apply manually; not auto-merged into the KB._

## Known CVEs to version-check (added 2026-12-01)
- CVE-2026-34475: Varnish Cache < 8.0.1 / Enterprise < 6.0.16r12 — unchecked req.url (path `/`, HTTP/1.1) → cache poisoning / auth bypass. Fixed VSV00018.
- CVE-2026-50052: Varnish Cache < 9.0.3 — HTTP/2 parsing deficiency → request smuggling → backend desync → cache poisoning/auth bypass. Fixed VSV00019.
- Detection: Via / X-Varnish response headers often carry version (when not stripped by config) — check before treating as unverifiable.
- Sources: https://www.sentinelone.com/vulnerability-database/cve-2026-34475/, https://www.openwall.com/lists/oss-security/2026/07/01/9
