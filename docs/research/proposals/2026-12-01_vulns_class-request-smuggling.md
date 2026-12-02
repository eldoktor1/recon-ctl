# PROPOSAL (proposal) for docs/knowledge/class-request-smuggling.md — vulns 2026-12-01
_Review and apply manually; not auto-merged into the KB._

## Varnish Cache HTTP/2 desync — CVE-2026-50052 / VSV00019 (added 2026-12-01)
Backend request desync (smuggling) via HTTP/2 request parsing deficiency → cache poisoning / auth bypass /
possible info disclosure. Affected: Varnish Cache 7.6.0-8.0.1, 6.0 LTS 6.0.14-6.0.17, "Vinyl Cache" 9.0.0,
up to 9.0.2 generally. Varnish Enterprise unaffected. **Hard precondition: HTTP/2 support is OFF by default**
— only exploitable if the deployment explicitly set `feature` param to include `+http2`. Fixed 9.0.3/8.0.2/
6.0.18 (2026-05-18). No public PoC. Detection: can't tell from outside whether +http2 feature flag is set
without an actual HTTP/2 connection succeeding against the Varnish frontend itself (not just an origin behind
it) — treat version-in-range as LEAD only, never mint without confirming the Varnish layer itself speaks h2.
Source: varnish.org/docs/security/vsv00019
