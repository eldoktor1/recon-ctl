# PROPOSAL (proposal) for docs/knowledge/class-request-smuggling.md — vulns 2026-12-01
_Review and apply manually; not auto-merged into the KB._

## Varnish Cache CVE-2026-50052 (request smuggling, before 9.0.3)
- Precondition: HTTP/2 explicitly enabled on the Varnish listener (same "feature flag over version" pattern as nginx/Apache HTTP/2 CVEs this cycle). Version alone isn't sufficient to claim exploitable.
- Detect unauth-safe: `X-Varnish`/`Via` header for version, confirm ALPN `h2` is actually negotiated on the Varnish-fronted edge (not just the backend origin).
- Impact if exploitable: cache poisoning, auth bypass, info disclosure — fold into recon_wcd.sh's smuggling-adjacent differential probes; still requires a demonstrated split response, not just version+flag match, to mint.
- Source: https://www.sentinelone.com/vulnerability-database/cve-2026-50052/
