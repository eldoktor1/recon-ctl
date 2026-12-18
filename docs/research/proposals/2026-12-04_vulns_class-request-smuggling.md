# PROPOSAL (proposal) for docs/knowledge/class-request-smuggling.md — vulns 2026-12-04
_Review and apply manually; not auto-merged into the KB._

## HTTP/3 (QUIC) smuggling — new class variant (2026-12)
Two 2026 CVEs confirm HTTP/3-to-backend desync is now a real, non-theoretical smuggling vector, not just HTTP/1↔HTTP/1 or H2↔H1:
- **nginx CVE-2026-95101**: QUIC unknown-frame skip-length leaks into the DATA byte counter, bypassing `client_max_body_size` when `listen ... quic` is enabled and `proxy_request_buffering` is default `on`. Affected 1.25.0–1.31.6, fixed 1.30.6/1.31.7.
- **HAProxy CVE-2026-33555 / CVE-2026-90678**: a single QUIC FIN frame (or Content-Length/chunked mismatch) on an HTTP/3 frontend desyncs the backend HTTP/1.1 connection pool, smuggling across unrelated users. Affected HAProxy 3.3.0–3.4.4 / 3.5-dev1-5.

**Detection pattern (unauth-safe, applies to ANY HTTP/3-terminating edge — Cloudflare, CloudFront, GCP CDN, nginx, HAProxy, Varnish):**
1. Confirm HTTP/3 is actually offered: ALPN `h3` on a QUIC/UDP:443 probe, or `Alt-Svc: h3=...` response header. This is the precondition gate — absent h3, these classes don't apply regardless of backend version.
2. If h3 is offered + backend/version is in-range, treat as LEAD (not confirmed) and apply the standard differential-response smuggling probe (never a raw exploit) to check for desync — same methodology as our existing HTTP/1 smuggling primitive, just dial the frontend request to HTTP/3.
3. CDN-fronted hosts: the CDN is very likely the HTTP/3 terminator and the origin is HTTP/1.1 — exactly the topology both CVEs exploit. Worth a differential probe pass on any CDN-fronted in-scope host that negotiates h3.
