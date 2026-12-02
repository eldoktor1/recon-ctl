# PROPOSAL (proposal) for docs/knowledge/class-cache-deception.md — vulns 2026-12-01
_Review and apply manually; not auto-merged into the KB._

## Cloudflare/CDN header-count cache-key bypass (added 2026-12-01)
Reusable technique from a fixed Cloudflare bug (HackerOne #3027461, disclosed ~2026-11): CDNs/reverse-proxies
with a hard header-count parse limit (OpenResty/nginx default = 100 headers) may stop evaluating Cache
Rules / Custom Cache Key / keyed headers once the request's header count crosses a threshold near that cap
(Cloudflare's was 94) — later keyed headers get silently dropped from the cache-key computation, so a
request crafted with >94 headers can force a cache-key collision with a request that *should* vary by one
of those headers (e.g. User-Agent-keyed content) → cache poisoning → stored XSS if the colliding response
is attacker-influenced.
**Our WCD application (recon_wcd.sh):** add a header-count-padding probe variant — send N decoy headers
(90-110 range, our own unique cache-buster path as always) and check whether a response that SHOULD vary by
a known keyed header starts being served identically regardless of that header's value once the padding
crosses the limit. SAFE: use our own cache-buster key, never poison the shared cache under a real user's key.
Separately: Cloudflare Pingora CVE-2026-2836 ("host-blind cache poisoning") is the same lesson from the other
direction — verify a cache key actually binds every header/param the CDN *claims* it keys on, don't assume it.
Sources: cyberpress.org/pingora-vulnerabilities, cybersecuritynews.com/cloudflare-xss-vulnerability, NVD CVE-2026-2836.

## Cloudflare /cdn-cgi/image/ resize endpoint as unauth fingerprint + XSS surface (added 2026-12-01)
"Cache Me If You Can" (Searchlight Cyber, 2026-10-28) chained weaknesses in Cloudflare's Image Resizing
feature (`/cdn-cgi/image/<options>/<source>` path) to bypass CSP and execute JS, demoed on cloudflare.com.
Unauth fingerprint for any Cloudflare-fronted in-scope host: GET `/cdn-cgi/image/width=1/<same-host-path>` —
200+resized-image means the feature is enabled (fresh, narrow attack surface); 404 means it's off. Read the
full writeup before attempting reproduction — exact chain steps weren't captured in this digest pass.
Source: cryptika.com/researchers-chain-cloudflare-security-flaws-to-bypass-csp-and-execute-malicious-javascript
