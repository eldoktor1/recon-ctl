# PROPOSAL (proposal) for docs/knowledge/class-cdn-origin-bypass.md — vulns 2026-12-18
_Review and apply manually; not auto-merged into the KB._

## Cloudflare Worker / origin-IP-allowlist bypass (added 2026-12-18, research from 2026-12-09/16)

A target that protects its real origin with a **Cloudflare-IP-range allowlist** (instead of
Authenticated Origin Pulls mTLS or a locked Cloudflare Tunnel) can be reached by ANY attacker's own
Cloudflare Worker — not just the target's. The Worker proxies straight to the origin IP; the request
arrives from a generic Cloudflare egress IP, which satisfies the allowlist rule, but never passed
through the target's own zone — so it skips the target's WAF rules, rate limits, and edge-login.

**Prereqs:** (1) the target's real origin IP is known (routine recon: historical DNS, Censys/Shodan,
crt.sh SAN history, SecurityTrails — often leaks even through a CF-fronted domain); (2) the origin
firewall rule is IP-range-based, not cert/Tunnel-based.

**Detect (unauth-safe):** hit the origin IP directly (correct Host header + SNI) vs through the CF zone
and diff behavior — if a path that's WAF-blocked or rate-limited through the zone is NOT blocked/limited
hitting the origin IP directly, the allowlist is IP-range-based and bypassable by anyone's Worker. This
is a config LEAD, not an exploit by itself — chase it toward whatever the WAF/rate-limit was actually
protecting (auth endpoint brute-force, admin path, etc.) for impact.

**Fix the target would need (for report framing):** Authenticated Origin Pulls (mTLS cert) or Cloudflare
Tunnel instead of IP-range allowlisting.

Sources: https://andreafortuna.org/2026/12/16/cloudflare-workers-waf-bypass/ ,
https://playciso.com/blog/cloudflare-workers-waf-bypass-origin-ip-allowlist
