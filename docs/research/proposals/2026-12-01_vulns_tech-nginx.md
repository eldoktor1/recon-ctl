# PROPOSAL (proposal) for docs/knowledge/tech-nginx.md — vulns 2026-12-01
_Review and apply manually; not auto-merged into the KB._

## CVE-2026-123633 / CVE-2026-123007 — unauth RCE via HTTP/2 (added 2026-12-01)
- Affected: nginx 1.9.5–1.31.8 (123007), 1.19.7–1.31.8 (123633). Fixed: 1.30.7 stable / 1.31.9 mainline.
- Precondition: HTTP/2 enabled on the listener (ALPN `h2` offered). No public PoC; vendor withheld exploit detail, lab-confirmed RCE only.
- Detect (unauth-safe): Server header version (if unsuppressed) + ALPN h2 negotiation. In-range + HTTP/2-confirmed = LEAD for recon_nday.sh, never P0 without a working PoC.
- Source: https://www.wiz.io/blog/nginx-http2-rce-vulnerabilities (F5 advisory, 2026-11-18)
