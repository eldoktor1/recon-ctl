# PROPOSAL (proposal) for docs/knowledge/tech-argocd.md — vulns 2026-12-18
_Review and apply manually; not auto-merged into the KB._

## CVE-2024-37152 — unauth `/api/v1/settings` disclosure (KEV-listed 2026-12-16)
Affected: >=2.9.3<2.9.17, >=2.10.0<2.10.12, >=2.11.0<2.11.3. `GET /api/v1/settings` with no auth header.
200+JSON settings body = confirmed disclosure (OIDC/URL/banner config depending on deployment); 401/403=patched.
Source: https://github.com/advisories/GHSA-87p9-x75h-p4j2
