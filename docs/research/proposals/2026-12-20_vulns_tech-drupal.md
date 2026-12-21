# PROPOSAL (proposal) for docs/knowledge/tech-drupal.md — vulns 2026-12-20
_Review and apply manually; not auto-merged into the KB._

## CVE-2026-154269 — JSON:API missing-authorization (KEV 2026-12-17, actively exploited)
- Anonymous GET to a JSON:API collection (`/jsonapi/node/<type>`) returns entity data that should require a role.
- Affected: core ≤10.6.24, 11.0.0–11.4.15, 11.5.0–11.5.1, 12.0.0–12.0.1. Fixed: 12.0.1 (SA-CORE-2026-020).
- Unauth-safe confirm primitive: version-fingerprint (`/CHANGELOG.txt`, generator meta) + GET a JSON:API collection unauthenticated; data returned = CONFIRMED, not just a KEV tech-class match.
- Source: https://www.rescana.com/post/drupal-core-cve-2026-154269-json-api-flaw-exploited-to-expose-restricted-data-update-now
