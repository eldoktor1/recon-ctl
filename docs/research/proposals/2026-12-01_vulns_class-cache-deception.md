# PROPOSAL (proposal) for docs/knowledge/class-cache-deception.md — vulns 2026-12-01
_Review and apply manually; not auto-merged into the KB._

## Unkeyed Host-header / X-Forwarded-Host as a cache-poisoning input (added 2026-12-01, Shopify disclosed pattern)
- Technique: send `Host: <target-domain>:<unused-port>` (or `X-Forwarded-Host: <attacker-domain>`) — if the response reflects/uses it AND gets cached under the normal cache key (header not part of the key), the poisoned response serves to all subsequent visitors.
- Add to recon_wcd.sh probe set alongside existing path-confusion checks; use our own cache-buster per existing safety rule, never poison the shared cache for real.
- Precedent: themes.shopify.com $2,900, shopify CDN hosts $3,800, X-Forwarded-Host on shopify.com $1,000 (HackerOne #1096609).
