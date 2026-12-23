# PROPOSAL (proposal) for docs/knowledge/tech-shopify-apps.md — vulns 2026-12-22
_Review and apply manually; not auto-merged into the KB._

## Official Shopify app-framework CVEs (Dec 17 2026 patch wave)
Applies to in-scope targets that are **merchant-built Shopify apps**, not Shopify.com itself.

- CVE-2026-63414 — `shopify_app` (Ruby) 22.1.0–23.0.2 → fix 23.0.3. Cross-shop authorization
  bypass: a session token valid for shop A + a forged `shop=` query param can make app code
  trust shop B's context if it relies on `params[:shop]`/`current_shopify_domain` for authz
  decisions. IDOR-class, framework-level. Confirm = authed 2-shop differential (human-in-loop).
- `shopify_api` (Ruby) → fix 16.4.2: GHSA-m9v2-9883-93p8 (session-token + webhook-signature
  validation), GHSA-mr49-h799-r76x (session-cookie validation in OAuth helpers),
  GHSA-3p73-mfph-53hq (active-session isolation). Shopify recommends rotating the app's client
  secret post-patch for the webhook-signature one — treat as a real auth-bypass primitive, not
  cosmetic.
- `@shopify/shopify-api` (JS) ≤15.1.4 → 15.1.5, `shopify-app-remix` ≤6.0.8 → 6.0.9,
  `shopify-app-react-router` ≤4.0.6 → 4.0.7: app-proxy signature-validation bypass
  (GHSA-r8hc-xqqh-wh38), error-boundary HTML injection of untrusted input (GHSA-v44q-8jp9-8wg6,
  stored/reflected-XSS-adjacent), unencoded REST resource IDs → request mis-routing
  (GHSA-3cmw-hj8x-7729).
- Detect in-range version via jsintel package mining (`@shopify/shopify-api` version string in
  bundled JS / leaked sourcemap) or an exposed `Gemfile.lock`. In-range = n-day LEAD only;
  cross-shop/session bugs require authed 2-shop differential testing, never auto-probed.
- Sources: https://shopify.dev/changelog/posts/important-security-updates-released-for-shopify-s-official-app-packages ,
  https://o3.security/vulnerability/CVE-2026-63414
