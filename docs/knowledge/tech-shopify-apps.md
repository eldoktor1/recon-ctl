# tech-shopify-apps — Shopify app/SDK security surface

Shopify (platform) is in our top in-scope tech list. Distinguish between the **Shopify platform itself**
(out of our reach — Shopify's own bug bounty, not our targets) and **merchant-built apps using Shopify's
official SDKs** (`shopify_api` gem, `@shopify/shopify-app-js`, PHP/Python equivalents) — these run on
OUR in-scope hosts when a target builds a Shopify app/integration.

## 2026-12-17 SDK advisory (all 4 languages patched same day)
- **Ruby `shopify_api` gem — CRITICAL ×3:**
  - Improper session-token validation
  - Improper webhook-signature validation
  - Improper session-cookie validation in OAuth helpers
  - Improper active-session isolation (cross-merchant session confusion)
- **JS (`@shopify/shopify-app-js`) — Medium:** improper App Proxy signature validation; improper
  encoding of REST resource IDs (potential injection/IDOR surface via resource ID param)
- **PHP — Medium:** improper App Proxy signature validation; improper CORS preflight handling

## How to enumerate / detect (unauth-safe)
- Fingerprint via app webhook endpoints (`/webhooks/*`), OAuth callback paths (`/auth/callback`,
  `/auth/shopify/callback`), and App Proxy routes (`/apps/<proxy-subpath>/...`) in jsintel/katana crawls.
- JS bundle / package-lock version strings for `shopify_api` gem version or `@shopify/shopify-app-js`
  npm version reveal patch status.
- Webhook-signature validation bugs are testable unauth (send a webhook payload with a malformed/missing
  HMAC and see if it's still processed) — SAFE primitive (no state mutation needed to prove the
  validation gap; a processed-but-benign webhook is the signal).
- App Proxy signature bypass: the proxy path signs requests Shopify→app; a bypass means the app accepts
  unsigned/forged requests appearing to originate from a merchant's storefront — LEAD only, needs the
  "did it process an unsigned request" differential, not data harvest.

## Why it matters to us
Session/webhook/signature validation bugs in the SDK itself = any app built on an unpatched version
inherits the auth-bypass, regardless of how careful the app's own code is. Worth checking SDK version on
every Shopify-app-shaped host we touch going forward, not just the app's own code.

Source: https://community.shopify.dev/t/important-security-updates-available-for-shopify-official-app-packages-javascript-ruby-php-python/40748 (2026-12-17)
