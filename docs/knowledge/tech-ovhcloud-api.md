# tech: OVHcloud API + console (auth planes, IAM, where authz lives)

Learned 2026-11-27 for the YesWeHack `ovh` program walk, from public docs (docs.ovhcloud.com) and the
open-source console (github.com/ovh/manager). No target traffic was used. Program-specific scope and
test state live in the `ovh` workspace, not here.

## Hosts
- Current docs point every API call at `api.eu.ovhcloud.com` (`/1.0`, `/v2`, `/console`, `/createToken`,
  `/auth/?credentialToken=`). Older hosts: `api.ovh.com`, `eu.api.ovh.com`. Check program scope per host:
  the YWH program lists `api.ovh.com` and `www.ovh.com`, not `api.eu.ovhcloud.com`.
- EU console: `www.ovh.com/manager/`, login `www.ovh.com/auth/`, OAuth2 token `www.ovh.com/auth/oauth2/token`
  (CA: `ca.ovh.com/auth/oauth2/token`).
- The console never calls the API host directly. It goes through same-origin proxies on `www.ovh.com`
  under the session cookie (`packages/manager/core/api/src/client.ts`):
  `/engine/apiv6` (API v1), `/engine/api/v2` (API v2), `/engine/2api` (BFF, its own routes such as
  `/sws/billing/refunds`, `/sws/agreements`, `/sws/billing/ovhaccount`, `/sws/vps/{sn}/tasks/uncompleted`,
  `/billing/services`, `/feature/{list}/availability`), `/engine/ws`.
- Status `471` from the proxy = "low order session", the console forces a re-login (step-up tier).

## Credential planes (authz must agree across all of them)
1. Console session cookie.
2. Legacy AK/AS/CK: `POST /auth/credential` with `accessRules: [{method, path}]` (`*` wildcard), user
   approves at `validationUrl`. Signature `"$1$" + SHA1(AS+"+"+CK+"+"+METHOD+"+"+URL+"+"+BODY+"+"+TS)`.
   Effective right = CK rules AND the IAM rights of the identity that validated it.
3. OAuth2 service accounts: `/me/api/oauth2/client` (CLIENT_CREDENTIALS, or AUTHORIZATION_CODE with
   `callbackUrls`), `scope=all`, identity `urn:v1:eu:identity:credential:<nic>/oauth2-<clientId>`.
4. Personal Access Token (Nov 2025): `POST /me/identity/user/{user}/token`, JWT bearer, no expiry by default.
5. Sub-account CK: `POST /me/subAccount/{id}/createConsumerKey`.
- IP restriction (`/me/accessRestriction/ip`) protects the console only, not the API (documented). Reaching
  the API from another IP is by design.

## IAM
- Identities: account (NIC handle `aa00000-ovh`, root, never restrictable), local users `<nic>/<login>`
  (groups UNPRIVILEGED / DEFAULT / ADMIN or custom), service accounts, SAML-federated groups.
- Policy: `{identities[], resources[{urn}], permissions{allow,deny,except}, permissionsGroups, conditions,
  expiredAt}` at `/iam/policy` (v1) and `/v2/iam/policy`. Conditions: date, `resource.Tag/Name/Type`,
  `request.IP`. URN `urn:v1:<eu|ca|us>:<identity|resource|resourceGroup>:<type>:<id>`, trailing `*` allowed.
  Actions `<type>:apiovh:<path>/<verb>`. Console login needs `account:apiovh:me/get`,
  `me/supportLevel/get`, `me/certificates/get`, `me/tag/get`.
- Cross-account by design: a policy may name another customer account; that account may re-delegate only
  inside what it received; support stays owner-only. This is the main trust boundary to test.
- The console hides actions via `/iam/resource/{urn}/authorization/check`; that is client-side only.
- Service contacts (admin / tech / billing NIC handles per service, `/me/task/contactChange` with an emailed
  token) are a second, older delegation system beside IAM.

## Where to look first (authz)
Restricted local user minting a broader credential (PAT for another user, oauth2 client, CK with `*`,
self-granted policy); the same denied action through each plane (apiv6, api/v2, 2api, CK, PAT, OAuth2);
CK path-rule escape; a policy naming a resource URN the caller does not own; delegation ceiling; contact-change
token binding; `request.IP` evaluated from forwarded headers.

Sources: docs.ovhcloud.com guides iam-policies-api, identities-management, ovhcloud-users-management,
configure-personal-access-token-pat, manage-service-account, authenticate-api-with-service-account,
api-right-delegation, account (sub-accounts), apiv2, managing-contacts, ovhcloud-control-panel-ip-restriction;
github.com/ovh/manager (commit 0752f4a, 2026-11-27).
