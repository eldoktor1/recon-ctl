# PROPOSAL (proposal) for docs/knowledge/class-graphql.md — vulns 2026-12-18
_Review and apply manually; not auto-merged into the KB._

## Alias-batching as a rate-limit-bypass / IDOR-amplifier signal (added 2026-12-18)
- GraphQL aliases let one HTTP request invoke the same resolver N times. If the target's rate
  limiter counts HTTP requests (not resolver ops), N aliased calls in one request bypass it —
  turns a single IDOR into mass-extraction, and turns login/OTP/coupon brute-force limits into
  a non-issue.
- Safe unauth probe: send a small batch of aliased calls against a harmless/public query and
  compare response count vs. the stated rate limit — confirms "does this backend rate-limit
  per-request not per-operation" without touching any sensitive data. Add as a signal
  `recon_graphql.sh` can flag in the worklist (does NOT itself constitute a finding).
- Execution of batching against a sensitive IDOR query is HUMAN-confirmed, 2 OWNED accounts
  only — never used to enumerate third-party IDs at scale (hard line unchanged).
- Real case cited: fintech target, introspection→schema→alias-batched cross-user financial
  IDOR, CVSS 9.1, $12,500 payout.
- Sources: https://meetcyber.net/the-graphql-bugs-worth-submitting-in-bug-bounty-2026-518b96b3de95 ,
  https://infosecwriteups.com/graphql-security-how-i-found-and-exploited-critical-idor-and-authorization-bypass-in-a-42ab78e13642
