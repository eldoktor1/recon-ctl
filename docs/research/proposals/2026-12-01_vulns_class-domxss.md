# PROPOSAL (proposal) for docs/knowledge/class-domxss.md — vulns 2026-12-01
_Review and apply manually; not auto-merged into the KB._

## jQuery <3.5.0 prototype-pollution → DOM-XSS gadget (relevant to our fingerprinted jQuery:2.0.3 hosts)
- CVE-2019-11358 ($.extend(true,...) proto pollution) chains with a pre-3.5.0 HTML-parsing quirk into DOM XSS / CSRF-token exfil. Fixed in jQuery 3.5.0 — our in-scope jQuery:3.5.1 fingerprint is patched; jQuery:2.0.3 is squarely in the vulnerable range.
- Action for recon_domxss.sh: when a host fingerprints jQuery <3.5.0, prioritize it and specifically hunt for attacker-influenced data flowing into `$()`/`.html()`/`.extend()` calls — version match alone is not a finding, the reachable sink is.
- Source: https://0xsm0ky.github.io/blog/jquery-prototype-pollution-dom-xss-chain/
