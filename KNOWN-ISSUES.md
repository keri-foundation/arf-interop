# Known issues

These are open, confirmed defects that a user of this library should know about before relying on it. Each was found in a review of the hardening work on 2026-08-31 and has not been fixed yet. (A fifth finding from that review, that every derivative carried its source credential's SAID and so let relying parties link presentations, was fixed in October 2026: no derivative carries it now.) Severity is the reviewers' rating.

## Status-list freshness is not checked (High)

When `verify_eaa` is given a `status_resolver`, it fetches the Token Status List the credential names and checks its signature, its certificate chain and that it is the list the credential asked for. It does not check the status-list token's own `exp`, `ttl` or `iat`. An out-of-date copy of the right list, signed before a credential was revoked, is therefore accepted, and the result still reports revocation as checked.

Until this is fixed, do not treat a passed revocation check as current unless you control how fresh the status list you serve to the verifier is.

## The status-list signer's certificate is not checked for revocation (Medium)

The credential's own certificate chain is checked against CRLs when `verify_eaa` is given a `crl_resolver`. The status list carries a separate certificate chain, and that chain is never checked against a CRL, even when a `crl_resolver` is supplied. A status list signed under a revoked certificate is accepted. This compounds the freshness issue above, since both concern trust in the status list.

## A key-binding check without `audience` and `nonce` is not flagged (High)

When a presentation carries a key-binding JWT and the caller does not pass `audience` and `nonce`, `verify_eaa` checks proof of possession, reports the presentation as holder-bound, and emits no caveat. A result where replay protection was not checked looks the same as one where it was. Other skipped checks (revocation, certificate standing, issuer binding) each produce a caveat; this one does not.

Until this is fixed, always pass `audience` and `nonce`, or pass `require_binding=True`, which refuses a call that omits them.

## Some design decisions were committed with their code (High, process only)

In the 2026-08-31 hardening work, several decisions recorded in [`this.i`](this.i) were committed in the same commits as the code that implements them, instead of being recorded first. The history therefore cannot show that each decision preceded its implementation. This has no effect on behaviour. Future changes should record the decision in its own commit before the code.
