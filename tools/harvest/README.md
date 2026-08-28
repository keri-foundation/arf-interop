# Harvesting real credentials from the EUDI reference issuer

The eleven-step OpenID4VCI pre-authorized-code flow that produced the six `eudi-*-sd-jwt-vc.txt`
files in `tests/vectors/`. Committed because it will be needed again and because deriving it a
second time would cost what it cost the first.

## Why this exists rather than being thrown away

**The credentials expire.** The EHIC vector's `exp` is 2026-11-26 and the PID from the dev issuer
carries a signer that lapses 2026-07-04. The suite pins `now` inside each window, so nothing breaks
on a date nobody chose — but a *new* shape, or a fresh signer, or a credential type the Commission
adds later, means running this again.

**And the flow is not documented anywhere.** `issuer.eudiw.dev` is a web UI meant to be driven by a
wallet app through a deeplink. There is no API description for the path a script takes: the
credential-offer page posts an opaque `payload` field to a second host, the attribute form's field
names differ per credential type and are discoverable only by reading the rendered HTML, the
transaction code arrives inside a QR-code page, and the nonce endpoint is on the backend host while
the token endpoint is on the front. Every one of those was found by fetching a page and looking.

## What is here

- `sess.py` — a `requests` session pickled between invocations, with a browser user-agent and a
  two-second delay before every request. Written to be driven one step at a time from a REPL, which
  is how the flow was mapped. `show()` and `forms()` print the things that matter in an OpenID4VCI
  exchange: offer deeplinks, pre-authorized grants, anything JWT-shaped, and every form with its
  action and inputs.
- `getcred.py` — `take(cred_id, fields)` runs the whole flow and returns `(token, holder_key)`.
- `harvest.py` — `probe(cred_id)` returns the form field names and mandatory attributes for a
  credential type, which is how you find out what `fields` to pass. Run it with configuration ids as
  arguments.

## Using it

```sh
uv run --with requests --with joserfc --with cryptography python
>>> import harvest; harvest.probe('eu.europa.ec.eudi.ehic_sd_jwt_vc')
>>> import getcred; token, key = getcred.take('eu.europa.ec.eudi.ehic_sd_jwt_vc', {...})
```

The credential configuration ids come from
`https://issuer.eudiw.dev/.well-known/openid-credential-issuer`.

## Two things to hold onto

**Be unhurried, and mean it.** The delays are not decoration. This is the Commission's public test
issuer, it is there for developers, and there is still no reason to hammer it — a harvest of six
credentials is a few dozen requests over several minutes.

**Type test data into the test forms and nothing else.** Every attribute in the vendored vectors is
visibly synthetic — `Testsson`, `Bakobo`, `BAKOBO-TEST-0001`, issuing country `FC`, a signer under
`C=UT`. That is what makes the vectors committable to a repository. Do not put anything real into a
form on somebody else's server.

## Expect this to rot

It scrapes a web UI. Field names, host split and form actions were true on 2026-08-28 and are not a
contract. When it breaks, `sess.show()` and `sess.forms()` are the tools that mapped it originally
and are the ones that will map it again — the value here is the map, not the code.
