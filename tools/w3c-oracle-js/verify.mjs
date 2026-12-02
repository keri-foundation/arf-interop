// arf-interop's W3C VC oracle: Digital Bazaar judges a credential it did not produce, resolving the
// issuer's did:web through its own driver over HTTPS.
//
// One job on stdin: {"credential": {...}, "now": "<ISO 8601>"}. Exit 0 is acceptance, 1 a reasoned
// refusal, 2 the harness failing to reach a verdict, the contract the other oracles keep.
import { readFileSync } from 'node:fs'
import * as vc from '@digitalbazaar/vc'
import { DataIntegrityProof } from '@digitalbazaar/data-integrity'
import { cryptosuite } from '@digitalbazaar/eddsa-rdfc-2022-cryptosuite'
import { securityLoader } from '@digitalbazaar/security-document-loader'
import { CachedResolver } from '@digitalbazaar/did-io'
import * as didWeb from '@digitalbazaar/did-method-web'

const LIBRARY = '@digitalbazaar/vc@7.3.0'

// The SEDI context is not yet published at its URL (arf-interop @79jk0f9c), so the oracle is given
// the vendored file, as a relying party following our documentation would be. Everything else the
// security loader resolves as it always does.
const SEDI_CONTEXT_URL = 'https://trust.bakobo.com/demo/contexts/sedi-core-derived-v1.jsonld'
const SEDI_CONTEXT = JSON.parse(readFileSync(
  new URL('../../src/arf_interop/contexts/sedi-core-derived-v1.jsonld', import.meta.url), 'utf8'))

try {
  const job = JSON.parse(readFileSync(0, 'utf8'))
  const resolver = new CachedResolver()
  resolver.use(didWeb.driver())
  const loader = securityLoader()
  loader.addStatic(SEDI_CONTEXT_URL, SEDI_CONTEXT)
  loader.setDidResolver(resolver)
  const result = await vc.verifyCredential({
    credential: job.credential, suite: new DataIntegrityProof({ cryptosuite }),
    // One second, not zero: compareTime treats equal times as out of order when the skew is 0,
    // so a credential checked in the very second of its validFrom would read as not yet valid.
    // One second is the resolution of the times we encode, and the expiry row sits two past.
    documentLoader: loader.build(), now: job.now, maxClockSkew: 1,
  })
  if (result?.verified === true) {
    process.stdout.write(JSON.stringify({ accepted: true, library: LIBRARY }))
    process.exit(0)
  }
  if (result?.verified === false) {
    const walk = (e) => e ? [e.message, ...(e.errors ?? []).flatMap(walk)] : []
    const reasons = walk(result.error).concat(
      (result.results ?? []).flatMap((r) => walk(r.error)))
    process.stdout.write(JSON.stringify({ accepted: false, library: LIBRARY, reasons }))
    process.exit(1)
  }
  throw new Error(`unrecognised verification result: ${JSON.stringify(Object.keys(result ?? {}))}`)
} catch (failure) {
  process.stdout.write(JSON.stringify({ accepted: false, library: LIBRARY,
    error: `${failure?.name}: ${failure?.message}` }))
  process.stderr.write(String(failure?.stack ?? failure))
  process.exit(2)
}
