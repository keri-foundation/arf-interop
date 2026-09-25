// arf-interop's mDoc oracle: @owf/mdoc judges an IssuerSigned it did not produce.
//
// One job on stdin as JSON: {"issuerSigned": "<hex CBOR>", "trusted": ["<hex DER>"], "now": "<ISO>"}.
// Exit 0 is acceptance, 1 a reasoned refusal, 2 the harness failing to reach a verdict, the same
// three-way contract as tools/eu-oracle, so a crash is never read as a refusal.
import { readFileSync } from 'node:fs'
import { IssuerSigned } from '@owf/mdoc'
import { mdocContext } from './context.ts'

const LIBRARY = '@owf/mdoc@0.8.0'
const bytes = (hex: string) => Uint8Array.from(Buffer.from(hex, 'hex'))

async function judge(): Promise<never> {
  const job = JSON.parse(readFileSync(0, 'utf8'))
  const issuerSigned = IssuerSigned.decode(bytes(job.issuerSigned))
  const result = await issuerSigned.verify({
    now: new Date(job.now),
    trustedCertificates: [{ issuance: job.trusted.map(bytes) }],
    // The derivative carries no status list: short life stands in for revocation (@oaop5pts).
    disableStatusValidation: true,
    skewSeconds: 0,
  }, mdocContext)
  const accepted = (result as { isValid?: boolean }).isValid !== false
  const claims = issuerSigned.issuerNamespaces
    ? Object.fromEntries([...issuerSigned.issuerNamespaces.issuerNamespaces?.keys?.() ?? []]
        .map((ns: string) => [ns, issuerSigned.getPrettyClaims(ns)]))
    : {}
  process.stdout.write(JSON.stringify({ accepted, library: LIBRARY, result, claims }, (_, v) =>
    typeof v === 'bigint' ? v.toString() : v instanceof Uint8Array ? Buffer.from(v).toString('hex') : v))
  process.exit(accepted ? 0 : 1)
}

judge().catch((failure) => {
  // A thrown verification error is a refusal; anything else is the harness failing.
  const refusal = failure?.constructor?.name?.endsWith?.('Error') && failure.name !== 'TypeError'
    && failure.name !== 'SyntaxError' && failure.name !== 'ReferenceError'
  process.stdout.write(JSON.stringify({ accepted: false, library: LIBRARY,
    error: `${failure?.name}: ${failure?.message}` }))
  if (!refusal) process.stderr.write(String(failure?.stack ?? failure))
  process.exit(refusal ? 1 : 2)
})
