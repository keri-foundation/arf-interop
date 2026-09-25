// arf-interop's mDoc oracle: @owf/mdoc judges an IssuerSigned it did not produce.
//
// One job on stdin as JSON: {"issuerSigned": "<hex CBOR>", "trusted": ["<hex DER>"], "now": "<ISO>"}.
// Exit 0 is acceptance, 1 a reasoned refusal, 2 the harness failing to reach a verdict, the same
// three-way contract as tools/eu-oracle, so a crash is never read as a refusal.
import { readFileSync } from 'node:fs'
import { IssuerSigned, VerificationError } from '@owf/mdoc'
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
  // IssuerSigned.verify has no isValid: it throws a VerificationError on any failed check and,
  // when the chain validates, returns it as trustedIssuanceChain. Acceptance is that positive
  // evidence and nothing less; any other result shape is the harness failing (Copilot on #8).
  const chain = (result as { trustedIssuanceChain?: unknown })?.trustedIssuanceChain
  if (!Array.isArray(chain) || chain.length === 0) {
    throw new Error(`unrecognised verification result: ${JSON.stringify(Object.keys(result ?? {}))}`)
  }
  const claims = Object.fromEntries(
    [...(issuerSigned.issuerNamespaces?.issuerNamespaces?.keys?.() ?? [])]
      .map((ns: string) => [ns, issuerSigned.getPrettyClaims(ns)]))
  process.stdout.write(JSON.stringify({ accepted: true, library: LIBRARY, chainLength: chain.length,
    claims }, (_, v) => typeof v === 'bigint' ? v.toString()
      : v instanceof Uint8Array ? Buffer.from(v).toString('hex') : v))
  process.exit(0)
}

judge().catch((failure) => {
  // Only the library's VerificationError is a reasoned refusal; everything else, including an
  // unrecognised result, is the harness failing and must not read as a verdict.
  if (failure instanceof VerificationError) {
    const assessment = (failure as { assessment?: { check?: string, category?: string } }).assessment
    process.stdout.write(JSON.stringify({ accepted: false, library: LIBRARY, error: failure.message,
      check: assessment?.check, category: assessment?.category }))
    process.exit(1)
  }
  process.stdout.write(JSON.stringify({ accepted: false, library: LIBRARY,
    error: `${failure?.name}: ${failure?.message}` }))
  process.stderr.write(String(failure?.stack ?? failure))
  process.exit(2)
})
