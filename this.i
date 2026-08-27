# arf-interop — Intent Tree (this.i)

Mint EU-consumable derivatives from KERI/ACDC evidence = goal:
  id: bjtqkfze
  why: >
    arf-interop is the outbound half of the interop program: given ACDC evidence that has been
    verified KERI-natively, it produces a short-lived SD-JWT VC that a European relying party can
    consume, and verifies SD-JWT VCs coming the other way. It exists as its own repo rather than
    as a module inside heti because the mint collides with three of heti's recorded rulings —
    heti "holds no policy seam" while choosing which claims to disclose is exactly policy; heti
    keeps "evidence and never a verdict" while a minted SD-JWT is a derived artifact; and heti
    surfaces rules without interpreting them. Folding the mint in would mean overturning all
    three before writing a line, and would push a JOSE stack and X.509 machinery onto every heti
    consumer. Rejected building it in the Veridian wallet because a wallet-minted credential is
    the holder asserting their own attributes — a different trust object that no European relying
    party would accept in place of an issuer-signed one; the mint belongs to the bridging party
    by construction. Tradeoff: one more repo, and a dependency edge that makes heti's public
    surface a constraint on this one.
  children:
    The mint is an EAA, never PID, and therefore carries x5c = constraint:
      id: 5vqx6k
      why: >
        eIDAS 2 reserves person identification data to Member State eID schemes (Art. 3(3),
        5a(2), 5a(5)(f)), so nothing this repo produces can ever be PID; it is an electronic
        attestation of attributes, qualified or not. That settles the header question, which the
        binding text splits by type: CIR 2026/1731 mandates x5u + x5t#S256 for PID only, and is
        silent for EAAs, where OpenID4VC HAIP 1.0 §6.1.1 profiles x5c with the chain inline.
        Chose x5c over x5u because it is what applies to the artifact we actually emit, and
        because it deletes a certificate-hosting endpoint, a fetch, an SSRF surface and a set of
        network-failure branches from the verifier. Tradeoff: every token carries its chain, so
        tokens are larger, and rotating the chain means reminting rather than reposting.
        Evidence: bakobo/interop docs/eidas-arf-interop-story-2026-08-27.md §2.1, §3.2.
    Correctness is proved against a foreign implementation, not against ourselves = decision:
      id: olymsor
      why: >
        Every milestone that emits an artifact must have that artifact accepted by an
        implementation nobody here wrote — the IETF reference SD-JWT code as a test oracle, and
        for the EU direction a published test vector. Chose an external oracle over a
        round-trip-through-our-own-verifier gate because heti's own suite records exactly that
        gap (its tick 7252: no KEL from a non-heti implementation has ever been verified, so a
        bug shared between the two halves hides in both), and an interop repo that proves only
        self-consistency would be claiming the one property it had not tested. Tradeoff: a dev
        dependency on a dormant package, and test failures that can come from the oracle being
        wrong rather than us.
