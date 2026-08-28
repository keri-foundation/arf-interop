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
    A derivative is short-lived, and the ceiling is in code = decision:
      id: oaop5pts
      why: >
        A derivative that outlives the evidence behind it is the "id.me problem" the dossier spec
        names: the source is revoked and the copy goes on asserting. The answer here is a lifetime
        rather than a status list, and CIR 2024/2979 recital 9 makes that argument in the EU's own
        text -- it lists limiting an attestation's lifetime as an alternative to revocation
        identifiers, among privacy-preserving techniques. That only holds while the lifetime is
        actually short, so the ceiling is enforced in mint_eaa rather than written in a comment,
        and lifetime has no default: it is the one number that decides whether the doctrine holds,
        and a default is the number nobody thinks about. Rejected a status list, which would work
        and would also mean serving a fetch that tells us when and where every derivative is
        presented -- the correlation honeypot any reissuing service has to avoid. Tradeoff:
        a verifier that wants revocation semantics finer than an expiry does not get them, and
        anything needing a longer life is out of scope until somebody decides how to serve status
        without the honeypot.
    The verifier refuses what it cannot check, rather than skipping it = decision:
      id: ozgv3i
      why: >
        Three places where the cheap thing would be to carry on. A presentation carrying a
        key-binding JWT is refused rather than ignored, because accepting one whose holder proof
        was never checked is worse than not supporting the flow -- the caller believes they have a
        bound credential and they have a bearer one. An unknown _sd_alg stops rather than assuming
        sha-256. And revocation is not checked at all, which is stated at the top of the module
        instead of being left for a reader to notice: a verifier that silently skips revocation
        invites reliance that one admitting the gap never asks for. Chose loud gaps over quiet
        ones because this code's whole job is to say whether something is trustworthy, and a
        verifier that overstates what it checked is worse than no verifier. Tradeoff: tokens that
        other implementations would accept are refused here, and a caller wanting the EU trust
        lists has to supply anchors themselves.
    Salts come from the source where the source has them, and are minted where it does not = decision:
      id: a575agir
      why: >
        An ACDC v2 aggregate carries a nonce per blinded block, so a disclosure's salt can be the
        issuer's own -- which makes the disclosure digest a function of something the issuer
        already committed to, and means a derivative cannot assert a blinding the source never
        made. An attribute-map ACDC has one nonce for the whole block, so there is nothing
        per-claim to carry and the salts are generated here instead, fresh on every derivation.
        Fresh rather than derived from the credential, because derived salts would give every
        derivative of one credential identical _sd entries and let a verifier shown two
        presentations tell they shared a source without being told. The two paths therefore differ
        in a property worth having, and that is a second reason to want heti to verify Ilks.acg
        beyond the SEDI fixture -- recorded because the attribute path currently looks like the
        normal one and is in fact the weaker one.
