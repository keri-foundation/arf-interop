"""The JOSE header policy, shared by the mint and the verifier (`bakobo/interop` tick 3njv).

One registry for both directions, because the two questions it answers are the same question:
which header parameters may appear, and how large may the header be. Configuring them separately
is how a mint starts emitting something its own verifier rejects.

joserfc rejects unregistered header parameters by default, on both the signing and the
verification path. That is a property worth keeping — a stranger's token is exactly the input
where an unknown header should stop rather than be ignored — so the way to accommodate a real
issuer is an explicit allowlist here, never ``strict_check_header=False``.
"""

from __future__ import annotations

from joserfc.jws import JWSRegistry

# joserfc's default is 512 bytes, and a single self-signed P-256 certificate in x5c exceeds it:
# signing succeeds and reading the header back raises ExceededSizeError. Real EU issuer chains are
# longer than anything we mint, so the ceiling has to clear them by a wide margin.
#
# This is a flood guard rather than a protocol opinion. It exists so a hostile token cannot make
# us allocate without bound, not to express a view about how long a certificate chain should be.
MAX_HEADER_BYTES = 16384

# The EU ecosystem is ECDSA. ARF v3.0.0 OIA_03 binds wallet providers, attestation providers and
# relying parties to the ECCG Agreed Cryptographic Mechanisms v2.0, which agrees EC-DSA and omits
# EdDSA entirely, so Ed25519 is not an option however much the KERI estate prefers it. ES384 and
# ES512 are here because CIR 2026/1731's own SA-1 lists all three.
ALGORITHMS = ("ES256", "ES384", "ES512")


def registry() -> JWSRegistry:
    """A registry configured for SD-JWT VC work in both directions.

    A fresh instance per call: ``max_header_length`` is mutable, so a shared one is a global a
    caller could quietly retune for everybody.
    """
    made = JWSRegistry(algorithms=list(ALGORITHMS))
    made.max_header_length = MAX_HEADER_BYTES
    return made
