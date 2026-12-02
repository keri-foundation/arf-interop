"""The JOSE header policy, shared by the mint and the verifier.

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

from . import errors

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

# Everything a header may carry, in either direction (@0tqp99lf). Each one is either read here or
# carries no authority: alg and typ are checked, x5c is where the key comes from, x5t#S256 is
# compared against it, and kid is inert but sent by the EU dev PID issuer. jwk, jku and x5u would
# name a key this verifier never takes from a header; crit and b64 are extensions it does not
# implement; x5t is a SHA-1 thumbprint nobody checks. joserfc's default registry admits all of them.
HEADERS = ("alg", "typ", "x5c", "x5t#S256", "kid")


def demand_admissible(header: dict, *, token: str) -> None:
    """Refuse a header outside the policy, before anything it names is parsed or trusted.

    Called on every header this repo signs or reads, so the mint and the verifier cannot drift
    apart. It runs ahead of the certificate chain because it costs nothing, which is the ordering
    arXiv:2611.04461 recommends: cheap structural refusals before anything an attacker can make
    expensive. ``token`` names which JWT this is, for the refusal's message.
    """
    alg = header.get("alg")
    if alg not in ALGORITHMS:
        raise errors.DISALLOWED_ALGORITHM(token=token, alg=alg, allowed=", ".join(ALGORITHMS))
    extra = sorted(set(header) - set(HEADERS))
    if extra:
        raise errors.DISALLOWED_HEADER(token=token, names=", ".join(extra),
                                       allowed=", ".join(HEADERS))


def registry() -> JWSRegistry:
    """A registry configured for SD-JWT VC work in both directions.

    A fresh instance per call: ``max_header_length`` is mutable, so a shared one is a global a
    caller could quietly retune for everybody.
    """
    from .verify import MAX_TOKEN_BYTES  # here, not at the top: verify imports this module

    made = JWSRegistry(algorithms=list(ALGORITHMS))
    made.max_header_length = MAX_HEADER_BYTES
    # The door's bound (@0dn2tvtq). A payload segment is a substring of the presentation, so at the
    # door's value joserfc's cap cannot bind on anything the door admitted. Left at joserfc's
    # 128000, a payload between the two was refused in here and surfaced as BAD_SIGNATURE, a
    # forgery's code for a size. The header and signature caps still can, and do.
    made.max_payload_length = MAX_TOKEN_BYTES
    # Narrowed to the same list as demand_admissible, so joserfc's own check backs ours up rather
    # than admitting the seven names ours refuses.
    made.header_registry = {name: made.header_registry[name] for name in HEADERS}
    return made
