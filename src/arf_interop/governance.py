"""The KEL as the audit root for an X.509 certificate (plan M4, VVP -02 section 7.2's foundation mode).

Two properties, and they answer different questions.

The certificate certifies the AID's *own* current signing key, so the binding is cryptographic
rather than declarative. A verifier checking a signature against that certificate is checking the
KERI key state, whether or not it has ever heard of KERI. An extension asserting "this belongs to
AID X" would instead be a claim the certificate makes about itself, which is worth much less.

The certificate's digest is anchored in the AID's key history, so issuance is an event rather than
a fact known only to a CA. Witnesses give duplicity detection over that history for nothing, which
is the transparency property a certificate transparency log otherwise has to supply.

Rotation ends both. That is the point rather than a limitation: a signer whose key can change
under a certificate that stays valid is exactly what this exists to prevent.
"""

from __future__ import annotations

import datetime
from dataclasses import dataclass

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.x509.oid import NameOID
from keri.core import coring, serdering

from .keri_signer import KeriSigner

SEAL_FIELD = "d"
"""KERI seals key their digest under ``d``, which is what an interaction event carries."""


@dataclass(frozen=True)
class Governance:
    """What is true about a certificate's relationship to an AID's key history."""

    aid: str
    certifies_current_key: bool
    anchored: bool
    anchored_at: int | None
    """Sequence number of the event carrying the certificate's digest, or ``None``."""


def certificate_digest(cert: x509.Certificate) -> str:
    """The value anchored in the KEL: a CESR digest over the certificate's DER.

    Over the DER because that is the certificate as it travels; the PEM is a container around it
    and two PEMs of one certificate can differ in whitespace.

    A ``Diger`` rather than a bare hex digest, because a KERI digest seal is defined to carry one
    and heti refuses anything else. That is the right refusal: a seal whose ``d`` is not
    self-describing leaves a reader unable to tell which algorithm produced it, and the KEL is
    meant to stay readable for as long as the identifier does.
    """
    der = cert.public_bytes(serialization.Encoding.DER)
    return coring.Diger(ser=der).qb64


def certificate_over_facet(*, facet, ca, not_before: datetime.datetime,
                           not_after: datetime.datetime,
                           subject_name: str | None = None) -> x509.Certificate:
    """Issue a certificate whose subject key is the facet's current signing key.

    ``ca`` is ``(certificate, private key)``. Whether that authority is itself a delegated AID
    operating as an issuing CA is left open — the governance property here comes from the subject
    key and the KEL anchor, so it holds either way.

    The AID goes in the subject common name as well, which is convenience for a human reading the
    certificate rather than part of the binding. Nothing verifies against it.
    """
    ca_cert, ca_key = ca
    signer = KeriSigner(facet)
    name = subject_name or facet.aid

    return (
        x509.CertificateBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)]))
        .issuer_name(ca_cert.subject)
        .public_key(signer.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(not_before)
        .not_valid_after(not_after)
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .sign(ca_key, hashes.SHA256())
    )


async def anchor_certificate(*, facet, cert: x509.Certificate):
    """Write the certificate's digest into the facet's key history.

    An interaction event rather than a rotation, because anchoring changes no keys. That is what
    makes it cheap enough to do on every issuance, which is what makes the KEL a usable log.
    """
    return await facet.anchor(seals=[{SEAL_FIELD: certificate_digest(cert)}])


def check_governance(*, facet, cert: x509.Certificate) -> Governance:
    """Report whether this certificate is governed by this facet's key history.

    Refuses outright when the certificate does not certify the current key: that is not a weaker
    verdict to report, it is a different certificate than the one this AID is answerable for, and
    continuing to describe it would invite a caller to use it anyway.

    An absent anchor is reported rather than refused. A certificate over the right key that nobody
    anchored still verifies signatures; what it lacks is the issuance record, so the two facts stay
    separate instead of collapsing into one verdict.
    """
    signer = KeriSigner(facet)
    if cert.public_key().public_numbers() != signer.public_key().public_numbers():
        raise ValueError(
            f"the certificate does not certify {facet.aid}'s current signing key. Either it was "
            f"issued over a different identifier, or this AID has rotated since — in which case "
            f"the certificate is stale by construction and wants reissuing."
        )

    wanted = certificate_digest(cert)
    at = _anchored_at(facet=facet, digest=wanted)
    return Governance(
        aid=facet.aid,
        certifies_current_key=True,
        anchored=at is not None,
        anchored_at=at,
    )


_VERSION_MARKER = b'{"v":"KERI'
"""Where a key event starts inside a CESR stream.

heti's ``events()`` is a read model and reports a seal *count* rather than the seals, which is the
right call for a screen and not enough for an audit root: a log you cannot read the entries of is
not one. So the seals come from the stream ``kel()`` hands out, parsed here.
"""


def _anchored_at(*, facet, digest: str) -> int | None:
    """The sequence number of the event whose seals carry ``digest``, if any.

    Walks the key history heti exports rather than reaching into its store. The stream carries
    attachments — signatures, receipts — between events, so this advances from one version string
    to the next and lets keripy size each event, instead of assuming events are adjacent.

    Structure only. Nothing here judges the KEL; heti and keripy own that, and a second opinion
    formed by a different parser is exactly the disagreement an audit root cannot afford.
    """
    stream = facet.kel()
    position = 0
    while (start := stream.find(_VERSION_MARKER, position)) >= 0:
        serder = serdering.SerderKERI(raw=stream[start:])
        for seal in serder.ked.get("a") or ():
            if isinstance(seal, dict) and seal.get(SEAL_FIELD) == digest:
                return serder.sn
        position = start + serder.size
    return None
