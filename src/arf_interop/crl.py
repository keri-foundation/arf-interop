"""Certificate revocation lists (`this.i` @oaqiekz).

The one question a validity window cannot answer. A compromised signer is revoked years before its
``notAfter``, so a chain walk that checks dates and signatures and stops there will keep trusting
a certificate its own CA has disowned.

The pointer comes from the certificate — ``cRLDistributionPoints``, which the EU leaf certificates
carry — and the fetch comes from the caller, the same split the status list uses. A CRL is per-CA
rather than per-credential, so requesting one leaks much less than a status-list request; the
argument here is mostly that a verifier reaching the network on its own has failures that are
somebody else's outage.

A stale list is a refusal. ``nextUpdate`` is the CA stating how long the answer is good for, and
reading an expired one as "no revocations found" would turn an outage at the CA into silent
acceptance of revoked certificates.
"""

from __future__ import annotations

import datetime
from dataclasses import dataclass

from cryptography import x509

from . import errors


@dataclass(frozen=True)
class Crl:
    """A verified, in-date revocation list."""

    issuer: x509.Name
    revoked: frozenset[int]
    """Serial numbers, as integers. Membership is the whole question a caller has."""


def distribution_points(cert: x509.Certificate) -> list[str]:
    """The HTTP URLs this certificate says its revocation list lives at.

    An empty list is not an error. Plenty of certificates carry no distribution point, and a
    caller that treated absence as a failure would refuse them for saying nothing.
    """
    try:
        extension = cert.extensions.get_extension_for_class(x509.CRLDistributionPoints).value
    except x509.ExtensionNotFound:
        return []

    found = []
    for point in extension:
        for name in point.full_name or ():
            if isinstance(name, x509.UniformResourceIdentifier):
                found.append(name.value)
    return found


def read_crl(*, raw: bytes, issuer: x509.Certificate, now: datetime.datetime) -> Crl:
    """Parse and verify a CRL against the certificate that should have signed it."""
    try:
        crl = x509.load_der_x509_crl(raw)
    except Exception:
        try:
            crl = x509.load_pem_x509_crl(raw)
        except Exception as failure:
            raise errors.MALFORMED_CRL(cause=failure) from failure

    from .verify import _public_key

    if not crl.is_signature_valid(_public_key(issuer)):
        raise errors.CRL_UNTRUSTED(issuer=issuer.subject.rfc4514_string())

    if crl.last_update_utc > now:
        raise errors.CRL_STALE(
            start=crl.last_update_utc, end=crl.next_update_utc, checked=now)
    if crl.next_update_utc is not None and crl.next_update_utc < now:
        raise errors.CRL_STALE(
            start=crl.last_update_utc, end=crl.next_update_utc, checked=now)

    return Crl(issuer=crl.issuer,
               revoked=frozenset(entry.serial_number for entry in crl))


def demand_not_revoked(chain, *, resolver, now: datetime.datetime) -> bool:
    """Check every certificate in the chain that names a list. Reports whether anything was checked.

    Each certificate's list is verified against the one above it, because a CRL is signed by the
    CA whose certificates it revokes. The topmost certificate has nobody above it in the chain, so
    its own revocation is a question for whoever supplied the anchor.
    """
    if resolver is None:
        return False

    checked = False
    for lower, upper in zip(chain, chain[1:]):
        for uri in distribution_points(lower):
            crl = read_crl(raw=resolver(uri), issuer=upper, now=now)
            if lower.serial_number in crl.revoked:
                raise errors.CERTIFICATE_REVOKED(
                    subject=lower.subject.rfc4514_string(),
                    serial=hex(lower.serial_number))
            checked = True
    return checked
