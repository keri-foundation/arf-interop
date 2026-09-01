"""Fixtures the suite shares."""

import datetime
import json

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID
from joserfc.jwk import ECKey

# Fixed, because a certificate whose validity window moves with the clock makes a failing test
# unreproducible tomorrow.
NOT_BEFORE = datetime.datetime(2026, 1, 1, tzinfo=datetime.timezone.utc)
NOT_AFTER = datetime.datetime(2027, 1, 1, tzinfo=datetime.timezone.utc)


def _b64url(raw: bytes) -> str:
    from base64 import urlsafe_b64encode

    return urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _jose(private) -> ECKey:
    return ECKey.import_key(
        private.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )


def _certify(*, subject_key, subject_name, issuer_key, issuer_name, ca: bool,
             not_before=None, not_after=None):
    builder = (
        x509.CertificateBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, subject_name)]))
        .issuer_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, issuer_name)]))
        .public_key(subject_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(not_before or NOT_BEFORE)
        .not_valid_after(not_after or NOT_AFTER)
        .add_extension(x509.BasicConstraints(ca=ca, path_length=None), critical=True)
    )
    # cryptography requires algorithm=None for Ed25519/Ed448 and a hash for everything else, and
    # enforces both directions at runtime rather than merely documenting them.
    from cryptography.hazmat.primitives.asymmetric import ed25519

    algorithm = None if isinstance(issuer_key, ed25519.Ed25519PrivateKey) else hashes.SHA256()
    return builder.sign(issuer_key, algorithm)


@pytest.fixture
def raises_code():
    """Assert on the error *code* rather than the class.

    There is one exception type across Bakobo -- callers branch on the code, exactly or by prefix,
    and never on the class -- so a test that asserted on the type would be asserting nothing.
    """
    import contextlib

    from bakobo.errors import BakoboError

    @contextlib.contextmanager
    def expecting(code):
        with pytest.raises(BakoboError) as caught:
            yield caught
        assert caught.value.code == code.code, (
            f"expected {code.code}, got {caught.value.code}"
        )

    return expecting


@pytest.fixture
def es256_private():
    """A P-256 private key, which is the only curve the EU ecosystem leaves us (plan, M3)."""
    return ec.generate_private_key(ec.SECP256R1())


@pytest.fixture
def es256_key(es256_private):
    """The same key as joserfc wants it."""
    return _jose(es256_private)


@pytest.fixture
def self_signed(es256_private):
    """A certificate over the signing key, and that key in joserfc form.

    Self-signed is enough for every row about encoding and payload shape. Chain validation is M5's
    problem and wants a real issuer above it.
    """
    cert = _certify(
        subject_key=es256_private, subject_name="arf-interop test signer",
        issuer_key=es256_private, issuer_name="arf-interop test signer", ca=False,
    )
    return cert, _jose(es256_private)


@pytest.fixture
def chain():
    """A leaf certified by an intermediate — two certificates, which the 512-byte default cannot hold."""
    ca_key = ec.generate_private_key(ec.SECP256R1())
    leaf_key = ec.generate_private_key(ec.SECP256R1())
    intermediate = _certify(
        subject_key=ca_key, subject_name="arf-interop test CA",
        issuer_key=ca_key, issuer_name="arf-interop test CA", ca=True,
    )
    leaf = _certify(
        subject_key=leaf_key, subject_name="arf-interop test signer",
        issuer_key=ca_key, issuer_name="arf-interop test CA", ca=False,
    )
    _KEYS[leaf.fingerprint(hashes.SHA256())] = leaf_key
    return leaf, intermediate


_KEYS: dict = {}
"""Leaf fingerprint to private key, so a test holding a certificate can sign with it."""


def jose_key_for(cert) -> ECKey:
    """The joserfc key matching a certificate the ``chain`` fixture made.

    Only certificates that fixture produced, since it is what registers them -- a coupling worth
    naming, because the failure otherwise arrives as a bare KeyError on a fingerprint.
    """
    try:
        return _jose(_KEYS[cert.fingerprint(hashes.SHA256())])
    except KeyError:
        raise AssertionError(
            f"no private key is registered for {cert.subject.rfc4514_string()}. jose_key_for only "
            f"knows certificates the `chain` fixture made; request that fixture in this test."
        ) from None


@pytest.fixture
def holder_jwk():
    """A holder's public key, for the ``cnf`` claim that makes a token non-replayable."""
    private = ec.generate_private_key(ec.SECP256R1())
    public_pem = private.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    return ECKey.import_key(public_pem)


# --- heti facets, for the governance rows (M4) ---

@pytest.fixture
async def lockbox(tmp_path):
    """An open lockbox. No witnesses, which keeps the rows fast and is not a posture claim."""
    from heti.anchored.produce import Lockbox

    with Lockbox.create(path=str(tmp_path / "box"), passcode="0123456789abcdefghijk") as box:
        yield box


@pytest.fixture
async def p256_facet(lockbox):
    """A facet on the only curve the EU ecosystem leaves us (heti @xln7d5dw)."""
    from heti.anchored.produce import Algorithm

    return await lockbox.mint(witnesses=(), toad=0, algorithm=Algorithm.P256)


@pytest.fixture
async def other_facet(lockbox):
    """A second P-256 facet, so a certificate can be pointed at the wrong identifier."""
    from heti.anchored.produce import Algorithm

    return await lockbox.mint(witnesses=(), toad=0, algorithm=Algorithm.P256)


@pytest.fixture
async def ed25519_facet(lockbox):
    """heti's default. Fine everywhere in the estate except in front of an EU verifier."""
    return await lockbox.mint(witnesses=(), toad=0)


@pytest.fixture
def test_ca():
    """A certificate authority for the tests.

    Standing in for what M4 leaves open: whether the real CA is a delegated AID operating as an
    issuing CA, or an external one. The governance property under test does not depend on that
    choice, because it comes from the subject key and the KEL anchor rather than from the issuer.
    """
    ca_key = ec.generate_private_key(ec.SECP256R1())
    cert = _certify(subject_key=ca_key, subject_name="arf-interop test CA",
                    issuer_key=ca_key, issuer_name="arf-interop test CA", ca=True)
    return cert, ca_key


# --- issuers, for the verification rows (M5) ---

class _Issuer:
    """A certificate authority and a leaf under it, able to mint tokens for the verifier to judge.

    Stands in for a foreign issuer: the verifier learns about it only through the chain in the
    token's own header, plus whichever anchor a caller decided to trust.
    """

    def __init__(self, *, common_name, issuer_url, leaf_not_before=None, leaf_not_after=None,
                 ca_key=None):
        self.ca_key = ca_key or ec.generate_private_key(ec.SECP256R1())
        self.anchor = _certify(subject_key=self.ca_key, subject_name=common_name,
                               issuer_key=self.ca_key, issuer_name=common_name, ca=True)
        self.leaf_key = ec.generate_private_key(ec.SECP256R1())
        self.leaf = _certify(
            subject_key=self.leaf_key, subject_name=f"{common_name} signer",
            issuer_key=self.ca_key, issuer_name=common_name, ca=False,
            not_before=leaf_not_before, not_after=leaf_not_after,
        )
        self.issuer_url = issuer_url

    def mint(self, *, disclosures, omit_chain=False, wrong_thumbprint=False,
             digest_alg=None, status=None):
        import datetime as _dt

        from arf_interop.certs import x5c_values, x5t_s256
        from arf_interop.mint import sign_sd_jwt

        issued = _dt.datetime(2026, 8, 28, 12, 0, 0, tzinfo=_dt.timezone.utc)
        header = {}
        if not omit_chain:
            header["x5c"] = x5c_values([self.leaf, self.anchor])
            header["x5t#S256"] = x5t_s256(self.anchor if wrong_thumbprint else self.leaf)

        token = sign_sd_jwt(
            disclosures=disclosures,
            claims={
                "vct": "urn:example:age",
                "iss": self.issuer_url,
                "iat": int(issued.timestamp()),
                "exp": int(issued.timestamp()) + 3600,
                **({"status": status} if status else {}),
            },
            key=_jose(self.leaf_key),
            header=header,
        )
        if digest_alg is None:
            return token
        return self._resign_with_digest_alg(token, digest_alg, header)

    def remint_under(self, *, disclosures, digest_alg, hasher):
        """Mint the same claims with digests recomputed under another algorithm.

        Not the same thing as ``digest_alg=``, which only rewrites the ``_sd_alg`` string and
        leaves sha-256 digests behind it — that one exists to make a *wrong* credential. This one
        makes a right one under a different hash, which is what agility has to be tested against.
        """
        import datetime as _dt
        import json

        from joserfc import jws
        from joserfc.jwk import ECKey

        from arf_interop.certs import x5c_values, x5t_s256
        from arf_interop.mint import TYP
        from arf_interop.registry import registry

        issued = _dt.datetime(2026, 8, 28, 12, 0, 0, tzinfo=_dt.timezone.utc)
        payload = {
            "vct": "urn:example:age",
            "iss": self.issuer_url,
            "iat": int(issued.timestamp()),
            "exp": int(issued.timestamp()) + 3600,
            "_sd": sorted(_b64url(hasher(d.encoded().encode("ascii")).digest())
                          for d in disclosures),
            "_sd_alg": digest_alg,
        }
        protected = {"alg": "ES256", "typ": TYP,
                     "x5c": x5c_values([self.leaf, self.anchor]),
                     "x5t#S256": x5t_s256(self.leaf)}
        signed = jws.serialize_compact(
            protected, json.dumps(payload, separators=(",", ":")).encode(),
            ECKey.import_key(self.leaf_key.private_bytes(
                serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                serialization.NoEncryption())),
            registry=registry())
        return "~".join([signed, *(d.encoded() for d in disclosures), ""])

    def _resign_with_digest_alg(self, token, digest_alg, header):
        """Re-sign the payload with a different _sd_alg, to exercise a verifier's refusal."""
        import json
        from base64 import urlsafe_b64decode

        from arf_interop.mint import TYP, serialize
        from arf_interop.registry import registry
        from joserfc import jws

        issuer_jwt, *rest = token.split("~")
        body = issuer_jwt.split(".")[1]
        payload = json.loads(urlsafe_b64decode(body + "=" * (-len(body) % 4)))
        payload["_sd_alg"] = digest_alg

        protected = {"alg": "ES256", "typ": TYP, **header}
        signed = jws.serialize_compact(
            protected, json.dumps(payload, separators=(",", ":"), sort_keys=True).encode(),
            _jose(self.leaf_key), registry=registry(),
        )
        return "~".join([signed, *rest])


@pytest.fixture
def foreign_issuer():
    return _Issuer(common_name="Example EU CA", issuer_url="https://issuer.test")


@pytest.fixture
def other_issuer():
    """A perfectly good issuer that this verifier has no reason to trust."""
    return _Issuer(common_name="Unrelated CA", issuer_url="https://elsewhere.test")


@pytest.fixture
def expired_issuer():
    """An issuer whose leaf certificate stopped being valid before the token was used."""
    return _Issuer(
        common_name="Lapsed CA", issuer_url="https://lapsed.test",
        leaf_not_before=datetime.datetime(2025, 1, 1, tzinfo=datetime.timezone.utc),
        leaf_not_after=datetime.datetime(2026, 1, 1, tzinfo=datetime.timezone.utc),
    )


@pytest.fixture
def bakobo_issuer():
    """Us, for the round-trip row."""
    return _Issuer(common_name="Bakobo test CA", issuer_url="https://bakobo.test")


@pytest.fixture
def rsa_issuer():
    """A chain whose authority signs with RSA, which takes a different verify call."""
    from cryptography.hazmat.primitives.asymmetric import rsa

    return _Issuer(common_name="RSA CA", issuer_url="https://rsa.test",
                   ca_key=rsa.generate_private_key(public_exponent=65537, key_size=2048))


@pytest.fixture
def ed25519_issuer():
    """A chain whose authority signs with Ed25519.

    Not usable for the attestation signature itself under OIA_03, and legal above it -- the ECCG
    constraint governs issuing, presenting and verifying attestations, not every CA over them.
    """
    from cryptography.hazmat.primitives.asymmetric import ed25519

    return _Issuer(common_name="Ed25519 CA", issuer_url="https://ed.test",
                   ca_key=ed25519.Ed25519PrivateKey.generate())


# --- the end-to-end pipeline (M1) ---

def _schema_raw() -> bytes:
    """A self-addressing schema, built with keripy's own Schemer so $id carries its SAID.

    heti refuses a schema that does not name itself, which is why this cannot be a hand-written
    JSON blob -- the same construction heti's own suite uses.
    """
    from keri.core import scheming

    return scheming.Schemer(sed={
        "$id": "",
        "title": "arf-interop test credential",
        "type": "object",
        "properties": {
            "a": {
                "type": "object",
                "properties": {"name": {"type": "string"}},
                "required": ["name"],
            },
        },
        "required": ["a"],
    }).raw


SCHEMA_RAW = _schema_raw()


class _IssuedCredential:
    def __init__(self, *, acdc, tel, said):
        self.acdc = acdc
        self.tel = tel
        self.said = said


@pytest.fixture
async def issued_credential(lockbox):
    """A real ACDC, issued and witnessed by heti, with its registry chain."""
    issuer = await lockbox.mint(witnesses=(), toad=0)
    holder = await lockbox.mint(witnesses=(), toad=0)
    schema = lockbox.learn_schema(raw=SCHEMA_RAW)
    reg = await issuer.create_registry()
    issuance = await reg.issue(schema=schema, attributes={"name": "Zork"}, issuee=holder.aid)

    from keri.core import serdering

    said = serdering.SerderACDC(raw=_strip_genus(issuance.acdc)).said
    return _IssuedCredential(acdc=issuance.acdc, tel=issuance.chain, said=said)


def _strip_genus(pinned: bytes) -> bytes:
    marker = pinned.find(b'{"v":"ACDC')
    return pinned[marker:] if marker >= 0 else pinned


def _aggregate_schema_raw() -> bytes:
    """A schema over the ``A`` section rather than the ``a`` one.

    Shaped like `bakobo/schema`'s ``sedi-age`` and deliberately not equal to it: the published
    schema requires ``rd``, a registry id, and heti cannot issue an aggregate into a registry
    (`this.i` @o2rwvtrb). ``e`` and ``r`` are admitted because an ``acg`` is a fixed-field ACDC and
    therefore always carries them, empty.
    """
    from keri.core import scheming

    return scheming.Schemer(sed={
        "$id": "",
        "title": "SEDI age attestation, shaped for a directly-anchored source",
        "type": "object",
        "properties": {
            "A": {"type": "array"},
            "e": {"type": ["object", "string"]},
            "r": {"type": ["object", "string"]},
        },
        "required": ["A"],
    }).raw


AGGREGATE_SCHEMA_RAW = _aggregate_schema_raw()


@pytest.fixture
async def issued_aggregate(lockbox):
    """A real ACDC v2 aggregate, anchored in its issuer's KEL and verifiable by heti.

    The claim names are `sedi-age`'s own -- ``ageOver21``, ``asOf`` -- because
    ``disclosures.CLAIM_NAMES`` is a closed map and a fixture spelling them differently would
    exercise the refusal rather than the path.

    Element 0 is the AGID placeholder and element 1 carries the issuee, which is the layout
    keripy's own SEDI worked example uses. Every block gets its own ``u`` nonce, and those nonces
    are what become disclosure salts downstream -- the property @a575agir wants and the attribute
    path cannot give.

    Anchored directly rather than issued into a registry: heti verifies aggregates and does not
    mint them (@o2rwvtrb). ``facet.anchor`` with a bare digest seal is how heti's own suite
    exercises this, and it verifies to the ``anchored`` state.
    """
    from keri.acdc.messaging import acdcagg
    from keri.core import Noncer, serdering
    from keri.core.mapping import Aggor
    from keri.kering import Kinds

    issuer = await lockbox.mint(witnesses=(), toad=0)
    holder = await lockbox.mint(witnesses=(), toad=0)
    schema = lockbox.learn_schema(raw=AGGREGATE_SCHEMA_RAW)

    elements = [
        "",
        dict(d="", u=Noncer().qb64, i=holder.aid),
        dict(d="", u=Noncer().qb64, asOf="2026-07-14"),
        dict(d="", u=Noncer().qb64, ageOver18=True),
        dict(d="", u=Noncer().qb64, ageOver21=True),
        dict(d="", u=Noncer().qb64, ageOver65=False),
    ]
    aggor = Aggor(ael=elements, makify=True, kind=Kinds.json)
    acdc = acdcagg(israid=issuer.aid, schema=schema, aggregate=aggor.ael, kind=Kinds.json)
    await issuer.anchor(seals=({"d": acdc.said},))

    pinned = _genus_pin() + acdc.raw
    said = serdering.SerderACDC(raw=acdc.raw).said
    return _IssuedCredential(acdc=pinned, tel=None, said=said)


def _genus_pin() -> bytes:
    """The CESR genus-version counter heti's own artifacts open with.

    Taken from keripy rather than written as a literal, so a genus bump is a rebuild here instead
    of a mystery about why a fixture stopped parsing.
    """
    from keri.core import Counter
    from keri.kering import Version

    return bytes(Counter.makeGVC(version=Version))


class _Bridge:
    """The bridging party: a lockbox that verifies, and a KERI-governed signer that mints."""

    def __init__(self, *, lockbox, facet, cert, anchor):
        self.lockbox = lockbox
        self.facet = facet
        self.cert = cert
        self.anchor = anchor


@pytest.fixture
async def bridge(lockbox, test_ca):
    """A bridging party whose signing certificate is governed by its own KEL (M4)."""
    from arf_interop.governance import anchor_certificate, certificate_over_facet
    from heti.anchored.produce import Algorithm

    facet = await lockbox.mint(witnesses=(), toad=0, algorithm=Algorithm.P256)
    cert = certificate_over_facet(
        facet=facet, ca=test_ca,
        not_before=datetime.datetime(2026, 1, 1, tzinfo=datetime.timezone.utc),
        not_after=datetime.datetime(2027, 1, 1, tzinfo=datetime.timezone.utc),
    )
    await anchor_certificate(facet=facet, cert=cert)
    return _Bridge(lockbox=lockbox, facet=facet, cert=cert, anchor=test_ca[0])


@pytest.fixture
def forger(foreign_issuer):
    """A forged chain built from an ordinary end-entity certificate (panel finding SEC-F1).

    Mallory holds a perfectly legitimate non-CA leaf under the same anchor -- the sort of thing any
    relying party has. She signs a new certificate with it, names herself a PID provider, and
    presents leaf-signed-by-leaf-signed-by-anchor. Every link really is signed by the one above it;
    what she was never entitled to do is certify anything at all.
    """
    from joserfc.jwk import ECKey

    from arf_interop.certs import x5c_values, x5t_s256
    from arf_interop.mint import sign_sd_jwt

    mallory_key = ec.generate_private_key(ec.SECP256R1())
    mallory_leaf = _certify(subject_key=mallory_key, subject_name="Mallory Ltd",
                            issuer_key=foreign_issuer.ca_key, issuer_name="Example EU CA", ca=False)

    forged_key = ec.generate_private_key(ec.SECP256R1())
    forged = _certify(subject_key=forged_key, subject_name="Bank of Somewhere PID Provider",
                      issuer_key=mallory_key, issuer_name="Mallory Ltd", ca=False)

    import datetime as _dt
    issued = _dt.datetime(2026, 8, 28, 12, 0, 0, tzinfo=_dt.timezone.utc)
    token = sign_sd_jwt(
        disclosures=(),
        claims={"vct": "urn:eudi:pid:1", "iss": "https://bank.example",
                "iat": int(issued.timestamp()), "exp": int(issued.timestamp()) + 3600},
        key=ECKey.import_key(forged_key.private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption())),
        header={"x5c": x5c_values([forged, mallory_leaf, foreign_issuer.anchor]),
                "x5t#S256": x5t_s256(forged)},
    )
    return token, foreign_issuer.anchor


@pytest.fixture
def synthetic_list(test_ca):
    """A status list we built, for the bit arithmetic the real one cannot exercise.

    The EU list is 10,000 entries all reading VALID, so it proves the format is parsed and proves
    nothing about packing order or the non-zero statuses. This makes small lists with known
    contents.
    """
    import base64
    import json
    import zlib

    from joserfc import jws
    from joserfc.jwk import ECKey

    from arf_interop.certs import x5c_values
    from arf_interop.registry import registry

    ca_cert, ca_key = test_ca
    leaf_key = ec.generate_private_key(ec.SECP256R1())
    leaf = _certify(subject_key=leaf_key, subject_name="Status List Signer",
                    issuer_key=ca_key, issuer_name="arf-interop test CA", ca=False)

    def make(*, bits, statuses):
        per_byte = 8 // bits if bits in (1, 2, 4, 8) else 8
        packed = bytearray((len(statuses) + per_byte - 1) // per_byte or 1)
        for i, value in enumerate(statuses):
            packed[i // per_byte] |= (value & ((1 << bits) - 1)) << ((i % per_byte) * bits)
        payload = {"sub": "https://example.test/list/1", "iat": 1787898496,
                   "status_list": {"bits": bits,
                                   "lst": base64.urlsafe_b64encode(
                                       zlib.compress(bytes(packed))).rstrip(b"=").decode()}}
        key = ECKey.import_key(leaf_key.private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption()))
        token = jws.serialize_compact(
            {"alg": "ES256", "typ": "statuslist+jwt", "x5c": x5c_values([leaf, ca_cert])},
            json.dumps(payload, separators=(",", ":")).encode(), key, registry=registry())
        return {"token": token.encode(), "anchors": [ca_cert],
                "now": datetime.datetime(2026, 9, 1, tzinfo=datetime.timezone.utc)}

    return make


@pytest.fixture
def holder_pair():
    """A holder key as both a JWK (for cnf and signing) and its raw private key."""
    private = ec.generate_private_key(ec.SECP256R1())
    jwk = ECKey.import_key(private.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption()))
    return jwk, private


@pytest.fixture
def revoked_issuer():
    """A signer whose own CA has revoked it, and a token signed before that happened.

    The real EU CRL has two revocations on it but neither is the certificate that signed our
    vectors, so the passing case is all it can prove. This builds the failing one.
    """
    from cryptography import x509
    from joserfc.jwk import ECKey

    from arf_interop.certs import x5c_values, x5t_s256
    from arf_interop.mint import sign_sd_jwt

    ca_key = ec.generate_private_key(ec.SECP256R1())
    anchor = _certify(subject_key=ca_key, subject_name="Revoking CA",
                      issuer_key=ca_key, issuer_name="Revoking CA", ca=True)

    leaf_key = ec.generate_private_key(ec.SECP256R1())
    leaf = (
        x509.CertificateBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Disowned Signer")]))
        .issuer_name(anchor.subject)
        .public_key(leaf_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(NOT_BEFORE)
        .not_valid_after(NOT_AFTER)
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(x509.CRLDistributionPoints([x509.DistributionPoint(
            full_name=[x509.UniformResourceIdentifier("https://ca.test/revoked.crl")],
            relative_name=None, reasons=None, crl_issuer=None)]), critical=False)
        .sign(ca_key, hashes.SHA256())
    )

    crl = (
        x509.CertificateRevocationListBuilder()
        .issuer_name(anchor.subject)
        .last_update(datetime.datetime(2026, 8, 28, tzinfo=datetime.timezone.utc))
        .next_update(datetime.datetime(2026, 8, 30, tzinfo=datetime.timezone.utc))
        .add_revoked_certificate(
            x509.RevokedCertificateBuilder()
            .serial_number(leaf.serial_number)
            .revocation_date(datetime.datetime(2026, 8, 28, tzinfo=datetime.timezone.utc))
            .build())
        .sign(ca_key, hashes.SHA256())
    ).public_bytes(serialization.Encoding.DER)

    issued = datetime.datetime(2026, 8, 28, 12, 0, tzinfo=datetime.timezone.utc)
    token = sign_sd_jwt(
        disclosures=(),
        claims={"vct": "urn:example:age", "iss": "https://revoked.test",
                "iat": int(issued.timestamp()), "exp": int(issued.timestamp()) + 3600},
        key=ECKey.import_key(leaf_key.private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption())),
        header={"x5c": x5c_values([leaf, anchor]), "x5t#S256": x5t_s256(leaf)})
    return token, anchor, crl


@pytest.fixture
def two_leaves():
    """One anchor, two end-entity certificates — the shape of a real national PKI.

    Mallory holds a legitimate certificate under the same authority as the honest issuer, which is
    the ordinary situation: thousands of relying parties, wallet providers and attestation
    providers all chain to one member-state anchor.
    """
    from cryptography import x509
    from joserfc.jwk import ECKey

    from arf_interop.certs import x5c_values, x5t_s256
    from arf_interop.mint import sign_sd_jwt

    ca_key = ec.generate_private_key(ec.SECP256R1())
    anchor = _certify(subject_key=ca_key, subject_name="Member State CA",
                      issuer_key=ca_key, issuer_name="Member State CA", ca=True)

    def leaf_with(name, uri):
        key = ec.generate_private_key(ec.SECP256R1())
        cert = (
            x509.CertificateBuilder()
            .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)]))
            .issuer_name(anchor.subject).public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(NOT_BEFORE).not_valid_after(NOT_AFTER)
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .add_extension(x509.SubjectAlternativeName(
                [x509.UniformResourceIdentifier(uri)]), False)
            .sign(ca_key, hashes.SHA256())
        )
        return cert, key

    issued = datetime.datetime(2026, 8, 28, 12, 0, tzinfo=datetime.timezone.utc)

    def token_from(cert, key, claimed_iss):
        return sign_sd_jwt(
            disclosures=(),
            claims={"vct": "urn:eudi:pid:1", "iss": claimed_iss,
                    "iat": int(issued.timestamp()) - 60,
                    "exp": int(issued.timestamp()) + 3600},
            key=ECKey.import_key(key.private_bytes(
                serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                serialization.NoEncryption())),
            header={"x5c": x5c_values([cert, anchor]), "x5t#S256": x5t_s256(cert)})

    mallory_cert, mallory_key = leaf_with("Mallory Ltd RP", "https://mallory.example")
    honest_cert, honest_key = leaf_with("PID Provider", "https://pid.gov.example")

    return (anchor,
            token_from(mallory_cert, mallory_key, "https://pid.gov.example"),
            token_from(honest_cert, honest_key, "https://pid.gov.example"))


@pytest.fixture
def rewrap():
    """Re-sign somebody else's SD-JWT payload under a chain of ours, disclosures untouched.

    The IETF reference implementation signs with a bare EC key and no ``x5c``, so its artifacts
    cannot reach our verifier as they stand. This puts a chain around them without touching a
    single disclosure byte or a single digest — the payload is re-serialized from the JSON they
    emitted, so every ``_sd`` entry, every salt and every recursive structure is still theirs.

    What that buys and what it does not: the signature becomes ours, so it proves nothing about
    their signing. Everything downstream of the signature — resolution, digests, array markers,
    recursion — is still judged against bytes we did not produce, which is the whole point.

    Any key-binding JWT is dropped rather than re-signed. ``sd_hash`` covers the issuer JWT, which
    has just changed, so a KB-JWT carried across would be a forgery we then had to explain.
    """
    import base64
    import json

    from joserfc import jws
    from joserfc.jwk import ECKey

    from arf_interop.certs import x5c_values, x5t_s256
    from arf_interop.registry import registry

    ca_key = ec.generate_private_key(ec.SECP256R1())
    ca = _certify(subject_key=ca_key, subject_name="Oracle CA", issuer_key=ca_key,
                  issuer_name="Oracle CA", ca=True)
    leaf_key = ec.generate_private_key(ec.SECP256R1())
    leaf = _certify(subject_key=leaf_key, subject_name="Oracle Signer", issuer_key=ca_key,
                    issuer_name="Oracle CA", ca=False)
    key = ECKey.import_key(leaf_key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption()))

    def wrap(foreign: str):
        parts = foreign.strip().split("~")
        head = parts[0].split(".")[1]
        payload = json.loads(base64.urlsafe_b64decode(head + "=" * (-len(head) % 4)))
        signed = jws.serialize_compact(
            {"alg": "ES256", "typ": "dc+sd-jwt",
             "x5c": x5c_values([leaf, ca]), "x5t#S256": x5t_s256(leaf)},
            json.dumps(payload, separators=(",", ":")).encode(), key, registry=registry())
        return "~".join([signed, *parts[1:-1], ""]), ca

    return wrap


def dns_signed(*, host, claimed, email=None):
    """A credential whose signer asserts a dNSName (or an email), for the ``iss``-matching rows.

    ``_Issuer`` builds leaves with no subjectAltName at all, and ``two_leaves`` builds them with a
    URI. Neither covers the DNS form, which is what the EU's dev issuer actually uses and what our
    first cut at issuer binding got wrong.
    """
    import datetime as _dt

    from joserfc.jwk import ECKey

    from arf_interop.certs import x5c_values, x5t_s256
    from arf_interop.mint import sign_sd_jwt

    ca_key = ec.generate_private_key(ec.SECP256R1())
    anchor = _certify(subject_key=ca_key, subject_name="DNS Test CA",
                      issuer_key=ca_key, issuer_name="DNS Test CA", ca=True)

    entries = []
    if host is not None:
        entries.append(x509.DNSName(host))
    if email is not None:
        entries.append(x509.RFC822Name(email))

    leaf_key = ec.generate_private_key(ec.SECP256R1())
    leaf = (
        x509.CertificateBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "DNS Test Signer")]))
        .issuer_name(anchor.subject).public_key(leaf_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(NOT_BEFORE).not_valid_after(NOT_AFTER)
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(x509.SubjectAlternativeName(entries), False)
        .sign(ca_key, hashes.SHA256())
    )

    issued = _dt.datetime(2026, 8, 28, 12, 0, tzinfo=_dt.timezone.utc)
    token = sign_sd_jwt(
        disclosures=(),
        claims={"vct": "urn:example:age", "iss": claimed,
                "iat": int(issued.timestamp()) - 60,
                "exp": int(issued.timestamp()) + 3600},
        key=ECKey.import_key(leaf_key.private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption())),
        header={"x5c": x5c_values([leaf, anchor]), "x5t#S256": x5t_s256(leaf)})
    return token, anchor


@pytest.fixture
def foreign_status_list(test_ca):
    """Wrap a published ``lst`` in a signed status-list token, bytes untouched.

    The Token Status List draft publishes ``lst`` values and the statuses they encode, and nothing
    else — no key, no certificate, no signed token. ``read_status_list`` verifies a chain before it
    believes a list, and rightly, so the draft's bytes need a signature around them to be reachable
    at all. Same trade as ``rewrap``: the signature becomes ours and proves nothing; the packing,
    the compression and every status in it stay theirs.
    """
    import json

    from joserfc import jws
    from joserfc.jwk import ECKey

    from arf_interop.certs import x5c_values
    from arf_interop.registry import registry

    def wrap(*, bits, lst, sub="https://example.test/statuslists/1", under=None):
        """``under`` names an ``_Issuer`` whose CA should sign the list instead of the test CA.

        A status list is verified against the *credential's* anchors, so an end-to-end row needs
        the two to chain to the same place. Defaulting to the shared test CA keeps the
        list-only rows short.
        """
        if under is None:
            ca_cert, ca_key, ca_name = test_ca[0], test_ca[1], "arf-interop test CA"
        else:
            ca_cert, ca_key = under.anchor, under.ca_key
            ca_name = ca_cert.subject.rfc4514_string().rpartition("CN=")[2]

        leaf_key = ec.generate_private_key(ec.SECP256R1())
        leaf = _certify(subject_key=leaf_key, subject_name="Draft Vector Signer",
                        issuer_key=ca_key, issuer_name=ca_name, ca=False)
        key = ECKey.import_key(leaf_key.private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption()))

        payload = {"sub": sub, "iat": 1787898496,
                   "status_list": {"bits": bits, "lst": lst}}
        token = jws.serialize_compact(
            {"alg": "ES256", "typ": "statuslist+jwt", "x5c": x5c_values([leaf, ca_cert])},
            json.dumps(payload, separators=(",", ":")).encode(), key, registry=registry())
        return {"token": token.encode(), "anchors": [ca_cert],
                "now": datetime.datetime(2026, 9, 1, tzinfo=datetime.timezone.utc)}

    return wrap
