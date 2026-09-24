"""Inbound foreign evidence (plan M9, `this.i` @kzjj3bkv).

The EU Commission reference issuer's test PID is verified by its own rules against the Commission's
own test CA, and the reissuer issues a bakobo/schema foreign-evidence ACDC to the presenter naming
every check that ran. A credential that does not verify yields nothing.
"""

import datetime
import hashlib
import json
import pathlib

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import serialization

from arf_interop import errors, inbound
from arf_interop.pipeline import strip_genus
from arf_interop.verify import CHECKS, verify_eaa

VECTORS = pathlib.Path(__file__).parent / "vectors"
SCHEMA_RAW = (VECTORS / "foreign-evidence.schema.json").read_bytes()
WHEN = datetime.datetime(2026, 9, 1, 12, 0, 0, tzinfo=datetime.timezone.utc)
IN_CRL_WINDOW = datetime.datetime(2026, 8, 28, 12, 0, 0, tzinfo=datetime.timezone.utc)


def _pid() -> str:
    return (VECTORS / "eudi-pid-sd-jwt-vc.txt").read_text().strip()


def _eu_ca() -> x509.Certificate:
    return x509.load_pem_x509_certificate((VECTORS / "eudi-pid-issuer-ca-ut-02.pem").read_bytes())


def _sha256(cert) -> str:
    return hashlib.sha256(cert.public_bytes(serialization.Encoding.DER)).hexdigest()


class Reissuer:
    def __init__(self, lockbox, facet, registry, schema, presenter):
        self.lockbox, self.facet, self.registry = lockbox, facet, registry
        self.schema, self.presenter = schema, presenter


@pytest.fixture
async def reissuer(lockbox):
    facet = await lockbox.mint(witnesses=(), toad=0)
    presenter = await lockbox.mint(witnesses=(), toad=0)
    return Reissuer(lockbox, facet, await facet.create_registry(),
                    lockbox.learn_schema(raw=SCHEMA_RAW), presenter)


async def _record(reissuer, token=None, now=WHEN, anchors=None, **kwargs):
    return await inbound.record_foreign_evidence(
        token=token or _pid(), anchors=anchors or [_eu_ca()], now=now,
        registry=reissuer.registry, schema=reissuer.schema, issuee=reissuer.presenter.aid,
        **kwargs)


def _attributes(issuance) -> dict:
    return json.loads(strip_genus(issuance.acdc))["a"]


async def test_a_genuine_pid_yields_an_evidence_acdc_that_verifies(reissuer):
    issuance = await _record(reissuer)
    verdict = await reissuer.lockbox.verify_acdc(acdc=issuance.acdc, tel=issuance.chain,
                                                 recency=60)
    assert verdict.state == "issued" and verdict.schema == reissuer.schema
    sad = json.loads(strip_genus(issuance.acdc))
    assert sad["i"] == reissuer.facet.aid and sad["a"]["i"] == reissuer.presenter.aid


async def test_the_evidence_names_every_check_that_ran_and_every_caveat(reissuer):
    expected = verify_eaa(token=_pid(), anchors=[_eu_ca()], now=WHEN)
    attributes = _attributes(await _record(reissuer))
    assert [c["name"] for c in attributes["checks"]] == list(CHECKS), "every check, in order"
    assert [c["name"] for c in attributes["checks"] if c["outcome"] == "passed"] == list(
        expected.checks)
    assert sorted(c["caveat"] for c in attributes["checks"] if c["outcome"] == "not-performed") \
        == sorted(caveat.code for caveat in expected.caveats), "each caveat, on its own check"
    assert {"name": "x5t-thumbprint", "outcome": "not-applicable"} in attributes["checks"]
    assert "caveats" not in attributes
    assert expected.caveats, "the EU PID's revocation went unchecked, and the record says so"


async def test_the_evidence_names_the_format_type_issuer_chain_anchor_and_time(reissuer):
    attributes = _attributes(await _record(reissuer))
    leaf = verify_eaa(token=_pid(), anchors=[_eu_ca()], now=WHEN).certificate
    assert attributes["format"] == "dc+sd-jwt"
    assert attributes["credentialType"] == "urn:eudi:pid:1"
    assert attributes["foreignIssuer"] == "https://backend.issuer.eudiw.dev"
    assert attributes["issuerChain"][0] == {"subject": leaf.subject.rfc4514_string(),
                                            "sha256": _sha256(leaf)}
    assert attributes["trustAnchor"] == {"subject": _eu_ca().subject.rfc4514_string(),
                                         "sha256": _sha256(_eu_ca())}
    assert attributes["verifiedAt"] == WHEN.isoformat()


async def test_the_evidence_carries_no_claim_value_from_the_pid(reissuer):
    """@vho4mibp: nothing personal. Every string claim of the PID is absent from the ACDC's bytes."""
    claims = verify_eaa(token=_pid(), anchors=[_eu_ca()], now=WHEN).claims
    issued = strip_genus((await _record(reissuer)).acdc).decode()
    personal = {k: v for k, v in claims.items()
                if isinstance(v, str) and k not in ("iss", "vct") and len(v) > 3}
    assert personal, "the vector has personal claims to look for"
    for name, value in personal.items():
        assert value not in issued, name


async def test_a_supplied_crl_is_recorded_as_a_check(reissuer):
    crl = (VECTORS / "eudi-pid-ca-ut-02.crl").read_bytes()
    attributes = _attributes(await _record(reissuer, now=IN_CRL_WINDOW,
                                           crl_resolver=lambda uri: crl))
    assert {"name": "certificate-revocation", "outcome": "passed"} in attributes["checks"]


# --- a credential that does not verify yields nothing ---

class _Spy:
    def __init__(self, registry):
        self.registry, self.calls = registry, 0

    async def issue(self, **kwargs):
        self.calls += 1
        return await self.registry.issue(**kwargs)


def _substituted_disclosure() -> str:
    """A well-formed disclosure whose value was changed: a claim substitution no digest vouches for."""
    import base64

    parts = _pid().split("~")
    pad = lambda s: s + "=" * (-len(s) % 4)  # noqa: E731
    salt, name, value = json.loads(base64.urlsafe_b64decode(pad(parts[1])))
    forged = json.dumps([salt, name, "Mallory" if value != "Mallory" else "Eve"])
    parts[1] = base64.urlsafe_b64encode(forged.encode()).rstrip(b"=").decode()
    return "~".join(parts)


def _garbled_disclosure() -> str:
    parts = _pid().split("~")
    parts[1] = parts[1][:-2] + ("AA" if parts[1][-2:] != "AA" else "AB")
    return "~".join(parts)


def _tampered_signature() -> str:
    head, _, rest = _pid().partition("~")
    body, _, signature = head.rpartition(".")
    return f"{body}.{signature[:-2]}{'AA' if signature[-2:] != 'AA' else 'AB'}~{rest}"


@pytest.mark.parametrize("make,code", [
    (_tampered_signature, errors.BAD_SIGNATURE),
    (_substituted_disclosure, errors.UNVOUCHED_DISCLOSURE),
    (_garbled_disclosure, errors.MALFORMED_DISCLOSURE),
], ids=["signature", "substituted-disclosure", "garbled-disclosure"])
async def test_a_tampered_pid_is_refused_and_nothing_is_issued(reissuer, make, code, raises_code):
    from bakobo.errors import BakoboError

    spy = _Spy(reissuer.registry)
    reissuer.registry = spy
    with pytest.raises(BakoboError) as caught:
        await _record(reissuer, token=make())
    assert caught.value.code == code.code
    assert spy.calls == 0


async def test_an_expired_pid_is_refused(reissuer, raises_code):
    with raises_code(errors.EXPIRED):
        await _record(reissuer, now=datetime.datetime(2027, 1, 1, tzinfo=datetime.UTC))


async def test_a_pid_under_a_stranger_anchor_is_refused(reissuer, other_issuer):
    from bakobo.errors import BakoboError

    with pytest.raises(BakoboError) as caught:
        await _record(reissuer, anchors=[other_issuer.anchor])
    assert caught.value.code.startswith("e.proof.chain.")


async def test_naive_time_is_refused(reissuer, raises_code):
    with raises_code(errors.NAIVE_TIME):
        await _record(reissuer, now=datetime.datetime(2026, 9, 1, 12))


async def test_a_credential_without_iss_is_recorded_without_foreign_issuer(reissuer,
                                                                          foreign_issuer):
    """iss is optional in SD-JWT VC when x5c carries the issuer, so the record omits it too."""
    from arf_interop.certs import x5c_values, x5t_s256
    from arf_interop.mint import sign_sd_jwt
    from joserfc.jwk import ECKey

    key = ECKey.import_key(foreign_issuer.leaf_key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption()))
    issued = datetime.datetime(2026, 8, 28, 12, 0, 0, tzinfo=datetime.timezone.utc)
    token = sign_sd_jwt(
        disclosures=(), key=key,
        claims={"vct": "urn:example:no-iss", "iat": int(issued.timestamp()),
                "exp": int(issued.timestamp()) + 60},
        header={"x5c": x5c_values([foreign_issuer.leaf]), "x5t#S256": x5t_s256(foreign_issuer.leaf)})
    attributes = _attributes(await _record(reissuer, token=token, now=issued,
                                           anchors=[foreign_issuer.anchor]))
    assert "foreignIssuer" not in attributes
    assert attributes["credentialType"] == "urn:example:no-iss"
    assert {"name": "x5t-thumbprint", "outcome": "passed"} in attributes["checks"]


async def test_heti_itself_refuses_a_record_claiming_a_failed_check(reissuer):
    """The schema's prefixItems are enforced at issuance, not only in bakobo/schema's CI."""
    from bakobo.errors import BakoboError

    good = json.loads(strip_genus((await _record(reissuer)).acdc))["a"]
    attributes = {k: v for k, v in good.items() if k not in ("d", "u", "i")}
    attributes["checks"] = [dict(c) for c in attributes["checks"]]
    attributes["checks"][0]["outcome"] = "failed"
    with pytest.raises(BakoboError):
        await reissuer.registry.issue(schema=reissuer.schema, attributes=attributes,
                                      issuee=reissuer.presenter.aid,
                                      rules=inbound.FOREIGN_EVIDENCE_RULES)


def test_every_caveat_the_verifier_emits_belongs_to_exactly_one_check():
    """The schema pins one warning code per conditional check; the mapping here must match it."""
    from arf_interop import caveats
    from bakobo.errors import ErrorCode

    emitted = {v.code for v in vars(caveats).values() if isinstance(v, ErrorCode)}
    assert set(inbound.CHECK_FOR_CAVEAT) == emitted
    schema = json.loads(SCHEMA_RAW)
    entries = schema["properties"]["a"]["oneOf"][1]["properties"]["checks"]["prefixItems"]
    pinned = {e["properties"]["caveat"]["const"]: e["properties"]["name"]["const"]
              for e in entries if "caveat" in e["properties"]}
    assert pinned == inbound.CHECK_FOR_CAVEAT


# --- Copilot on #7 ---

def _foreign_token(foreign_issuer, *, claims=None, header_extra=None, cnf=None):
    from arf_interop.certs import x5c_values
    from arf_interop.mint import sign_sd_jwt
    from joserfc.jwk import ECKey

    key = ECKey.import_key(foreign_issuer.leaf_key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption()))
    body = {"vct": "urn:example", "iat": int(ISSUED.timestamp()),
            "exp": int(ISSUED.timestamp()) + 3600}
    if cnf is not None:
        body["cnf"] = {"jwk": cnf.as_dict(private=False)}
    body.update(claims or {})
    header = {"x5c": x5c_values([foreign_issuer.leaf])}
    header.update(header_extra or {})
    return sign_sd_jwt(disclosures=(), claims=body, key=key, header=header)


ISSUED = datetime.datetime(2026, 8, 28, 12, 0, 0, tzinfo=datetime.timezone.utc)
SOON = ISSUED + datetime.timedelta(minutes=1)


async def test_a_bound_presentation_is_recorded_only_for_its_own_audience_and_nonce(
        reissuer, foreign_issuer, holder_pair, raises_code):
    """A KB-JWT made for another relying party or transaction must not be re-recorded as fresh."""
    from arf_interop.holder import present

    jwk, _ = holder_pair
    shown = present(token=_foreign_token(foreign_issuer, cnf=jwk), holder_key=jwk,
                    audience="https://reissuer.test", nonce="n-fresh", issued_at=SOON)
    record = dict(token=shown, anchors=[foreign_issuer.anchor], now=SOON)
    attributes = _attributes(await _record(reissuer, **record, audience="https://reissuer.test",
                                           nonce="n-fresh"))
    assert {"name": "key-binding", "outcome": "passed"} in attributes["checks"]
    with raises_code(errors.KEY_BINDING_MISMATCH):
        await _record(reissuer, **record, audience="https://elsewhere.test", nonce="n-fresh")
    with raises_code(errors.KEY_BINDING_MISMATCH):
        await _record(reissuer, **record, audience="https://reissuer.test", nonce="n-replayed")


@pytest.mark.parametrize("missing", ["audience", "nonce", "both"])
async def test_a_bound_presentation_without_audience_and_nonce_is_refused(
        reissuer, foreign_issuer, holder_pair, missing, raises_code):
    from arf_interop.holder import present

    jwk, _ = holder_pair
    shown = present(token=_foreign_token(foreign_issuer, cnf=jwk), holder_key=jwk,
                    audience="https://reissuer.test", nonce="n-fresh", issued_at=SOON)
    context = {"audience": "https://reissuer.test", "nonce": "n-fresh"}
    for name in (("audience", "nonce") if missing == "both" else (missing,)):
        context.pop(name)
    spy = _Spy(reissuer.registry)
    reissuer.registry = spy
    with raises_code(errors.BINDING_UNDERSPECIFIED):
        await _record(reissuer, token=shown, anchors=[foreign_issuer.anchor], now=SOON, **context)
    assert spy.calls == 0


async def test_a_credential_without_vct_is_refused_with_a_code(reissuer, foreign_issuer,
                                                               raises_code):
    token = _foreign_token(foreign_issuer, claims={"vct": None})
    with raises_code(errors.NO_CREDENTIAL_TYPE):
        await _record(reissuer, token=token, anchors=[foreign_issuer.anchor], now=SOON)


def _hand_signed(foreign_issuer, header: dict, claims: dict | None = None) -> str:
    """An SD-JWT whose protected header is exactly ``header``, which our signer would normalize."""
    import base64

    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature

    b64 = lambda raw: base64.urlsafe_b64encode(raw).rstrip(b"=").decode()  # noqa: E731
    payload = {"vct": "urn:example", "iat": int(ISSUED.timestamp()),
               "exp": int(ISSUED.timestamp()) + 3600, **(claims or {})}
    signing_input = f"{b64(json.dumps(header).encode())}.{b64(json.dumps(payload).encode())}"
    r, s = decode_dss_signature(foreign_issuer.leaf_key.sign(signing_input.encode(),
                                                             ec.ECDSA(hashes.SHA256())))
    return f"{signing_input}.{b64(r.to_bytes(32, 'big') + s.to_bytes(32, 'big'))}~"


def test_a_null_thumbprint_header_is_refused_before_any_check_is_recorded(foreign_issuer,
                                                                           raises_code):
    """Copilot on #7 feared x5t#S256: null would be recorded as a thumbprint check. joserfc refuses
    a non-string registered header during signature verification, so the token never reaches a
    verdict. Hand-signed, because a foreign issuer's header is whatever bytes it sent."""
    from arf_interop.certs import x5c_values

    token = _hand_signed(foreign_issuer, {"alg": "ES256", "typ": "dc+sd-jwt",
                                          "x5c": x5c_values([foreign_issuer.leaf]),
                                          "x5t#S256": None})
    with raises_code(errors.BAD_SIGNATURE):
        verify_eaa(token=token, anchors=[foreign_issuer.anchor], now=SOON)



@pytest.mark.parametrize("iss", ["", False, 0, [], None, {}, 42],
                         ids=["empty", "false", "zero", "empty-list", "null", "object", "number"])
async def test_an_iss_that_is_present_but_not_a_name_is_refused(reissuer, foreign_issuer, iss,
                                                                raises_code):
    """Copilot on #7: a falsey iss was dropped, so the record looked like one with no iss at all.
    Present means it must be a non-empty string; only an absent iss is left out."""
    from arf_interop.certs import x5c_values

    token = _hand_signed(foreign_issuer, {"alg": "ES256", "typ": "dc+sd-jwt",
                                          "x5c": x5c_values([foreign_issuer.leaf])},
                         claims={"iss": iss})
    spy = _Spy(reissuer.registry)
    reissuer.registry = spy
    with raises_code(errors.ISSUER_MALFORMED):
        await _record(reissuer, token=token, anchors=[foreign_issuer.anchor], now=SOON)
    assert spy.calls == 0


async def test_an_absent_iss_is_simply_not_recorded(reissuer, foreign_issuer):
    from arf_interop.certs import x5c_values

    token = _hand_signed(foreign_issuer, {"alg": "ES256", "typ": "dc+sd-jwt",
                                          "x5c": x5c_values([foreign_issuer.leaf])})
    attributes = _attributes(await _record(reissuer, token=token,
                                           anchors=[foreign_issuer.anchor], now=SOON))
    assert "foreignIssuer" not in attributes
