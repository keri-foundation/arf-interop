"""The outbound oracle, read by an EU-authored verifier rather than by the IETF reference one.

`this.i` @sc67n9go. `test_oracle.py` already proves an implementation nobody here wrote accepts
what the mint emits, but it proves it about the SD-JWT core only: that verifier is handed the
issuer key through a callback, so ``x5c``, the chain, ``typ``, ``vct`` and ``status`` are all
invisible to it. Those are the parts a European relying party actually judges, and they are the
parts this repo is named for.

So the token goes to `eudi-lib-jvm-sdjwt-kt`, the Commission's own Kotlin library, through the CLI
in ``tools/eu-oracle``. Two independent foreign judgements come back from that one call:

- The EU library parses the SD-JWT, enforces ``typ == dc+sd-jwt``, extracts the issuer key from
  the leaf of our ``x5c``, checks the signature under it, and recomputes every disclosure digest.
- The **JDK's** ``CertPathValidator`` walks our chain to the anchor under RFC 5280, and the SAN
  is compared against ``iss``. Neither is our code. This matters because the EU library does not
  do it: ``X509CertificateTrust`` is a caller-supplied predicate, ``None`` returns false, and the
  SAN behaviour its own KDoc describes at ``NimbusSdJwtVcVerifierFactory.kt:119`` is not
  implemented anywhere in the library. Handing it a predicate that returns true would have made
  the chain half of this test vacuous.

What the oracle therefore does **not** cover, said plainly rather than left to be discovered:
revocation, name constraints, path-length limits, and the caveat register are ours alone, because
nothing foreign here has an opinion about them.

Running it is deliberately manual — ``cd tools/eu-oracle && ./gradlew installDist`` — and the pass
is recorded in ``tools/eu-oracle/attestation.json``, which
``test_the_oracle_attestation_has_not_gone_stale`` ages out at 90 days so that neglect fails loudly
in CI instead of quietly everywhere.
"""

from __future__ import annotations

import datetime
import json
import pathlib
import subprocess

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID
from joserfc.jwk import ECKey

from arf_interop.disclosures import Disclosure
from arf_interop.eaa import mint_eaa

ROOT = pathlib.Path(__file__).resolve().parent.parent
HARNESS = ROOT / "tools" / "eu-oracle"
BINARY = HARNESS / "build" / "install" / "eu-oracle" / "bin" / "eu-oracle"
ATTESTATION = HARNESS / "attestation.json"

MAX_ATTESTATION_AGE = datetime.timedelta(days=90)
"""How long a local pass is allowed to stand before CI calls it stale (`this.i` @sc67n9go).

Ninety days is a judgement, not a derivation: long enough that nobody is re-running a JVM build
every week, short enough that a drift between the mint and the EU profile cannot survive a release
cycle unnoticed. The number is here rather than in CI config because the reasoning belongs with the
test that enforces it.
"""

ISSUER = "https://oracle.arf-interop.test"

needs_harness = pytest.mark.skipif(
    not BINARY.exists(),
    reason=(
        f"the EU oracle is not built. Run: cd {HARNESS.relative_to(ROOT)} && ./gradlew installDist"
        " (needs a JDK and network access to Maven Central; see that directory's README)"
    ),
)


def _leaf_with_san(*, ca_key, ca_name: str, uri: str):
    """A signer certificate whose subjectAltName is the ``iss`` the token will claim.

    Built here rather than taken from the ``chain`` fixture because that fixture's ``_certify``
    adds no SAN, and a SAN is the whole point on this path: without one there is nothing binding
    the certificate to the issuer identity, and the oracle's trust callback refuses.
    """
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "arf-interop oracle signer")])
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, ca_name)]))
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(datetime.datetime.now(datetime.UTC) - datetime.timedelta(days=1))
        .not_valid_after(datetime.datetime.now(datetime.UTC) + datetime.timedelta(days=365))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(
            x509.SubjectAlternativeName([x509.UniformResourceIdentifier(uri)]), critical=False
        )
        .sign(ca_key, hashes.SHA256())
    )
    return cert, key


@pytest.fixture
def signer():
    """A two-certificate chain with a SAN-bearing leaf, and the leaf's key in joserfc form."""
    ca_key = ec.generate_private_key(ec.SECP256R1())
    ca = (
        x509.CertificateBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "arf-interop oracle CA")]))
        .issuer_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "arf-interop oracle CA")]))
        .public_key(ca_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(datetime.datetime.now(datetime.UTC) - datetime.timedelta(days=2))
        .not_valid_after(datetime.datetime.now(datetime.UTC) + datetime.timedelta(days=730))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .sign(ca_key, hashes.SHA256())
    )
    leaf, leaf_key = _leaf_with_san(ca_key=ca_key, ca_name="arf-interop oracle CA", uri=ISSUER)
    jose = ECKey.import_key(
        leaf_key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    return [leaf, ca], ca, jose


def _mint(signer, *, disclosures=None):
    chain, _anchor, key = signer
    return mint_eaa(
        disclosures=disclosures
        if disclosures is not None
        else [
            Disclosure(salt="0ABzZWRpYWdldmVjbm9uYzA0", name="age_over_21", value=True),
            Disclosure(salt="0ABzZWRpYWdldmVjbm9uYzAy", name="as_of", value="2026-07-14"),
        ],
        vct="urn:bakobo:sedi-age",
        issuer=ISSUER,
        chain=chain,
        key=key,
        issued_at=datetime.datetime.now(datetime.UTC),
        lifetime=datetime.timedelta(hours=1),
    )


def _ask_the_oracle(*, token: str, anchor) -> tuple[int, dict]:
    """Put one token to the EU library and return ``(exit code, verdict)``.

    Exit 0 is acceptance, 1 is a reasoned refusal, and 2 is the harness itself failing. The three
    are kept apart because an oracle that cannot distinguish "it said no" from "it fell over" will
    eventually report the second as the first.
    """
    job = json.dumps(
        {
            "token": token,
            "anchors": [anchor.public_bytes(serialization.Encoding.DER).hex()],
            "expectedIssuer": ISSUER,
        }
    )
    done = subprocess.run(
        [str(BINARY)], input=job, capture_output=True, text=True, timeout=180
    )
    if done.returncode == 2:
        pytest.fail(f"the EU oracle harness failed rather than judging:\n{done.stderr}")
    return done.returncode, json.loads(done.stdout)


@needs_harness
def test_the_eu_library_accepts_a_token_we_minted(signer):
    """The claim @sc67n9go exists to make: an EU-authored verifier accepts what the mint emits.

    On success this writes the attestation, because a pass that leaves no trace is a pass CI cannot
    see. The file is committed.
    """
    code, verdict = _ask_the_oracle(token=_mint(signer), anchor=signer[1])

    assert code == 0, f"the EU library refused a token we minted: {verdict.get('error')}"
    assert verdict["accepted"] is True
    assert verdict["claims"]["vct"] == "urn:bakobo:sedi-age"
    assert verdict["claims"]["age_over_21"] is True
    assert verdict["claims"]["as_of"] == "2026-07-14"
    assert "_sd" not in verdict["claims"], "their verifier resolves _sd into the claims themselves"

    commit = subprocess.run(
        ["git", "-C", str(ROOT), "rev-parse", "HEAD"],
        capture_output=True, text=True, check=True,
    ).stdout.strip()
    ATTESTATION.write_text(
        json.dumps(
            {
                "passed_at": datetime.datetime.now(datetime.UTC)
                .replace(microsecond=0)
                .isoformat()
                .replace("+00:00", "Z"),
                "library": verdict["library"],
                "commit": commit,
                "checks": verdict["checks"],
            },
            indent=2,
        )
        + "\n"
    )


@needs_harness
def test_the_eu_library_refuses_a_token_whose_signature_we_broke(signer):
    """The negative control, without which acceptance proves nothing.

    An oracle wired to return "accepted" unconditionally would pass the test above and tell us
    nothing at all. Flipping one character of the signature is the cheapest way to prove the
    judgement is real.
    """
    token = _mint(signer)
    head, _, rest = token.partition("~")
    body, _, signature = head.rpartition(".")
    tampered = signature[:-2] + ("AA" if signature[-2:] != "AA" else "AB")

    code, verdict = _ask_the_oracle(token=f"{body}.{tampered}~{rest}", anchor=signer[1])

    assert code == 1, "a broken signature must be refused, not accepted"
    assert verdict["accepted"] is False
    assert verdict["error"]


@needs_harness
def test_the_eu_library_refuses_a_chain_that_does_not_reach_the_anchor(signer):
    """The other half of the control: the JDK's path validation is real, not decorative.

    Same token, judged against an anchor that certified nothing in it. If this passed, the chain
    half of the oracle would be theatre and only the signature check would be load-bearing.
    """
    stranger_key = ec.generate_private_key(ec.SECP256R1())
    stranger = (
        x509.CertificateBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "unrelated CA")]))
        .issuer_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "unrelated CA")]))
        .public_key(stranger_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(datetime.datetime.now(datetime.UTC) - datetime.timedelta(days=2))
        .not_valid_after(datetime.datetime.now(datetime.UTC) + datetime.timedelta(days=730))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .sign(stranger_key, hashes.SHA256())
    )

    code, verdict = _ask_the_oracle(token=_mint(signer), anchor=stranger)

    assert code == 1, "a chain that reaches no supplied anchor must be refused"
    assert verdict["accepted"] is False


def test_the_oracle_attestation_has_not_gone_stale():
    """The one test here that always runs, and the reason the manual gate is still a gate.

    The oracle needs a JVM and a Maven fetch, so it does not run in CI (`this.i` @sc67n9go). That
    trade is only honest if forgetting it is noisy: this fails once the recorded pass is older than
    ninety days, which turns "nobody has checked in a quarter" into a red build rather than into
    silence.
    """
    assert ATTESTATION.exists(), (
        f"{ATTESTATION.relative_to(ROOT)} is missing. Run the EU oracle locally to write it:"
        f" cd {HARNESS.relative_to(ROOT)} && ./gradlew installDist && uv run pytest"
        " tests/test_eu_oracle.py"
    )
    recorded = json.loads(ATTESTATION.read_text())
    passed_at = datetime.datetime.fromisoformat(recorded["passed_at"].replace("Z", "+00:00"))
    age = datetime.datetime.now(datetime.UTC) - passed_at

    assert age <= MAX_ATTESTATION_AGE, (
        f"the EU oracle last passed {age.days} days ago, at commit {recorded['commit']} against"
        f" {recorded['library']}. Nothing is necessarily broken -- but nothing has checked that the"
        f" mint still satisfies an EU verifier since then, which is the claim `this.i` @sc67n9go"
        f" makes. Re-run it: cd {HARNESS.relative_to(ROOT)} && ./gradlew installDist &&"
        " uv run pytest tests/test_eu_oracle.py"
    )
