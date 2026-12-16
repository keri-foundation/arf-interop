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
        Evidence: a legal analysis of eIDAS 2 and the ARF kept outside this repo (2026-08-27,
        §2.1, §3.2), over the primary sources collected in bakobo/eidas-eudi.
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
      children:
        The outbound oracle must read the EU profile, and its freshness is enforced = decision:
          id: ecnja3ub
          why: >
            @olymsor is satisfied in letter and not in substance. The IETF reference verifier does
            accept a token this repo minted (tests/test_oracle.py), but it is handed the issuer key
            through a callback, so it never reads x5c, never walks a chain, and never looks at typ,
            vct, cnf or status — every part of the artifact that is EU-specific, and therefore every
            part a European relying party would actually judge. The oracle proves the SD-JWT core
            and is silent on the profile this repo is named for. So the property is extended: an
            EU-authored verifier must accept what the mint emits.
            Chose eudi-lib-jvm-sdjwt-kt over eudi-lib-sdjwt-swift because it is the more actively
            maintained of the two and reads x5c more thoroughly, and because the Gradle toolchain is
            already established on this box by bakobo/mdoc-interop, which solved the same
            JVM-library-behind-a-CLI problem and whose @ue3o4e ruling — a seam nobody can execute is
            not a seam — is the shape copied here. Rejected pointing sd-jwt-python's verifier at a
            chain-checking callback: the callback would be ours, and our chain logic checking our own
            chain is the self-reference this node's parent exists to forbid.
            Chose an on-demand local run with a committed, expiring attestation over two
            alternatives. Running the foreign verifier on every push would put a network fetch of a
            foreign library on the critical path of every commit — a supply-chain surface and a
            flakiness cost paid continuously for a check whose answer changes rarely. Recording one
            verdict as a frozen test vector would always be green and would stop being an oracle the
            moment either side moved, which is the failure mode of a check that cannot fail.
            The attestation is the compromise that keeps the check live: it is written only when the
            foreign verifier actually accepts a freshly minted token, it names the library version
            and the commit it passed at, and CI fails when it is more than 90 days old. That makes
            neglect loud instead of silent, which is the property a manual gate normally lacks.
            Tradeoff, stated plainly: a regression can hide for up to 90 days, and a red build then
            means "nobody ran the oracle" rather than "the code is broken" — a signal that has to be
            read before it is believed, and one that will occasionally cost somebody a confused
            morning.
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
      children:
        The source is a registry-backed aggregate, and the direct anchor was a stand-in = decision:
          id: o2rwvtrb
          why: >
            This node used to say the opposite, and the reasoning is kept because the shape of the
            stand-in is still the thing a reader will trip over in the history. The aggregate path
            could not be built while heti verified Ilks.acg without issuing one: Registry.issue
            built an attribute map and nothing else, so the way through was keripy's own -- build
            the aggregate by hand, anchor it in the issuer's KEL with a bare digest seal, and let
            heti verify it registry-lessly to the "anchored" state. That bought the better of the
            two salt paths at the price of revocation at the source, on the reasoning that
            @oaop5pts had already put the whole revocation posture on the lifetime ceiling, so a
            direct source weakened a defence this repo was deliberately not leaning on.
            That price is no longer charged. heti issues an aggregate as an acg into a registry,
            the published sedi-age validates it, and a source now vets to "issued" with a mutual
            binding -- measured end to end against heti e4ed997 before this was written, not
            inferred from its release notes. So the source is revocable again, the stand-in is
            deleted rather than kept as a second path, and the tradeoff this node accepted is
            retired: there is no longer a derivative that is unrevokable for its whole life, and
            no longer a source_said whose origin a verifier cannot classify.
            What does NOT change is the posture. heti refuses a revoked credential at derivation
            (ACDC_REVOKED), so a revocation before the mint already stops it; a revocation after
            the mint is still answered by the lifetime ceiling and not by a status list, which is
            @oaop5pts's ruling and is untouched by the source becoming revocable. Rejected
            re-opening that here, because "the source can now be revoked" is a fact about the
            source and not an argument about how long a derivative should live.
            Tradeoff, smaller than the one it replaces: this repo now depends on heti's issuance
            surface rather than on keripy's builders, so a change to Registry.issue reaches the
            fixture directly. That is the right direction -- credential assembly living in a
            consumer's test fixtures was the defect heti's 76zz named -- but it is a coupling
            where there was none.
          children:
            A source whose chain nobody judged is still enough to derive from = decision:
              id: ozshmvc3
              why: >
                bakobo/schema moved sedi-age to a true acg carrying a mandatory E1E identity edge
                to the holder's sedi-id, and heti is narrowing its blanket EDGE_BEARING refusal to
                match: verify_acdc will accept a credential whose edges are all E1E, surface the
                section uninterpreted, and state in the verdict that no far node was resolved and
                no operator rule was applied. Every other operator keeps refusing by name. So the
                question this repo has to answer is what to do with a source heti hands back with
                its chain unjudged.
                Chose to mint. The claims a derivative carries come from the aggregate the issuer
                signed directly, and none of them read the edge section; the E1E edge asserts that
                this credential's issuee is the same subject as a sedi-id's, which is a statement
                this repo neither propagates nor relies on. Refusing instead would refuse every
                sedi-age permanently rather than temporarily, because the edge is mandatory in the
                schema and "unjudged" is the standing state until somebody builds a v2 edge
                verifier -- heti's own tick 673b measures that there is none anywhere in keripy's
                v2 stack, so it is a fork-level project and not a wiring job. Fail-closed in name,
                ship-nothing in practice.
                The property that makes this safe is not the operator, it is that the aggregate is
                self-contained: the issuer asserts the age thresholds in blocks it signed, and the
                far node adds nothing to them. So the guard is mechanical rather than intentional.
                A test asserts that the sections this repo reads out of an ACDC are exactly the
                attribute map and the aggregate, and it goes red the day anyone teaches the mint to
                read an edge. A negative rule with no failing test behind it is the shape of a
                thing that gets argued, recorded, and silently not built.
                The other half of the safety is somebody else's: heti refuses the operators that
                assert delegated authority, so this repo never has to triage an operator and never
                sees an unchecked I2I. That is a dependency on a neighbouring repo's ruling, not a
                property of this code, and if heti ever widens its acceptance this decision has to
                be reopened rather than inherited.
                Tradeoff, and it is @o2rwvtrb's again in a new place: nothing in the token says the
                source's chain went unjudged, so a verifier reading source_said cannot tell a
                derivative whose chain was checked from one where there was nothing to check it
                with. Also rejected saying so in the token, which would add a claim no European
                relying party reads today in exchange for a correlator every one of them receives.
                If it ever has to be visible it belongs in the verdict, same as there.
    Revocation is checked when a caller supplies the list, and reported when it is not = decision:
      id: litpri
      why: >
        The verifier shipped saying at the top of its module that it checks no revocation, which
        was honest and is not good enough now that the EU reference issuer attaches a Token Status
        List to everything it issues. THE CHECK IS BUILT AND THE FETCH IS NOT. A caller passes a
        resolver that turns a status-list URI into bytes; without one, nothing is fetched and the
        verdict says revocation went unchecked rather than staying silent. Chose an injected
        resolver over a built-in HTTP client for the same reason trust anchors are injected: this
        module's job is to judge, and a verifier that reaches the network on its own is one whose
        failures are somebody else's outage, whose tests need a socket, and whose privacy posture
        is decided here rather than by the deployment. It also matters more than usual in this
        estate -- a status-list fetch tells the issuer when and where a credential was presented,
        which is the correlation hazard any reissuing service has to avoid, so making it an
        explicit act by the caller is the point rather than an inconvenience. THE LIST IS VERIFIED
        BEFORE IT IS BELIEVED: it is a signed JWT carrying its own x5c, so it goes through the same
        chain walk as the attestation, against anchors the caller supplied. A status list trusted
        because it parsed would let anyone who can answer an HTTP request revoke anybody's
        credential. REFUSE ON REVOKED AND SUSPENDED, REPORT ON THE REST. Tradeoff: a caller that
        wants revocation must wire the fetch itself, and one that forgets gets a verdict saying so
        rather than a refusal -- which is the weaker of the two failure modes but the honest one,
        since we cannot tell the difference between "did not care" and "forgot".
    A key-binding JWT is checked, and the verdict distinguishes bearer from bound = decision:
      id: ufxlk2
      why: >
        cnf was minted from the start and never enforced, which the 2026-08-28 review found (SEC-F2)
        and which the verifier compounded by refusing every KB-JWT outright. That combination is
        the worst of both: a relying party reading cnf off the claims could assume a holder proved
        possession, while a captured token stripped of its KB-JWT replayed for anyone inside its
        lifetime. It also blocks the outbound oracle -- EUDIW requires key binding in presentations,
        so nothing we mint can be presented to a real EU verifier until we can produce one. CHECKED
        WHEN PRESENT, AND THE VERDICT SAYS WHICH. holder_bound stops being a constant. Rejected
        requiring a KB-JWT always, because an issuance-form SD-JWT VC legitimately has none and
        refusing one would reject the very credentials the EU issues; the caller states whether it
        needs binding, since only the caller knows whether this presentation was solicited.
        Tradeoff: audience and nonce are the caller's to supply and to have chosen unpredictably,
        and a caller that passes neither gets replay protection no better than the expiry.
      children:
        A presentation withholds by claim name, and an unknown name refuses = decision:
          id: xuwtxyhu
          why: >
            present() bound every disclosure the credential carried, so a holder shown a token
            asserting six age thresholds had to hand a verifier all six to prove one -- selective
            disclosure minted and then not offered. The mint has always emitted a token a holder
            CAN reduce; nothing let them.
            Reveal by claim NAME, not by position. A relying party's DCQL query asks for
            age_over_18, so a name is the vocabulary the holder is already thinking in, and it
            survives a change in emission order; a position is an artifact of how this repo
            happened to lay the disclosures out, and a caller who hardcoded one would break the
            day the mint reordered them without breaking anything a verifier could see. Rejected
            positions for that reason and not for ergonomics.
            An unknown name REFUSES rather than being ignored. The failure it prevents is the one
            that matters: a holder asking for a claim the token does not carry gets an empty
            presentation, hands it over, and learns nothing went wrong until the verifier refuses
            it -- or worse, does not refuse it, having asked for something optional. Silence there
            would turn a typo into a privacy-preserving-looking success. This is @ozgv3i's rule
            applied one layer up: refuse what cannot be done rather than doing less of it quietly.
            None means every disclosure, which keeps every existing caller correct, and the empty
            tuple means none of them -- a legal SD-JWT presentation of the signed claims alone.
            Distinguishing them is deliberate: "I did not ask" and "I asked for nothing" are
            different acts, and collapsing them would make the second unreachable.
            Tradeoff: the digests in _sd do not shrink, so a verifier still sees how many claims
            exist and learns the shape of what was withheld. That is inherent to SD-JWT rather
            than chosen here, and @2eqxwr already leans on it from the other side by minting
            decoys to a floor -- a count that hides the true one is the same mechanism read
            forwards. What this does NOT do is unsee what the mint emitted; withholding at the
            SOURCE, before derivation, is the stronger act and belongs to heti's disclose.
    A certificate's revocation is checked from the CRL the certificate itself names = decision:
      id: oaqiekz
      why: >
        The chain walk checked signatures, entitlement and validity windows and never asked whether
        a certificate had been revoked, which is the one question a validity window cannot answer:
        a compromised signer is revoked years before its notAfter. The EU leaf certificates carry a
        cRLDistributionPoints extension and the CA publishes a real CRL with real revocations in it,
        so this is reachable rather than theoretical. THE DISTRIBUTION POINT COMES FROM THE
        CERTIFICATE AND THE FETCH COMES FROM THE CALLER, the same split as the status list
        (@litpri) and for a weaker version of the same reason -- a CRL is per-CA rather than per
        credential, so fetching one leaks far less than a status-list request, and the argument
        here is mostly that a verifier which reaches the network on its own has failures that are
        somebody else's outage. A STALE CRL IS A REFUSAL RATHER THAN A PASS. Its nextUpdate is the
        CA saying how long the answer is good for, and treating an expired one as "no revocations
        found" would turn an outage at the CA into a silent acceptance of revoked certificates --
        which is the failure mode this exists to prevent, arriving through the door left open for
        convenience. Rejected checking OCSP as well, which the certificates do not offer, and
        rejected walking to a full path validator, which is a larger dependency than the one check
        actually reachable here justifies. Tradeoff: a caller that supplies no resolver gets a
        verdict saying certificates went unchecked, and a caller behind a firewall that cannot
        reach the CA cannot verify at all rather than verifying with a caveat.
    Path constraints are enforced; policy processing and OCSP are refused rather than faked = decision:
      id: kfjykq3v
      why: >
        The chain walk checks signatures, entitlement, validity and revocation, and three things
        remained: path length, name constraints, and RFC 5280 policy processing. They are not one
        piece of work and they do not get one answer. PATH LENGTH IS ENFORCED, because it is
        unambiguous and because the EU CA actually sets it -- CN=PID Issuer CA - UT 02 declares
        pathLenConstraint 0, meaning it may issue end-entity certificates and no sub-CAs, and a
        validator ignoring that would accept an intermediate the CA forbade. NAME CONSTRAINTS ARE
        ENFORCED FOR THE NAME FORMS WE IMPLEMENT AND REFUSED FOR THE REST. A constraint we skip is
        a constraint the CA imposed and we ignored, so an unimplemented form is a refusal rather
        than a pass -- fail closed, exactly as everywhere else here. That is deliberately awkward:
        it means a chain we cannot fully judge is a chain we decline, and a caller meeting one has
        to come and say so. POLICY PROCESSING IS NOT IMPLEMENTED AND NOT FAKED. RFC 5280 6.1.3-6.1.5
        is a state machine over policy trees, mappings and inhibit flags that is famously easy to
        get subtly wrong, no certificate in the EU chain carries a policy extension we would act on,
        and the value here does not justify hand-rolling one. Rejected doing it partially, because
        partial policy processing that reports success is worse than none: it invites exactly the
        reliance it has not earned. OCSP IS NOT IMPLEMENTED, BECAUSE THERE IS NOTHING TO IMPLEMENT
        IT AGAINST. Every certificate in the EU test PKI carries an AIA with caIssuers only and no
        OCSP responder, so code written for it could be tested against nothing but our own mock --
        which is the self-referential trap this repo has now been caught by twice, and declining it
        the third time is cheaper than discovering it again. Rejected adopting
        pyhanko-certvalidator wholesale, which would answer all of this: it is only four packages,
        and one of them is oscrypto, unreleased since 2022, which is not a dependency to put under
        a verifier. Left as the documented escape hatch for a caller who needs full validation.
        Tradeoff: this repo's chain validation is now good enough to name precisely and still is
        not RFC 5280, and the docstring has to keep saying so.
    What could not be checked is reported as a caveat, and strict refuses it = decision:
      id: xj4nfg
      why: >
        Three of this verifier's checks cannot be performed against the credentials the European
        Commission actually issues -- its preprod issuer's certificates carry no subjectAltName, so
        iss binds to nothing there; its issuance-form credentials carry no key-binding JWT; and revocation is a fetch
        we deliberately do not make. The doctrine that resolves this is refuse / report / ask:
        REFUSE where the specification is unambiguous and no real issuer violates it, REPORT where
        the check cannot be performed against real data, ASK -- a keyword argument -- where
        strictness is right for some deployments and fatal for others. The invariant holding all
        three together is that NOTHING IS EVER SILENTLY TOLERATED. Until now that invariant was
        carried by four booleans on the Verdict, which keeps the promise only for a caller who
        knows which four to read; a caller reading "verify_eaa returned without raising" got a
        materially weaker guarantee and was told nothing. So every soft path now emits a Caveat
        carrying a w. code from the same registry as the errors, and strict=True refuses instead of
        reporting. Chose w. codes over a bespoke type because dev/standards/error-codes.md already
        defines a warning as a condition whose consequences "need judgment from a human or another
        system", which is exactly a check we could not run -- and the two that have a strict twin
        are the same code under a different sorter, which is the standard's distinction spelled
        literally. Rejected making strict the default, because it refuses all six of the
        Commission's credentials: with their own CRL supplied the thing that stops every one of
        them is ISSUER_UNBINDABLE, since none of the preprod signer's certificates carries a name to
        bind iss against. NARROWED LATER: their dev signer PID DS - 03 does carry one, so the EU's
        PKI is inconsistent with itself and binding is achievable rather than theoretical.
        That number is the measured price of the doctrine and is a test rather than a claim.
        Tradeoff: two representations of the same fact, which can drift -- held together by an
        invariant test asserting the booleans and the caveat set can never disagree.
    Digest agility on the way in, one algorithm on the way out = decision:
      id: pw6kzt
      why: >
        RFC 9901 4.1.1 does not fix a hash; it points _sd_alg at IANA's Named Information Hash
        Algorithm registry. A verifier that hardcodes sha-256 therefore refuses a conformant
        credential FOR BEING CONFORMANT, which is an interop failure with no security story behind
        it. eudi-lib-jvm-sdjwt-kt implements six and ships a sha3-512 payload as a test resource, so
        this is observed rather than hypothetical. Implemented sha-256/384/512 and sha3-256/384/512
        on the READ side as a fixed map rather than a lookup into hashlib: _sd_alg is
        attacker-controlled, getattr(hashlib, name) would accept md5 and sha1 from a hostile
        payload, and a second preimage for a disclosure is a claim substitution. The name comparison
        is exact and case-sensitive, so SHA-256 is refused -- accepting a case variant means
        accepting a name the specification does not define, which is how an attacker probes what a
        verifier tolerates. THE MINT STILL EMITS sha-256 AND NOTHING ELSE: every algorithm you emit
        is one a verifier has to have implemented, so breadth reading is a service and breadth
        writing is a liability. Rejected a fallback to sha-256 on an unknown name, which would let
        an attacker name an algorithm nobody checks and have digests compared under one they chose.
        Tradeoff: the round-trip tests are ours rather than a foreign oracle's, because the IETF
        reference implementation hardcodes sha-256 (common.py:48) and cannot generate the others.
    Clocks are allowed to disagree by thirty seconds = decision:
      id: hn2vqe
      why: >
        Exact timestamp comparison is an interop failure wearing the costume of a security control,
        which is the worst kind because it looks correct in every test you wrote -- you set both
        clocks. An issuer two seconds fast mints a credential whose iat is in the future and a
        verifier comparing exactly refuses it as PREMATURE. RFC 7519 4.1.4 anticipates this and
        allows "some small leeway, usually no more than a few minutes"; eudi-lib-jvm-sdjwt-kt takes
        a skew Duration and defaults key-binding tolerance to five seconds; we had none. Chose
        thirty seconds, applied SYMMETRICALLY to nbf, iat and exp, because the asymmetry cuts both
        ways: a future iat is the issuer's clock and a just-past exp may be ours, and neither is a
        decision about validity. Rejected a default of zero, which would leave the parameter inert
        for exactly the callers who would not know to set it. NOT APPLIED TO X.509 VALIDITY: a
        certificate's window is a CA's statement about a key's working life, measured in years, RFC
        5280 has no notion of leeway, and a few seconds cannot be the difference -- stretching it
        would be borrowing a JWT convention to loosen a PKI rule. A negative leeway is a coded
        refusal rather than an absolute value, since silently reinterpreting an argument decides
        something the caller thought they had decided. Tradeoff: thirty seconds is a tenth of the
        life of a five-minute derivative, which is what this repo mints, so a caller verifying our
        own artifacts wants leeway=timedelta(0) -- said in the LEEWAY docstring and asserted as a
        row rather than left to be discovered. The work also found that the key-binding JWT's iat
        was never read at all, so a holder could bank a proof dated in the future; the only thing in
        the way was having to guess the nonce, which is the attack a nonce exists to make hard
        rather than the only defence a verifier should have.
    Decoys are a floor on the digest count, and salts are checked because they are not ours = decision:
      id: 2eqxwr
      why: >
        _sd carried exactly as many entries as there were disclosures, so its length was the number
        of selectively disclosable claims -- readable without disclosing any of them. RFC 9901 10.4
        names the case that makes this bite: a claim present only when a condition holds, where its
        absence IS the disclosure. Chose a FLOOR (minimum_digests) over random padding, following
        eudi-lib-jvm-sdjwt-kt's DecoyTest: random padding makes the count noisy, a floor makes
        credentials of different shapes produce IDENTICAL counts, so there is nothing to learn from
        counting rather than merely something harder. Off by default, because decoys cost bytes in
        every token forever and this is a control an issuer chooses against a known side channel.
        A floor below the disclosure count is refused rather than silently exceeded: a caller who
        set one to hide a count and got one that leaks it has no way to notice. Decoys are hashed
        over 256 bits from secrets rather than being raw random bytes, per 4.2.5, which also means a
        decoy cannot accidentally be a valid digest for anything. SALTS ARE THE OTHER HALF AND THEY
        ARE NOT OURS: they are the u nonces of the ACDC blocks we derive from, so the mint puts
        somebody else's randomness on the wire and never looked at it. Now refuses a reused salt
        (linkable across presentations, and identical disclosures if name and value match too) and
        one below 22 base64url characters, which is RFC 9901 9.3's 128-bit recommendation. Stated in
        the code as a LENGTH FLOOR AND NOT AN ENTROPY CHECK -- twenty-two 'a's pass -- because
        nothing here can measure randomness and reading MIN_SALT_CHARS as a guarantee would be
        worse than having no check. Tradeoff: eight test fixtures had 4-to-10-character salts and
        had to be lengthened, which is itself the finding.
    A signed status list is still attacker-controlled bytes = decision:
      id: v3n8pk
      why: >
        read_status_list called zlib.decompress with no bound. zlib does not care how far it
        expands: 200 KB of compressed zeros becomes 200 MB, allocated before anything can object.
        The chain walk runs first, so a hostile list needs a certificate under an anchor the caller
        trusts -- which sounds like a limit until you remember there are thousands of end-entity
        certificates under one member-state anchor, the same observation that made issuer
        impersonation worth fixing. An issuer you trust to say "revoked" is not thereby an issuer
        you trust to allocate memory in your process. Bounded at 16 MiB, sixteen times the largest
        list the specification's own test vectors use (2^20 entries at 8 bits is exactly 1 MiB).
        Decompressed incrementally rather than with zlib.decompress(data, max_length=...), which
        truncates SILENTLY -- a short list would answer questions about indices past the cut with
        STATUS_INDEX_OUT_OF_RANGE, a refusal for the wrong reason pointing at the wrong party.
        Found while vendoring draft-ietf-oauth-status-list-13's published vectors, which is the
        second time this round that reading somebody else's bytes has surfaced something no amount
        of branch coverage would.
    Properties are generated, and what they find is pinned by hand = decision:
      id: j4wr2n
      why: >
        Every gap this repo has found came from an input nobody thought to write down, and two of
        them -- non-integer time claims and unbounded recursion -- escaped as uncaught TypeError and
        RecursionError, outside the error contract entirely, while branch coverage sat at 100%
        because there was no branch to cover. That is the shape Hypothesis is for, and none of the
        five SD-JWT implementations read for this work uses it. Four properties: nothing escapes the
        error contract (any input either returns a Verdict or raises a coded BakoboError); what we
        mint we verify, claims equal; a mutated token never GAINS a claim (subset, not equality --
        dropping a disclosure is what selective disclosure IS); and the status-list packing round
        trips at every width. Found six crashes in about two hours, all one shape: A TYPE CONFUSION
        AT A LAYER BOUNDARY -- valid at the layer that produced it, unchecked at the layer that
        consumed it. Base64 decodes so JSON parses so it must be an object; DER loads so its fields
        must read; the claim is called status so it must be a status. Reviewing code does not catch
        these, because reading code is how they got written. REJECTED COMMITTING THE EXAMPLE
        DATABASE, which the plan called for: a blob of shrunk inputs is unreviewable and rots
        against the strategies. Each finding is pinned as a deterministic row beside the property
        that found it, and .hypothesis/ is gitignored. Tradeoff: the properties are nondeterministic
        across runs even at a fixed Hypothesis seed, because each example builds real EC keys, so a
        CI failure may not reproduce first try -- which is the price of testing the real signing
        path rather than a stub, and the pinned rows are what make each fix permanent. Also worth
        recording: three sweep failures were the PROPERTY claiming too much rather than the code
        being wrong. Deciding which is the discipline; a run that never makes you fix a property is
        probably not generating anything interesting.
    heti is pinned where it walks edges, because SEDI Core cannot be verified without it = decision:
      id: 5qe45mgn
      why: >
        SEDI Core carries a required utahAgent edge whose operator is I2I: it asserts that Core's
        issuer is the issuee of a Utah agent credential, which is a claim about authority. heti at
        e4ed997 refused every non-E1E edge outright, so no Core could be verified and nothing could
        be derived from one. heti 2f7e9bf (plan M2b, heti tick 673b) walks the chain when the far
        nodes are presented beside the credential, and still refuses EDGE_BEARING when they are not.
        Moved the pin rather than teaching this repo to read edges, because @ozshmvc3 already rules
        that the mint never interprets an edge and leaves that judgement to heti. Measured before
        moving: the full suite passes unchanged at 2f7e9bf. Tradeoff: every heti change between the
        two commits now reaches this repo at once, about forty of them.
    A SEDI Core derivative is minted only from a walked chain, under a KEL-anchored leaf = decision:
      id: ozm3bqrv
      why: >
        The summit's outbound act (sedi-summit-nov26 plan M8) derives a short-lived SD-JWT VC from
        Guy's Core. Five choices shape it, each with a failure it prevents.
        THE CHAIN IS WALKED FIRST. derive_sedi_core passes Core's far nodes to verify_acdc and lets
        its refusal propagate, so a Core whose Utah agent credential is missing or revoked yields no
        derivative. Rejected accepting a Core whose edge went unwalked, which @ozshmvc3 allowed for
        sedi-age's E1E edge: I2I asserts who may issue, and a derivative from an unauthorized issuer
        is the laundering the pipeline exists to refuse.
        ISS COMES FROM THE CERTIFICATE. The token's iss is read from the leaf's single SAN URI
        instead of being passed in, so the two cannot disagree; x5c carries that leaf alone, as HAIP
        §6.1.1 requires the anchor to be left out. The leaf must certify the signing facet's current
        key AND have its digest anchored in the facet's KEL, which is the leaf-governed,
        root-attested posture decided for November (plan D2); a leaf missing either is refused
        rather than reported, because the derivative would then assert a governance it lacks. A
        token that would outlive its leaf is refused too, since every verifier would fail it on the
        day the leaf expires.
        EVIDENCE NAMES THE SOURCE AND THE POLICY. An evidence claim carries the Core's SAID, its
        schema SAID and the caller's policy identifier: "verified per policy Y" is the whole of what
        a proxy reissuer attests (R5). It is always disclosed. Tradeoff, stated rather than solved:
        the SAID is a join key across every derivative of one Core copy, which plan D5 answers by
        deriving each from a distinct bulk copy, and which this code cannot enforce.
        HOLDER BINDING IS A PARAMETER. cnf carries a P-256 public key the caller supplies, and there
        is no default: where that key comes from is plan D5, still open with Daniel, and a bearer
        derivative of an identity credential is not a choice to make by omission. No sub, and the
        Core's issuee (the SMAID) never reaches a claim, because it is the one identifier that is
        correlating by design.
        CLAIMS ARE A CLOSED MAP, AND SALTS ARE FRESH. Core's nested {d, u, value} blocks become
        disclosures named from a fixed table, as CLAIM_NAMES does for sedi-age, and a block the
        holder compacted to its SAID is withheld rather than refused. Salts are minted per
        derivation, not taken from each block's u, for @a575agir's attribute-map reason: reused
        salts would give two derivatives of one Core identical _sd digests. Only bakobo/schema's
        compact-capable SEDI Core 0.2.0 is accepted, because the claim table is written against
        its field names. Sam's 0.1.0 has the same fields but was left out after measurement: heti
        2f7e9bf refuses to issue under it, because it also validates the credential's compacted
        form and 0.1.0 admits only expanded blocks, so no 0.1.0 Core exists to test against.
    Holder binding comes from a private bindkey the Core's issuee issued, verified before deriving = decision:
      id: owfbhhwv
      why: >
        Supersedes the HOLDER BINDING IS A PARAMETER clause of @ozm3bqrv, which took a bare P-256 key
        because D5 was still open. Daniel decided D5 on 2026-09-23: a derivative made from bulk copy k
        binds cnf to a P-256 key that copy k's holder AID declares in a bakobo/schema bindkey-private
        credential, shown only to the reissuer. So derive_sedi_core takes that credential and its
        registry evidence, and no longer takes a key. A bare key proved nothing about who held it. The
        credential proves that the Core's own issuee declared it.
        heti verifies the binding like any other ACDC, and five further checks refuse by name. The
        credential must be issued under bindkey-private. Its state must be issued, meaning live in the
        holder's registry. It must be self-issued, and its issuer must be the Core's a.i, so that a
        binding from another copy's AID, or anyone else's, cannot be attached to this copy. The whole
        derivative lifetime must fall inside validFrom..validUntil, so the token cannot outlive the
        binding. Its key must be P-256 and public. The schema already enforces the last point, and it
        is checked again here because the reissuer is the party relying on it.
        heti's ACDC_REVOKED is re-raised under a binding-specific code. Two credentials are verified in
        one call, and a caller told only "revoked" could not tell whether the Core or the binding was
        withdrawn, which are different problems with different remedies.
        THE REISSUER'S CLOCK DATES THE DERIVATIVE, read once (Codex on #6). The binding is
        self-issued, so every time it carries, dt, validFrom and its registry event's dt alike, is
        the holder's to choose. The caller no longer supplies issued_at either: derive_sedi_core
        reads its clock once, after both credentials are verified and immediately before signing,
        rounds that reading up to the whole second a JWT can encode, and uses those exact encoded
        values for every window comparison. Each start it is compared with is rounded up too. So a
        slow verification cannot sign an iat that is already stale, and no fractional comparison
        can admit a whole-second value that falls outside the window.
        Tradeoff: the SMAID-versus-copy question stays where D5 put it. The binding's AID is whatever
        the Core names in a.i, and this code does not decide which kind of AID that is.
    A verified foreign credential becomes an evidence ACDC naming every check that ran = decision:
      id: kzjj3bkv
      why: >
        Plan M9: a credential Bakobo did not produce, first the EU reference issuer's test PID, is
        verified by its own rules, and the reissuer issues a bakobo/schema foreign-evidence ACDC to
        the presenter recording what was checked. verify_eaa already refused anything it could
        not accept and reported what it could not check as caveats, but it never said what it DID
        check, so an evidence record could only have listed checks from a hand-kept list that the
        verifier could silently stop matching. So Verdict gains checks: the names of the checks that
        ran on this token, built in verify_eaa from the same calls and return values that decide
        the verdict. The conditional ones, thumbprint, certificate revocation, issuer binding, key
        binding and status list, appear only when they actually ran. The evidence ACDC copies that
        tuple, as the whole vocabulary with each check's outcome and, for an unperformed check, the
        caveat code that explains it (bakobo/schema @vho4mibp, after Copilot on schema#12), and the
        chain's certificate digests, and
        nothing else from the token: no
        claim value and no token digest (bakobo/schema @vho4mibp). A refused credential yields no
        ACDC, because the verifier's refusal propagates before anything is issued, as the
        outbound pipeline does. Tradeoff: the check names become a vocabulary shared with a schema
        in another repo, and a test holds the two equal.
    A SEDI Core also derives an mDoc, through the same verification and time path = decision:
      id: graxmlag
      why: >
        Plan M8's mDoc leg. The SD-JWT derivation already verifies the Core and the private bindkey
        through heti and dates the result by one reading of the reissuer's clock (@ozm3bqrv,
        @owfbhhwv). That path now lives in one place both formats call, rather than in a copy. A
        second copy of the time handling would reintroduce, one at a time, the four review rounds
        of defects it took to get right. Only the encoding differs: an ISO 18013-5 IssuerSigned whose
        MSO is signed COSE_Sign1 ES256 by the reissuer AID's own P-256 key through KeriSigner, under
        a demo-ca document signer that certifies that key and whose digest is anchored in the
        reissuer's KEL. That is D2's leaf-governed posture, applied to the DS exactly as to the
        SD-JWT leaf.
        DOCTYPE com.bakobo.demo.sedi.identity.1, WITH A NAMESPACE OF THE SAME NAME. D3 forbids the
        mDL doctype and any Utah issuing authority, because Bakobo cannot be an mDL IACA. The name
        is reverse-DNS like ISO's, says demo as every summit artifact does (D1), and is versioned.
        Measured: Multipaz Identity Reader at 0565229 requests only the mDL and ISO 23220 Photo ID
        doctypes from three hard-coded queries, so it cannot request this doctype without a code
        change. That is the condition under which D3 falls back to Photo ID, and the fallback is
        Daniel's call rather than this code's.
        ELEMENTS. Core's claims take ISO 18013-5 element names where one exists (given_name,
        family_name, birth_date, portrait is withheld because Core carries only its SAID, so it is
        facial_image_proof here), plus age_over_NN booleans for Sam's thresholds 13, 16, 18, 21, 55
        and 65 (keripy test_cp_disclosure). Those booleans are the reissuer's computation from the
        verified birthDate as of the signing instant, not the State's assertion, and the evidence
        element says the source was the verified Core under the named policy. Every element is
        separately digested, so the holder discloses an age boolean without the birth date.
        deviceKey is the key the verified private bindkey declares (D5). validityInfo's signed,
        validFrom and validUntil are the iat and exp the shared path computed, so the mDoc is checked
        against the Core, the binding and the DS window exactly as the SD-JWT is.
        ORACLES. pyMDOC-CBOR and @owf/mdoc, both named in R7. Measured, not assumed: pyMDOC-CBOR 1.4.0
        checks the chain to the trusted root, the DS certificate's own validity, the signature and
        the element digests, but never reads the MSO's validityInfo, so it cannot refuse an mDoc
        after validUntil. Its expiry row asserts that gap rather than hiding it, and @owf/mdoc,
        which does check validUntil, carries the expiry falsifier. @owf/mdoc delegates COSE and X.509
        work to a caller-supplied context, so the context is upstream's own test context vendored
        verbatim, which keeps the chain and signature checks someone else's code. Both run in CI,
        unlike the EU oracle, whose JVM build stays manual (@ecnja3ub).
        REVIEW OF #8 CLOSED FOUR GAPS, EACH A FAIL-OPEN, recorded here with the code.
        The Core's own window now bounds every derivative, on the shared path, so both formats get
        it: issuedDate and expirationDate must be disclosed, the clock reading may not precede the
        issuance, and the end may not pass the expiry. That gap predated the mDoc and applied to the
        SD-JWT too.
        Every Core date is matched as text against Sam's form: YYYY-MM-DD, then T00:00:00 with an
        optional all-zero fraction, then +00:00, the only offset his vectors use (keripy ec307cd74
        test_sedi.py:2179-2195). The date is the literal prefix, never read after a zone
        conversion. Codex asked first for a strict ISO date; Sam's vectors are date-times, so a
        date-only rule would have refused every real Core. The re-review then showed fromisoformat
        truncating a seven-digit fraction to zero and accepting week dates, and a conversion to UTC
        moving +05:00 midnight onto the previous day, so parsing gave way to a literal match. Any
        other offset is refused rather than given a literal date, because no vector uses one.
        The document signer and its IACA are held to their ISO profiles at derivation, not trusted
        because demo-ca issued them. The DS carries the critical DS EKU and a critical
        digitalSignature key usage without keyCertSign or cRLSign, says ca=False if it carries
        basicConstraints at all (Annex B lists none, and demo-ca's DS omits it), has no other
        critical extension, is issued by the configured IACA and lives inside its window, so a CA
        certificate with the DS EKU is still refused. The IACA is self-signed, a critical CA with pathLen 0,
        keyCertSign and cRLSign, and has no other critical extension. A self-signed DS, or one from
        another CA, over the right key is refused.
        The @owf/mdoc oracle accepts only on positive evidence. IssuerSigned.verify has no validity
        flag: it throws a VerificationError on any failed check and returns the trusted chain when
        it validates. So acceptance is a non-empty chain, a refusal is exactly a VerificationError,
        and anything else is a harness failure (exit 2), never a verdict.
    A SEDI Core also derives a W3C VC, signed under a plain did:web through the shared path = decision:
      id: i6ixxd5b
      why: >
        Plan M8's third leg, and D4: a VCDM 2.0 credential secured with Data Integrity
        eddsa-rdfc-2022 by the reissuer's Ed25519 AID key (D6). Its issuer is a plain did:web, not
        the reissuer's did:webs alias, by Daniel's decision on 2026-09-25 (from the
        interop spike): did:webs publishes relative verification-method ids and JsonWebKey, as its
        spec requires, and both named verifiers refuse that (Digital Bazaar cannot match a relative
        id; Spruce ssi accepts only Multikey for eddsa-rdfc-2022), while GLEIF's resolver
        deep-compares did.json with the KEL-derived document, so did-webs cannot change. The
        separate document carries one absolute Multikey method over the same Ed25519 key, says
        alsoKnownAs the did:webs, and has its digest anchored in the reissuer's KEL, as every
        certificate is (D2). The did:webs incompatibility itself is did-webs tick 37jh.
        THE SHARED PATH GAINS A SIGNER, AND ITS HOLDER BINDING BECOMES OPTIONAL. It assumed an X.509
        signer: P-256, anchored, with a validity window the derivative must fit. That becomes a
        signer the path calls twice, once to check it before verifying the Core and once with the
        derivative's start and end. The X.509 signer keeps exactly those checks. The did:web signer
        checks that the document's one method is the facet's current Ed25519 key and that the
        document's digest is anchored in the facet's KEL; a DID document has no window to fit.
        The binding is optional because this leg binds differently: credentialSubject.id is the
        holder's per-copy did:webs, the Core's own issuee (brief 7, D5), and a presentation proves
        control of it. The private bindkey's P-256 key has no role in a W3C VC. The SD-JWT and mDoc
        entry points still require the bindkey; only the W3C one omits it.
        The credential carries the same Core claims and evidence as the other formats, under terms
        an inline @context maps to schema.org where schema.org has them and to a demo vocabulary
        otherwise. Its validFrom and validUntil are the shared path's start and end, so every
        window applies as it does to iat/exp.
        ORACLES. @digitalbazaar/vc through its own did:web driver and Spruce ssi through its own
        did:web resolver, both run in CI; ssi is built there from its Cargo.lock and cached. Both
        must accept, refuse a tampered claim, and refuse after validUntil.
        MEASURED WITH SPRUCE: validFrom is the signing instant rounded up to the whole second, the
        rounding the #6 and #8 reviews required so that no encoded start precedes a window it was
        checked against. It can therefore sit up to a second ahead of the clock, and ssi, which
        allows no skew, refuses a credential presented within that second as premature. Kept, not
        reverted: flooring would reopen the gap those reviews closed, and a holder receives a
        credential after that second has passed. A test pins the property; the oracle rows wait
        for validFrom as a holder would.
        ALSO MEASURED WITH SPRUCE: with walked declared an @list, ssi 0.16.0 refused every genuine
        credential with "invalid signature", while Digital Bazaar accepted it. Bisecting the context
        found the list container alone. pyld and jsonld.js canonicalize the RDF list identically and
        ssi does not, so the defect is inferred, not confirmed, to be ssi's. walked is a set,
        because the order of far nodes carries no meaning, and every other term was unaffected.
        REVIEW OF #9 (Codex) CLOSED FIVE GAPS.
        No bindkey window bounds this VC, by design: its holder binding is the subject, and the
        subject is now fixed rather than taken from the caller. derive_sedi_core_w3c has no prefix
        argument; the id is SUBJECT_PREFIX plus the a.i of the Core heti has just verified, which is
        copy k's own holder AID, and an a.i that is not an AID is refused as CORE_UNTARGETED. Core
        0.2.0 requires a.i but types it only as a string, so that case is reachable; an untargeted
        Core fails the schema first. The Core's own window still bounds the VC on the shared path.
        Values reach both the mDoc and the W3C VC through one helper, sedi.core_values: dates are
        core_date's literal YYYY-MM-DD, and with a disclosed birth date come the six age booleans
        as of the signing date. The W3C VC therefore carries the age booleans too, for parity with
        the mDoc, as xsd:boolean terms in the demo vocabulary.
        Each vendored context is pinned by the SHA-256 of its bytes, checked before
        canonicalization, and a mismatch is CONTEXT_DIGEST_MISMATCH.
        The did:web document must now be alsoKnownAs a did:webs of the facet's own AID, and its
        method id must be exactly <did>#<key qb64>, as the design promised.
        The Spruce rows fail rather than skip when the binary is absent, so CI builds ssi, and the
        committed attestation went with that: CI now runs the oracle rather than trusting a record
        that it ran. ARF_SKIP_SSI_ORACLE=1 skips those rows on a machine without the Rust build.
      children:
        The W3C leg's context is a pinned URL, and its verifier refuses what canonicalization would drop = decision:
          nid: 79jk0f9c
          why: >-
            The context-injection finding of Fujie and Suzuki (arXiv:2611.04461). The credential carried its SEDI context inline, so a holder could edit that context to undefine any term, change the field it had covered, and the eddsa-rdfc-2022 proof still verified, because RDFC-1.0 drops a member whose term expands to nothing (codex reproduced it on #14). The same is true of any member the contexts never defined: canonicalization drops it, so it is unsigned, and a consumer reading the JSON after the proof check would trust it.

            THE CONTEXT MOVES TO A URL AND IS PINNED. The SEDI context is now https://trust.bakobo.com/demo/contexts/sedi-core-derived-v1.jsonld, on VOCAB's host, vendored under contexts/ and pinned by SHA-256 in CONTEXTS exactly as credentials-v2 is, so the signer and our verifier load identical bytes and neither touches the network. Its terms are unchanged, so a credential signed under the URL canonicalizes to the same quads as one signed under the inline copy. Publishing the file at that URL is not done here: until it is, a third party resolving by URL fails closed, and the two oracles are given the vendored file, as a relying party following our documentation would be. Rejected keeping the context inline and pinning its digest at verification: an inline object has to be serialized canonically (JCS) before its digest means anything, a check of our own invention that no third-party verifier applies, while a URL allowlist is the check VC Data Integrity §4.6 already describes.

            WE SHIP THE VERIFIER A RELYING PARTY SHOULD RUN. verify_sedi_w3c applies §4.6: the @context must be exactly [credentials-v2, the SEDI URL], in that order, before anything is loaded, and contexts load only from the pinned files. The cheap checks come first, as the papers recommend, because RDFC work happens before the signature is checked: one DataIntegrityProof of cryptosuite eddsa-rdfc-2022 for assertionMethod with no members beyond the ones we emit, an issuer equal to the DID the caller expects, and a verificationMethod that is that DID's own Multikey assertion method in the document the caller resolved. Then the JSON itself must be in the exact shape our issuer emits: the top-level members, each subject claim among the ones CLAIMS and the age booleans name and of the JSON type we write (a string, or a boolean for ageOverN), one evidence object with exactly type, acdcSchema and an absolute policy IRI, and type lists equal to ours in order. A refusal of undefined terms alone was the first design, and Gemini's hostile pass on this change broke it four ways, each measured on pyld: ageOver65 sent as the string "false" canonicalizes to the same xsd:boolean quad as false and is truthy in Python, a claim wrapped in a one-item list and a reordered type list give the same quads, and an included node (credentials-v2 aliases it) with no properties emits none. The quads are not the JSON, so a consumer of the JSON can only trust a document whose every member is pinned to what the issuer wrote; an allowlist of members also refuses every term the pinned contexts leave undefined, by construction, which is the safe mode pyld 3.3.0 lacks, and a test expands the allowlist under a sentinel @vocab to prove each allowed term is defined. Only then is the document canonicalized and the signature checked; the validity window is cheap, so it is checked before either. Rejected relying on @protected alone: it stops redefinition by a later context, not a context replaced outright, and not a member no context defines. Rejected returning claims read back from the canonical quads instead of refusing: callers read JSON, and a refusal names the forged member where a silent drop would hide it.

            Tradeoff: the verifier accepts only this issuer's credentials, in the shape this code writes them, so any change to derive_sedi_core_w3c's output has to change the verifier's shape with it; that coupling is the point, since a shape the verifier did not pin is one a holder can reshape. Work-bounding canonicalization against poison graphs is not here; it is @95528re3.
          children:
            Canonicalization runs only through a door that bounds its depth, its size and its work = decision:
              nid: 95528re3
              why: >-
                The poison-graph finding of Fujie and Suzuki (arXiv:2611.04461), under the input-handling rule for inputs whose processing cost is super-linear. RDFC-1.0's N-degree hashing step recurses over permutations of blank nodes whose references are symmetric, so a 527-byte complete graph on five blank nodes costs about 105 ms under pyld 3.3.0 and seven nodes cost 7.3 s. pyld offers no limit, and today's callers only see documents this repo built, but verify_sedi_w3c is meant for documents a holder sends, which makes the guard no longer latent.

                EVERY CANONICALIZATION GOES THROUGH ONE DOOR, AND IT HAS THREE BOUNDS. w3c._canonical is the only call into the canonicalizer, for minting and verifying alike. It refuses a document nested deeper than 32 levels (CANONICAL_TOO_DEEP), walked iteratively, so the later serialization cannot hit the stack; then one whose compact JSON exceeds 65,536 bytes (CANONICAL_TOO_LARGE), before JSON-LD expansion begins; and then it runs RDFC-1.0 under a work budget checked inside the algorithm (CANONICAL_WORK_EXCEEDED). All three are e.input.range., because each is a deterministic function of the document: the same document is refused on every machine. A credential this repo writes is about 2 kB, four levels deep, and needs no N-degree hashing at all, so the size and depth bounds are flood guards, not opinions about what a credential weighs.

                THE WORK BOUND IS PORTED INTO PYLD, NOT WRAPPED AROUND IT. Chose a subclass of pyld's URDNA2015 that carries its own copy of hash_n_degree_quads with a budget check in it over the two alternatives the standard allows. A newer library was not available: pyld 3.3.0 is the latest release and has no limit, and rdf-canonize, which has maxWorkFactor, is JavaScript. A killed subprocess would have stopped the work too, but it costs a process start on every canonicalization, four per issued-and-verified credential, and its refusal would be e.self.resource., machine-dependent, where an in-algorithm count is input and repeatable. A timer around the call was not an option: it returns while the work runs on.

                THE UNIT IS WORK, NOT CALLS, AND THAT IS A MEASURED DEPARTURE FROM rdf-canonize. rdf-canonize 5.0.0 counts calls to N-degree hashing against (non-unique blank nodes)^maxWorkFactor. Ported exactly into pyld, factor 1 refuses 18 positive cases of the W3C RDFC-1.0 suite, the same 18 the paper reports, which shows the port counts as rdf-canonize does. But factor 2, the paper's clean separation, still refuses suite cases 044 to 046 here, because pyld's permutation order prunes less and needs 468 calls where rdf-canonize's budget is 144; and a call's cost grows with the graph (2.7 ms a call on a 40-node clique), so a call count gives no fixed wall-clock bound at any factor. So each N-degree call is charged the number of quads it reads, and each permutation one plus the size of the issuer it copies plus the number of nodes it walks, which kept the cost of a unit between 1.2 and 6.5 microseconds across cliques, rings, bipartite graphs, disjoint cliques, wide trees and the suite. The budget is 64 units per quad in the dataset, capped at 65,536. Measured: every positive suite case canonicalizes except 044 to 046, the "poison – evil" graphs (617 units a quad), and the 10-node clique negative test is refused; the corpus's five-node graph is refused in about 5 ms and its eight-node graph in about 9 ms, expansion included; the corpus's shallow, wide document at the size bound needs about six units a quad and passes. The cap bounds the worst case the size bound admits, a 40-node clique padded with cheap quads to the size bound, to about 180 ms here. The walk's charge came from the ds hostile pass, which argued a permutation pruned after one recursion walks its whole length for a unit or two; its proposed shape, two hubs whose neighbours differ only at depth, measured 124 ms at the size bound without the charge, so it is accounting the walk rather than closing a demonstrated attack.

                THE DOOR WALKS ONCE, AND TAKES NO INLINE CONTEXT. From codex's hostile pass in review. The depth walk also keeps a running lower bound on the document's compact size and stops at the size bound, so a Python object whose containers share children, which serializes to far more than it holds, is refused before json.dumps repeats the expansion; json.dumps runs only on a document already known to fit, with allow_nan=False, since NaN is not JSON. And the door refuses any @context that is not a URL or a list of URLs (CANONICAL_INLINE_CONTEXT, e.input.format.), because the size bound measures the compact input and an inline term mapped to a long IRI multiplies it in expansion: codex turned 65,513 bytes into 42 MB of N-Quads. That is input-handling.md's rule that an inline context is admitted only if an allowlist names it by digest, with an empty allowlist: our credentials name both contexts by URL (@79jk0f9c), and the pinned contexts' own terms map to IRIs of ordinary length.

                THE CHEAP CHECKS STILL COME FIRST. verify_sedi_w3c refuses a wrong @context, a malformed or foreign proof, an issuer or method it does not expect, a window that does not hold and any member outside the exact shape this repo writes before it canonicalizes anything (@79jk0f9c). So no foreign document reaches canonicalization without the verifier's checks having run first, and none reaches it without these bounds, which sit inside the door rather than in its callers. The shape check alone already keeps a poison graph out of the verifier; the bounds are for the next caller, and for an issuer's own document, whose key can be stolen.

                PYLD IS PINNED EXACTLY. The copied method is pyld 3.3.0's, so pyproject pins pyld==3.3.0, and tests hold the door's output equal to jsonld.normalize's on the credentials this suite builds and on graphs that reach every branch of the copy. pyld 3.3.0 also fails suite case 060 (N-Quads escaping) with or without the bound; that is pyld's, and recorded rather than fixed here.

                Tradeoff: a copy of 60 lines of pyld that a pyld upgrade has to be re-read against, and a refusal of three suite graphs that rdf-canonize at factor 2 would accept. Neither shape is one a credential has.
              children:
                Processed contexts are cached, in a cache only the pinned loader fills = decision:
                  nid: 2zt6jlu7
                  why: >-
                    Fujie and Suzuki put a big schema's canonicalization cost (31 to 49 times a simple credential, for Open Badges v3.0) on context expansion, and fixed it with pre-compiled or cached contexts, not with blank-node limits. Our contexts are small, so the rule was to measure first and cache only if the W3C leg cost more than about twice the SD-JWT leg.

                    MEASURED, AND OVER THE LINE ON THE FORMAT STEP. tools/bench/bench.py times each leg on the suite's own Core and bridges. Every derivation first walks the Core, its far node and, for SD-JWT and mDoc, the bindkey through heti (about 190 ms with a bindkey, 140 ms without), which is the same work whatever format comes out, so the bench times that once and each format's own mint with it stubbed. Medians over 200 runs on an 8-core box at load 4: the format step mints SD-JWT in 3.2 ms, mDoc in 4.0 ms and the W3C VC in 7.7 ms (2.4x), and verifies SD-JWT in 1.5 ms and the W3C VC in 5.4 ms (3.6x). Over the whole derivation the W3C leg is cheaper (0.75x), because it walks no bindkey. The format step is what the papers measured and what a context cache changes, so it is the one held against the 2x line. One _canonical is 2.4 ms, of which RDFC-1.0 itself is 0.1 ms, re-reading and hashing the pinned files 0.17 ms, and processing the two contexts about 0.7 ms: pyld 3.3.0 caches a resolved context across operations only when the loader tags it, ours did not, so both contexts were re-processed on every call, four times per issued-and-verified credential. With the cache, measured back to back at the same load: the W3C mint went from 7.4 to 5.8 ms, 1.7x SD-JWT's, verification from 4.9 to 3.4 ms, and one _canonical from 2.45 to 1.62 ms (tools/bench/README.md).

                    THE CACHE IS OURS, NOT PYLD'S. w3c._canonical hands pyld its own ContextResolver over a cache owned by w3c, and tags what the pinned loader serves as static so that cache keeps it; the loader itself is untagged, so the suite's oracles, which call pyld with it and pyld's default resolver, leave nothing in pyld's process-wide cache. Rejected tagging the loader and letting pyld's module-level cache hold the result: that cache is shared by every pyld caller in the process and keyed by URL alone, so an entry another caller's loader put there for one of our URLs would be used without passing our pin. Our cache can be filled only through the pinned loader, its keys are our two URLs and the scoped contexts inside them, and it is an LRU, so it is bounded by construction as well as by content.

                    THE PIN STILL RUNS ON EVERY CALL. _canonical still reads and hashes both vendored files before pyld runs, so a file changed after the cache warmed is refused with CONTEXT_DIGEST_MISMATCH exactly as before (@79jk0f9c). The cache saves processing bytes already proved identical to their pin, never the proof. Rejected caching the read and hash too: it would save 0.17 ms a call by making the pin a check made once per process, and s1 pinned bytes, not a moment.

                    ONE CACHE PER THREAD, AND THE PARSE ONLY ON A MISS. From gemini's hostile pass on this change. cachetools' LRU reorders itself on every read and is not thread-safe, and pyld's ResolvedContext keeps its processed contexts in another, so a cache shared by two threads verifying at once could corrupt both; each thread gets its own cache and pins, which costs one cold canonicalization per thread and no lock. And _pinned_contexts still reads and hashes both files on every call but keeps the bytes, so json.loads, 0.10 ms of its 0.17, runs only when pyld asks the loader for a document, on bytes that were just proved equal to their pin. Measured with pyld instrumented: a warm canonicalization of a credential finds two of its three processed contexts in the cache and processes one again, a scoped context pyld applies to a fresh active context on each call; ResolvedContext bounds that inner cache at 10 entries itself, so it churns rather than grows.

                    THE DOOR NAMES THE URLS, BECAUSE THE CACHE ANSWERS STRINGS. From codex's hostile pass in review. pyld looks a string @context up in its cache before it asks the loader, and the cache keys a scoped context by its canonical JSON, so a document whose @context was that JSON as a string canonicalized on a warm cache and was refused on a cold one: the content was still only pinned bytes, but the door's answer depended on what had run before. So the door now refuses any string @context that is not a key of CONTEXTS (CANONICAL_UNPINNED_CONTEXT, e.input.format.), before pyld sees the document, where an unpinned URL used to reach the loader and come back as pyld's own uncoded JsonLdError. The loader keeps its refusal as a second wall.

                    The cache belongs to one set of pins: if CONTEXTS names a different digest, which only a code change can do, the old entries are dropped rather than served under the new pin.

                    Tradeoff: about 30 lines and a cache to reason about, for roughly 0.7 ms on each of the four canonicalizations an issued-and-verified credential costs. The bound @95528re3 put on the door is untouched: the cache sits under _canonical's extent, size and work checks, not beside them.
    Derive from Sam Smith's Core at keripy 9a8b7aa7, and nothing older = decision:
      id: o4nwae2b
      why: >
        Daniel decided on 2026-10-01 to re-pin the Summit to Sam Smith's current keripy main, so bakobo/schema's sedi-core is now his Core at 9a8b7aa7 (EAyyREL1r5OL8Z9HGl47df26rn_JRLsC7PVDBH5RtwLs, schema this.i @3x2jtfxc) and imbu issues every Core under it. The derivation's reviewed-schema set (@ozm3bqrv) moves to that SAID alone: the 0.2.0 amendment it named is superseded, and keeping it would accept a Core shape the State no longer issues. Sam's Core adds two attribute fields. nameSuffix is an endorsed, separately disclosed name block, so each format carries it the way it carries the other names: name_suffix in the SD-JWT VC and the mDoc, whose Bakobo namespaces have no standard element for it, and schema.org's honorificSuffix in the W3C VC. primary is a plain boolean saying whether the Core is the management copy issued to the SMAID; it is structure about the copy rather than a claim about the person, so it joins the attribute envelope and is never disclosed. Not decided here: whether a reissuer should refuse to derive from a management copy at all; that is a policy question for the State and is recorded rather than built. The holder-binding tests that issued a malformed bindkey through heti now meet heti's issue-time format check, so the malformed times are exercised against _instant directly, and the end-to-end rows assert heti's refusal instead.
    Derive from Sam Smith's Core at keripy 80f77b73, the frozen pin = decision:
      id: qw57juu5
      why: >
        Daniel approved (2026-10-02) a second re-pin, to WebOfTrust/keripy main 80f77b73, the pin the Summit freezes at on 2026-10-16. Sam's Core there differs from the 9a8b7aa7 one @o4nwae2b named only by an optional guardians edge group, so its attribute section and every claim mapping are unchanged and only the reviewed-schema set moves, to ECxPtf9IpBUT1pRZK4eaLA8O2jlc1oXYioYjcHo09eUC alone; the State issues no 9a8b7aa7 Core after this re-pin, so keeping it would accept a shape nothing issues. A ward's Core carries the group, and a derivative signs every walked far node into its evidence claim, so deriving from one would publish a linkable guardianship SAID in every format (Codex on arf-interop#11). No act derives for a ward, so a Core carrying a guardians group is refused by name before anything is signed, rather than inventing which far nodes evidence may omit.
    Derive from Sam Smith's Core at keripy 927c0cb8, the last planned re-pin = decision:
      nid: 6ecn200l
      why: >
        Daniel approved (2026-10-13) a third re-pin, to WebOfTrust/keripy main 927c0cb8, the last re-pin planned before the Summit's 2026-10-16 freeze; a late upstream change reopens it only by Daniel's decision. Sam's Core there differs from the 80f77b73 one @qw57juu5 named only in schema text: its utahAgent edge block no longer requires d and u, and four descriptions correct "Presense" to "Presence". Its attribute section and every claim mapping are unchanged, so only the reviewed-schema set moves, to EN0JtdzBmFuTUzyJG9CXZhtdu-bW0V6L95bsVBzi-cY- alone, and the 80f77b73 Core is refused like the revisions before it, since the State issues none after this re-pin. Sam's vectors now put DI2I on Core's utahAgent edge and the demo issues its Cores that way, so the suite's Core carries DI2I; heti resolves delegators, so the derivation verifies it without code of its own, and one test keeps an I2I Core deriving because heti accepts both. Sam now publishes his own Guardian (EDJzXg34opr6-odFix6lpiccfHF7ksITHuIES_MQRH4b), replacing Bakobo's guardian 3.0.0: the ward is a.ward as a plain AID string, a.role names the relationship, and its only edge is utahAgent. The ward-Core refusal @qw57juu5 keys on the Core's guardians group rather than on any guardianship's shape, so it is unchanged, and its test now issues the guardianship under Sam's schema. heti moves to the commit that carries keripy sedi-substrate-v4 and these schemas.
    A derivative carries nothing a second verifier could match it on = decision:
      nid: 03qrl9vj
      why: >
        Supersedes the EVIDENCE NAMES THE SOURCE clause of @ozm3bqrv, and removes source_said from derive_from_acdc. Both put the source credential's SAID in clear in every derivative: source_said as a top-level claim, and the SEDI evidence claim's acdc in the SD-JWT VC, the mDoc and the W3C VC alike. A SAID is the same in every derivative of one credential and the holder cannot withhold it, so two verifiers shown derivatives of one copy could join on it. That is review finding CMP-F1 (tick 3oax) and why-acdc gap G3, and it made false the paper's claim that separate verifiers find nothing in common beyond what the resident chose to show. @ozm3bqrv stated it as a tradeoff and left it to plan D5's copy per derivation, which this code cannot enforce.
        Three answers were weighed: drop the SAID, replace it with a per-verifier commitment that a dispute resolver given the salt could open, or make it a claim the holder discloses only when they choose. CHOSE TO DROP IT. A verifier of a derivative cannot resolve the SAID, because the Core is shown only to the reissuer, so the value bought a European relying party nothing it could check and served only the correlation. The two reasons the code gave for carrying it do not hold. A holder already knows which credential they derived from, since they presented it. Noticing a revocation was the other, and a revocation after the mint is answered by the lifetime ceiling (@oaop5pts), not by anyone tracing a SAID. Nothing downstream reads it either: sedi-summit-nov26's harness reads no part of the evidence claim and derives each format from its own copy (checked at ce3b91e). Rejected the commitment because it needs a reissuer secret or a salt returned to the holder, new key material or a new return value for an audit use nobody has asked for. Rejected holder-chosen disclosure because the W3C leg's Data Integrity proof cannot withhold a field, so the three formats would diverge, and making optional a value no verifier can resolve is still carrying a value nobody needs. If issuance audit is wanted, the SAID belongs in the reissuer's own record beside the derivative's digest (tick 4ert), not on the wire.
        The evidence claim keeps its type, the Core's schema SAID and the policy, so "verified per policy Y" (R5) survives and "the named Core" becomes "a Core of this schema". Both are the same in every derivative the reissuer mints. The walked far nodes go too (codex's hostile pass on #14). They name the Utah agent credential behind the Core's edge, and that is harmless only while the state issuer reuses one agent credential for every Core it issues, which the schema does not require and this code cannot see: a Core issued under its own agent credential would make walked exactly the per-copy join key the Core's SAID was. A verifier cannot resolve that SAID either, so the argument that removed one removes the other. The chain is still walked before anything is signed, and the policy is where a verifier learns what the walk required. The W3C context still defines both terms, acdc and walked, though nothing emits them: canonicalization drops a field whose term is undefined, so with the terms removed a forged walked could be added to a signed credential and its proof would still verify (codex's fix pass on #14, reproduced). Defined, a forged value changes the canonical form and breaks the proof. Any other undefined field is dropped the same way, which is a property of JSON-LD rather than of this change, and is tick 3zhh. The Core's SAID is still read internally, for the CORE_UNTARGETED message, and never signed.
        THE TEST IS DEFINED BY POPULATION, NOT BY A LIST OF FIELDS. Two derivatives are minted from one copy for two verifiers, and a third from another resident's Core under the same state issuer and reissuer but its own agent credential, so a value tied to the agent credential cannot pass as one shared by the population. Every value that appears in both of the first two must also appear in the third, which means it says nothing about the copy, or be an attribute value the holder disclosed. Every leaf of the header, payload and disclosures, or of the mDoc's MSO, items and COSE structure, is compared, so a field added later is covered without anyone remembering to list it. Two verifiers means two bindkeys: cnf and deviceKey are the key the holder chose to hand over, and showing one bindkey to two verifiers is the holder choosing to be linked, as presenting one copy twice is.
        WHAT STAYS LINKABLE, STATED. The W3C leg's subject is the copy's did:webs (@i6ixxd5b), so two W3C derivatives of one copy share it by construction, and D5's copy per verifier remains the answer there; the test asserts it is the only per-copy value that leg carries. The generic derive_from_acdc's aggregate path takes its salts from the issuer's nonces (@a575agir), so two derivatives of one aggregate share every _sd digest. That is a correlator of the same kind, accepted there for a different property, and is filed as tick 6adm rather than reopened here.
        Tradeoff: a derivative no longer names its source, so if a dispute ever needs to know which Core backed a token, the reissuer's own record is the only place to look, and today the library keeps none.
    A JOSE header may carry only what the verifier reads, and is judged before the chain is parsed = decision:
      nid: 0tqp99lf
      why: >-
        The issuer JWT, the KB-JWT and the status-list JWT may carry only alg, typ, x5c, x5t#S256 and kid, and alg must be ES256, ES384 or ES512. The check reads the decoded header and runs before x5c is parsed, so a token that fails it costs no certificate work, the ordering Fujie and Suzuki recommend (arXiv:2611.04461), where cheap structural refusals come before anything an attacker can make expensive. The same list configures the JWSRegistry the mint signs with, so the mint cannot emit a header its own verifier refuses. joserfc's default registry admits jwk, jku, x5u, x5t, cty, b64 and crit, and probing joserfc 1.7.4 on 2026-11-04 showed it accepts crit naming a registered header, an empty crit list, and b64:false, all of which RFC 7515 4.1.11 or RFC 7797 make either illegal or a change to what bytes the signature covers. Chose a closed list over joserfc's because every name outside it is either a key-locating header this verifier never consults (jwk, jku, x5u), an extension it does not implement (crit, b64), or an unchecked SHA-1 thumbprint (x5t), and a header nobody reads is one a later change can start trusting without anyone deciding to. kid is kept because the EU dev PID issuer emits it and it carries no authority here, since the key always comes from the x5c leaf. Two new codes, e.feature.unsupported.alg.jose.f and e.feature.unsupported.header.jose.f, one level below the e.feature.unsupported.alg.f that heti already owns, so a handler matching the prefix e.feature.unsupported.alg. catches both, rather than folding these into BAD_SIGNATURE, because alg:none is not a signature that failed to verify and a caller logging the refusal should be able to tell an attack on the algorithm from a forged signature. Rejected checking the KB-JWT under a different list: its legitimate headers are a subset, and a second list is a second thing to keep in step. Tradeoff: a conformant foreign issuer that sends jwk, x5t or cty alongside x5c is refused, which no vector in tests/vectors does today; widening the list is a one-line change with this node to argue against.
    joserfc's payload bound is the door's, so a payload the door admits is never refused for size by joserfc = decision:
      nid: 0dn2tvtq
      why: >-
        joserfc caps the encoded payload segment of a JWS at JWSRegistry.max_payload_length, 128000 bytes by default, and verify.MAX_TOKEN_BYTES admits a presentation of 262144. An issuer JWT whose payload segment fell between the two passed the door and was then refused inside joserfc's deserialize_compact, which _check_signature reports as BAD_SIGNATURE: failing closed, but telling the caller a forged signature where the truth was a size refusal, so a log or a retry policy branching on the code learns the wrong thing. Two ways to make them agree. CHOSE TO RAISE max_payload_length to MAX_TOKEN_BYTES in registry(). The door bounds the whole presentation, issuer JWT and disclosures together, and the payload segment is a strict substring of it, so a joserfc cap at the door's value can never bind on a presentation that passed the door, and for the payload the one size refusal is the one OVERSIZE_TOKEN names. joserfc's compact-value guard (the sum of the header, payload and signature caps, 279552 bytes, up from 145408) sits above the door as well, and stays as a backstop for the status-list JWT, which reaches joserfc without passing verify's door. This does not make the door the only size bound on the path: the header segment's 16384 (MAX_HEADER_BYTES) and the signature's 1024 are below it on purpose, and a presentation that exceeds either is still refused inside joserfc and reported as BAD_SIGNATURE, which still needs a code of its own. joserfc 1.8.0 enforces none of these caps when signing (probed 2026-11-04: a 200000-byte payload signs under a stock registry), so the mint's envelope is unchanged by this. Rejected lowering the door to joserfc's 128000: the door is sized for a presentation carrying disclosures and a long x5c chain, and a payload-sized door would refuse legitimate presentations to keep a library default nobody chose. Rejected adding a second refusal code for an oversized payload: a code for a bound that cannot be reached is a raise site no test can provoke. Rejected wrapping ExceededSizeError into OVERSIZE_TOKEN in _check_signature: it keeps two bounds and translates between them, where one bound needs no translation. Tradeoff: the status-list JWT's payload bound rises from 128000 to 262144 encoded bytes, and joserfc decodes the payload before it checks the signature, so the larger budget is spent on whatever the caller's resolver returns, a compromised status host or a tampered fetch included, before any trust is established. The cost is a bounded base64 decode of at most about 280 KB, and the real gap is that the path has no door of its own, which is not changed here.
